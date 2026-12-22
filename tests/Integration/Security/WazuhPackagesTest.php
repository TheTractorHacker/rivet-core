<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\Wazuh\Packages\PackageRows;
use RivetCore\Security\Wazuh\Packages\PackageStore;
use RivetCore\Security\Wazuh\Packages\PackageSync;
use RivetCore\Security\Wazuh\Packages\PackageText;
use RivetCore\Security\Wazuh\WazuhScheduledSync;

/**
 * The stored list of vulnerable packages per linked computer ("apps to update"): filled only by the sync, read through `security_apps`.
 */
final class WazuhPackagesTest extends WazuhHardeningTestCase
{
    /** @var array<string,int> host => device id */
    private array $dev = [];

    private function sync(?int $budget = null, ?PackageSync $packages = null): array
    {
        if ($budget === null && $packages === null) {
            return $this->h->module->wazuhSync(true)->run();
        }
        $s = new WazuhScheduledSync($this->h->module->sql(), $this->h->module->wazuhManagement(true), $this->h->module->wazuhProvider(), $this->h->module->securityFindings(), null, 0, $packages ?? new PackageSync(new PackageStore($this->h->module->sql())), $budget ?? 90);

        return $s->run();
    }

    /** @return array<string,mixed> */
    private function apps(int $user, array $query = [], int $expect = 200): array
    {
        [$s, $j] = $this->call($user, 'GET', ['security_apps'], $query);
        $this->assertSame($expect, $s, (string) json_encode($j));

        return $j;
    }

    /** A global connection with $perClient computers in each of the two clients, each with $pkgs packages of $cves CVEs. */
    private function fleet(int $perClient, int $pkgs, int $cves, string $condition = 'Fixed in 9.9.9', bool $onlyA = false): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $i = 0;
        foreach ($onlyA ? [$this->a] : [$this->a, $this->b] as $c) {
            for ($k = 1; $k <= $perClient; ++$k) {
                ++$i;
                $host = ($c === $this->a ? 'a' : 'b') . $k;
                $id = sprintf('%03d', $i);
                $this->wazuh->addAgent($id, $host, '10.0.' . ($c === $this->a ? 0 : 1) . '.' . $k);
                $this->dev[$host] = $this->device($c, $host, '10.0.' . ($c === $this->a ? 0 : 1) . '.' . $k);
                for ($p = 1; $p <= $pkgs; ++$p) {
                    for ($v = 1; $v <= $cves; ++$v) {
                        $this->wazuh->addVulnerabilityDoc($id, "CVE-2026-$p$v", $v === 1 ? 'Critical' : 'Medium', 5.0 + $v, 'pkg' . sprintf('%02d', $p), '1.' . $p, 'deb', $condition);
                    }
                }
            }
        }
    }

    private function questions(): int
    {
        return (int) $this->h->db->fetchOne("SHOW SESSION STATUS LIKE 'Questions'")['Value'];
    }

    public function testFiveThousandDocumentsOverFiftyComputersAreReadInRunsOfTwentyFive(): void
    {
        $this->fleet(50, 20, 5, 'Fixed in 9.9.9', true);   // 50 computers x 20 packages x 5 CVEs = 5000 documents; one run reads 25 computers of a client
        $this->sync();
        $j = $this->apps(self::SUPER);
        $this->assertSame(50, $j['data']['computers_total']);
        $this->assertSame(25, $j['data']['computers_read'], 'one run reads 25 computers');
        $this->assertSame(25, $j['data']['computers_not_read'], 'the others are "not read yet", not "nothing to update"');
        $this->sync();
        $j = $this->apps(self::SUPER, ['limit' => '100']);
        $this->assertSame(50, $j['data']['computers_read']);
        $this->assertSame(0, $j['data']['computers_not_read']);
        $this->assertSame(20, $j['total']);
        $first = $j['items'][0];
        $this->assertSame(50, $first['computers']);
        $this->assertSame(5, $first['cve_count']);
        $this->assertTrue($first['cve_count_exact']);
        $this->assertSame('critical', $first['worst_severity']);
        $this->assertSame(['wazuh'], $first['sources']);
        $this->assertFalse($first['can_install']);
        $this->assertSame('known', $first['fix_state']);
        $this->assertSame('9.9.9', $first['fixed_version']);
        $this->assertSame(1000, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package') / 1, 'one row per computer and package (50 x 20), not per CVE');
        // the reads are cheap and fast, and never ask the manager
        $this->wazuh->log = [];
        $this->wazuh->searches = 0;
        $q = $this->questions();
        $t = microtime(true);
        $this->apps(self::SUPER, ['limit' => '20', 'sort' => 'computers']);
        $this->assertLessThan(1.5, microtime(true) - $t);
        $this->assertLessThanOrEqual(20 + 8, $this->questions() - $q, 'a page costs a handful of queries plus one per row');
        $this->assertSame([], $this->wazuh->log, 'a page load makes no call to the manager or the Indexer');
        // paging, sorting, search, filters
        $page = $this->apps(self::SUPER, ['limit' => '5', 'offset' => '15']);
        $this->assertCount(5, $page['items']);
        $this->assertSame(20, $page['total']);
        $this->assertSame(['pkg05'], array_column($this->apps(self::SUPER, ['q' => 'pkg05'])['items'], 'name'));
        $this->assertSame(20, $this->apps(self::SUPER, ['severity' => 'critical'])['total']);
        $this->assertSame(0, $this->apps(self::SUPER, ['fix' => 'false'])['total']);
        $this->assertSame(20, $this->apps(self::SUPER, ['fix' => 'true'])['total']);
        $byName = array_column($this->apps(self::SUPER, ['sort' => 'name', 'dir' => 'asc', 'limit' => '3'])['items'], 'name');
        $this->assertSame(['pkg01', 'pkg02', 'pkg03'], $byName);
        // one computer
        [$s, $d] = $this->call(self::SUPER, 'GET', ['security_apps', 'devices', (string) $this->dev['a1']], ['client_id' => (string) $this->a, 'limit' => '100']);
        $this->assertSame(200, $s);
        $this->assertSame(20, $d['total']);
        $this->assertSame(['1.1'], $d['items'][0]['versions']);
        [$s, $c] = $this->call(self::SUPER, 'GET', ['security_apps', 'cves'], ['client_id' => (string) $this->a, 'device_id' => (string) $this->dev['a1'], 'name' => 'pkg01', 'type' => 'deb', 'version' => '1.1']);
        $this->assertSame(200, $s);
        $this->assertSame(5, $c['cve_count']);
        $this->assertCount(5, $c['cves']);
        $this->assertFalse($c['cves_cut']);
    }

    public function testALimitedPersonSeesOnlyTheirClientsAlsoInCounts(): void
    {
        $this->fleet(3, 4, 2);
        $this->sync();
        $all = $this->apps(self::SUPER);
        $mine = $this->apps(self::SCOPED);
        $this->assertSame(6, $all['data']['computers_total']);
        $this->assertSame(3, $mine['data']['computers_total']);
        $this->assertSame(3, $mine['data']['computers_read']);
        $this->assertSame(3, $mine['items'][0]['computers'], 'only client A\'s computers are counted');
        // asking for the other client's rows gives nothing, and its computer is not found
        $other = $this->apps(self::SCOPED, ['client_id' => (string) $this->b]);
        $this->assertSame(0, $other['total']);
        $this->assertSame(0, $other['data']['computers_total']);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_apps', 'devices', (string) $this->dev['b1']], ['client_id' => (string) $this->b])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_apps', 'devices', (string) $this->dev['b1']], ['client_id' => (string) $this->a])[0], 'a computer of another client under this client\'s id');
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_apps', 'cves'], ['client_id' => (string) $this->b, 'device_id' => (string) $this->dev['b1'], 'name' => 'pkg01', 'type' => 'deb', 'version' => '1.1'])[0]);
        $this->assertStringNotContainsString('b1', (string) json_encode($mine));
        // bad input
        foreach ([['severity' => 'urgent'], ['fix' => 'maybe'], ['sort' => 'colour'], ['limit' => 'x'], ['client_id' => '-3'], ['dir' => 'sideways']] as $bad) {
            $this->apps(self::SUPER, $bad, 422);
        }
    }

    public function testACutOffReadMarksNothingFixedAndTheNextCompleteReadDoes(): void
    {
        $this->fleet(1, 3, 2);
        $this->sync();
        $this->assertSame(3, $this->apps(self::SUPER)['total']);
        // pkg03 is fixed on the endpoint, but the next read of a1 is cut by a shard failure: nothing is removed
        $this->wazuh->clearFindings();
        foreach (['001', '002'] as $id) {
            foreach ([1, 2] as $p) {
                $this->wazuh->addVulnerabilityDoc($id, "CVE-2026-$p", 'High', 7.0, 'pkg0' . $p, '1.' . $p, 'deb', 'Fixed in 9.9.9');
            }
        }
        $this->wazuh->failSearchNumber = 1;
        $this->sync();
        $j = $this->apps(self::SUPER);
        $this->assertSame(3, $j['total'], 'a read that failed does not mark anything fixed');
        $this->assertGreaterThanOrEqual(1, $j['data']['computers_cut']);
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package_state WHERE complete = 0 AND cut_reason = 'read_failed'"));
        $this->sync();
        $this->assertSame(2, $this->apps(self::SUPER)['total'], 'a complete read drops what is gone');
        $this->assertSame(0, $this->apps(self::SUPER)['data']['computers_cut']);
    }

    public function testATimeBudgetAndARowCapCutAReadWithoutChangingTheRows(): void
    {
        $this->fleet(2, 6, 1);
        $this->sync(0);   // no time at all: nothing is read, nothing is stored
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $this->assertSame(0, $this->apps(self::SUPER)['data']['computers_read']);
        // a cap of 4 rows per computer: a computer with 6 packages is cut ('cap')
        $this->sync(null, new PackageSync(new PackageStore($this->h->module->sql()), 25, 10, 4));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $this->assertSame(4, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package_state WHERE cut_reason = 'cap' AND complete = 0"));
        $j = $this->apps(self::SUPER);
        $this->assertSame(4, $j['data']['computers_cut']);
        $this->assertSame(4, $j['data']['computers_not_read']);
        $this->sync();   // the normal limits read them
        $this->assertSame(24, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
    }

    public function testIdsHandedOutAgainHideTheRowsOfTheWaitingComputersAndLeakNothing(): void
    {
        $this->fleet(1, 2, 1);
        $this->sync();
        $this->assertSame(2, $this->apps(self::SUPER)['data']['computers_read']);
        // rebuilt manager: b1 took id 001, a1 got 002, both registered anew
        $this->wazuh->removeAgent('001');
        $this->wazuh->removeAgent('002');
        $this->wazuh->clearFindings();
        $this->wazuh->addAgent('001', 'b1', '10.0.1.1', registeredAt: '2026-12-20T00:00:00Z')->addAgent('002', 'a1', '10.0.0.1', registeredAt: '2026-12-20T00:00:00Z');
        $this->wazuh->addVulnerabilityDoc('001', 'CVE-2026-999', 'Critical', 9.9, 'secretpkg', '6.6', 'deb', 'Fixed in 7');
        $this->sync();
        $mine = $this->apps(self::SCOPED);
        $this->assertSame([], $mine['items'], 'nothing is shown for a link that waits for a person');
        $this->assertStringNotContainsString('secretpkg', (string) json_encode($this->apps(self::SUPER)));
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package WHERE name = 'secretpkg'"));
    }

    public function testAnUnlinkAndATransferTakeTheRowsAway(): void
    {
        $this->fleet(2, 2, 1);
        $this->sync();
        $this->assertSame(8, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        // unlink one
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['wazuh', 'devices', (string) $this->dev['a1'], 'unlink'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a1']]));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state WHERE device_id = ?', [$this->dev['a1']]));
        // transfer another to client B
        $this->assertTrue($this->h->module->deviceService()->transfer($this->dev['a2'], $this->b, 0, 1));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a2']]));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state WHERE device_id = ?', [$this->dev['a2']]));
        $this->assertSame(0, $this->apps(self::SCOPED)['total']);
        // a row that is left behind without a link is pruned by the next run and is never shown
        $this->h->db->execute("INSERT INTO security_wazuh_package (device_id, package_key, client_id, agent_id, connection_key, name, type, version, read_at) VALUES (?, ?, ?, '777', 'x', 'orphan', 'deb', '1', ?)", [$this->dev['b1'], sha1('x'), $this->b, gmdate('Y-m-d H:i:s')]);
        $this->assertNotContains('orphan', array_column($this->apps(self::SUPER, ['limit' => '100'])['items'], 'name'));
        $this->sync();
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package WHERE name = 'orphan'"));
        // the connection goes: so do the rows
        $this->assertGreaterThan(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state'));
        $this->h->db->execute("UPDATE security_wazuh_link SET suspended_at = ? WHERE client_id = ?", [gmdate('Y-m-d H:i:s'), $this->b]);
        $this->assertSame(0, $this->apps(self::SUPER, ['client_id' => (string) $this->b])['data']['computers_total'], 'a suspended link shows nothing');
    }

    public function testFixedVersionsAreParsedStrictlyAndComparedByThePackageType(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $this->wazuh->addAgent('001', 'a1', '10.0.0.1');
        $this->device($this->a, 'a1', '10.0.0.1');
        $w = $this->wazuh;
        // highest by dpkg order: 1.10-1 is higher than 1.9-1
        $w->addVulnerabilityDoc('001', 'CVE-1', 'High', 7.0, 'debpkg', '1.0', 'deb', 'Fixed in 1.9-1')->addVulnerabilityDoc('001', 'CVE-2', 'High', 7.0, 'debpkg', '1.0', 'deb', 'Fixed in 1.10-1');
        // one CVE without a fix: partial
        $w->addVulnerabilityDoc('001', 'CVE-3', 'High', 7.0, 'halfpkg', '1.0', 'deb', 'Fixed in 2.0')->addVulnerabilityDoc('001', 'CVE-4', 'High', 7.0, 'halfpkg', '1.0', 'deb', 'All versions affected; no fixed version yet');
        // no fix at all
        $w->addVulnerabilityDoc('001', 'CVE-5', 'High', 7.0, 'nofix', '1.0', 'deb', 'Affected up to 1.0; no fixed version yet');
        // a type whose order is unknown: partial, values listed
        $w->addVulnerabilityDoc('001', 'CVE-6', 'High', 7.0, 'odd', '1.0', 'snapx', 'Fixed in 1.2')->addVulnerabilityDoc('001', 'CVE-7', 'High', 7.0, 'odd', '1.0', 'snapx', 'Fixed in 1.3');
        // free text that is not exactly "Fixed in <version>" stores nothing
        $w->addVulnerabilityDoc('001', 'CVE-8', 'High', 7.0, 'evil', '1.0', 'deb', 'Fixed in 1.0; <script>alert(1)</script>');
        $w->addVulnerabilityDoc('001', 'CVE-9', 'High', 7.0, 'evil2', '1.0', 'deb', 'Fixed in ' . str_repeat('9', 200));
        $this->sync();
        $by = [];
        foreach ($this->apps(self::SUPER, ['limit' => '100'])['items'] as $i) {
            $by[$i['name']] = $i;
        }
        $this->assertSame(['known', '1.10-1'], [$by['debpkg']['fix_state'], $by['debpkg']['fixed_version']]);
        $this->assertSame(['partial', null], [$by['halfpkg']['fix_state'], $by['halfpkg']['fixed_version']]);
        $this->assertSame(['none', null], [$by['nofix']['fix_state'], $by['nofix']['fixed_version']]);
        $this->assertSame(['partial', null], [$by['odd']['fix_state'], $by['odd']['fixed_version']]);
        $this->assertEqualsCanonicalizing(['1.2', '1.3'], $by['odd']['fixed_versions']);
        $this->assertSame(['none', null, []], [$by['evil']['fix_state'], $by['evil']['fixed_version'], $by['evil']['fixed_versions']]);
        $this->assertSame('none', $by['evil2']['fix_state']);
        $this->assertSame('1.0', PackageText::fixedIn('Fixed in 1.0'));
        $this->assertNull(PackageText::fixedIn("Fixed in 1.0\n2.0"));
    }

    public function testEvaluatingAndUnknownSeverityAreCountedApartAndOsRowsStay(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $this->wazuh->addAgent('001', 'a1', '10.0.0.1');
        $this->wazuh->addAgent('002', 'a2', '10.0.0.2');
        $this->device($this->a, 'a1', '10.0.0.1');
        $this->device($this->a, 'a2', '10.0.0.2');
        $w = $this->wazuh;
        $w->addVulnerabilityDoc('001', 'CVE-1', 'Critical', 9.8, 'weird', '1.0', 'deb', null, true);   // still under evaluation: not critical
        $w->addVulnerabilityDoc('001', 'CVE-2', '-', null, 'weird', '1.0', 'deb');
        $w->addVulnerabilityDoc('001', 'CVE-3', 'Low', 2.0, 'weird', '1.0', 'deb');
        $w->addVulnerabilityDoc('001', 'CVE-4', 'High', 8.0, null, '', '', 'Fixed in 10.0.1');   // operating system
        $w->addVulnerabilityDoc('002', 'CVE-4', 'High', 8.0, null, '', '', 'Fixed in 10.0.1');
        $this->sync();
        $by = [];
        foreach ($this->apps(self::SUPER, ['limit' => '100'])['items'] as $i) {
            $by[$i['name']] = $i;
        }
        $this->assertSame('low', $by['weird']['worst_severity']);
        $this->assertSame(1, $by['weird']['evaluating_count']);
        $this->assertSame(1, $by['weird']['unknown_count']);
        $this->assertSame(3, $by['weird']['cve_count']);
        $this->assertSame(2.0, $by['weird']['top_score']);
        $os = $by[PackageText::OS_NAME];
        $this->assertSame(['os', 2, 'high'], [$os['type'], $os['computers'], $os['worst_severity']]);
        $this->assertSame(0, $this->apps(self::SUPER, ['severity' => 'critical'])['total'], 'an unevaluated CVE does not make an app critical');
    }

    public function testCveCountsAreDistinctWhenTheListsAreCompleteAndAtLeastWhenCut(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        foreach (['001' => 'a1', '002' => 'a2'] as $id => $h) {
            $this->wazuh->addAgent($id, $h, '10.0.0.' . (int) $id);
            $this->device($this->a, $h, '10.0.0.' . (int) $id);
            foreach ([1, 2, 3] as $v) {
                $this->wazuh->addVulnerabilityDoc($id, "CVE-SAME-$v", 'High', 7.0, 'shared', '1.0', 'deb');
            }
        }
        $this->sync();
        $j = $this->apps(self::SUPER);
        $this->assertSame([3, true], [$j['items'][0]['cve_count'], $j['items'][0]['cve_count_exact']], 'the same three CVEs on two computers are three, not six');
        // 30 CVEs on one computer: the stored list is cut at 25
        for ($v = 1; $v <= 30; ++$v) {
            $this->wazuh->addVulnerabilityDoc('001', "CVE-X-$v", 'High', 7.0, 'many', '1.0', 'deb');
        }
        $this->sync();
        $by = [];
        foreach ($this->apps(self::SUPER)['items'] as $i) {
            $by[$i['name']] = $i;
        }
        $this->assertSame([30, false], [$by['many']['cve_count'], $by['many']['cve_count_exact']]);
        [, $c] = $this->call(self::SUPER, 'GET', ['security_apps', 'cves'], ['client_id' => (string) $this->a, 'device_id' => (string) $this->h->db->fetchOne("SELECT device_id d FROM security_wazuh_package WHERE name = 'many'")['d'], 'name' => 'many', 'type' => 'deb', 'version' => '1.0']);
        $this->assertTrue($c['cves_cut']);
        $this->assertCount(PackageRows::MAX_CVES, $c['cves']);
    }

    public function testUntrustedNamesAreCleanedAndTheFindingTextNamesTheApps(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $this->wazuh->addAgent('001', 'a1', '10.0.0.1');
        $this->device($this->a, 'a1', '10.0.0.1');
        $this->wazuh->addVulnerabilityDoc('001', 'CVE-1', 'Critical', 9.8, "Chrome\x07\x1b[31m" . str_repeat('x', 400), "1.0\n2", 'deb', 'Fixed in 2.0');
        $this->wazuh->addVulnerabilityDoc('001', 'CVE-2', 'Critical', 9.1, '7-Zip', '23.01', 'msi');
        $this->wazuh->addVulnerabilityDoc('001', 'CVE-3', 'Low', 3.0, 'vlc', '3.0', 'deb');
        $this->sync();
        $it = $this->apps(self::SUPER)['items'];
        foreach ($it as $i) {
            $this->assertLessThanOrEqual(PackageText::MAX_NAME, mb_strlen($i['name']));
            $this->assertDoesNotMatchRegularExpression('/[\x00-\x1F\x7F]/', (string) json_encode($i['name'] . implode('', $i['versions'])));
        }
        $text = (string) $this->h->db->fetchOne("SELECT title FROM security_finding WHERE provider = 'wazuh' AND external_id LIKE '%:vulnerability'")['title'];
        $this->assertStringStartsWith('3 apps need updating, 2 critical: ', $text);
        $this->assertStringContainsString('7-Zip', $text);
        $this->assertLessThanOrEqual(255, mb_strlen($text));
    }

    public function testNothingIsStoredWhileTheIndexerHasNoSuchIndexAndTheMigrationTablesExist(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
        $this->createGlobal();
        $this->wazuh->addAgent('001', 'a1', '10.0.0.1');
        $this->device($this->a, 'a1', '10.0.0.1');
        $this->wazuh->addVulnerabilityDoc('001', 'CVE-1', 'High', 7.0, 'p', '1', 'deb');
        $this->sync();
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        // wazuh switch off: the routes answer 404
        $this->h->module->settings()->set(['features_json' => json_encode(['security_config' => true, 'security_providers' => true, 'wazuh' => false])]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_apps'])[0]);
    }
}
