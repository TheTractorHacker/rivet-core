<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\Wazuh\Packages\PackageRows;
use RivetCore\Security\Wazuh\Packages\PackageStore;
use RivetCore\Security\Wazuh\Packages\PackageSync;
use RivetCore\Security\AppsToUpdate\AppsQuery;
use RivetCore\Security\Wazuh\Packages\PackageSummary;
use RivetCore\Security\Wazuh\Packages\PackageText;
use RivetCore\Security\Wazuh\Packages\WazuhPackageReader;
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
        $this->assertMatchesRegularExpression('/^[0-9a-f]{40}$/', $first['key']);
        $this->assertSame(PackageText::appKey($first['type'], $first['name']), $first['key']);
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
        $this->assertStringNotContainsString('"b1"', (string) json_encode($mine));
        $this->assertStringNotContainsString('b1"', preg_replace('/"key":"[0-9a-f]+"/', '', (string) json_encode($mine)));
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
        $this->h->db->execute('UPDATE security_wazuh_package_state SET retry_at = NULL');   // the waiting time after a failure is over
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
        $this->h->db->execute('UPDATE security_wazuh_package_state SET retry_at = NULL');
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

    private function clearWaits(): void
    {
        $this->h->db->execute('UPDATE security_wazuh_package_state SET retry_at = NULL');
    }

    public function testABucketThatIsNotUnderstoodLeavesTheRowsAndSaysSo(): void
    {
        $this->fleet(1, 3, 2, 'Fixed in 9.9.9', true);
        $this->sync();
        $this->assertSame(3, $this->apps(self::SUPER)['total']);
        $this->wazuh->garbleBuckets = true;   // the index looks different: no bucket can be read
        $this->sync();
        $j = $this->apps(self::SUPER);
        $this->assertSame(3, $j['total'], 'a read that was not understood does not make the packages look patched');
        $this->assertSame(3, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package_state WHERE complete = 0 AND cut_reason = 'not_understood'"));
        $this->assertSame('not_understood', $j['data']['cut_reason']);
        $this->assertStringContainsString('not understood', $j['data']['cut_text']);
        $this->assertSame(1, $j['data']['computers_cut']);
    }

    public function testAComputerThatKeepsFailingWaitsLongerAndDoesNotHoldUpTheOthers(): void
    {
        $this->fleet(2, 2, 1, 'Fixed in 9.9.9', true);
        $this->wazuh->garbleBuckets = true;
        $this->sync();
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state WHERE failures = 1 AND retry_at > ?', [gmdate('Y-m-d H:i:s')]));
        $first = (string) $this->h->db->fetchOne('SELECT MIN(retry_at) r FROM security_wazuh_package_state')['r'];
        $this->wazuh->garbleBuckets = false;
        $this->sync();   // both are waiting: not asked at all, and nothing else is held up
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $this->h->db->execute('UPDATE security_wazuh_package_state SET retry_at = NULL WHERE device_id = ?', [$this->dev['a1']]);
        $this->sync();   // a1 is tried again, a2 still waits
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a1']]));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a2']]));
        $this->wazuh->garbleBuckets = true;
        $this->clearWaits();
        $this->sync();
        $this->sync();
        $this->clearWaits();
        $this->sync();
        $this->assertGreaterThanOrEqual(2, (int) $this->h->db->fetchOne('SELECT failures f FROM security_wazuh_package_state WHERE device_id = ?', [$this->dev['a2']])['f']);
        $this->assertGreaterThan(strtotime($first . ' UTC'), strtotime((string) $this->h->db->fetchOne('SELECT retry_at r FROM security_wazuh_package_state WHERE device_id = ?', [$this->dev['a2']])['r'] . ' UTC'), 'the waiting time grows with each failure');
    }

    public function testClientsOfOneConnectionShareTheBudgetInOneOrderAndNoClientIsAlwaysLast(): void
    {
        $this->fleet(6, 1, 1);
        $this->wazuh->packageDelayMs = 450;
        $this->sync(1);   // one second: a few computers
        $this->sync(1);
        $a = $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state WHERE client_id = ?', [$this->a]);
        $b = $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state WHERE client_id = ?', [$this->b]);
        $this->assertGreaterThan(0, $a);
        $this->assertGreaterThan(0, $b, 'the second client is read in the second run, not after all of the first');
    }

    public function testTheLinkIsLookedAtAgainRightBeforeTheRowsAreReplaced(): void
    {
        $this->fleet(1, 2, 1, 'Fixed in 9.9.9', true);
        $this->sync();
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
        $store = new PackageStore($this->h->module->sql());
        $key = (string) $this->h->db->fetchOne('SELECT connection_key k FROM security_wazuh_link WHERE device_id = ?', [$this->dev['a1']])['k'];
        $row = ['name' => 'evil', 'type' => 'deb', 'version' => '1', 'cve_count' => 1, 'evaluating_count' => 0, 'unknown_count' => 0, 'cves' => ['CVE-1'], 'cves_cut' => false, 'worst_severity' => 'high', 'top_score' => 7.0, 'fixed_version' => null, 'fix_state' => 'none', 'fix_values' => [], 'detected_at' => null];
        // the link was suspended (another computer under this id) while the Indexer was read
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $this->dev['a1']]);
        $this->assertFalse($store->replace($this->a, $this->dev['a1'], '001', $key, [$row]));
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package WHERE name = 'evil'"));
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a1']]), 'the old rows are not touched');
        // the identity check of the sync says no: nothing is replaced and the computer is cut with its reason
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = NULL WHERE device_id = ?', [$this->dev['a1']]);
        $this->clearWaits();
        $this->h->db->execute('UPDATE security_wazuh_package_state SET read_at = ? ', [gmdate('Y-m-d H:i:s', time() - 7200)]);
        $sync = new PackageSync($store);
        $src = $this->h->module->wazuhProvider()->packageSource($this->a);
        $this->assertNotNull($src);
        $out = $sync->run($this->a, $src['conn'], $src['indexer'], $src['links'], [], hrtime(true) + 30_000_000_000, static fn (int $c, string $agent, int $device): string => 'different');
        $this->assertSame(0, $out['read']);
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package_state WHERE cut_reason = 'identity'"));
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'));
    }

    public function testSyncNowFromAPageDoesNotReadPackagesAndThePageSaysTheyAreBeingRead(): void
    {
        $this->fleet(2, 2, 1, 'Fixed in 9.9.9', true);
        $this->createOwn($this->a);
        [$s] = $this->call(self::SUPER, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package'), 'a page request does not spend the time of the package read');
        $j = $this->apps(self::SUPER);
        $this->assertTrue($j['data']['being_read']);
        $this->assertSame(2, $j['data']['computers_not_read']);
        $this->sync();
        $j = $this->apps(self::SUPER);
        $this->assertFalse($j['data']['being_read']);
        $this->assertSame(2, $j['data']['computers_read']);
    }

    public function testLinksThatAreSuspendedOrMissingAreCountedAsNotShown(): void
    {
        $this->fleet(3, 1, 1, 'Fixed in 9.9.9', true);
        $this->sync();
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $this->dev['a1']]);
        $this->h->db->execute('UPDATE security_wazuh_link SET missing_count = 2 WHERE device_id = ?', [$this->dev['a2']]);
        $j = $this->apps(self::SUPER);
        $this->assertSame(1, $j['data']['computers_total']);
        $this->assertSame(2, $j['data']['computers_not_shown'], 'they are not listed, and the page says how many');
        $this->assertSame(0, $this->apps(self::SCOPED, ['client_id' => (string) $this->b])['data']['computers_not_shown'], 'nothing of another client is counted');
    }

    /** The files are new, the database is not updated yet: the package lists do not exist, the findings are read all the same. */
    public function testFindingsAreImportedWithoutThePackageTables(): void
    {
        $this->fleet(1, 1, 1, 'Fixed in 9.9.9', true);
        $tables = ['security_wazuh_package', 'security_wazuh_package_state'];
        foreach ($tables as $t) {
            $this->h->db->execute("RENAME TABLE $t TO {$t}_away");
        }
        try {
            $links = $this->h->module->wazuhManagement(true)->syncAgents(self::SUPER, $this->a);
            $this->assertNotNull($links);
            $found = $this->h->module->wazuhProvider()?->queryEvents($this->a, new \DateTimeImmutable('-1 day'));
            $this->assertNotNull($found, 'read, not "no Indexer or no answer"');
            $this->assertNotSame([], $found);
        } finally {
            foreach ($tables as $t) {
                $this->h->db->execute("RENAME TABLE {$t}_away TO $t");
            }
        }
    }

    public function testASentenceForManyPackagesNeedsLittleMemory(): void
    {
        $this->fleet(1, 1, 1, 'Fixed in 9.9.9', true);
        $this->sync();
        $dev = $this->dev['a1'];
        $key = (string) $this->h->db->fetchOne('SELECT connection_key k FROM security_wazuh_link WHERE device_id = ?', [$dev])['k'];
        $now = gmdate('Y-m-d H:i:s');
        for ($i = 0; $i < 20; ++$i) {
            $values = [];
            $params = [];
            for ($j = 0; $j < 1000; ++$j) {
                $n = $i * 1000 + $j;
                $values[] = "(?,?,?,'001',?,?,'deb','1',1,?,?)";
                array_push($params, $dev, sha1("n$n"), $this->a, $key, 'package-with-a-fairly-long-name-' . $n, $n % 5, $now);
            }
            $this->h->db->execute('INSERT INTO security_wazuh_package (device_id, package_key, client_id, agent_id, connection_key, name, type, version, cve_count, severity_rank, read_at) VALUES ' . implode(',', $values), $params);
        }
        $this->assertSame(20001, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$dev]));
        $summary = new PackageSummary($this->h->module->sql());
        $before = memory_get_usage();
        memory_reset_peak_usage();
        $text = $summary->texts($this->a, ['001' => $dev]);
        $text = [(string) $dev => $text['001'] ?? ''];
        $used = memory_get_peak_usage() - $before;
        $this->assertStringContainsString('apps need updating', $text[(string) $dev]);
        $this->assertStringContainsString('critical', $text[(string) $dev]);
        $this->assertLessThan(8 * 1024 * 1024, $used, 'memory does not grow with the number of packages');
    }

    public function testACveListThatMayBeCutByTheLookAtLimitIsNotCalledExact(): void
    {
        $this->fleet(3, 1, 2, 'Fixed in 9.9.9', true);
        $this->sync();
        $reader = new WazuhPackageReader($this->h->module->sql(), null, 2);   // looks at 2 of the 3 stored rows of the app
        $r = $reader->byApp(1, null, new AppsQuery());
        $this->assertFalse($r['items'][0]['cve_count_exact'], 'more rows than were looked at: the count is at least');
        $reader = new WazuhPackageReader($this->h->module->sql(), null, 3);
        $this->assertTrue($reader->byApp(1, null, new AppsQuery())['items'][0]['cve_count_exact']);
    }

    public function testAListInsteadOfAValueGivesAnErrorNotAServerError(): void
    {
        $this->fleet(1, 1, 1, 'Fixed in 9.9.9', true);
        $this->sync();
        $q = ['client_id' => (string) $this->a, 'device_id' => (string) $this->dev['a1']];
        foreach ([['name' => ['a'], 'type' => 'deb'], ['name' => 'pkg01', 'type' => ['deb']], ['name' => 'pkg01', 'version' => ['1']], ['name' => str_repeat('x', 500)]] as $bad) {
            [$s] = $this->call(self::SUPER, 'GET', ['security_apps', 'cves'], $q + $bad);
            $this->assertSame(422, $s, json_encode($bad));
        }
        [$s] = $this->call(self::SUPER, 'GET', ['security_apps'], ['q' => ['x'], 'severity' => ['high']]);
        $this->assertSame(422, $s);
    }

    public function testTheFleetConstantIsUnchangedAndTheAppsRoutesHaveTheirOwn(): void
    {
        $this->assertSame(['security_integrations', 'security_findings', 'security_state', 'clamav', 'wazuh'], \RivetCore\Rmm\Http\SecurityIntegrationApi::FLEET);
        $this->assertSame(['security_apps'], \RivetCore\Rmm\Http\SecurityIntegrationApi::APPS);
    }

    public function testAnAgentIdHandedOutAgainBetweenTheReadAndTheStoreStoresNothing(): void
    {
        $this->fleet(1, 2, 1, 'Fixed in 9.9.9', true);
        $this->sync();
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a1']]));
        $this->h->db->execute('UPDATE security_wazuh_package_state SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 7200)]);
        // while the Indexer is read the manager is rebuilt: id 001 is another computer now (the agent list was read once, a minute ago at most)
        $this->wazuh->afterPackageSearch = function (string $agent): void {
            if ($agent === '001') {
                $this->wazuh->afterPackageSearch = null;
                $this->wazuh->removeAgent('001');
                $this->wazuh->addAgent('001', 'someone-else', '10.9.9.9', registeredAt: '2026-12-21T00:00:00Z');
                $this->wazuh->clearFindings();
                $this->wazuh->addVulnerabilityDoc('001', 'CVE-2026-7', 'Critical', 9.9, 'otherpkg', '1', 'deb', 'Fixed in 2');
            }
        };
        $this->h->module->wazuhProvider();   // the same module serves the sync below
        $this->sync();
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package WHERE name = 'otherpkg'"), 'another computer\'s apps are not stored under this one');
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_wazuh_package_state WHERE device_id = ? AND cut_reason = 'identity'", [$this->dev['a1']]));
    }

    public function testTheIdentityCheckAsksForTheOneAgentNotTheWholeList(): void
    {
        $this->fleet(25, 1, 1, 'Fixed in 9.9.9', true);
        for ($i = 1; $i <= 1975; ++$i) {
            $this->wazuh->addAgent(sprintf('%04d', 1000 + $i), 'filler' . $i, '10.20.' . intdiv($i, 250) . '.' . ($i % 250));   // a fleet of 2000
        }
        $this->sync();
        $this->assertSame(25, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package_state WHERE complete = 1'));
        $this->h->db->execute('UPDATE security_wazuh_package_state SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 7200)]);
        $provider = $this->h->module->wazuhProvider();
        $src = $provider->packageSource($this->a);
        $this->assertNotNull($src);
        $this->wazuh->log = [];
        $this->wazuh->agentsReturned = 0;
        $out = (new PackageSync(new PackageStore($this->h->module->sql())))->run($this->a, $src['conn'], $src['indexer'], $src['links'], [], hrtime(true) + 60_000_000_000, fn (int $c, string $agent, int $device): string => $provider->stillReadable($c, $agent, $device));
        $this->assertSame(25, $out['read']);
        $agentCalls = array_filter(array_map('json_encode', $this->wazuh->log), static fn (string $l): bool => str_contains($l, '/agents?'));
        $this->assertCount(25, $agentCalls, 'one small manager call per computer replaced');
        $this->assertSame(25, $this->wazuh->agentsReturned, 'one agent record per call, not 2000');
        $this->assertLessThanOrEqual(1, count(array_filter($this->wazuh->log, static fn (string $l): bool => str_contains($l, 'authenticate'))), 'one sign-in for all the checks');
    }

    public function testAnAgentThatIsGoneFromTheManagerKeepsItsRowsAndIsNotAFailure(): void
    {
        $this->fleet(1, 2, 1, 'Fixed in 9.9.9', true);
        $this->sync();
        $this->h->db->execute('UPDATE security_wazuh_package_state SET read_at = ?', [gmdate('Y-m-d H:i:s', time() - 7200)]);
        $this->wazuh->afterPackageSearch = function (string $agent): void {
            $this->wazuh->afterPackageSearch = null;
            $this->wazuh->removeAgent('001');   // the computer was removed from the manager while the Indexer was read
        };
        // the fake answers an unknown id as Wazuh 5.0.0 does: 200, error 1, nothing affected, the id in failed_items with code 1701
        $this->sync();
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a1']]), 'the stored rows stay');
        $st = $this->h->db->fetchOne('SELECT cut_reason, failures, retry_at FROM security_wazuh_package_state WHERE device_id = ?', [$this->dev['a1']]);
        $this->assertSame('gone', $st['cut_reason']);
        $this->assertSame(0, (int) $st['failures'], 'not a failure');
        $this->assertNull($st['retry_at']);
        $this->assertSame('gone', $this->h->module->wazuhProvider()->stillReadable($this->a, '001', $this->dev['a1']));
        $this->assertStringContainsString('not on the manager any more', (new WazuhPackageReader($this->h->module->sql()))->byApp(1, null, new AppsQuery())['data']['cut_text']);
    }
}
