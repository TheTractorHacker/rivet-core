<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\Wazuh\Packages\PackageText;

/**
 * `GET endpoint_devices/app_devices?kind=wazuh`: the computers behind one row of `security_apps`, from the stored packages.
 */
final class WazuhAppDevicesTest extends WazuhHardeningTestCase
{
    /** @var array<string,int> host => device id */
    private array $dev = [];

    private function setUpFleet(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true, 'app_device_sources' => ['wazuh' => fn () => $this->h->module->wazuhPackageReader()]]);
        $this->createGlobal();
        $id = 0;
        foreach ([[$this->a, 'a', 3], [$this->b, 'b', 2]] as [$client, $p, $n]) {
            for ($k = 1; $k <= $n; ++$k) {
                ++$id;
                $host = $p . $k;
                $agent = sprintf('%03d', $id);
                $this->wazuh->addAgent($agent, $host, '10.0.' . ($client === $this->a ? 0 : 1) . '.' . $k);
                $this->dev[$host] = $this->device($client, $host, '10.0.' . ($client === $this->a ? 0 : 1) . '.' . $k);
                $this->wazuh->addVulnerabilityDoc($agent, 'CVE-2026-1', 'High', 7.5, 'chrome', '1.' . $k, 'deb', $k === 1 ? 'Fixed in 9.0' : 'Affected version 1.0 only; no fixed version yet');
                $this->wazuh->addVulnerabilityDoc($agent, 'CVE-2026-2', 'Low', 3.0, 'other', '1', 'deb', 'Fixed in 2');
            }
        }
        $this->h->module->wazuhSync(true)->run();
        $this->h->db->execute('UPDATE endpoint_agent_devices SET last_checkin_at = ?', [gmdate('Y-m-d H:i:s')]);
    }

    /** @return array{0:int,1:array<string,mixed>} */
    private function devices(int $user, string $key, array $q = []): array
    {
        [$s, $j] = $this->call($user, 'GET', ['app_devices'], ['kind' => 'wazuh', 'key' => $key] + $q);

        return [$s, $j];
    }

    private function key(string $name): string
    {
        return PackageText::appKey('deb', $name);
    }

    public function testTheListMatchesTheNumberOfTheAppsRow(): void
    {
        $this->setUpFleet();
        [$s, $apps] = $this->call(self::SUPER, 'GET', ['security_apps'], ['q' => 'chrome']);
        $this->assertSame(200, $s);
        $row = $apps['items'][0];
        $this->assertSame($this->key('chrome'), $row['key']);
        $this->assertSame(5, $row['computers']);
        [$s, $j] = $this->devices(self::SUPER, $row['key']);
        $this->assertSame(200, $s, (string) json_encode($j));
        $this->assertSame(5, $j['total'], 'the number and the list are the same');
        $this->assertCount(5, $j['items']);
        $this->assertSame(['wazuh', $row['key'], ['wazuh'], false], [$j['data']['kind'], $j['data']['key'], $j['data']['sources'], $j['data']['can_install']]);
        $byHost = array_column($j['items'], null, 'hostname');
        $this->assertSame('available', $byHost['a1']['state']);
        $this->assertSame('9.0', $byHost['a1']['target_version']);
        $this->assertSame('no_fix', $byHost['a2']['state']);
        $this->assertNull($byHost['a2']['target_version']);
        $this->assertNull($byHost['a1']['blocked_by']);
        $this->assertNotNull($byHost['a1']['read_at'], 'the age of the data is visible');
        $this->assertNull($byHost['a1']['note']);
        $this->assertSame(0, $j['data']['computers_not_read']);
        [, $j] = $this->devices(self::SUPER, $row['key'], ['state' => 'available']);
        $this->assertSame(2, $j['total']);
        [, $j] = $this->devices(self::SUPER, $row['key'], ['q' => 'b', 'limit' => '1', 'sort' => 'hostname', 'dir' => 'desc']);
        $this->assertSame(2, $j['total']);
        $this->assertSame(['b2'], array_column($j['items'], 'hostname'));
        // state and blocked_by as for the other kinds
        $this->h->db->execute("UPDATE endpoint_agent_devices SET pending_reboot = 1, last_checkin_at = ? WHERE device_id = ?", [gmdate('Y-m-d H:i:s'), $this->dev['a1']]);
        $this->h->db->execute("UPDATE endpoint_agent_devices SET last_checkin_at = '2020-01-01 00:00:00' WHERE device_id = ?", [$this->dev['a2']]);
        $by = array_column($this->devices(self::SUPER, $row['key'])[1]['items'], null, 'hostname');
        $this->assertSame('restart_pending', $by['a1']['blocked_by']);
        $this->assertSame('offline', $by['a2']['blocked_by']);
    }

    public function testALimitedPersonAndAnUnknownKeyAreTheSame404AndNothingLeaks(): void
    {
        $this->setUpFleet();
        $key = $this->key('chrome');
        [$s, $j] = $this->devices(self::SCOPED, $key);
        $this->assertSame(200, $s);
        $this->assertSame(3, $j['total'], 'only the computers of the clients the person may see');
        $this->assertSame(['a1', 'a2', 'a3'], array_column($j['items'], 'hostname'));
        $this->assertStringNotContainsString('b1', (string) json_encode($j));
        $this->assertSame(404, $this->devices(self::SCOPED, $key, ['client_id' => (string) $this->b])[0], 'a client the person may not see');
        $this->assertSame(404, $this->devices(self::SUPER, $this->key('no-such-app'))[0]);
        $this->assertSame(404, $this->devices(self::SUPER, 'not-a-key')[0]);
        // the source itself refuses a null list and limits by the list it is given
        $reader = $this->h->module->wazuhPackageReader();
        $o = ['q' => '', 'sort' => 'hostname', 'dir' => 'asc', 'limit' => 50, 'offset' => 0, 'state' => null];
        $this->assertNull($reader?->devices(1, null, $key, null, $o));
        $this->assertSame(2, $reader?->devices(1, [$this->b], $key, null, $o)['total'] ?? null);
        $this->assertNull($reader?->devices(1, [$this->b], $key, $this->a, $o));
    }

    public function testWaitingHiddenAndRetiredComputersAreNotListedAndTheNumbersStillMatch(): void
    {
        $this->setUpFleet();
        $key = $this->key('chrome');
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $this->dev['a1']]);
        $this->h->db->execute('UPDATE security_wazuh_link SET missing_count = 3 WHERE device_id = ?', [$this->dev['a2']]);
        $this->h->db->execute("UPDATE endpoint_agent_devices SET retired_at = '2026-12-01 00:00:00' WHERE device_id = ?", [$this->dev['b1']]);
        [, $j] = $this->devices(self::SUPER, $key);
        $this->assertSame(['a3', 'b2'], array_column($j['items'], 'hostname'));
        $this->assertSame(2, $j['total']);
        $apps = $this->call(self::SUPER, 'GET', ['security_apps'], ['q' => 'chrome'])[1];
        $this->assertSame(2, $apps['items'][0]['computers'], 'the same number as the list');
        $this->assertSame(2, $j['data']['computers_not_shown']);
    }

    public function testAComputerThatIsNotReadYetAndOneThatIsGoneFromTheManagerAreSaid(): void
    {
        $this->setUpFleet();
        $key = $this->key('chrome');
        $this->h->db->execute("UPDATE security_wazuh_package_state SET cut_reason = 'gone', complete = 0 WHERE device_id = ?", [$this->dev['a1']]);
        $this->h->db->execute('DELETE FROM security_wazuh_package_state WHERE device_id = ?', [$this->dev['a3']]);
        $this->h->db->execute('DELETE FROM security_wazuh_package WHERE device_id = ?', [$this->dev['a3']]);
        [, $j] = $this->devices(self::SUPER, $key);
        $by = array_column($j['items'], null, 'hostname');
        $this->assertSame('not_on_manager', $by['a1']['note']);
        $this->assertArrayNotHasKey('a3', $by, 'a computer that was never read has no rows: it is not listed as "nothing to update"');
        $this->assertSame(1, $j['data']['computers_not_read']);
        $this->assertTrue($j['data']['being_read']);
        $this->assertSame(4, $j['total']);
    }

    public function testWithoutTheSwitchOrTheSourceTheKindIsRefused(): void
    {
        $this->setUpFleet();
        $this->h->module->settings()->set(['features_json' => json_encode(['security_config' => true, 'security_providers' => true, 'wazuh' => false])]);
        $this->assertSame(422, $this->devices(self::SUPER, $this->key('chrome'))[0]);
    }

    public function testSpellingsThatDifferInCaseAccentOrTrailingSpaceAreSeparateRowsAndEveryRowMatchesItsList(): void
    {
        $this->setUpFleet();
        $store = new \RivetCore\Security\Wazuh\Packages\PackageStore($this->h->module->sql());
        $row = static fn (string $name): array => ['name' => $name, 'type' => 'deb', 'version' => '1', 'cve_count' => 1, 'evaluating_count' => 0, 'unknown_count' => 0, 'cves' => ['CVE-1'], 'cves_cut' => false, 'worst_severity' => 'high', 'top_score' => 7.0, 'fixed_version' => null, 'fix_state' => 'none', 'fix_values' => [], 'detected_at' => null];
        // the same app spelled four ways on five computers: Chrome x2, chrome x1, "chrome " x1 (a trailing space), Chr\u{00f4}me x1
        $names = ['a1' => 'Chrome', 'a2' => 'Chrome', 'a3' => 'chrome', 'b1' => "chrome ", 'b2' => "Chr\u{00f4}me"];
        foreach ($names as $host => $name) {
            $link = $this->h->db->fetchOne('SELECT client_id, agent_id, connection_key FROM security_wazuh_link WHERE device_id = ?', [$this->dev[$host]]);
            $this->assertTrue($store->replace((int) $link['client_id'], $this->dev[$host], (string) $link['agent_id'], (string) $link['connection_key'], [$row($name)]));
        }
        $apps = $this->call(self::SUPER, 'GET', ['security_apps'], ['limit' => '100'])[1];
        $byName = [];
        foreach ($apps['items'] as $r) {
            $byName[$r['name']] = $r;
        }
        $this->assertSame(2, $byName['Chrome']['computers']);
        $this->assertSame(1, $byName['chrome']['computers']);
        $this->assertSame(1, $byName["chrome "]['computers'], 'a trailing space is another spelling, not merged');
        $this->assertSame(1, $byName["Chr\u{00f4}me"]['computers']);
        $total = 0;
        foreach (['Chrome', 'chrome', 'chrome ', "Chr\u{00f4}me"] as $name) {
            $r = $byName[$name];
            $this->assertSame(PackageText::appKey('deb', $name), $r['key'], 'the key is that of the exact spelling');
            [$s, $j] = $this->devices(self::SUPER, $r['key']);
            $this->assertSame(200, $s);
            $this->assertSame($r['computers'], $j['total'], "number and list agree for '$name'");
            $this->assertCount($r['computers'], $j['items']);
            $total += $j['total'];
            // the CVE list of the row looks at that spelling only
            $this->assertSame(1, $r['cve_count']);
        }
        $this->assertSame(5, $total);
        // the key does not depend on the order of the rows
        $again = $this->call(self::SUPER, 'GET', ['security_apps'], ['limit' => '100', 'sort' => 'name', 'dir' => 'desc'])[1];
        $keys = array_column($again['items'], 'key', 'name');
        $this->assertSame($byName['Chrome']['key'], $keys['Chrome']);
        $this->assertSame($byName['chrome']['key'], $keys['chrome']);
    }

    public function testARetiredComputerReturnsNoCveIdsAndIsNotCountedAsNotShown(): void
    {
        $this->setUpFleet();
        $row = $this->h->db->fetchOne('SELECT name, type, version FROM security_wazuh_package WHERE device_id = ? AND name = ?', [$this->dev['a1'], 'chrome']);
        $q = ['client_id' => (string) $this->a, 'device_id' => (string) $this->dev['a1'], 'name' => 'chrome', 'type' => 'deb', 'version' => (string) $row['version']];
        $this->assertSame(200, $this->call(self::SUPER, 'GET', ['security_apps', 'cves'], $q)[0]);
        $this->h->db->execute("UPDATE endpoint_agent_devices SET retired_at = '2026-12-01 00:00:00' WHERE device_id = ?", [$this->dev['a1']]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_apps', 'cves'], $q)[0], 'a retired computer answers like an unknown one');
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_apps', 'devices', (string) $this->dev['a1']], ['client_id' => (string) $this->a])[0]);
        // a suspended link of a retired computer is not "not shown" either
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $this->dev['a1']]);
        $this->assertSame(0, $this->call(self::SUPER, 'GET', ['security_apps'], [])[1]['data']['computers_not_shown']);
        $this->h->db->execute('UPDATE security_wazuh_link SET suspended_at = ? WHERE device_id = ?', [gmdate('Y-m-d H:i:s'), $this->dev['a2']]);
        $this->assertSame(1, $this->call(self::SUPER, 'GET', ['security_apps'], [])[1]['data']['computers_not_shown'], 'an active computer with a suspended link is');
    }
}
