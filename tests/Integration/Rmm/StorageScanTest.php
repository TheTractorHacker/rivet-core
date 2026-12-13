<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Tests\Support\RemoteTestCase;

/**
 * The storage scan end to end (issue #149): the sub-switch, the gates, the strict job, what the device reports becoming the Storage tab, the delta between the last two
 * scans, the per-client policy and the weekly schedule.
 */
final class StorageScanTest extends RemoteTestCase
{
    private const GB = 1073741824;

    /** @return array{0:int,1:string} */
    private function scannable(string $name = 'srv1', ?int $client = null): array
    {
        [$dev, $token] = $this->linked($name, $client, 'linux', array_merge(self::allCaps('linux'), ['job:storage_scan', 'remote:storage']));
        $disk = [['mount' => '/', 'used_pct' => 93.0, 'free_bytes' => 7 * self::GB, 'total_bytes' => 100 * self::GB], ['mount' => '/data', 'used_pct' => 60.0, 'free_bytes' => 40 * self::GB, 'total_bytes' => 100 * self::GB]];
        $inv = ['hostname' => $name, 'os' => 'linux', 'os_version' => 'Debian GNU/Linux 12', 'disks' => [
            ['mount' => '/', 'total_bytes' => 100 * self::GB, 'free_bytes' => 7 * self::GB, 'fs' => 'ext4'], ['mount' => '/data', 'total_bytes' => 100 * self::GB, 'free_bytes' => 40 * self::GB, 'fs' => 'xfs']]];
        [$c] = $this->h->checkin($token, ['inventory' => $inv, 'metrics' => ['cpu_pct' => 1.0, 'mem_pct' => 1.0, 'disk' => $disk, 'net_rx_bps' => 1.0, 'net_tx_bps' => 1.0]]);
        $this->assertSame(200, $c);

        return [$dev, $token];
    }

    /** @return array<string,mixed> a scan document as the agent reports it */
    private static function doc(int $varBytes, string $at = '2026-12-01T10:00:00Z'): array
    {
        return ['v' => 1, 'ok' => true, 'scanned_at' => $at, 'depth' => 2, 'complete' => true, 'truncated' => false, 'volumes' => [
            ['mount' => '/', 'fs' => 'ext4', 'total_bytes' => 100 * self::GB, 'free_bytes' => 7 * self::GB, 'status' => 'ok', 'reason' => '', 'scanned_bytes' => 90 * self::GB, 'entries' => 1000,
                'skipped_denied' => 2, 'skipped_mounts' => 1, 'elapsed_ms' => 900,
                'dirs' => [['path' => '/var', 'bytes' => $varBytes, 'files' => 500], ['path' => '/home', 'bytes' => 10 * self::GB, 'files' => 40]],
                'files' => [['path' => '/var/log/big.log', 'bytes' => 5 * self::GB]]],
            ['mount' => '/net', 'fs' => 'nfs4', 'total_bytes' => 0, 'free_bytes' => 0, 'status' => 'skipped', 'reason' => 'network', 'scanned_bytes' => 0, 'entries' => 0, 'skipped_denied' => 0, 'skipped_mounts' => 0,
                'elapsed_ms' => 0, 'dirs' => [], 'files' => []]]];
    }

    /** Fetch the queued scan as the device and report it. */
    private function deviceScans(string $token, array $doc): string
    {
        $jobs = array_values(array_filter($this->offered($token), static fn (array $j): bool => $j['type'] === 'storage_scan'));
        $this->assertCount(1, $jobs);
        $this->report($token, $jobs[0], 'succeeded', json_encode($doc, JSON_THROW_ON_ERROR));

        return (string) $jobs[0]['job_id'];
    }

    public function testTheSwitchIsOffByDefaultAndEverythingRefusesWithoutIt(): void
    {
        [$dev] = $this->scannable();
        [$c, $j] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->assertSame(409, $c);
        $this->assertSame('feature_disabled', $j['code']);
        [$c] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $this->assertSame(409, $c);
        $this->assertSame(['queued' => 0, 'skipped' => 0], $this->h->module->storageScans()->runDue(), 'the schedule does nothing while the switch is off');
    }

    public function testAccessIsRolePlusClientScopeAndAuditsADenial(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev] = $this->scannable();
        foreach ([$this->viewer, $this->runner] as $who) {
            [$c] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $who);
            $this->assertSame(403, $c, 'a scan lists paths: rmm.remote.manage is required');
            [$c, $tab] = $this->api('GET', [(string) $dev, 'storage'], $who);
            $this->assertSame(200, $c, 'volumes, usage and trend carry no paths: the view permission is enough');
            $this->assertFalse($tab['paths_visible']);
        }
        [$c] = $this->api('GET', [(string) $dev, 'storage'], $this->scoped);
        $this->assertSame(404, $c, 'another client\'s device is the same 404 as a missing one');
        [$c] = $this->api('GET', ['999999', 'storage'], $this->tech);
        $this->assertSame(404, $c);
    }

    public function testAViewerSeesVolumesAndTrendButNeverTheDirectoryAndFileListings(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->deviceScans($token, self::doc(50 * self::GB));
        [, $full] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $this->assertTrue($full['paths_visible']);
        [$c, $tab] = $this->api('GET', [(string) $dev, 'storage'], $this->viewer);
        $this->assertSame(200, $c);
        $this->assertContains('/', array_column($tab['volumes'], 'mount'));
        $root = array_values(array_filter($tab['volumes'], static fn (array $v): bool => $v['mount'] === '/'))[0];
        $this->assertTrue($root['warning']);
        $this->assertSame('ok', $root['scan']['status'], 'the scan summary is visible');
        $this->assertSame([], $root['scan']['dirs']);
        $this->assertSame([], $root['scan']['files']);
        $this->assertStringNotContainsString('big.log', json_encode($tab, JSON_THROW_ON_ERROR));
        $this->assertStringNotContainsString('/var', json_encode($tab['volumes'][0]['scan']['dirs'] ?? [], JSON_THROW_ON_ERROR));
    }

    public function testADeniedPathInAReportedScanIsNeverStored(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $doc = self::doc(1 * self::GB);
        $doc['volumes'][0]['dirs'][] = ['path' => '/home/u/.ssh', 'bytes' => 3 * self::GB, 'files' => 3];
        $doc['volumes'][0]['files'][] = ['path' => '/home/u/.ssh/id_rsa', 'bytes' => 9 * self::GB];
        $doc['volumes'][0]['files'][] = ['path' => '/srv/certs/server.pem', 'bytes' => 8 * self::GB];
        $this->deviceScans($token, $doc);
        $stored = (string) $this->h->one("SELECT result_json FROM rmm_storage_scans WHERE device_id = $dev");
        $this->assertStringNotContainsString('.ssh', $stored);
        $this->assertStringNotContainsString('id_rsa', $stored);
        $this->assertStringNotContainsString('server.pem', $stored);
        $this->assertStringContainsString('/var/log/big.log', $stored, 'ordinary paths are still kept');
    }

    public function testRetiringADeviceDeletesItsStoredScans(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->deviceScans($token, self::doc(1 * self::GB));
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM rmm_storage_scans WHERE device_id = $dev"));
        $this->assertTrue($this->h->module->deviceService()->retire($dev, 1));
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_storage_scans WHERE device_id = $dev"), 'a retired device keeps no path listings');
    }

    public function testTheModuleWiresTheStorageScanIntoTheApiAndTheHousekeeping(): void
    {
        // An edition that builds RemoteApi or Housekeeping by hand gets a silent 404 / no schedule: pin that the module does the wiring.
        $api = $this->h->module->remoteApi();
        $prop = new \ReflectionProperty($api, 'storage');
        $this->assertNotNull($prop->getValue($api));
        $hk = $this->h->module->housekeeping();
        $prop = new \ReflectionProperty($hk, 'storageScans');
        $this->assertNotNull($prop->getValue($hk));
    }

    public function testScanNowQueuesOneStrictJobAndAnswersAlreadyQueued(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        [$c, $j] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech, ['depth' => 3, 'top_dirs' => 10]);
        $this->assertSame(202, $c, json_encode($j));
        $jobId = $j['job_id'];
        [$c, $j2] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->assertSame(200, $c);
        $this->assertSame('already_queued', $j2['skipped']);
        $this->assertSame($jobId, $j2['job_id']);
        $offered = array_values(array_filter($this->offered($token), static fn (array $x): bool => $x['type'] === 'storage_scan'));
        $this->assertCount(1, $offered);
        $this->assertEquals(['depth' => 3, 'top_dirs' => 10], (array) $offered[0]['params']);
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type = 'storage_scan'"));
    }

    public function testHostileParametersAreRefusedBeforeAJobExists(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev] = $this->scannable();
        foreach ([['path' => '/etc'], ['depth' => 99], ['mounts' => ["/\n"]], ['top_files' => 'all']] as $body) {
            [$c, $j] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech, $body);
            $this->assertSame(422, $c, json_encode($body));
            $this->assertSame('invalid', $j['code']);
        }
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type = 'storage_scan'"));
    }

    public function testAnAgentThatDidNotAnnounceTheCapabilityIsNotAsked(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev] = $this->linked('old1', null, 'linux');
        [$c, $j] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->assertSame(409, $c, json_encode($j));
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type = 'storage_scan'"));
    }

    public function testTheTabIsEmptyUntilAScanArrivesThenShowsVolumesDirsAndFiles(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        [$c, $tab] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $this->assertSame(200, $c);
        $this->assertTrue($tab['empty']);
        $this->assertNull($tab['last_scan']);
        $this->assertTrue($tab['agent_can_scan']);
        $mounts = array_column($tab['volumes'], 'mount');
        $this->assertContains('/', $mounts);
        $this->assertContains('/data', $mounts);

        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        [, $mid] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $this->assertNotNull($mid['pending_job_id']);
        $this->deviceScans($token, self::doc(50 * self::GB));

        [, $tab] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $this->assertFalse($tab['empty']);
        $this->assertNull($tab['pending_job_id']);
        $this->assertTrue($tab['last_scan']['complete']);
        $root = array_values(array_filter($tab['volumes'], static fn (array $v): bool => $v['mount'] === '/'))[0];
        $data = array_values(array_filter($tab['volumes'], static fn (array $v): bool => $v['mount'] === '/data'))[0];
        $this->assertTrue($root['warning'], '93 percent is over the 90 percent default');
        $this->assertFalse($data['warning']);
        $this->assertSame('/var', $root['scan']['dirs'][0]['path']);
        $this->assertNull($root['scan']['dirs'][0]['delta_bytes'], 'no earlier scan: no growth figure');
        $this->assertSame('/var/log/big.log', $root['scan']['files'][0]['path']);
        $this->assertNull($data['scan'], 'a volume the scan did not list has no scan block');
    }

    public function testTheLastTwoScansAreKeptAndGrowthIsTheDifference(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        foreach ([[40, '2026-12-01T10:00:00Z'], [45, '2026-12-08T10:00:00Z'], [52, '2026-12-15T10:00:00Z']] as [$gb, $at]) {
            $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
            $this->deviceScans($token, self::doc($gb * self::GB, $at));
        }
        $this->assertSame(2, (int) $this->h->one("SELECT COUNT(*) FROM rmm_storage_scans WHERE device_id = $dev"), 'only the last two are kept');
        [, $tab] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $root = array_values(array_filter($tab['volumes'], static fn (array $v): bool => $v['mount'] === '/'))[0];
        $this->assertSame('/var', $root['scan']['dirs'][0]['path']);
        $this->assertSame(7 * self::GB, $root['scan']['dirs'][0]['delta_bytes']);
        $this->assertSame(0, $root['scan']['dirs'][1]['delta_bytes']);
        $this->assertSame('2026-12-15T10:00:00Z', $tab['last_scan']['scanned_at']);
        $this->assertSame('2026-12-08T10:00:00Z', $tab['previous_scan_at']);
    }

    public function testAResultIsStoredOnceAndAFailedScanStoresNothing(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $jobs = array_values(array_filter($this->offered($token), static fn (array $j): bool => $j['type'] === 'storage_scan'));
        $this->report($token, $jobs[0], 'failed', '{"v":1,"ok":false,"detail":"volumes_failed"}', 1);
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_storage_scans WHERE device_id = $dev"));
        // a malformed success is dropped, not stored
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $jobs = array_values(array_filter($this->offered($token), static fn (array $j): bool => $j['type'] === 'storage_scan'));
        $this->report($token, $jobs[0], 'succeeded', '{"hello":"world"}');
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_storage_scans WHERE device_id = $dev"));
    }

    public function testTheScanOutputIsNotReadableThroughTheGenericJobViews(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $jobId = $this->deviceScans($token, self::doc(1 * self::GB));
        // a technician without rmm.remote.manage sees the device's jobs but never the list of paths
        [$c, $j] = $this->api('GET', [(string) $dev], $this->runner);
        if ($c === 200) {
            $this->assertStringNotContainsString('/var/log/big.log', json_encode($j, JSON_THROW_ON_ERROR));
        }
        [$c, $j] = $this->api('GET', [(string) $dev, 'remote', 'jobs', $jobId], $this->runner);
        $this->assertSame(403, $c);
    }

    public function testClientPolicyDisablesScansAndSetsTheWarningLevel(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $a = (string) $this->h->clientA;
        [$c, $s] = $this->api('GET', ['storage', 'clients', $a], $this->admin);
        $this->assertSame(200, $c);
        $this->assertSame(['scan_enabled' => true, 'interval_days' => 7, 'warn_pct' => 90, 'stored' => false], $s);
        [$c] = $this->api('PUT', ['storage', 'clients', $a], $this->tech, ['warn_pct' => 70]);
        $this->assertSame(403, $c, 'administrators only');
        foreach ([['warn_pct' => 10], ['warn_pct' => 100], ['interval_days' => 91], ['interval_days' => '7'], ['scan_enabled' => 'no'], ['extra' => 1]] as $bad) {
            [$c] = $this->api('PUT', ['storage', 'clients', $a], $this->admin, $bad);
            $this->assertSame(422, $c, json_encode($bad));
        }
        [$c] = $this->api('PUT', ['storage', 'clients', $a], $this->admin, ['warn_pct' => 50]);
        $this->assertSame(200, $c);
        [, $tab] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $data = array_values(array_filter($tab['volumes'], static fn (array $v): bool => $v['mount'] === '/data'))[0];
        $this->assertTrue($data['warning'], '60 percent is over a 50 percent threshold');

        [$c] = $this->api('PUT', ['storage', 'clients', $a], $this->admin, ['scan_enabled' => false]);
        $this->assertSame(200, $c);
        [$c, $j] = $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->assertSame(409, $c);
        $this->assertSame('client_disabled', $j['code']);
        [$c] = $this->api('GET', [(string) $dev, 'storage'], $this->tech);
        $this->assertSame(409, $c);
        $this->assertSame(['queued' => 0, 'skipped' => 0], $this->h->module->storageScans()->runDue());
    }

    public function testTheWeeklyScheduleQueuesOnceAndRespectsTheInterval(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev] = $this->scannable('sched1');
        $this->linked('old2', null, 'linux');   // announces no storage capability
        $r = $this->h->module->storageScans()->runDue();
        $this->assertSame(1, $r['queued']);
        $this->assertSame(1, $r['skipped'], 'the agent that cannot scan is skipped and not asked again this interval');
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type = 'storage_scan' AND device_id = $dev"));
        $this->assertSame(['queued' => 0, 'skipped' => 0], $this->h->module->storageScans()->runDue(), 'nothing is due until the interval has passed');
        // eight days later it is due again (the earlier job finished)
        $this->h->q("UPDATE rmm_storage_scan_state SET last_requested_at = '" . gmdate('Y-m-d H:i:s', time() - 8 * 86400) . "'");
        $this->h->q("UPDATE endpoint_agent_jobs SET state = 'succeeded', finished_at = '" . gmdate('Y-m-d H:i:s') . "' WHERE type = 'storage_scan'");
        $this->assertSame(1, $this->h->module->storageScans()->runDue()['queued']);
        // interval 0 = on demand only
        $this->h->q("UPDATE rmm_storage_scan_state SET last_requested_at = '" . gmdate('Y-m-d H:i:s', time() - 30 * 86400) . "'");
        $this->h->q("UPDATE endpoint_agent_jobs SET state = 'succeeded', finished_at = '" . gmdate('Y-m-d H:i:s') . "' WHERE type = 'storage_scan'");
        $this->assertNull($this->h->module->storageScans()->saveClientSettings($this->h->clientA, ['interval_days' => 0], 1));
        $this->assertSame(['queued' => 0, 'skipped' => 0], $this->h->module->storageScans()->runDue());
    }

    public function testHousekeepingRunsTheScheduleOnlyWhileTheSwitchIsOn(): void
    {
        [$dev] = $this->scannable('hk1');
        $this->h->module->housekeeping()->run();
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type = 'storage_scan'"));
        $this->switchOn(['storage_scan']);
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame(1, $out['storage_scans_queued'] ?? null);
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type = 'storage_scan' AND device_id = $dev"));
    }

    public function testOrphanedScansArePruned(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->deviceScans($token, self::doc(1 * self::GB));
        $this->h->q('INSERT INTO rmm_storage_scans (device_id, client_id, job_id, scanned_at, result_json, created_at) VALUES (987654, 1, \'' . str_repeat('a', 36) . '\', NOW(), \'{}\', NOW())');
        $this->assertSame(1, $this->h->module->storageScans()->prune());
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM rmm_storage_scans WHERE device_id = $dev"));
    }

    public function testTheDefaultDeviceDetailCarriesNoStorageFields(): void
    {
        $this->switchOn(['storage_scan']);
        [$dev, $token] = $this->scannable();
        $this->api('POST', [(string) $dev, 'storage', 'scan'], $this->tech);
        $this->deviceScans($token, self::doc(1 * self::GB));
        [$c, $j] = $this->api('GET', [(string) $dev], $this->admin);
        $this->assertSame(200, $c);
        $this->assertArrayNotHasKey('storage', $j);
        $this->assertStringNotContainsString('big.log', json_encode($j, JSON_THROW_ON_ERROR));
    }
}
