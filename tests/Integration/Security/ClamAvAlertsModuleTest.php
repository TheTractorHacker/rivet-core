<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Security\ClamAv\QuarantineStatus;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\SecurityAbility;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * From a failed ClamAV agent job to an alert a person can see, through the real RmmModule wiring (job service listener, `ClamAvService`, the edition's bridge and
 * event bus), for quarantine, restore and delete, and for a retry (one alert per subject, closed when a later request succeeds or the finding is resolved).
 * Needs a scratch database (skipped without one).
 */
final class ClamAvAlertsModuleTest extends TestCase
{
    private const TECH = 2;
    private const HASH = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

    private RmmHarness $h;
    private InMemoryRmmEvents $events;
    private int $client;
    private int $dev;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $this->events = new InMemoryRmmEvents();
        $this->h = new RmmHarness(policy: new AllowUsersPolicy([self::TECH => [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW, SecurityAbility::MANAGE]]), events: $this->events);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_finding', 'security_alert_state', 'clamav_job', 'clamav_quarantine', 'clamav_finding_detail', 'security_device_state', 'security_integration'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->h->module->settings()->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true])]);
        $this->client = $this->h->clientA;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES ('00000000-0000-4000-8000-000000009001', 'pc9', 'linux', ?, 'linked', '10.0.0.5', ?)", [$this->client, gmdate('Y-m-d H:i:s')]);
        $this->dev = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$this->dev, 'linux', json_encode(['clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:verified', 'clamav:sha256'])]);
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    /** @return array<string,mixed> */
    private function devRow(): array
    {
        return (array) $this->h->module->devices()->find($this->dev);
    }

    /** The agent's report of a job, through the module (the finished-job listener applies it). */
    private function report(string $jobId, string $state, string $output): void
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $this->h->module->jobs()->report($this->devRow(), ['job_id' => $jobId, 'attempt' => 1, 'state' => $state, 'output' => $output, 'exit_code' => $state === 'succeeded' ? 0 : 1, 'started_at' => $now, 'finished_at' => $now]);
    }

    private function findingId(string $path = '/data/e.com'): int
    {
        $r = $this->h->module->clamAv()->requestScan($this->devRow(), new \RivetCore\Security\ClamAv\ScanRequest(['/data']), self::TECH);
        $this->assertTrue($r['ok'], json_encode($r));
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 1, 'findings' => [['path' => $path, 'threat' => 'Eicar', 'sha256' => self::HASH, 'verified' => true]]]));

        return (int) $this->h->db->fetchOne("SELECT id FROM security_finding WHERE client_id = ? AND external_id LIKE 'ca:%' ORDER BY id DESC LIMIT 1", [$this->client])['id'];
    }

    /** @return list<array<string,mixed>> */
    private function alertRows(): array
    {
        return $this->h->db->fetchAll("SELECT * FROM security_alert_state WHERE provider = 'clamav' ORDER BY id");
    }

    private function bridgeAlert(int $id): array
    {
        $a = $this->h->bridge->alert($id);
        $this->assertNotNull($a, 'the edition\'s alert exists');

        return (array) $a;
    }

    private function quarantineAttempt(int $finding, string $state, string $output): void
    {
        $q = $this->h->module->clamAv()->requestQuarantineOfFinding($this->devRow(), self::TECH, $finding);
        $this->assertTrue($q['ok'], json_encode($q));
        $this->report($q['job_id'], $state, $output);
    }

    private const QUARANTINED = ['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => '11111111111111111111111111111111', 'original_path' => '/data/e.com', 'sha256' => self::HASH, 'size' => 3, 'threat' => 'Eicar']];

    public function testFailedQuarantineBecomesAVisibleAlertOnceAndClosesWhenARetrySucceeds(): void
    {
        $f = $this->findingId();
        $this->quarantineAttempt($f, 'failed', '{"v":1,"ok":false,"detail":"sha256_mismatch"}');

        $rows = $this->alertRows();
        $this->assertCount(1, $rows);
        $this->assertSame('clamav_action', $rows[0]['kind']);
        $this->assertSame('clamav:finding:' . $f, $rows[0]['dedupe_key']);
        $this->assertGreaterThan(0, (int) $rows[0]['alert_id'], 'a real alert, not alert_id 0');
        $alert = $this->bridgeAlert((int) $rows[0]['alert_id']);
        $this->assertSame('new', $alert['status']);
        $this->assertSame($this->client, $alert['client_id']);
        $this->assertSame('error', $alert['severity']);
        $this->assertStringContainsString('changed after the scan', $alert['message']);
        $ev = $this->events->of(RmmEvent::SECURITY_ALERT_OPENED);
        $this->assertCount(1, $ev);
        $this->assertSame((int) $rows[0]['alert_id'], $ev[0]['alert_id']);
        $this->assertSame($f, $ev[0]['finding_id']);
        $this->assertSame('quarantine', $ev[0]['action']);

        // the same finding fails again (a retry): no second alert, no second event
        $this->quarantineAttempt($f, 'failed', '{"v":1,"ok":false,"detail":"link_in_path"}');
        $this->assertCount(1, $this->alertRows());
        $this->assertCount(1, $this->events->of(RmmEvent::SECURITY_ALERT_OPENED));
        $this->assertSame(FindingStatus::Open->value, $this->h->db->fetchOne('SELECT status FROM security_finding WHERE id = ?', [$f])['status']);
        $this->assertSame('link_in_path', $this->h->db->fetchOne('SELECT outcome_reason r FROM clamav_finding_detail WHERE finding_id = ?', [$f])['r'], 'the finding shows the latest reason');

        // a later quarantine succeeds: the finding is resolved and the alert is closed
        $this->quarantineAttempt($f, 'succeeded', (string) json_encode(self::QUARANTINED));
        $this->assertSame(FindingStatus::Resolved->value, $this->h->db->fetchOne('SELECT status FROM security_finding WHERE id = ?', [$f])['status']);
        $this->assertSame('resolved', $this->bridgeAlert((int) $rows[0]['alert_id'])['status']);
        $this->assertNotNull($this->alertRows()[0]['resolved_at']);
        $this->assertCount(1, $this->events->of(RmmEvent::SECURITY_ALERT_RESOLVED));
    }

    public function testFailedQuarantineWithoutAFindingAlertsPerFileNotPerAttempt(): void
    {
        for ($i = 0; $i < 2; ++$i) {
            $q = $this->h->module->clamAv()->requestQuarantine($this->devRow(), self::TECH, '/data/x.bin', 'T');
            $this->report($q['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        }
        $this->assertCount(1, $this->alertRows());
        $this->assertCount(1, $this->events->of(RmmEvent::SECURITY_ALERT_OPENED));
        $q = $this->h->module->clamAv()->requestQuarantine($this->devRow(), self::TECH, '/data/x.bin', 'T');
        $this->report($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => '22222222222222222222222222222222', 'original_path' => '/data/x.bin', 'sha256' => self::HASH, 'size' => 1, 'threat' => 'T']]));
        $this->assertNotNull($this->alertRows()[0]['resolved_at']);
    }

    /** @return array<string,array{string,string}> */
    public static function itemActions(): array
    {
        return ['restore' => ['restore', 'restored'], 'false positive' => ['false_positive', 'false_positive'], 'delete' => ['delete', 'deleted']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('itemActions')]
    public function testFailedRestoreOrDeleteBecomesAVisibleAlertOnceAndClosesOnSuccess(string $verb, string $finalStatus): void
    {
        $f = $this->findingId();
        $this->quarantineAttempt($f, 'succeeded', (string) json_encode(self::QUARANTINED));
        $rec = $this->h->module->clamAv();
        $recId = (int) $this->h->db->fetchOne('SELECT id FROM clamav_quarantine WHERE device_id = ?', [$this->dev])['id'];
        $request = fn (): array => $verb === 'delete' ? $rec->requestDelete($this->devRow(), self::TECH, $recId) : $rec->requestRestore($this->devRow(), self::TECH, $recId, $verb === 'false_positive');
        $action = $verb === 'delete' ? 'delete' : 'restore';

        $r = $request();
        $this->assertTrue($r['ok'], json_encode($r));
        $this->report($r['job_id'], 'failed', '{"v":1,"ok":false,"detail":"destination_exists"}');
        $rows = $this->alertRows();
        $this->assertCount(1, $rows);
        $this->assertSame('clamav:record:' . $recId, $rows[0]['dedupe_key']);
        $alert = $this->bridgeAlert((int) $rows[0]['alert_id']);
        $this->assertSame('new', $alert['status']);
        $this->assertStringContainsString($action === 'delete' ? 'not deleted' : 'not restored', $alert['message']);
        $ev = $this->events->of(RmmEvent::SECURITY_ALERT_OPENED);
        $this->assertCount(1, $ev);
        $this->assertSame($action, $ev[0]['action']);
        $this->assertSame((int) $rows[0]['alert_id'], $ev[0]['alert_id']);
        $this->assertSame(QuarantineStatus::Quarantined, (new \RivetCore\Security\ClamAv\QuarantineStore(new \RivetCore\Rmm\Support\Sql($this->h->db, $this->h->clock)))->get(null, $this->client, $recId)?->status);

        $r = $request();   // a retry that fails again
        $this->report($r['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertCount(1, $this->alertRows());
        $this->assertCount(1, $this->events->of(RmmEvent::SECURITY_ALERT_OPENED));

        $r = $request();   // and one that works
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => $action, 'item' => ['id' => '11111111111111111111111111111111']]));
        $this->assertSame($finalStatus, $this->h->db->fetchOne('SELECT status FROM clamav_quarantine WHERE id = ?', [$recId])['status']);
        $this->assertSame('resolved', $this->bridgeAlert((int) $rows[0]['alert_id'])['status']);
        $this->assertNotNull($this->alertRows()[0]['resolved_at']);
    }

    public function testAlertClosesWhenAPersonResolvesTheFindingAndHousekeepingRuns(): void
    {
        $f = $this->findingId();
        $this->quarantineAttempt($f, 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $alertId = (int) $this->alertRows()[0]['alert_id'];
        $this->h->module->securityFindings()->setStatus(self::TECH, $this->client, $f, FindingStatus::Resolved);
        $this->assertSame('new', $this->bridgeAlert($alertId)['status'], 'nothing closes it until the housekeeping pass');
        $this->h->module->housekeeping()->run();
        $this->assertSame('resolved', $this->bridgeAlert($alertId)['status']);
        $this->assertNotNull($this->alertRows()[0]['resolved_at']);
    }

    public function testRecordAlertsAreMatchedToTheirOwnQuarantineRowForIdsOfDifferentLength(): void
    {
        $other = $this->h->clientB;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES ('00000000-0000-4000-8000-000000009002', 'pc10', 'linux', ?, 'linked', '10.0.0.6', ?)", [$other, gmdate('Y-m-d H:i:s')]);
        $devB = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        // quarantine rows 7, 23 and 123: 123 is held on this client's device, 7 and 23 on the other client's
        foreach ([[7, $devB, $other], [23, $devB, $other], [123, $this->dev, $this->client]] as [$id, $dev, $client]) {
            $this->h->db->execute("INSERT INTO clamav_quarantine (id, client_id, device_id, item_id, original_path, sha256, size_bytes, threat, status, quarantined_at) VALUES (?, ?, ?, ?, '/x', ?, 1, 'T', 'held', ?)", [$id, $client, $dev, str_pad((string) $id, 32, '0'), self::HASH, gmdate('Y-m-d H:i:s')]);
        }
        // an open alert of client A for record 123 (the old code joined it to row 23) and of the other client for record 7
        $now = gmdate('Y-m-d H:i:s');
        foreach ([[$this->client, 'clamav:record:123', 501], [$other, 'clamav:record:7', 502], [$other, 'clamav:record:23', 503]] as [$c, $key, $alert]) {
            $this->h->db->execute("INSERT INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, severity, alert_id, opened_at) VALUES (?, ?, 1, 'clamav_action', 'clamav', 'error', ?, ?)", [$c, $key, $alert, $now]);
        }
        $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => (array) $this->h->module->devices()->find($id));
        $open = array_column($this->h->db->fetchAll("SELECT dedupe_key FROM security_alert_state WHERE provider = 'clamav' AND resolved_at IS NULL ORDER BY dedupe_key"), 'dedupe_key');
        $this->assertSame(['clamav:record:123', 'clamav:record:23', 'clamav:record:7'], $open, 'every item is still held on the client of its alert: nothing is closed (123 was once joined to row 23)');

        // the device of item 123 really moves to the other client: its alert closes, the others stay open
        $this->h->db->execute('UPDATE endpoint_agent_devices SET client_id = ? WHERE device_id = ?', [$other, $this->dev]);
        $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => (array) $this->h->module->devices()->find($id));
        $open = array_column($this->h->db->fetchAll("SELECT dedupe_key FROM security_alert_state WHERE provider = 'clamav' AND resolved_at IS NULL ORDER BY dedupe_key"), 'dedupe_key');
        $this->assertSame(['clamav:record:23', 'clamav:record:7'], $open, 'the alert of 123 closes with its device leaving client A; those of 7 and 23 stay');
    }
}
