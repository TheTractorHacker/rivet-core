<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Security\ClamAv\ClamAvService;
use RivetCore\Security\ClamAv\ScanRequest;
use RivetCore\Security\SecurityAbility;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * A ClamAV report that could not be applied (an error half-way, or a process that ended after the claim) is tried again by the housekeeping pass, a limited number
 * of times, and a retry does not open a second alert at the edition's bridge. Failures are injected with triggers of the scratch database. Needs a scratch database.
 */
final class ClamAvApplyRetryTest extends TestCase
{
    private const TECH = 2;

    private RmmHarness $h;
    private int $client;
    private int $dev;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $this->h = new RmmHarness(policy: new AllowUsersPolicy([self::TECH => [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW, SecurityAbility::MANAGE]]));
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        $this->dropTriggers();
        foreach (['security_finding', 'security_alert_state', 'clamav_job', 'clamav_quarantine', 'clamav_finding_detail', 'security_device_state', 'security_integration', 'audit_events'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->h->module->settings()->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true])]);
        $this->client = $this->h->clientA;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES ('00000000-0000-4000-8000-000000009001', 'pc9', 'linux', ?, 'linked', '10.0.0.5', ?)", [$this->client, gmdate('Y-m-d H:i:s')]);
        $this->dev = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$this->dev, 'linux', json_encode(['clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:sha256', 'clamav:verified'])]);
    }

    protected function tearDown(): void
    {
        if (isset($this->h)) {
            $this->dropTriggers();
        }
        RmmHarness::closeAll();
    }

    private function dropTriggers(): void
    {
        $this->h->mysqli->query('DROP TRIGGER IF EXISTS clamav_retry_fail_finding');
        $this->h->mysqli->query('DROP TRIGGER IF EXISTS clamav_retry_fail_alert');
    }

    /** @return array<string,mixed> */
    private function devRow(): array
    {
        return (array) $this->h->module->devices()->find($this->dev);
    }

    private function report(string $jobId, string $state, string $output): void
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $this->h->module->jobs()->report($this->devRow(), ['job_id' => $jobId, 'attempt' => 1, 'state' => $state, 'output' => $output, 'exit_code' => $state === 'succeeded' ? 0 : 1, 'started_at' => $now, 'finished_at' => $now]);
    }

    private function svc(): ClamAvService
    {
        return $this->h->module->clamAv();
    }

    private function pending(): int
    {
        return $this->svc()->applyPending(50, fn (int $id): ?array => $id === $this->dev ? $this->devRow() : null);
    }

    /** @return array<string,mixed> */
    private function ledger(string $job): array
    {
        return $this->h->db->fetchOne('SELECT * FROM clamav_job WHERE job_id = ?', [$job]);
    }

    private function findingCount(): int
    {
        return (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_finding WHERE external_id LIKE 'ca:%'")['c'];
    }

    /** A scan report with one finding goes in while every insert into security_finding fails (the injected error half-way). */
    private function failingScan(): string
    {
        $this->h->mysqli->query("CREATE TRIGGER clamav_retry_fail_finding BEFORE INSERT ON security_finding FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected'");
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $this->assertTrue($r['ok'], json_encode($r));
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 1, 'findings' => [['path' => '/data/e.com', 'threat' => 'T', 'verified' => true]]]));

        return $r['job_id'];
    }

    public function testAnApplyThatFailedHalfWayIsGivenBackAndAppliedByTheNextPass(): void
    {
        $job = $this->failingScan();
        $l = $this->ledger($job);
        $this->assertNull($l['applied_at'], 'the claim is given back');
        $this->assertSame(1, (int) $l['apply_attempts']);
        $this->assertNull($l['apply_done_at']);
        $this->assertSame(0, $this->findingCount());

        $this->dropTriggers();
        $this->assertSame(1, $this->pending());
        $l = $this->ledger($job);
        $this->assertNotNull($l['apply_done_at']);
        $this->assertSame('infected', $l['result']);
        $this->assertSame(1, (int) $l['apply_attempts']);
        $this->assertSame(1, $this->findingCount());
        $this->assertSame(0, $this->pending(), 'applied once');
    }

    public function testAReportThatAlwaysFailsIsTriedAFixedNumberOfTimesThenGivenUpWithOneAuditEntry(): void
    {
        $job = $this->failingScan();
        for ($i = 0; $i < 10; $i++) {
            $this->pending();
        }
        $l = $this->ledger($job);
        $this->assertSame('apply_failed', $l['result']);
        $this->assertSame(ClamAvService::MAX_APPLY_ATTEMPTS, (int) $l['apply_attempts']);
        $this->assertNotNull($l['apply_done_at']);
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
        $this->dropTriggers();
        $this->assertSame(0, $this->pending(), 'a job that was given up is not tried again');
        $this->assertSame(0, $this->findingCount());
    }

    public function testAClaimThatNeverEndedIsTakenBackOnceAfterTheStaleTime(): void
    {
        $job = $this->failingScan();
        $this->dropTriggers();
        // the process ended right after the claim: claimed, never done
        $this->h->db->execute('UPDATE clamav_job SET applied_at = ?, apply_attempts = 0 WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - 60), $job]);
        $this->assertSame(0, $this->pending(), 'a fresh claim is left alone');
        $this->assertSame(0, (int) $this->ledger($job)['apply_attempts']);

        $this->h->db->execute('UPDATE clamav_job SET applied_at = ? WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - ClamAvService::STALE_APPLY_SECONDS - 60), $job]);
        $this->assertSame(1, $this->pending());
        $l = $this->ledger($job);
        $this->assertSame(1, (int) $l['apply_attempts'], 'counted once');
        $this->assertNotNull($l['apply_done_at']);
        $this->assertSame(1, $this->findingCount());
        $this->assertSame(0, $this->pending());
        $this->assertSame(1, (int) $this->ledger($job)['apply_attempts'], 'a second run does not take it again');
    }

    public function testAStaleClaimThatUsedItsAttemptsEndsAsApplyFailed(): void
    {
        $job = $this->failingScan();
        $this->dropTriggers();
        $this->h->db->execute('UPDATE clamav_job SET applied_at = ?, apply_attempts = ? WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - ClamAvService::STALE_APPLY_SECONDS - 60), ClamAvService::MAX_APPLY_ATTEMPTS - 1, $job]);
        $this->assertSame(0, $this->pending());
        $l = $this->ledger($job);
        $this->assertSame('apply_failed', $l['result']);
        $this->assertSame(ClamAvService::MAX_APPLY_ATTEMPTS, (int) $l['apply_attempts']);
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
        $this->assertSame(0, $this->pending());
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
    }

    public function testAFailureAfterTheBridgeCallDoesNotOpenASecondAlertOnTheRetry(): void
    {
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 1, 'findings' => [['path' => '/data/e.com', 'threat' => 'T', 'verified' => true]]]));
        $f = (int) $this->h->db->fetchOne("SELECT id FROM security_finding WHERE external_id LIKE 'ca:%'")['id'];
        // the alert row is written, the bridge is called, and then the write of the alert id fails (the process would end here)
        $this->h->mysqli->query("CREATE TRIGGER clamav_retry_fail_alert BEFORE UPDATE ON security_alert_state FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected'");
        $q = $this->svc()->requestQuarantineOfFinding($this->devRow(), self::TECH, $f);
        $this->assertTrue($q['ok'], json_encode($q));
        $this->report($q['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertSame(1, $this->bridgeAlertCount(), 'the bridge was called once');
        $row = $this->h->db->fetchOne("SELECT * FROM security_alert_state WHERE provider = 'clamav'");
        $this->assertSame(0, (int) $row['alert_id']);
        $this->assertNull($this->ledger($q['job_id'])['applied_at']);

        $this->dropTriggers();
        $this->h->db->execute("UPDATE security_alert_state SET opened_at = ? WHERE provider = 'clamav'", [gmdate('Y-m-d H:i:s', time() - 300)]);
        $this->assertSame(1, $this->pending());
        $rows = $this->h->db->fetchAll("SELECT * FROM security_alert_state WHERE provider = 'clamav'");
        $this->assertCount(1, $rows, 'one alert row');
        $this->assertGreaterThan(0, (int) $rows[0]['alert_id'], 'completed with the id the bridge returned');
        $this->assertSame(1, $this->bridgeAlertCount(), 'the retry opened no second alert at the bridge');
        $this->assertSame('io_error', $this->h->db->fetchOne('SELECT outcome_reason r FROM clamav_finding_detail WHERE finding_id = ?', [$f])['r']);
    }

    private function bridgeAlertCount(): int
    {
        $p = new \ReflectionProperty(\RivetCore\Testing\InMemoryRmmBridge::class, 'alerts');

        return count($p->getValue($this->h->bridge));
    }

    public function testTheMigrationMarksJobsAppliedBeforeAsDoneAndIsRepeatable(): void
    {
        $this->h->db->execute("INSERT INTO clamav_job (job_id, client_id, device_id, type, created_at, applied_at) VALUES ('00000000-0000-4000-8000-0000000000aa', ?, ?, 'clamav_scan', ?, ?)", [$this->client, $this->dev, gmdate('Y-m-d H:i:s', time() - 99999), gmdate('Y-m-d H:i:s', time() - 99990)]);
        $m = new \RivetCore\Security\ClamAv\Migration\Migration0077ClamAvApplyAttempts();
        $m->up($this->h->db);
        $m->up($this->h->db);
        $row = $this->h->db->fetchOne("SELECT apply_done_at, applied_at, apply_attempts FROM clamav_job WHERE job_id = '00000000-0000-4000-8000-0000000000aa'");
        $this->assertSame($row['applied_at'], $row['apply_done_at']);
        $this->assertSame(0, (int) $row['apply_attempts']);
        $this->assertSame(0, $this->pending(), 'an old applied job is not taken back');
    }
}
