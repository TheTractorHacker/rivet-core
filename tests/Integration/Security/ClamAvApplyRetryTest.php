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

    /** The spacing between attempts is over for this job. */
    private function due(string $job): void
    {
        $this->h->db->execute('UPDATE clamav_job SET apply_not_before = NULL WHERE job_id = ?', [$job]);
    }

    private function findingCount(): int
    {
        return (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_finding WHERE external_id LIKE 'ca:%'")['c'];
    }

    /** A scan report with one finding goes in while every insert into security_finding fails (the injected error half-way). */
    private function failingScan(array $paths = ['/data'], bool $alsoLostNotice = false): string
    {
        $this->h->mysqli->query("CREATE TRIGGER clamav_retry_fail_finding BEFORE INSERT ON security_finding FOR EACH ROW BEGIN IF NEW.external_id LIKE 'ca:%'" . ($alsoLostNotice ? " OR NEW.external_id LIKE 'cs:%'" : '') . " THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected'; END IF; END");
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest($paths), self::TECH);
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

        $this->assertGreaterThan(gmdate('Y-m-d H:i:s', time() + 30), $l['apply_not_before'], 'the next try is spaced out');
        $this->dropTriggers();
        $this->assertSame(0, $this->pending(), 'not before the spacing is over');
        $this->due($job);
        $this->assertSame(1, $this->pending());
        $l = $this->ledger($job);
        $this->assertNotNull($l['apply_done_at']);
        $this->assertNull($l['apply_token']);
        $this->assertSame('infected', $l['result']);
        $this->assertSame(1, (int) $l['apply_attempts']);
        $this->assertSame(1, $this->findingCount());
        $this->assertSame(0, $this->pending(), 'applied once');
    }

    public function testAReportThatAlwaysFailsIsTriedAFixedNumberOfTimesThenGivenUpAndTheDeviceSaysSo(): void
    {
        $job = $this->failingScan();
        $delays = [];
        for ($i = 0; $i < 10; $i++) {
            $l = $this->ledger($job);
            if ($l['apply_not_before'] !== null) {
                $delays[] = strtotime($l['apply_not_before'] . ' UTC') - time();
            }
            $this->due($job);
            $this->pending();
        }
        $this->assertCount(ClamAvService::MAX_APPLY_ATTEMPTS - 1, $delays);
        $this->assertTrue($delays[0] > 30 && $delays[0] <= 60 && $delays[1] > 200 && $delays[1] <= 300 && $delays[2] > 800 && $delays[3] > 3000 && $delays[4] > 20000, json_encode($delays));
        $l = $this->ledger($job);
        $this->assertSame('apply_failed', $l['result']);
        $this->assertSame(ClamAvService::MAX_APPLY_ATTEMPTS, (int) $l['apply_attempts']);
        $this->assertNotNull($l['apply_done_at']);
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
        $lost = $this->h->db->fetchAll("SELECT * FROM security_finding WHERE external_id = ?", ['cs:' . $this->dev]);
        $this->assertCount(1, $lost, 'the device shows that a scan result could not be saved');
        $this->assertSame('scan_result_lost', $lost[0]['kind']);
        $this->assertSame('high', $lost[0]['severity'], 'SecurityAlerter alerts for high and critical only');
        $this->assertSame('open', $lost[0]['status']);
        $this->assertStringContainsString('Scan this computer again', $lost[0]['title']);
        $this->dropTriggers();
        $this->assertSame(0, $this->pending(), 'a job that was given up is not tried again');
        $this->assertSame(0, $this->findingCount());

        // the computer is scanned again (the same folder, later) and the result is saved: the notice is done
        $this->h->db->execute("UPDATE clamav_job SET created_at = DATE_SUB(created_at, INTERVAL 1 HOUR) WHERE result = 'apply_failed'");
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 0, 'findings' => []]));
        $this->assertSame('resolved', $this->h->db->fetchOne('SELECT status FROM security_finding WHERE external_id = ?', ['cs:' . $this->dev])['status']);
    }

    public function testAClaimThatNeverEndedIsTakenBackOnceAfterTheStaleTime(): void
    {
        $job = $this->failingScan();
        $this->dropTriggers();
        // the process ended right after the claim: claimed, never done
        $this->h->db->execute('UPDATE clamav_job SET applied_at = ?, apply_attempts = 0, apply_token = ?, apply_done_at = NULL WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - 60), 'tok', $job]);
        $this->assertSame(0, $this->pending(), 'a fresh claim is left alone');
        // a claim of an older version (no token) is never taken back, however old
        $this->h->db->execute('UPDATE clamav_job SET applied_at = ?, apply_token = NULL WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - 99999), $job]);
        $this->assertSame(0, $this->pending());
        $this->assertSame(0, (int) $this->ledger($job)['apply_attempts']);
        $this->h->db->execute('UPDATE clamav_job SET apply_token = ? WHERE job_id = ?', ['tok', $job]);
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
        $this->h->db->execute('UPDATE clamav_job SET applied_at = ?, apply_attempts = ?, apply_token = ?, apply_done_at = NULL WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - ClamAvService::STALE_APPLY_SECONDS - 60), ClamAvService::MAX_APPLY_ATTEMPTS - 1, 'tok', $job]);
        $this->assertSame(0, $this->pending());
        $l = $this->ledger($job);
        $this->assertSame('apply_failed', $l['result']);
        $this->assertSame(ClamAvService::MAX_APPLY_ATTEMPTS, (int) $l['apply_attempts']);
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
        $this->assertSame(0, $this->pending());
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
    }

    /** @return array{0:string,1:int} [the quarantine job, the finding] after a scan that found one file */
    private function findingToQuarantine(): array
    {
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 1, 'findings' => [['path' => '/data/e.com', 'threat' => 'T', 'verified' => true]]]));
        $f = (int) $this->h->db->fetchOne("SELECT id FROM security_finding WHERE external_id LIKE 'ca:%'")['id'];
        $q = $this->svc()->requestQuarantineOfFinding($this->devRow(), self::TECH, $f);
        $this->assertTrue($q['ok'], json_encode($q));

        return [$q['job_id'], $f];
    }

    public function testAnAlertTheAlertTableCannotTakeDoesNotSpendAttemptsAndOpensAfterTheRepair(): void
    {
        [$qjob, $f] = $this->findingToQuarantine();
        $this->h->mysqli->query("CREATE TRIGGER clamav_retry_fail_alert BEFORE INSERT ON security_alert_state FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected'");
        $this->report($qjob, 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $l = $this->ledger($qjob);
        $this->assertNotNull($l['apply_done_at'], 'the result is saved whatever the alert does');
        $this->assertSame(0, (int) $l['apply_attempts'], 'attempts count only for the data');
        $this->assertSame('io_error', $this->h->db->fetchOne('SELECT outcome_reason r FROM clamav_finding_detail WHERE finding_id = ?', [$f])['r']);
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.quarantine.failed'"), 'the audit entry is written once');
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));

        $this->dropTriggers();
        $this->pending();
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'), 'not before the spacing is over');
        $this->h->db->execute('UPDATE clamav_alert_pending SET next_try = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $this->pending();
        $this->assertCount(0, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));
        $rows = $this->h->db->fetchAll("SELECT * FROM security_alert_state WHERE provider = 'clamav'");
        $this->assertCount(1, $rows);
        $this->assertGreaterThan(0, (int) $rows[0]['alert_id']);
        $this->assertSame(1, $this->bridgeAlertCount());
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.quarantine.failed'"));
    }

    public function testAHostBridgeThatThrowsKeepsTheAlertPendingAndTheResultSaved(): void
    {
        [$qjob, $f] = $this->findingToQuarantine();
        $this->h->bridge->failOn = new \RuntimeException('bridge down');
        $this->h->bridge->failMethod = 'openAlert';
        $this->report($qjob, 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertNotNull($this->ledger($qjob)['apply_done_at']);
        $this->assertSame(0, (int) $this->ledger($qjob)['apply_attempts']);
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'), 'the alert is kept, not dropped');
        $this->assertSame(0, $this->bridgeAlertCount());
        // a second failure of the same subject adds nothing while one is waiting
        $this->h->bridge->failOn = null;
        $q2 = $this->svc()->requestQuarantineOfFinding($this->devRow(), self::TECH, $f);
        $this->report($q2['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertSame(0, $this->bridgeAlertCount());
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));

        $this->h->db->execute('UPDATE clamav_alert_pending SET next_try = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $this->pending();
        $this->assertSame(1, $this->bridgeAlertCount());
        $this->assertCount(0, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));

        // a pending alert of a finding that is resolved meanwhile is dropped, not opened
        $this->h->bridge->failOn = new \RuntimeException('bridge down');
        $this->h->db->execute("UPDATE security_alert_state SET resolved_at = ?", [gmdate('Y-m-d H:i:s')]);
        $q3 = $this->svc()->requestQuarantineOfFinding($this->devRow(), self::TECH, $f);
        $this->report($q3['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));
        $this->h->bridge->failOn = null;
        $this->h->db->execute("UPDATE security_finding SET status = 'resolved' WHERE id = ?", [$f]);
        $this->h->db->execute('UPDATE clamav_alert_pending SET next_try = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $this->pending();
        $this->assertCount(0, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));
        $this->assertSame(1, $this->bridgeAlertCount());
    }

    public function testAJobOfADeletedDeviceIsMarkedDone(): void
    {
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'failed', reason = 'x', finished_at = ? WHERE job_id = ?", [gmdate('Y-m-d H:i:s', time() - 7200), $r['job_id']]);
        $this->svc()->applyPending(10, static fn (int $id): ?array => null);
        $l = $this->ledger($r['job_id']);
        $this->assertNotNull($l['applied_at']);
        $this->assertNotNull($l['apply_done_at']);
    }

    public function testTheGenericJobRouteRefusesEveryClamAvJobType(): void
    {
        $this->svc();   // the ClamAV job types are registered while the switch is on
        foreach (['clamav_status', 'clamav_scan', 'clamav_quarantine'] as $type) {
            $r = $this->h->module->technician()->submitJob(new \RivetCore\Rmm\Authz\RmmPrincipal(self::TECH, 'Tech'), $this->dev, ['type' => $type, 'params' => ['action' => 'quarantine', 'path' => '/data/x']]);
            $this->assertFalse($r->ok, $type);
            $this->assertSame([422, 'invalid'], [$r->http, $r->code], $type);
            $this->assertStringContainsString('Security endpoints', $r->message);
        }
        $this->assertSame(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM endpoint_agent_jobs WHERE type LIKE 'clamav_%'")['c']);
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

    /** Gives up a failing scan of $paths (all attempts used) so that the device has its "result lost" finding. */
    private function lose(array $paths): string
    {
        $job = $this->failingScan($paths);
        for ($i = 0; $i < 10; $i++) {
            $this->due($job);
            $this->pending();
        }
        $this->dropTriggers();
        $this->assertSame('apply_failed', $this->ledger($job)['result']);

        return $job;
    }

    private function cleanScan(array $paths, bool $recursive = true): void
    {
        $this->h->db->execute("UPDATE clamav_job SET created_at = DATE_SUB(created_at, INTERVAL 1 HOUR) WHERE result = 'apply_failed'");   // the lost scan was started earlier
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest($paths, $recursive), self::TECH);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 0, 'findings' => []]));
    }

    private function noticeStatus(): string
    {
        return (string) $this->h->db->fetchOne('SELECT status FROM security_finding WHERE external_id = ?', ['cs:' . $this->dev])['status'];
    }

    public function testOnlyAScanThatCoversTheLostPathsSettlesTheNotice(): void
    {
        $this->lose(['/data', '/srv/www']);
        $this->cleanScan(['/other']);
        $this->assertSame('open', $this->noticeStatus(), 'a scan of another path does not settle it');
        $this->cleanScan(['/data']);
        $this->assertSame('open', $this->noticeStatus(), 'one of two lost paths');
        $this->cleanScan(['/data/sub', '/srv/www']);
        $this->assertSame('open', $this->noticeStatus(), 'a child is not the path');
        $this->cleanScan(['/data', '/srv'], false);
        $this->assertSame('open', $this->noticeStatus(), 'a parent that is not scanned recursively covers nothing below it');
        $this->cleanScan(['/data', '/srv']);
        $this->assertSame('resolved', $this->noticeStatus(), 'every lost path is covered');
    }

    public function testARootScanSettlesAndALostScanOfUnknownPathsNeedsOne(): void
    {
        $this->lose(['/data']);
        $this->cleanScan(['/']);
        $this->assertSame('resolved', $this->noticeStatus());

        $this->h->db->execute("UPDATE security_finding SET status = 'open' WHERE external_id = ?", ['cs:' . $this->dev]);
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET params_json = '{}' WHERE job_id IN (SELECT job_id FROM clamav_job WHERE result = 'apply_failed')");
        $this->cleanScan(['/data']);
        $this->assertSame('open', $this->noticeStatus(), 'the lost paths are not known: a scan of one folder does not count');
        $this->cleanScan(['/']);
        $this->assertSame('resolved', $this->noticeStatus());
    }

    public function testAScanNotNewerThanTheLostOneSettlesNothingAndAnAcknowledgedNoticeIsResolved(): void
    {
        $this->lose(['/data']);
        $this->h->db->execute("UPDATE security_finding SET status = 'acknowledged' WHERE external_id = ?", ['cs:' . $this->dev]);
        $r = $this->svc()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);   // created now, after the lost one... but make it older
        $this->h->db->execute("UPDATE clamav_job SET created_at = DATE_SUB(created_at, INTERVAL 1 DAY) WHERE job_id = ?", [$r['job_id']]);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 2, 'infected_files' => 0, 'findings' => []]));
        $this->assertSame('acknowledged', $this->noticeStatus());
        $this->cleanScan(['/data']);
        $this->assertSame('resolved', $this->noticeStatus(), 'an acknowledged notice is resolved by the scan that settles it');
    }

    public function testANewLossReopensAnIgnoredNoticeAndTheNoticeIsNotQuarantinable(): void
    {
        $this->lose(['/data']);
        $this->h->db->execute("UPDATE security_finding SET status = 'ignored' WHERE external_id = ?", ['cs:' . $this->dev]);
        $this->lose(['/data']);
        $this->assertSame('open', $this->noticeStatus());
        $f = $this->h->module->securityFindings()->list(self::TECH, $this->client, null, null, null, 50);
        $notice = array_values(array_filter($f, static fn ($x): bool => str_starts_with($x->externalId, 'cs:')))[0];
        $this->assertSame('unlisted', $this->svc()->canQuarantine($this->devRow(), $notice));
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'security.finding.status_changed'"));
    }

    public function testTheJobIsNotDoneWhileTheNoticeCannotBeWrittenAndHousekeepingWritesItLater(): void
    {
        $job = $this->failingScan(['/data'], true);
        for ($i = 0; $i < 8; $i++) {
            $this->due($job);
            $this->pending();
        }
        $l = $this->ledger($job);
        $this->assertNull($l['apply_done_at'], 'not done: the notice does not exist yet');
        $this->assertNotNull($l['apply_token']);
        $this->assertCount(0, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.job.apply_failed'"));
        $this->dropTriggers();
        $this->h->db->execute('UPDATE clamav_job SET applied_at = ? WHERE job_id = ?', [gmdate('Y-m-d H:i:s', time() - ClamAvService::STALE_APPLY_SECONDS - 60), $job]);
        $this->pending();
        $l = $this->ledger($job);
        $this->assertSame('apply_failed', $l['result']);
        $this->assertNotNull($l['apply_done_at']);
        $this->assertSame('open', $this->noticeStatus());
    }

    public function testAWaitingAlertIsLeasedAndNotDroppedWhileAnotherRunIsOpeningIt(): void
    {
        [$qjob] = $this->findingToQuarantine();
        $this->h->bridge->failOn = new \RuntimeException('bridge down');
        $this->h->bridge->failMethod = 'openAlert';
        $this->report($qjob, 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->h->bridge->failOn = null;
        // run 1 holds the lease: run 2 leaves the row alone
        $this->h->db->execute('UPDATE clamav_alert_pending SET next_try = ?', [gmdate('Y-m-d H:i:s', time() + 200)]);
        $this->pending();
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));
        // the lease ran out while run 1's state row is only seconds old (its bridge call has not returned): run 2 opens nothing and keeps the row
        $row = $this->h->db->fetchOne('SELECT * FROM clamav_alert_pending');
        $this->h->db->execute("INSERT INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, severity, alert_id, opened_at) VALUES (?, ?, 1, 'clamav_action', 'clamav', 'error', 0, ?)", [$this->client, $row['dedupe_key'], gmdate('Y-m-d H:i:s')]);
        $this->h->db->execute('UPDATE clamav_alert_pending SET next_try = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $this->pending();
        $this->assertCount(1, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'), 'kept: the other run may still fail');
        $this->assertSame(0, $this->bridgeAlertCount());
    }

    public function testAWaitingAlertGivenUpAfterTwentyTriesIsAuditedOnce(): void
    {
        [$qjob] = $this->findingToQuarantine();
        $this->h->bridge->failOn = new \RuntimeException('bridge down');
        $this->h->bridge->failMethod = 'openAlert';
        $this->report($qjob, 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->h->db->execute('UPDATE clamav_alert_pending SET attempts = 20, next_try = ?', [gmdate('Y-m-d H:i:s', time() - 5)]);
        $this->pending();
        $this->pending();
        $this->assertCount(0, $this->h->db->fetchAll('SELECT * FROM clamav_alert_pending'));
        $this->assertCount(1, $this->h->db->fetchAll("SELECT audit_id FROM audit_events WHERE event_type = 'clamav.alert.given_up'"));
    }
}
