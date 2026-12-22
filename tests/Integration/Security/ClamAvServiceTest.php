<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ClamAv\ClamAvJobTypes;
use RivetCore\Security\ClamAv\ClamAvProtocol;
use RivetCore\Security\ClamAv\ClamAvProvider;
use RivetCore\Security\ClamAv\ClamAvScheduler;
use RivetCore\Security\ClamAv\ClamAvService;
use RivetCore\Security\ClamAv\Migration\Migration0068ClamAv;
use RivetCore\Security\ClamAv\QuarantineStatus;
use RivetCore\Security\ClamAv\QuarantineStore;
use RivetCore\Security\ClamAv\ScanRequest;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** The ClamAV provider (migration 0068, jobs, reports, quarantine, schedules) against a real scratch database (skipped without one). */
final class ClamAvServiceTest extends TestCase
{
    private MysqliDatabase $db;
    private Sql $sql;
    private RmmSettings $settings;
    private ClamAvService $svc;
    private QuarantineStore $quarantine;
    private SecurityFindingStore $findings;
    private SecurityDeviceStateStore $states;
    private ClamAvScheduler $scheduler;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        (new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock()))->run();
        foreach (['clamav_job', 'clamav_quarantine', 'clamav_schedule', 'security_finding', 'security_device_state', 'endpoint_agent_jobs'] as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
        $this->sql = new Sql($this->db, new FixedClock());
        $this->settings = new RmmSettings($this->sql, new InMemorySecretBox(), new InMemoryRmmBridge());
        $this->switches(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true]);
        $registry = JobTypeRegistry::withDefaults();
        ClamAvJobTypes::register($registry);
        $this->findings = new SecurityFindingStore($this->sql);
        $this->states = new SecurityDeviceStateStore($this->sql);
        $this->quarantine = new QuarantineStore($this->sql);
        $this->svc = new ClamAvService($this->sql, new JobService($this->sql, $this->settings, $registry), $this->settings, $this->findings, $this->states, $this->quarantine);
        $this->scheduler = new ClamAvScheduler($this->sql, $this->settings, $this->svc);
    }

    /** @param array<string,bool> $features */
    private function switches(array $features): void
    {
        $this->settings->set(['features_json' => json_encode($features)]);
    }

    /** @return array<string,mixed> */
    private function dev(int $id = 7, int $client = 3): array
    {
        return ['device_id' => $id, 'client_id' => $client, 'asset_id' => null, 'os' => 'linux', 'revoked_at' => null, 'retired_at' => null, 'link_state' => 'linked'];
    }

    /** Plays the agent: finishes the job with an output and returns the job row as the listener gets it. @return array<string,mixed> */
    private function finish(string $jobId, string $state, string $output): array
    {
        $this->db->execute("UPDATE endpoint_agent_jobs SET state = ?, output = ?, finished_at = ? WHERE job_id = ?", [$state, $output, gmdate('Y-m-d H:i:s'), $jobId]);

        return (array) $this->db->fetchOne('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
    }

    public function testMigrationIsIdempotentAndWritesNoRow(): void
    {
        (new Migration0068ClamAv())->up($this->db);
        (new Migration0068ClamAv())->up($this->db);
        $this->assertSame(3, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('clamav_job','clamav_quarantine','clamav_schedule')")['c']);
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM clamav_job')['c']);
    }

    public function testSwitchOffQueuesNothing(): void
    {
        foreach ([['clamav' => false, 'security_config' => true, 'security_providers' => true], ['clamav' => true], []] as $f) {
            $this->switches(['jobs' => true] + $f);
            $r = $this->svc->requestScan($this->dev(), new ScanRequest(['/home']), 1);
            $this->assertFalse($r['ok']);
            $this->assertSame('feature_disabled', $r['code']);
            $this->assertSame(0, $this->scheduler->runDue(static fn (int $id): array => $this->dev($id)));
        }
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c']);
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM clamav_job')['c']);
    }

    public function testScanQueuesASignedJobTypeAndAppliesFindingsOnce(): void
    {
        $r = $this->svc->requestScan($this->dev(), new ScanRequest(['/home', '/srv'], true, 50), 5);
        $this->assertTrue($r['ok'], json_encode($r));
        $job = (array) $this->db->fetchOne('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$r['job_id']]);
        $this->assertSame('clamav_scan', $job['type']);
        $this->assertSame(['paths' => "/home\n/srv", 'recursive' => true, 'max_findings' => 50, 'max_minutes' => 60], json_decode((string) $job['params_json'], true));
        $this->assertNull($job['script']);
        $again = $this->svc->requestScan($this->dev(), new ScanRequest(['/home']), 5);
        $this->assertSame('already_queued', $again['skipped'] ?? null);

        $out = json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 100, 'infected_files' => 1, 'error_files' => 0, 'truncated' => false, 'started_at' => '2026-12-16T10:00:00Z', 'ended_at' => '2026-12-16T10:01:00Z',
            'findings' => [['path' => '/home/u/eicar.com', 'threat' => 'Eicar-Test-Signature']]]);
        $row = $this->finish($r['job_id'], 'succeeded', (string) $out);
        $this->assertTrue($this->svc->applyJob($this->dev(), $row));
        $this->assertFalse($this->svc->applyJob($this->dev(), $row), 'a report is applied once');
        $f = $this->findings->list(null, 3);
        $this->assertCount(1, $f);
        $this->assertSame('clamav', $f[0]->provider);
        $this->assertSame(7, $f[0]->deviceId);
        $this->assertSame('malware', $f[0]->kind);
        $this->assertStringContainsString('Eicar-Test-Signature', $f[0]->title);
        $led = (array) $this->db->fetchOne('SELECT * FROM clamav_job WHERE job_id = ?', [$r['job_id']]);
        $this->assertSame('infected', $led['result']);
        $this->assertSame(100, (int) $led['scanned_files']);
        // the same file on a later scan is the same finding
        $r2 = $this->svc->requestScan($this->dev(), new ScanRequest(['/home']), 5);
        $this->svc->applyJob($this->dev(), $this->finish($r2['job_id'], 'succeeded', (string) $out));
        $this->assertCount(1, $this->findings->list(null, 3));
        $this->assertCount(0, $this->findings->list(null, 4), 'another client sees nothing');
    }

    public function testFailedAndCancelledScansAreRecordedNotFindings(): void
    {
        $r = $this->svc->requestScan($this->dev(), new ScanRequest(['/x']), null);
        $this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'cancelled', '{"v":1,"ok":false,"detail":"cancelled"}'));
        $this->assertSame('cancelled', $this->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$r['job_id']])['result']);
        $r = $this->svc->requestScan($this->dev(), new ScanRequest(['/x']), null);
        $this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'failed', '{"v":1,"ok":false,"detail":"scan_error"}'));
        $this->assertSame('error', $this->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$r['job_id']])['result']);
        $this->assertSame([], $this->findings->list(null, 3));
    }

    public function testStatusReportBecomesDeviceStateAndHealth(): void
    {
        $r = $this->svc->requestStatus($this->dev(), null);
        $this->assertTrue($r['ok']);
        $out = (string) json_encode(['v' => 1, 'ok' => true, 'installed' => true, 'version' => '1.4.1', 'signatures_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'service_health' => 'degraded']);
        $this->assertTrue($this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'succeeded', $out)));
        $s = $this->states->get(null, 3, 7, 'clamav');
        $this->assertSame('1.4.1', $s?->installedVersion);
        $this->assertSame(HealthStatus::Degraded, $s?->serviceHealth);
        $this->assertNotNull($s?->signaturesUpdatedAt);
        $p = new ClamAvProvider($this->sql, $this->states);
        $this->assertSame('1.4.1', $p->version(3, 7));
        $this->assertSame(HealthStatus::Degraded, $p->health(3, 7)->status);
        $this->assertSame(HealthStatus::Degraded, $p->health(3)->status);
        $this->assertSame(HealthStatus::Unknown, $p->health(4)->status, 'tenant scoped');
    }

    public function testNotInstalledIsRecordedAsSuch(): void
    {
        $r = $this->svc->requestStatus($this->dev(), null);
        $this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'succeeded', '{"v":1,"ok":true,"installed":false,"version":"9.9","service_health":"ok"}'));
        $s = $this->states->get(null, 3, 7, 'clamav');
        $this->assertNull($s?->installedVersion, 'a version of a missing product is not kept');
        $this->assertSame(HealthStatus::Down, (new ClamAvProvider($this->sql, $this->states))->health(3, 7)->status);
    }

    public function testQuarantineRestoreAndFalsePositiveLifecycle(): void
    {
        $scan = $this->svc->requestScan($this->dev(), new ScanRequest(['/home']), 5);
        $this->svc->applyJob($this->dev(), $this->finish($scan['job_id'], 'succeeded', (string) json_encode(['ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 1, 'infected_files' => 1,
            'findings' => [['path' => '/home/u/bad.exe', 'threat' => 'Win.Test', 'verified' => true]]])));
        $finding = $this->findings->list(null, 3)[0];

        $this->assertFalse($this->svc->requestQuarantine($this->dev(), 5, '/home/u/bad.exe', 'Win.Test', 999)['ok'], 'a finding that is not this device\'s is refused');
        $q = $this->svc->requestQuarantine($this->dev(), 5, '/home/u/bad.exe', 'Win.Test', $finding->id);
        $this->assertTrue($q['ok'], json_encode($q));
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT destructive FROM endpoint_agent_jobs WHERE job_id = ?', [$q['job_id']])['destructive']);
        $item = str_repeat('c', 32);
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine',
            'item' => ['id' => $item, 'original_path' => '/home/u/bad.exe', 'sha256' => str_repeat('d', 64), 'size' => 1234, 'threat' => 'Win.Test']])));
        $held = $this->quarantine->list(null, 3);
        $this->assertCount(1, $held);
        $this->assertSame(QuarantineStatus::Quarantined, $held[0]->status);
        $this->assertSame($item, $held[0]->itemId);
        $this->assertSame($finding->id, $held[0]->findingId);
        $this->assertSame(FindingStatus::Resolved, $this->findings->get(null, 3, (int) $finding->id)?->status);
        $this->assertSame([], $this->quarantine->list(null, 4), 'tenant scoped');

        // restore as a false positive; the agent's answer moves the record
        $rest = $this->svc->requestRestore($this->dev(), 5, $held[0]->id, true);
        $this->assertTrue($rest['ok']);
        $this->assertSame(['action' => 'restore', 'id' => $item], json_decode((string) $this->db->fetchOne('SELECT params_json FROM endpoint_agent_jobs WHERE job_id = ?', [$rest['job_id']])['params_json'], true));
        $this->assertSame(QuarantineStatus::Quarantined, $this->quarantine->get(null, 3, $held[0]->id)?->status, 'nothing changes until the device confirms');
        $this->svc->applyJob($this->dev(), $this->finish($rest['job_id'], 'succeeded', (string) json_encode(['ok' => true, 'action' => 'restore', 'item' => ['id' => $item]])));
        $this->assertSame(QuarantineStatus::FalsePositive, $this->quarantine->get(null, 3, $held[0]->id)?->status);
        $this->assertFalse($this->svc->requestDelete($this->dev(), 5, $held[0]->id)['ok'], 'only a held item can be deleted');
    }

    public function testRestoreFailureLeavesTheRecordHeld(): void
    {
        $id = $this->quarantine->record(3, 7, str_repeat('e', 32), '/x/y', str_repeat('a', 64), 5, 'T', null, 1);
        $this->assertSame($id, $this->quarantine->record(3, 7, str_repeat('e', 32), '/x/y', str_repeat('a', 64), 5, 'T', null, 1), 'recording twice is one record');
        $d = $this->svc->requestDelete($this->dev(), 5, $id);
        $this->svc->applyJob($this->dev(), $this->finish($d['job_id'], 'failed', '{"v":1,"ok":false,"detail":"not_found"}'));
        $this->assertSame(QuarantineStatus::Quarantined, $this->quarantine->get(null, 3, $id)?->status);
        $d = $this->svc->requestDelete($this->dev(), 5, $id);
        $this->svc->applyJob($this->dev(), $this->finish($d['job_id'], 'succeeded', (string) json_encode(['ok' => true, 'action' => 'delete', 'item' => ['id' => str_repeat('e', 32)]])));
        $this->assertSame(QuarantineStatus::Deleted, $this->quarantine->get(null, 3, $id)?->status);
        $this->assertFalse($this->quarantine->setStatus(1, 3, $id, QuarantineStatus::Deleted), 'already deleted');
    }

    public function testAnotherDevicesItemIsRefused(): void
    {
        $id = $this->quarantine->record(3, 7, str_repeat('f', 32), '/x', '', 0, '', null, 1);
        $this->assertFalse($this->svc->requestRestore($this->dev(8), 5, $id)['ok']);
        $this->assertFalse($this->svc->requestRestore($this->dev(7, 4), 5, $id)['ok']);
    }

    public function testScheduleQueuesWhenDueAndNotBeforeAndSkipsBusyDevices(): void
    {
        $id = $this->scheduler->create(5, 3, 7, new ScanRequest(['/home']), 24);
        $lookup = fn (int $d): ?array => $d === 7 ? $this->dev() : null;
        $this->assertSame(1, $this->scheduler->runDue($lookup));
        $this->assertSame(0, $this->scheduler->runDue($lookup), 'not due again within the interval');
        $this->assertSame('schedule', $this->db->fetchOne('SELECT source FROM clamav_job LIMIT 1')['source']);
        $this->db->execute('UPDATE clamav_schedule SET last_run_at = ? WHERE id = ?', [gmdate('Y-m-d H:i:s', time() - 90000), $id]);
        $this->assertSame(0, $this->scheduler->runDue($lookup), 'a scan is still waiting: skipped');
        $this->assertTrue($this->scheduler->setEnabled(5, 3, $id, false));
        $this->db->execute('UPDATE endpoint_agent_jobs SET state = ?', ['cancelled']);
        $this->assertSame(0, $this->scheduler->runDue($lookup), 'disabled');
        $this->assertFalse($this->scheduler->delete(5, 4, $id), 'another client cannot delete it');
        $this->assertTrue($this->scheduler->delete(5, 3, $id));
    }

    public function testScheduleOfAGoneDeviceIsSwitchedOff(): void
    {
        $id = $this->scheduler->create(5, 3, 99, new ScanRequest(['/home']), 6);
        $this->assertSame(0, $this->scheduler->runDue(static fn (int $d): ?array => null));
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT enabled FROM clamav_schedule WHERE id = ?', [$id])['enabled']);
    }

    public function testApplyPendingAppliesFinishedJobsOnce(): void
    {
        $r = $this->svc->requestStatus($this->dev(), null);
        $this->finish($r['job_id'], 'succeeded', '{"ok":true,"installed":true,"version":"1.4.0","service_health":"ok"}');
        $lookup = fn (int $d): ?array => $this->dev($d);
        $this->assertSame(1, $this->svc->applyPending(10, $lookup));
        $this->assertSame(0, $this->svc->applyPending(10, $lookup));
        $this->assertSame('1.4.0', $this->states->get(null, 3, 7, 'clamav')?->installedVersion);
    }

    public function testAJobThatIsNotOursIsIgnored(): void
    {
        $this->assertFalse($this->svc->applyJob($this->dev(), ['job_id' => JobService::uuid(), 'state' => 'succeeded', 'output' => '{}']));
        $this->assertTrue(ClamAvProtocol::isClamAvJob('clamav_scan'));
    }
}
