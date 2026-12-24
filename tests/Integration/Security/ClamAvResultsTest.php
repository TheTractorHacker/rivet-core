<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditService;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ClamAv\ClamAvJobTypes;
use RivetCore\Security\ClamAv\ClamAvService;
use RivetCore\Security\ClamAv\FindingDetailStore;
use RivetCore\Security\ClamAv\FindingOutcome;
use RivetCore\Security\ClamAv\Migration\Migration0076ClamAvFindingDetail;
use RivetCore\Security\ClamAv\QuarantineStatus;
use RivetCore\Security\ClamAv\QuarantineStore;
use RivetCore\Security\ClamAv\ScanRequest;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\Severity;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/**
 * What the ClamAV provider does with the results it used to ignore: ambiguous or unverified scan findings, detections that cannot be listed, a failed
 * quarantine or restore, a quarantine that leaves hard links, and the optional hash check. Includes an rc.90-style agent (none of the new fields).
 * Needs a scratch database (skipped without one).
 */
final class ClamAvResultsTest extends TestCase
{
    private const HASH = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

    private MysqliDatabase $db;
    private Sql $sql;
    private ClamAvService $svc;
    private QuarantineStore $quarantine;
    private SecurityFindingStore $findings;
    private FindingDetailStore $details;
    private InMemoryRmmEvents $bus;
    private InMemoryRmmBridge $bridge;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        (new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock()))->run();
        foreach (['clamav_job', 'clamav_quarantine', 'clamav_schedule', 'clamav_finding_detail', 'security_finding', 'security_device_state', 'endpoint_agent_jobs', 'rmm_device_state', 'security_alert_state', 'audit_events'] as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
        $this->sql = new Sql($this->db, new FixedClock());
        $this->bridge = new InMemoryRmmBridge();
        $settings = new RmmSettings($this->sql, new InMemorySecretBox(), $this->bridge);
        $settings->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true])]);
        $registry = JobTypeRegistry::withDefaults();
        ClamAvJobTypes::register($registry);
        $this->findings = new SecurityFindingStore($this->sql);
        $this->quarantine = new QuarantineStore($this->sql);
        $this->details = new FindingDetailStore($this->sql);
        $this->bus = new InMemoryRmmEvents();
        $this->svc = new ClamAvService($this->sql, new JobService($this->sql, $settings, $registry), $settings, $this->findings, new SecurityDeviceStateStore($this->sql), $this->quarantine,
            new SecurityAudit(new AuditService($this->db, new NullRequestContext())), null, new RmmEventPublisher($this->sql, $this->bus), $this->bridge);
        $this->announce('clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:verified');   // a current agent
    }

    /** @return array<string,mixed> */
    private function dev(): array
    {
        return ['device_id' => 7, 'client_id' => 3, 'asset_id' => null, 'hostname' => 'pc7', 'os' => 'linux', 'revoked_at' => null, 'retired_at' => null, 'link_state' => 'linked'];
    }

    /** @return array<string,mixed> */
    private function finish(string $jobId, string $state, string $output): array
    {
        $this->db->execute('UPDATE endpoint_agent_jobs SET state = ?, output = ?, finished_at = ? WHERE job_id = ?', [$state, $output, gmdate('Y-m-d H:i:s'), $jobId]);

        return (array) $this->db->fetchOne('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
    }

    /** @param array<string,mixed> $report */
    private function scan(array $report, bool $proof = true): string
    {
        if ($proof) {   // an agent that proves its findings (a separate scan of exactly that file) marks them `verified`
            foreach ($report['findings'] ?? [] as $i => $f) {
                $report['findings'][$i] += isset($f['unverified']) ? [] : ['verified' => true];
            }
        }
        $r = $this->svc->requestScan($this->dev(), new ScanRequest(['/home']), 5);
        $this->assertTrue($r['ok'], json_encode($r));
        $this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'succeeded', (string) json_encode($report + ['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 10, 'error_files' => 0])));

        return $r['job_id'];
    }

    private function announce(string ...$caps): void
    {
        $this->db->execute('INSERT INTO rmm_device_state (device_id, capabilities_json, updated_at) VALUES (7, ?, ?) ON DUPLICATE KEY UPDATE capabilities_json = VALUES(capabilities_json)', [json_encode($caps), gmdate('Y-m-d H:i:s')]);
    }

    /** @return array<string,mixed> */
    private function paramsOf(string $jobId): array
    {
        return (array) json_decode((string) $this->db->fetchOne('SELECT params_json FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId])['params_json'], true);
    }

    private function onlyFinding(): SecurityFinding
    {
        $f = $this->findings->list(null, 3);
        $this->assertCount(1, $f);

        return $f[0];
    }

    /** @return list<array<string,mixed>> */
    private function audits(string $type): array
    {
        $rows = $this->db->fetchAll('SELECT * FROM audit_events WHERE event_type = ? ORDER BY audit_id', [$type]);

        return array_map(static fn (array $r): array => $r + ['meta' => json_decode((string) $r['metadata_json'], true)], $rows);
    }

    // ---------------------------------------------------------------- migration

    public function testMigration0076IsIdempotentAdditiveAndWritesNoRow(): void
    {
        (new Migration0076ClamAvFindingDetail())->up($this->db);
        (new Migration0076ClamAvFindingDetail())->up($this->db);
        $this->assertSame('0076_clamav_finding_detail', (new Migration0076ClamAvFindingDetail())->id());
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM clamav_finding_detail')['c']);
        $this->assertContains('0076_clamav_finding_detail', array_map(static fn ($m): string => $m->id(), CoreMigrations::all()));
    }

    // ---------------------------------------------------------------- the scan report

    public function testANumberOfFilesTheScannerDidNotStateIsStoredAsUnknown(): void
    {
        foreach ([['scanner' => 'clamdscan', 'scanned_files' => null], ['scanner' => 'clamdscan', 'scanned_files' => 0]] as $report) {
            $job = $this->scan($report + ['infected_files' => 0, 'findings' => []]);
            $led = $this->db->fetchOne('SELECT result, scanned_files, infected_files FROM clamav_job WHERE job_id = ?', [$job]);
            $this->assertSame(['clean', null, 0], [$led['result'], $led['scanned_files'], (int) $led['infected_files']]);
        }
    }

    public function testRc90StyleAgentFindingsAreShownAsUnverifiedAndQuarantineNeedsTheNewCapability(): void
    {
        // an agent from before `verified`: the report has no proof, so the finding is not confirmed
        $this->scan(['infected_files' => 1, 'truncated' => false, 'findings' => [['path' => '/home/u/eicar.com', 'threat' => 'Eicar-Test-Signature']]], false);
        $f = $this->onlyFinding();
        $this->assertSame('malware', $f->kind);
        $this->assertStringStartsWith('ca:', $f->externalId, 'the same identity as before: no second finding after the server is updated');
        $this->assertSame('Unverified detection: Eicar-Test-Signature in /home/u/eicar.com', $f->title);
        $this->assertSame(FindingStatus::Open, $f->status);
        $this->assertSame('unverified', $this->svc->findingMark($f));
        $this->assertTrue($this->details->get(null, 3, (int) $f->id)?->unverified);
        $this->assertSame('infected', (string) $this->db->fetchOne('SELECT result FROM clamav_job WHERE type = ?', ['clamav_scan'])['result']);

        $this->announce('clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:sha256');
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->assertFalse($q['ok'], 'an agent that does not scan again before it moves the file is not asked to move an unproven finding');
        $this->assertSame("Update this computer's agent to use quarantine.", $q['error']);
        $this->assertSame('agent_update_required', $q['code']);
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c'] - 1, 'only the scan job exists');

        // an agent that announces clamav:verified checks the file again before it moves it: the quarantine goes ahead
        $this->announce('clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:verified');
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->assertTrue($q['ok'], json_encode($q));
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => str_repeat('1', 32), 'original_path' => '/home/u/eicar.com', 'sha256' => self::HASH, 'size' => 3, 'threat' => 'T']])));
        $this->assertSame(FindingStatus::Resolved, $this->findings->get(null, 3, (int) $f->id)?->status);
    }

    public function testAProvenFindingIsConfirmedAndTheNextScanOfTheSameFileKeepsItsIdentity(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/x', 'threat' => 'T']]], false);
        $id = (int) $this->onlyFinding()->id;
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/x', 'threat' => 'T', 'verified' => true]]], false);
        $f = $this->onlyFinding();
        $this->assertSame($id, (int) $f->id);
        $this->assertSame('T in /home/u/x', $f->title);
        $this->assertSame('confirmed', $this->svc->findingMark($f), 'the detail record says the agent proved it');
        $this->assertSame('unverified', FindingOutcome::markOf($f), 'without the detail record it never reads as confirmed');
        $this->assertFalse((bool) $this->details->get(null, 3, $id)?->unverified, 'a proven finding with no hash leaves no unverified mark behind');
        $this->announce('clamav:quarantine', 'clamav:verified');
        $this->assertTrue($this->svc->requestQuarantineOfFinding($this->dev(), 5, $id)['ok'], 'a confirmed finding is quarantined by an agent that announced clamav:verified');
    }

    public function testUnverifiedFindingIsStoredMarkedAndNeverQuarantinable(): void
    {
        $this->scan(['infected_files' => 1, 'findings_ambiguous' => true, 'findings' => [['path' => "/home/u/<img src=x onerror=alert(1)>\n/etc/passwd", 'threat' => "Bad\r\nThreat", 'unverified' => true]]]);
        $rows = $this->findings->list(null, 3);
        $unverified = array_values(array_filter($rows, static fn (SecurityFinding $f): bool => str_starts_with($f->externalId, 'cu:')));
        $this->assertCount(1, $unverified, 'the unverified entry is kept');
        $u = $unverified[0];
        $this->assertSame('malware', $u->kind, 'it still counts as a threat in an overview');
        $this->assertSame(FindingStatus::Open, $u->status);
        $this->assertStringStartsWith('Unverified detection: ', $u->title);
        $this->assertDoesNotMatchRegularExpression('/[\x00-\x1f\x7f]/', $u->title);
        $this->assertFalse($this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $u->id)['ok'], 'an unverified finding is never offered for quarantine');
        $this->assertTrue($this->details->get(null, 3, (int) $u->id)?->unverified);
        $this->assertSame('unverified', FindingOutcome::markOf($u));
        $this->assertSame(0, count(array_filter($rows, static fn (SecurityFinding $f): bool => str_starts_with($f->externalId, 'ca:'))), 'nothing is stored as confirmed');
    }

    public function testDetectionsThatCannotBeListedAreRecordedPerDevice(): void
    {
        // flagged, nothing listed at all: the device still has detections
        $job = $this->scan(['infected_files' => 0, 'findings_ambiguous' => true, 'findings' => []]);
        $f = $this->onlyFinding();
        $this->assertStringStartsWith('cl:', $f->externalId);
        $this->assertSame('malware', $f->kind);
        $this->assertSame(\RivetCore\Security\Severity::High, $f->severity);
        $this->assertSame(FindingStatus::Open, $f->status);
        $this->assertSame('unlisted', FindingOutcome::markOf($f));
        $this->assertSame('infected', (string) $this->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result'], 'the scan never reads as clean');
        $this->assertNull($this->details->get(null, 3, (int) $f->id)?->sha256 ?? null);

        // the same device again (count above the list this time): the same finding, not a second one
        $this->scan(['infected_files' => 5, 'truncated' => true, 'findings' => [['path' => '/a', 'threat' => 'T']]]);
        $all = $this->findings->list(null, 3);
        $this->assertCount(2, $all, 'one confirmed finding and the one "could not be listed" finding of the device');
        $this->assertStringContainsString('4', implode(' ', array_map(static fn (SecurityFinding $x): string => $x->title, $all)));

        // a later scan that is complete does not close it by itself: a person does
        $this->scan(['infected_files' => 0, 'findings' => []]);
        $unlisted = array_values(array_filter($this->findings->list(null, 3), static fn (SecurityFinding $x): bool => str_starts_with($x->externalId, 'cl:')));
        $this->assertSame(FindingStatus::Open, $unlisted[0]->status);
    }

    public function testScanOfAnotherClientNeverSharesTheUnlistedFinding(): void
    {
        $this->scan(['infected_files' => 0, 'findings_ambiguous' => true, 'findings' => []]);
        $this->assertSame([], $this->findings->list(null, 4));
    }

    public function testSha256OfAFindingIsKeptAndOnlyValidOnesAre(): void
    {
        $this->scan(['infected_files' => 2, 'findings' => [['path' => '/a', 'threat' => 'T', 'sha256' => self::HASH], ['path' => '/b', 'threat' => 'T', 'sha256' => 'zz']]]);
        $byPath = [];
        foreach ($this->findings->list(null, 3) as $f) {
            $byPath[str_contains($f->title, '/a') ? 'a' : 'b'] = $f;
        }
        $this->assertSame(self::HASH, $this->details->get(null, 3, (int) $byPath['a']->id)?->sha256);
        $this->assertSame('', $this->details->get(null, 3, (int) $byPath['b']->id)?->sha256, 'no hash recorded');
        $this->assertNull($this->details->get(null, 4, (int) $byPath['a']->id), 'tenant scoped');
    }

    // ---------------------------------------------------------------- quarantine request and the hash

    public function testHashIsSentOnlyToADeviceThatAnnouncedTheCapability(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T', 'sha256' => self::HASH]]]);
        $f = $this->onlyFinding();

        $this->announce('clamav:quarantine', 'clamav:verified');
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->assertTrue($q['ok'], json_encode($q));
        $this->assertFalse($q['sha256_checked'] ?? true);
        $this->assertArrayNotHasKey('sha256', $this->paramsOf($q['job_id']), 'an agent that did not announce clamav:sha256 never gets the parameter');

        $this->announce('clamav:quarantine', 'clamav:verified', 'clamav:sha256');
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->assertTrue($q['ok'], json_encode($q));
        $this->assertTrue($q['sha256_checked']);
        $this->assertSame(['action' => 'quarantine', 'path' => '/home/u/bad', 'threat' => 'T', 'sha256' => self::HASH], $this->paramsOf($q['job_id']));

        // a finding with no recorded hash sends none even to a capable agent
        $this->db->execute('DELETE FROM clamav_finding_detail');
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->assertArrayNotHasKey('sha256', $this->paramsOf($q['job_id']));
        $this->assertFalse($q['sha256_checked']);
    }

    public function testShaMismatchKeepsTheFindingOpenAndSaysTheFileChanged(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T', 'sha256' => self::HASH]]]);
        $f = $this->onlyFinding();
        $this->announce('clamav:quarantine', 'clamav:verified', 'clamav:sha256');
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'failed', '{"v":1,"ok":false,"detail":"sha256_mismatch","message":"the file\'s SHA-256 differs <b>x</b>"}'));

        $this->assertSame(FindingStatus::Open, $this->findings->get(null, 3, (int) $f->id)?->status);
        $d = $this->details->get(null, 3, (int) $f->id);
        $this->assertSame(FindingOutcome::FILE_CHANGED, $d?->outcome);
        $this->assertSame('sha256_mismatch', $d?->reason);
        $this->assertSame([], $this->quarantine->list(null, 3), 'no record: nothing was moved');
        $this->assertStringContainsString('changed after the scan', FindingOutcome::describe((string) $d?->outcome, (string) $d?->reason, null));
        $a = $this->audits('clamav.quarantine.failed');
        $this->assertCount(1, $a);
        $this->assertSame('sha256_mismatch', $a[0]['meta']['reason']);
        $this->assertSame((int) $f->id, $a[0]['meta']['finding_id']);
        $this->assertStringNotContainsString('/home/u/bad', (string) $a[0]['metadata_json'], 'no path in the audit log');
        $this->assertStringNotContainsString('<b>', (string) $a[0]['metadata_json'], 'text from the device is not copied');
        $ev = $this->bus->of(RmmEvent::SECURITY_ALERT_OPENED);
        $this->assertCount(1, $ev);
        $this->assertSame('clamav', $ev[0]['provider']);
        $this->assertSame('finding', $ev[0]['kind']);
        $this->assertSame('error', $ev[0]['severity']);
        $this->assertSame(7, $ev[0]['device_id']);
        $this->assertSame((int) $f->id, $ev[0]['finding_id']);
    }

    // ---------------------------------------------------------------- failures

    /** @return list<array{string,string,string}> */
    public static function failures(): array
    {
        return [
            'link in path' => ['failed', '{"v":1,"ok":false,"detail":"link_in_path","message":"a symbolic link"}', 'link_in_path'],
            'hard linked refusal' => ['failed', '{"v":1,"ok":false,"detail":"hard_linked"}', 'hard_linked'],
            'io error' => ['failed', '{"v":1,"ok":false,"detail":"io_error"}', 'io_error'],
            'hostile detail' => ['failed', '{"v":1,"ok":false,"detail":"<script>alert(1)</script>\\n"}', 'unrecognised'],
            'no output at all' => ['timed_out', '', 'timed_out'],
            'expired' => ['expired', '', 'expired'],
            'unreadable output' => ['failed', 'not json', 'unrecognised'],
        ];
    }

    /** @dataProvider failures */
    #[\PHPUnit\Framework\Attributes\DataProvider('failures')]
    public function testFailedQuarantineIsRecordedOnTheFindingAndTheAuditLog(string $state, string $output, string $reason): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T']]]);
        $f = $this->onlyFinding();
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], $state, $output));

        $this->assertSame(FindingStatus::Open, $this->findings->get(null, 3, (int) $f->id)?->status, 'the finding stays open');
        $d = $this->details->get(null, 3, (int) $f->id);
        $this->assertSame(FindingOutcome::QUARANTINE_FAILED, $d?->outcome);
        $this->assertSame($reason, $d?->reason);
        $this->assertMatchesRegularExpression('/^[a-z0-9_]{1,40}$/D', (string) $d?->reason);
        $this->assertSame([], $this->quarantine->list(null, 3));
        $a = $this->audits('clamav.quarantine.failed');
        $this->assertCount(1, $a);
        $this->assertSame($reason, $a[0]['meta']['reason']);
        $this->assertCount(1, $this->bus->of(RmmEvent::SECURITY_ALERT_OPENED));
        $this->assertNotSame('', FindingOutcome::describe(FindingOutcome::QUARANTINE_FAILED, (string) $d?->reason, null));
        $this->assertStringNotContainsString('<', FindingOutcome::describe(FindingOutcome::QUARANTINE_FAILED, (string) $d?->reason, null));
    }

    public function testFailedQuarantineWithoutAFindingIsStillAudited(): void
    {
        $r = $this->svc->requestQuarantine($this->dev(), 5, '/home/u/bad', 'T');
        $this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'failed', '{"ok":false,"detail":"io_error"}'));
        $a = $this->audits('clamav.quarantine.failed');
        $this->assertCount(1, $a);
        $this->assertNull($a[0]['meta']['finding_id']);
        $this->assertSame('io_error', $a[0]['meta']['reason']);
        $this->assertCount(1, $this->bus->of(RmmEvent::SECURITY_ALERT_OPENED));
    }

    public function testAnOldFailureWithoutDetailIsStillRecorded(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T']]]);
        $f = $this->onlyFinding();
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'failed', '{"v":1,"ok":false}'));
        $this->assertSame('failed', $this->details->get(null, 3, (int) $f->id)?->reason);
    }

    public function testSucceededJobWhoseReportIsNotOkIsAFailureToo(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T']]]);
        $f = $this->onlyFinding();
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'succeeded', '{"v":1,"ok":false,"detail":"busy"}'));
        $this->assertSame(FindingStatus::Open, $this->findings->get(null, 3, (int) $f->id)?->status);
        $this->assertSame('busy', $this->details->get(null, 3, (int) $f->id)?->reason);
    }

    public function testFailedRestoreIsRecordedAndTheRecordStaysHeld(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T']]]);
        $f = $this->onlyFinding();
        $item = str_repeat('c', 32);
        $recId = $this->quarantine->record(3, 7, $item, '/home/u/bad', self::HASH, 5, 'T', (int) $f->id, 5);
        $this->findings->setStatus(5, 3, (int) $f->id, FindingStatus::Resolved);
        $r = $this->svc->requestRestore($this->dev(), 5, $recId, true);
        $this->svc->applyJob($this->dev(), $this->finish($r['job_id'], 'failed', '{"v":1,"ok":false,"detail":"destination_exists"}'));

        $this->assertSame(QuarantineStatus::Quarantined, $this->quarantine->get(null, 3, $recId)?->status);
        $d = $this->details->get(null, 3, (int) $f->id);
        $this->assertSame(FindingOutcome::RESTORE_FAILED, $d?->outcome);
        $this->assertSame('destination_exists', $d?->reason);
        $a = $this->audits('clamav.restore.failed');
        $this->assertCount(1, $a);
        $this->assertSame($recId, $a[0]['meta']['record_id']);
        $this->assertCount(1, $this->bus->of(RmmEvent::SECURITY_ALERT_OPENED));
    }

    // ---------------------------------------------------------------- hard links

    public function testQuarantineWithOtherHardLinksLeftIsSavedButNotResolved(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad', 'threat' => 'T']]]);
        $f = $this->onlyFinding();
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
        $item = str_repeat('2', 32);
        $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'hard_linked' => 2,
            'item' => ['id' => $item, 'original_path' => '/home/u/bad', 'sha256' => self::HASH, 'size' => 3, 'threat' => 'T']])));

        $this->assertCount(1, $this->quarantine->list(null, 3), 'the file that was moved is held');
        $this->assertSame(FindingStatus::Open, $this->findings->get(null, 3, (int) $f->id)?->status, 'the content is still reachable under another name');
        $d = $this->details->get(null, 3, (int) $f->id);
        $this->assertSame(FindingOutcome::LINKS_REMAIN, $d?->outcome);
        $this->assertSame(2, $d?->linksRemaining);
        $this->assertStringContainsString('2 other', FindingOutcome::describe(FindingOutcome::LINKS_REMAIN, '', 2));
        $a = $this->audits('clamav.quarantine.quarantined');
        $this->assertSame(2, $a[0]['meta']['links_remaining']);
        $this->assertCount(1, $this->bus->of(RmmEvent::SECURITY_ALERT_OPENED));
    }

    public function testHardLinkedZeroOrFalseOrInsideTheItemIsReadCorrectly(): void
    {
        foreach ([[0, false], [false, false], [null, false], [true, true], ['3', true], [-1, true]] as $i => [$value, $remain]) {
            $this->db->execute('DELETE FROM security_finding');
            $this->db->execute('DELETE FROM clamav_finding_detail');
            $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/bad' . $i, 'threat' => 'T']]]);
            $f = $this->onlyFinding();
            $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, (int) $f->id);
            $item = ['id' => str_repeat((string) $i, 32), 'original_path' => '/home/u/bad' . $i, 'sha256' => self::HASH, 'size' => 3, 'threat' => 'T'];
            $report = ['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => $item + ($value === null ? [] : ['hard_linked' => $value])];
            $this->svc->applyJob($this->dev(), $this->finish($q['job_id'], 'succeeded', (string) json_encode($report)));
            $this->assertSame($remain ? FindingStatus::Open : FindingStatus::Resolved, $this->findings->get(null, 3, (int) $f->id)?->status, 'hard_linked=' . json_encode($value));
        }
    }

    public function testAFindingStoredByAnOlderServerIsUnverifiedAndNoQuarantineGoesToAnAgentWithoutTheCapability(): void
    {
        // exactly what rc.90 wrote: a ca: finding with "<threat> in <path>", no detail row
        $path = '/home/u/old';
        $id = $this->findings->record(new SecurityFinding('clamav', 3, 7, Severity::High, 'malware', 'Eicar in ' . $path, '', new \DateTimeImmutable('-3 days'), new \DateTimeImmutable('-3 days'), 'ca:' . sha1('7|' . $path . '|Eicar')));
        $f = $this->findings->get(null, 3, $id);
        $this->assertSame('unverified', $this->svc->findingMark($f), 'no positive record: never confirmed');
        $this->assertSame('unverified', FindingOutcome::markOf($f));

        $this->announce('clamav:status', 'clamav:scan', 'clamav:quarantine');   // an older agent
        $this->assertSame('agent_update_required', $this->svc->canQuarantine($this->dev(), $f));
        $q = $this->svc->requestQuarantineOfFinding($this->dev(), 5, $id);
        $this->assertFalse($q['ok']);
        $this->assertSame("Update this computer's agent to use quarantine.", $q['error']);
        $this->assertFalse($this->svc->requestQuarantine($this->dev(), 5, $path, 'Eicar')['ok'], 'a request by path is refused the same way');
        $this->assertFalse($this->svc->requestQuarantine($this->dev(), 5, $path, 'Eicar', $id)['ok']);
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c'], 'no job was created');

        $this->announce('clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:verified');   // a current agent
        $this->assertNull($this->svc->canQuarantine($this->dev(), $f));
        $this->assertTrue($this->svc->requestQuarantineOfFinding($this->dev(), 5, $id)['ok']);
    }

    public function testCanQuarantineHasOneRuleForEveryKindOfFinding(): void
    {
        $this->scan(['infected_files' => 3, 'findings_ambiguous' => true, 'findings' => [['path' => '/a/ok', 'threat' => 'T', 'verified' => true], ['path' => '/a/flag', 'threat' => 'T', 'unverified' => true]]]);
        $by = [];
        foreach ($this->findings->list(null, 3) as $f) {
            $by[substr($f->externalId, 0, 3)] = $f;
        }
        $this->assertNull($this->svc->canQuarantine($this->dev(), $by['ca:']));
        $this->assertSame('confirmed', $this->svc->findingMark($by['ca:']));
        $this->assertSame('unverified_entry', $this->svc->canQuarantine($this->dev(), $by['cu:']));
        $this->assertSame('unlisted', $this->svc->canQuarantine($this->dev(), $by['cl:']));
        $other = $this->dev();
        $other['device_id'] = 8;
        $this->assertSame('not_clamav_finding', $this->svc->canQuarantine($other, $by['ca:']));
    }

    public function testAFailureToWriteTheDetailRowsStillSavesTheFindingAndTheScan(): void
    {
        $this->db->execute('RENAME TABLE clamav_finding_detail TO clamav_finding_detail_off');
        try {
            $this->scan(['infected_files' => 1, 'findings' => [['path' => '/home/u/x', 'threat' => 'T', 'verified' => true, 'sha256' => self::HASH]]]);
        } finally {
            $this->db->execute('RENAME TABLE clamav_finding_detail_off TO clamav_finding_detail');
        }
        $this->assertCount(1, $this->findings->list(null, 3), 'the finding is saved');
        $this->assertSame('infected', (string) $this->db->fetchOne('SELECT result FROM clamav_job WHERE type = ?', ['clamav_scan'])['result']);
        $this->assertSame('unverified', $this->svc->findingMark($this->onlyFinding()), 'without its record it reads as unverified');
    }
}
