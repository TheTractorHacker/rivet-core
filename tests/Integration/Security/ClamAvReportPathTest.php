<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Device\DeviceService;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ClamAv\FindingDetailStore;
use RivetCore\Security\ClamAv\FindingOutcome;
use RivetCore\Security\ClamAv\QuarantineStore;
use RivetCore\Security\ClamAv\ScanRequest;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\SecurityAbility;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * What a real agent report goes through: `JobService::report()` (redaction, size cap), the finished-job listener and `ClamAvService`, through the real RmmModule.
 * Covers the report redaction (file paths and hashes pass unchanged, nothing is masked across a field border), unreadable and late reports, the device's clock,
 * a report that answers another request than the one made, and a device that moves to another client. Needs a scratch database (skipped without one).
 */
final class ClamAvReportPathTest extends TestCase
{
    private const TECH = 2;
    private const HASH = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

    private RmmHarness $h;
    private int $client;
    private int $dev;
    private int $devB;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $this->h = new RmmHarness(policy: new AllowUsersPolicy([self::TECH => [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW, SecurityAbility::MANAGE]]));
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_finding', 'security_alert_state', 'clamav_job', 'clamav_quarantine', 'clamav_finding_detail', 'security_device_state', 'security_integration', 'audit_events'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->h->module->settings()->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true])]);
        $this->client = $this->h->clientA;
        $this->dev = $this->device('pc1', 9001);
        $this->devB = $this->device('pc2', 9002);
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    private function device(string $host, int $n): int
    {
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, 'linux', ?, 'linked', '10.0.0.5', ?)", [sprintf('00000000-0000-4000-8000-%012d', $n), $host, $this->client, gmdate('Y-m-d H:i:s')]);
        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, 'linux', json_encode(['clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:sha256', 'clamav:verified'])]);

        return $id;
    }

    /** @return array<string,mixed> */
    private function devRow(?int $id = null): array
    {
        return (array) $this->h->module->devices()->find($id ?? $this->dev);
    }

    private function report(string $jobId, string $state, string $output, ?int $dev = null): void
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $this->h->module->jobs()->report($this->devRow($dev), ['job_id' => $jobId, 'attempt' => 1, 'state' => $state, 'output' => $output, 'exit_code' => $state === 'succeeded' ? 0 : 1, 'started_at' => $now, 'finished_at' => $now]);
    }

    /** One scan job reported as the agent would (a raw string goes through the real redaction). @param array<string,mixed>|string $report */
    private function scan(array|string $report, string $state = 'succeeded'): string
    {
        $r = $this->h->module->clamAv()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $this->assertTrue($r['ok'], json_encode($r));
        $this->report($r['job_id'], $state, is_string($report) ? $report : (string) json_encode($report + ['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 5, 'error_files' => 0]));

        return $r['job_id'];
    }

    /** @return list<\RivetCore\Security\SecurityFinding> */
    private function findings(): array
    {
        return $this->h->module->securityFindings()->list(self::TECH, $this->client, null, null, null, 100);
    }

    private function byExt(string $prefix): array
    {
        return array_values(array_filter($this->findings(), static fn ($f): bool => str_starts_with($f->externalId, $prefix)));
    }

    private function sqlx(): Sql
    {
        return new Sql($this->h->db, $this->h->clock);
    }

    // ---------------------------------------------------------------- redaction

    public function testPathsAndHashesPassTheRedactionUnchangedAndNothingIsMaskedAcrossFields(): void
    {
        $paths = ['/tmp/password=1.exe', '/srv/ghp_abcdefghijklmnopqrstuvwxyz0123456789/bad', '/home/u/token=abc.dll'];
        $this->scan(['infected_files' => 3, 'findings' => [
            ['path' => $paths[0], 'threat' => 'T1', 'sha256' => self::HASH, 'verified' => true],
            ['path' => $paths[1], 'threat' => 'T2', 'sha256' => self::HASH, 'verified' => true],
            ['path' => $paths[2], 'threat' => 'secret=hunter2 Eicar', 'verified' => true],
        ]]);
        $f = $this->findings();
        $this->assertCount(3, $f, 'every detection of the one-line report is kept');
        $titles = array_map(static fn ($x): string => $x->title, $f);
        // the title is what leaves the application (alerts, tickets, webhooks): it shows the path redacted; the exact one is kept for the quarantine
        foreach ($titles as $t) {
            $this->assertStringNotContainsString('password=1', $t);
            $this->assertStringNotContainsString('ghp_abcdefghijklmnopqrstuvwxyz', $t);
        }
        $this->assertNotEmpty(array_filter($titles, static fn (string $t): bool => str_starts_with($t, 'T1 in /tmp/password=[REDACTED]')));
        $this->assertNotEmpty(array_filter($titles, static fn (string $t): bool => str_contains($t, '[REDACTED]') && !str_contains($t, 'hunter2')), 'the threat text is still redacted, on its own');
        $withHash = array_values(array_filter($f, fn ($x): bool => str_starts_with($x->title, 'T1')));
        $this->assertSame(self::HASH, (new FindingDetailStore($this->sqlx()))->hashOf($this->client, (int) $withHash[0]->id), 'the hash is not masked');

        // the quarantine of a path that looks like a secret goes out with that path and the recorded hash
        $q = $this->h->module->clamAv()->requestQuarantineOfFinding($this->devRow(), self::TECH, (int) $withHash[0]->id);
        $this->assertTrue($q['ok'], json_encode($q));
        $params = json_decode((string) $this->h->db->fetchOne('SELECT params_json FROM endpoint_agent_jobs WHERE job_id = ?', [$q['job_id']])['params_json'], true);
        $this->assertSame($paths[0], $params['path']);
        $this->assertSame(self::HASH, $params['sha256']);

        // and the quarantine answer: original_path and sha256 are kept as the agent sent them
        $this->report($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => str_repeat('3', 32), 'original_path' => $paths[0], 'sha256' => self::HASH, 'size' => 4, 'threat' => 'T1']]));
        $rec = (new QuarantineStore($this->sqlx()))->list(self::TECH, $this->client)[0];
        $this->assertSame($paths[0], $rec->originalPath);
        $this->assertSame(self::HASH, $rec->sha256);
    }

    public function testAHashOutsideTheExemptFieldsIsStillRedactedAsBefore(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/a', 'threat' => self::HASH, 'verified' => true]]]);
        $this->assertSame('[REDACTED] in /a', $this->findings()[0]->title);
    }

    // ---------------------------------------------------------------- unreadable, late, counts, clock

    public function testAScanThatRanButCannotBeReadLeavesTheCouldNotBeListedFinding(): void
    {
        $job = $this->scan('{"v":1,"ok":true,"scanned_files":5,"infected_files":2,"findings":[{"path":"/a","thr');   // cut: not JSON
        $this->assertSame('error', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $u = $this->byExt('cl:');
        $this->assertCount(1, $u);
        $this->assertSame(FindingStatus::Open, $u[0]->status);
        $this->assertStringContainsString('could not be read', $u[0]->title);

        $this->h->db->execute('DELETE FROM security_finding');
        $this->scan('');   // a succeeded scan that sent nothing
        $this->assertCount(1, $this->byExt('cl:'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('badCounts')]
    public function testAScanWithACountThatCannotBeReadNeverReadsAsClean(string $count): void
    {
        $job = $this->scan('{"v":1,"ok":true,"scanner":"clamscan","scanned_files":5,"infected_files":' . $count . ',"findings":[]}');
        $this->assertSame('infected', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $this->assertCount(1, $this->byExt('cl:'));
    }

    /** @return array<string,array{string}> */
    public static function badCounts(): array
    {
        return ['negative' => ['-5'], 'huge' => ['99999999999999999999999'], 'string' => ['"3"'], 'float' => ['1.5']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lateStates')]
    public function testTheResultOfALateOrTimedOutScanStillCounts(string $state): void
    {
        $job = $this->scan(['infected_files' => 1, 'findings' => [['path' => '/late/bad', 'threat' => 'T', 'verified' => true]]], $state);
        $this->assertCount(1, $this->byExt('ca:'), 'the detection of a ' . $state . ' scan is kept');
        $this->assertSame('infected', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $a = $this->h->db->fetchAll("SELECT * FROM audit_events WHERE event_type = 'clamav.scan.late'");
        $this->assertCount(1, $a);
        $this->assertSame($state, json_decode((string) $a[0]['metadata_json'], true)['job_state']);
    }

    /** @return array<string,array{string}> */
    public static function lateStates(): array
    {
        return ['timed out' => ['timed_out'], 'failed' => ['failed']];
    }

    public function testADevicesClockDecidesNothing(): void
    {
        $this->scan(['infected_files' => 1, 'started_at' => '2001-01-01T00:00:00Z', 'ended_at' => '9999-12-31T23:59:59-14:00', 'findings' => [['path' => '/c/bad', 'threat' => 'T', 'verified' => true]]]);
        $f = $this->byExt('ca:');
        $this->assertCount(1, $f, 'a year 9999 time does not lose the result');
        $this->assertEqualsWithDelta($this->h->clock->now()->getTimestamp(), $f[0]->lastSeen->getTimestamp(), 5, 'last_seen is the time of receipt');
        $ended = (string) $this->h->db->fetchOne('SELECT ended_at FROM clamav_job ORDER BY created_at DESC LIMIT 1')['ended_at'];
        $this->assertEqualsWithDelta($this->h->clock->now()->getTimestamp(), (int) strtotime($ended . ' UTC'), 5);

        $this->h->db->execute('DELETE FROM security_finding');
        $this->scan(['infected_files' => 1, 'ended_at' => '2001-01-01T00:00:00Z', 'findings' => [['path' => '/c/bad', 'threat' => 'T', 'verified' => true]]]);
        $this->assertEqualsWithDelta($this->h->clock->now()->getTimestamp(), $this->byExt('ca:')[0]->lastSeen->getTimestamp(), 5, 'a clock in the past cannot make a finding look old');
    }

    public function testAnIgnoredCouldNotBeListedFindingComesBackWithTheNextScanThatReportsSuch(): void
    {
        $this->scan(['infected_files' => 0, 'findings_ambiguous' => true, 'findings' => []]);
        $u = $this->byExt('cl:')[0];
        $this->h->module->securityFindings()->setStatus(self::TECH, $this->client, (int) $u->id, FindingStatus::Ignored);
        $this->scan(['infected_files' => 0, 'findings' => []]);
        $this->assertSame(FindingStatus::Ignored, $this->byExt('cl:')[0]->status, 'a clean scan does not touch it');
        $this->scan(['infected_files' => 0, 'findings_ambiguous' => true, 'findings' => []]);
        $this->assertSame(FindingStatus::Open, $this->byExt('cl:')[0]->status);
        $this->assertCount(1, $this->byExt('cl:'));
    }

    // ---------------------------------------------------------------- a report must answer the request made

    public function testAReportForAnotherActionOrItemNeverResolvesAnotherDevicesFinding(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/d/a', 'threat' => 'T', 'verified' => true]]]);
        $fa = $this->byExt('ca:')[0];
        $item = str_repeat('4', 32);
        $recId = (new QuarantineStore($this->sqlx()))->record($this->client, $this->dev, $item, '/d/a', self::HASH, 3, 'T', null, self::TECH);
        // another device's open finding whose id is the record's id (ids of different tables collide)
        $this->h->db->execute("INSERT INTO security_finding (id, client_id, provider, external_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, status) VALUES (?, ?, 'clamav', 'ca:other', ?, 'high', 'malware', 'X in /o', '', ?, ?, 'open')", [$recId, $this->client, $this->devB, gmdate('Y-m-d H:i:s'), gmdate('Y-m-d H:i:s')]);

        $r = $this->h->module->clamAv()->requestRestore($this->devRow(), self::TECH, $recId);
        $this->assertTrue($r['ok'], json_encode($r));
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => str_repeat('5', 32), 'original_path' => '/x', 'sha256' => self::HASH, 'size' => 1, 'threat' => 'T']]));
        $this->assertSame('open', $this->h->db->fetchOne('SELECT status FROM security_finding WHERE id = ?', [$recId])['status'], 'the other device\'s finding is untouched');
        $this->assertSame('quarantined', $this->h->db->fetchOne('SELECT status FROM clamav_quarantine WHERE id = ?', [$recId])['status']);
        $this->assertSame(1, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM clamav_quarantine')['c'], 'no record was made from an answer to another request');
        $a = $this->h->db->fetchAll("SELECT metadata_json FROM audit_events WHERE event_type = 'clamav.restore.failed'");
        $this->assertSame('action_mismatch', json_decode((string) $a[0]['metadata_json'], true)['reason']);

        // the right action about another item is no restore either
        $r = $this->h->module->clamAv()->requestRestore($this->devRow(), self::TECH, $recId);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'restore', 'item' => ['id' => str_repeat('6', 32)]]));
        $this->assertSame('quarantined', $this->h->db->fetchOne('SELECT status FROM clamav_quarantine WHERE id = ?', [$recId])['status']);

        // a quarantine job whose ledger points at another device's finding resolves nothing of it
        $q = $this->h->module->clamAv()->requestQuarantineOfFinding($this->devRow(), self::TECH, (int) $fa->id);
        $this->h->db->execute('UPDATE clamav_job SET ref_id = ? WHERE job_id = ?', [$recId, $q['job_id']]);
        $this->report($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => str_repeat('7', 32), 'original_path' => '/d/a', 'sha256' => self::HASH, 'size' => 1, 'threat' => 'T']]));
        $this->assertSame('open', $this->h->db->fetchOne('SELECT status FROM security_finding WHERE id = ?', [$recId])['status']);
    }

    public function testASuccessfulRestoreClearsTheOutcomeOfAnEarlierFailedOne(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/d/a', 'threat' => 'T', 'verified' => true]]]);
        $f = $this->byExt('ca:')[0];
        $q = $this->h->module->clamAv()->requestQuarantineOfFinding($this->devRow(), self::TECH, (int) $f->id);
        $this->report($q['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'quarantine', 'item' => ['id' => str_repeat('8', 32), 'original_path' => '/d/a', 'sha256' => self::HASH, 'size' => 1, 'threat' => 'T']]));
        $recId = (int) $this->h->db->fetchOne('SELECT id FROM clamav_quarantine')['id'];
        $details = new FindingDetailStore($this->sqlx());
        $r = $this->h->module->clamAv()->requestRestore($this->devRow(), self::TECH, $recId);
        $this->report($r['job_id'], 'failed', '{"v":1,"ok":false,"detail":"destination_exists"}');
        $this->assertSame(FindingOutcome::RESTORE_FAILED, $details->get(self::TECH, $this->client, (int) $f->id)?->outcome);
        $r = $this->h->module->clamAv()->requestRestore($this->devRow(), self::TECH, $recId);
        $this->report($r['job_id'], 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'action' => 'restore', 'item' => ['id' => str_repeat('8', 32)]]));
        $this->assertSame('', $details->get(self::TECH, $this->client, (int) $f->id)?->outcome);
    }

    // ---------------------------------------------------------------- alerts of a file, and a device that moves

    public function testTheAlertOfAFileCloses_WhenTheFileIsGone(): void
    {
        $q = $this->h->module->clamAv()->requestQuarantine($this->devRow(), self::TECH, '/data/x.bin', 'T');
        $this->report($q['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_alert_state WHERE provider = 'clamav' AND resolved_at IS NULL")['c']);
        $q = $this->h->module->clamAv()->requestQuarantine($this->devRow(), self::TECH, '/data/x.bin', 'T');
        $this->report($q['job_id'], 'failed', '{"v":1,"ok":false,"detail":"not_found"}');
        $this->assertSame(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_alert_state WHERE provider = 'clamav' AND resolved_at IS NULL")['c']);
    }

    public function testADeviceThatMovesTakesItsDetailAlongAndItsAlertsClose(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/d/a', 'threat' => 'T', 'sha256' => self::HASH, 'verified' => true]]]);
        $f = $this->byExt('ca:')[0];
        $q = $this->h->module->clamAv()->requestQuarantineOfFinding($this->devRow(), self::TECH, (int) $f->id);
        $this->report($q['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $q2 = $this->h->module->clamAv()->requestQuarantine($this->devRow(), self::TECH, '/data/y.bin', 'T');
        $this->report($q2['job_id'], 'failed', '{"v":1,"ok":false,"detail":"io_error"}');
        $this->assertSame(2, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_alert_state WHERE provider = 'clamav' AND resolved_at IS NULL")['c']);

        $new = $this->h->clientB;
        $this->h->db->execute('UPDATE endpoint_agent_devices SET client_id = ? WHERE device_id = ?', [$new, $this->dev]);
        DeviceService::moveCarriedRows($this->sqlx(), $this->dev, $new);
        $d = new FindingDetailStore($this->sqlx());
        $this->assertSame(self::HASH, $d->get(self::TECH, $new, (int) $f->id)?->sha256, 'the detail follows its finding');
        $this->assertNull($d->get(self::TECH, $this->client, (int) $f->id), 'and the old client no longer sees it');

        $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => $this->devRow($id));   // the housekeeping pass of the service (the scheduler throttles its own run)
        $this->assertSame(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_alert_state WHERE provider = 'clamav' AND resolved_at IS NULL")['c'], 'the alerts of the old client are closed');
    }

    // ---------------------------------------------------------------- second review round

    public function testTheRealReportAfterTheJobWasGivenUpAsLostIsStillApplied(): void
    {
        $r = $this->h->module->clamAv()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $job = $r['job_id'];
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'failed', reason = 'result_lost', finished_at = ? WHERE job_id = ?", [gmdate('Y-m-d H:i:s', time() - 7200), $job]);
        $n = $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => $this->devRow($id));
        $this->assertSame(1, $n, 'the housekeeping pass applied the job without a report');
        $this->assertSame([], $this->findings());
        $this->assertSame('no_report', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $this->report($job, 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 5, 'infected_files' => 1, 'findings' => [['path' => '/late/bad', 'threat' => 'T', 'verified' => true]]]));
        $this->assertCount(1, $this->byExt('ca:'), 'the real report that came later gives its finding');
        $this->assertSame('infected', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $this->assertSame(0, $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => $this->devRow($id)));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('tooBig')]
    public function testAReportTheAgentCouldNotSendWholeLeavesTheCouldNotBeListedFinding(string $detail): void
    {
        $this->scan(['ok' => false, 'detail' => $detail]);
        $this->assertCount(1, $this->byExt('cl:'));
    }

    /** @return array<string,array{string}> */
    public static function tooBig(): array
    {
        return ['too large' => ['output_too_large'], 'cap too small' => ['output_cap_too_small']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('skippedEntries')]
    public function testASkippedEntryNeverReadsAsClean(string $entry): void
    {
        $job = $this->scan('{"v":1,"ok":true,"scanner":"clamscan","scanned_files":5,"infected_files":0,"findings":[' . $entry . ']}');
        $this->assertSame('infected', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $this->assertCount(1, $this->byExt('cl:'));
    }

    /** @return array<string,array{string}> */
    public static function skippedEntries(): array
    {
        return ['null path' => ['{"path":null,"threat":"T"}'], 'empty threat' => ['{"path":"/a","threat":""}'], 'not an object' => ['"x"'], 'no threat' => ['{"path":"/a"}']];
    }

    public function testASecretNamedKeyIsMaskedWhateverItsValueAndTheExemptFieldsStay(): void
    {
        $job = $this->scan('{"v":1,"ok":true,"scanner":"clamscan","scanned_files":5,"infected_files":1,"password":"x","token":12345,"api_key":["a","b"],"secret":{"k":"v"},"AKIAABCDEFGHIJKLMNOP":1,"findings":[{"path":"/tmp/password=a","threat":"T","sha256":"' . self::HASH . '","verified":true}]}');
        $out = (string) $this->h->db->fetchOne('SELECT output FROM endpoint_agent_jobs WHERE job_id = ?', [$job])['output'];
        $doc = json_decode($out, true);
        $this->assertSame('[REDACTED]', $doc['password']);
        $this->assertSame('[REDACTED]', $doc['token']);
        $this->assertSame('[REDACTED]', $doc['api_key']);
        $this->assertSame('[REDACTED]', $doc['secret']);
        $this->assertStringNotContainsString('AKIAABCDEFGHIJKLMNOP', $out);
        $this->assertSame('/tmp/password=a', $doc['findings'][0]['path']);
        $this->assertSame(self::HASH, $doc['findings'][0]['sha256']);
        $this->assertSame(1, $doc['infected_files']);
    }

    public function testALateReportThatCameWhileTheListenerWasOffIsPickedUpByTheHousekeepingPassOnce(): void
    {
        $r = $this->h->module->clamAv()->requestScan($this->devRow(), new ScanRequest(['/data']), self::TECH);
        $job = $r['job_id'];
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'failed', reason = 'result_lost', finished_at = ? WHERE job_id = ?", [gmdate('Y-m-d H:i:s', time() - 7200), $job]);
        $this->assertSame(1, $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => $this->devRow($id)));
        $this->h->module->settings()->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => false])]);
        $this->report($job, 'succeeded', (string) json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 5, 'infected_files' => 1, 'findings' => [['path' => '/late/bad', 'threat' => 'T', 'verified' => true]]]));
        $this->assertSame([], $this->findings(), 'the listener did nothing while clamav was off');
        $this->assertSame('no_report', (string) $this->h->db->fetchOne('SELECT result FROM clamav_job WHERE job_id = ?', [$job])['result']);
        $this->h->module->settings()->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true])]);
        $this->assertSame(1, $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => $this->devRow($id)));
        $this->assertCount(1, $this->byExt('ca:'));
        $this->assertSame(0, $this->h->module->clamAv()->applyPending(10, fn (int $id): ?array => $this->devRow($id)), 'applied once');
        $this->assertCount(1, $this->byExt('ca:'));
    }

    public function testAHexFileNameIsNotMaskedInTheTitleButIsInAThreat(): void
    {
        $this->scan(['infected_files' => 1, 'findings' => [['path' => '/tmp/' . self::HASH, 'threat' => 'T', 'verified' => true]]]);
        $this->assertSame('T in /tmp/' . self::HASH, $this->findings()[0]->title);
    }
}
