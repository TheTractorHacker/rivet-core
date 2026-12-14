<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * Lane B3: ONE execution audit trail. Every structured `rmm.exec.*` event goes through {@see ExecAudit} (the denials of a run, the suspension events of lane A3, the
 * approval events of lane A2, ...), and the trail exists even when the edition passes no `audit_service`: Core then writes it to `audit_events` itself (unchained).
 */
final class ExecAuditTrailTest extends AutomationTestCase
{
    private int $win = 0;
    private int $lin = 0;
    /** @var array<int,string> device id => device token */
    private array $tokens = [];

    protected function setUp(): void
    {
        parent::setUp();
        [$this->win, $this->tokens[$this->win]] = $this->device('WIN-1');
        [$this->lin, $this->tokens[$this->lin]] = $this->device('LIN-1', null, 'linux');
        $this->h->q('DELETE FROM audit_events');
    }

    /** @return list<array<string,mixed>> the structured rows of one event, oldest first, metadata decoded */
    private function events(string $event): array
    {
        $out = [];
        foreach ($this->h->rows("SELECT * FROM audit_events WHERE event_type = '" . ExecAudit::PREFIX . $event . "' ORDER BY audit_id") as $r) {
            $r['metadata'] = json_decode((string) $r['metadata_json'], true);
            $out[] = $r;
        }

        return $out;
    }

    /** @param array<string,mixed> $over @return array<string,mixed> */
    private function script(array $over = []): array
    {
        $r = $this->h->module->scriptActions()->createScript($this->tech, $over + ['name' => 'Rotate logs', 'language' => 'bash', 'body' => "echo rotate\n", 'params' => []]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['script'];
    }

    /** @param array<string,mixed> $body */
    private function report(string $token, array $body): int
    {
        [$c] = $this->h->call('POST', 'agent_jobs', $body, $token);

        return $c;
    }

    /** @return list<array<string,mixed>> the outcome rows of one job (job_finished, job_refused, context_failure), oldest first */
    private function outcomes(string $jobId): array
    {
        $out = [];
        foreach ($this->h->rows("SELECT * FROM audit_events WHERE entity_type = 'rmm_job' AND entity_id = '$jobId' AND event_type IN ('rmm.exec.job_finished', 'rmm.exec.job_refused', 'rmm.exec.context_failure') ORDER BY audit_id") as $r) {
            $r['metadata'] = json_decode((string) $r['metadata_json'], true);
            $out[] = $r;
        }

        return $out;
    }

    private function freeForm(int $device, string $script = 'uptime', array $params = []): string
    {
        $r = $this->h->module->technician()->submitJob($this->tech, $device, ['type' => 'shell', 'script' => $script, 'params' => $params]);
        $this->assertSame(201, $r->http, $r->message);

        return (string) $r->data['job_id'];
    }

    public function testAnApprovedLibraryRunAndItsOutcomeTellTheWholeStoryAfterTheRowsArePruned(): void
    {
        [$dev, $token] = $this->device('LIN-2', null, 'linux');
        $s = $this->script(['requires_approval' => true]);
        $sha = (string) $s['current']['body_sha256'];
        $a = $this->h->module->scriptActions()->runOnDevice($this->tech, $dev, ['library_script_id' => $s['script_id']]);
        $this->assertSame(202, $a->http, $a->message);
        $approvalId = (int) $a->data['approval_id'];
        $d = $this->h->module->scriptActions()->decide($this->approver, $approvalId, true);
        $this->assertSame(1, $d->data['result']['created'], $d->message);

        $queued = $this->events(ExecAudit::EVENT_RUN_QUEUED);
        $this->assertCount(1, $queued);
        $q = $queued[0]['metadata'];
        $this->assertSame(['approved', 'library', $approvalId, 10, [11], [11], (int) $s['script_id'], 1, $sha, 'system', [$dev], 1],
            [$q['trigger'], $q['source'], $q['approval_id'], $q['requested_by'], $q['approved_by'], $q['approver_ids'], $q['script_id'], $q['script_version'], $q['script_sha256'], $q['execution_context'], $q['device_ids'], $q['created']]);
        $this->assertSame(['rmm_approval', (string) $approvalId, null], [$queued[0]['entity_type'], $queued[0]['entity_id'], $queued[0]['actor_user_id']]);

        $jobId = (string) $this->h->one("SELECT job_id FROM endpoint_agent_jobs WHERE device_id = $dev");
        $this->h->call('GET', 'agent_jobs', null, $token);
        $this->assertSame(200, $this->report($token, ['job_id' => $jobId, 'attempt' => 1, 'state' => 'running', 'started_at' => $this->h::ts(-30)]));
        $this->assertSame([], $this->outcomes($jobId), 'running is not an outcome');
        $this->assertSame(200, $this->report($token, ['job_id' => $jobId, 'attempt' => 1, 'state' => 'failed', 'exit_code' => 3, 'output' => 'disk full', 'started_at' => $this->h::ts(-30), 'finished_at' => $this->h::ts()]));
        $this->assertSame(200, $this->report($token, ['job_id' => $jobId, 'attempt' => 1, 'state' => 'failed', 'exit_code' => 3]), 'an idempotent replay');
        $this->assertSame(0, $this->h->module->execOutcomes()->reconcile(0), 'the report path wrote it already');

        $o = $this->outcomes($jobId);
        $this->assertCount(1, $o, 'one row per outcome');
        $this->assertSame(['rmm.exec.job_finished', 'job_finished', null], [$o[0]['event_type'], $o[0]['action'], $o[0]['actor_user_id']]);
        // prune the job, its sidecar and its approval: the audit row still answers every question
        $this->h->q("DELETE FROM endpoint_agent_jobs WHERE job_id = '$jobId'");
        $this->h->q("DELETE FROM rmm_job_extra WHERE job_id = '$jobId'");
        $this->h->q("DELETE FROM rmm_approvals WHERE approval_id = $approvalId");
        $m = $this->outcomes($jobId)[0]['metadata'];
        $this->assertSame([$jobId, 'shell', $dev, $this->h->clientA, 10, $approvalId, 'run', [11], 'library', (int) $s['script_id'], 1, $sha, $sha, true],
            [$m['job_id'], $m['job_type'], $m['device_id'], $m['client_id'], $m['requested_by'], $m['approval_id'], $m['approval_kind'], $m['approved_by'], $m['source'], $m['script_id'], $m['script_version'],
                $m['script_sha256'], $m['version_sha256'], $m['version_match']]);
        $this->assertSame(['failed', null, 3, 'system', null, null, 'SYSTEM'], [$m['state'], $m['reason'], $m['exit_code'], $m['execution_context_requested'], $m['execution_context_actual'], $m['context_reason'], $m['run_as']]);
        $this->assertEqualsWithDelta(30, $m['duration_s'], 2, 'start and finish timestamps are taken a moment apart');
        foreach (['queued_at', 'started_at', 'finished_at'] as $k) {
            $this->assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', (string) $m[$k], $k);
        }
        $this->assertSame([$dev], $m['device_ids']);
        $this->assertStringNotContainsString('disk full', (string) json_encode($this->h->rows('SELECT * FROM audit_events')), 'never the output');
        $this->assertStringNotContainsString('echo rotate', (string) json_encode($this->h->rows('SELECT * FROM audit_events')), 'never the text');
    }

    public function testEveryOtherWayAScriptJobEndsIsAuditedByHousekeepingOnce(): void
    {
        [$d2, $t2] = $this->device('LIN-2', null, 'linux');
        $expired = $this->freeForm($this->lin);
        $cancelled = $this->freeForm($this->lin);
        $suspended = $this->freeForm($d2);
        $refused = $this->freeForm($this->lin);
        $lost = $this->freeForm($this->lin);
        $reboot = $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'collect']);
        $this->assertSame(201, $reboot->http, 'a non-script job');

        $this->h->q("UPDATE endpoint_agent_jobs SET expires_at = '2001-01-01 00:00:00' WHERE job_id = '$expired'");
        $this->h->module->jobs()->sweep();
        $this->assertTrue($this->h->module->technician()->cancelJob($this->tech, $this->lin, $cancelled)->ok);
        $this->assertSame(201, $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $d2, 'reason' => 'x'])->http);
        $linT = $this->tokenOf($this->lin);
        $this->assertSame(200, $this->report($linT, ['job_id' => $refused, 'attempt' => 1, 'state' => 'refused', 'reason' => 'identity_failed']));
        $this->assertSame(200, $this->report($linT, ['job_id' => $lost, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0]));
        $this->h->q("DELETE FROM audit_events WHERE entity_id = '$lost'");   // the report path's write was lost
        $this->assertCount(1, $this->outcomes($refused), 'the refusal is written at once by the report path');
        $this->assertSame([], $this->outcomes($expired), 'nothing yet: no report');

        $this->assertSame(0, $this->h->module->housekeeping()->run()['exec_outcomes_audited'] ?? null, 'within the grace period the report path is trusted');
        $this->h->q("UPDATE endpoint_agent_jobs SET updated_at = NOW() - INTERVAL 5 MINUTE");   // the grace period has passed
        $res = $this->h->module->housekeeping()->run();
        $this->assertSame(4, $res['exec_outcomes_audited'] ?? null, 'expired, cancelled, suspended, lost');
        $this->assertSame(0, $this->h->module->execOutcomes()->reconcile(0), 'idempotent');
        $this->assertSame(0, $this->h->module->housekeeping()->run()['exec_outcomes_audited']);

        $state = fn (string $id): array => [$this->outcomes($id)[0]['event_type'], $this->outcomes($id)[0]['metadata']['state'], $this->outcomes($id)[0]['metadata']['reason']];
        $this->assertSame(['rmm.exec.job_finished', 'expired', 'expired_before_run'], $state($expired));
        $this->assertSame(['rmm.exec.job_finished', 'cancelled', 'cancelled_by_user'], $state($cancelled));
        $this->assertSame(['rmm.exec.job_finished', 'cancelled', 'execution_suspended'], $state($suspended));
        $this->assertSame(['rmm.exec.job_refused', 'refused', 'identity_failed'], $state($refused));
        $this->assertSame(['rmm.exec.job_finished', 'succeeded', null], $state($lost));
        foreach ([$expired, $cancelled, $suspended, $refused, $lost] as $id) {
            $this->assertCount(1, $this->outcomes($id), $id);
        }
        $this->assertNull($this->outcomes($expired)[0]['metadata']['started_at'], 'it never ran');
        $this->assertSame([], $this->outcomes((string) $reboot->data['job_id']), 'only script jobs are part of the execution trail');
    }

    public function testTheReconciliationNeverMovesPastAnOutcomeItCouldNotWrite(): void
    {
        $a = $this->freeForm($this->lin);
        $b = $this->freeForm($this->lin);
        $this->h->q("UPDATE endpoint_agent_jobs SET expires_at = '2001-01-01 00:00:00'");
        $this->h->module->jobs()->sweep();
        $this->h->q('DROP TRIGGER IF EXISTS b3_audit_down');
        $this->h->q("CREATE TRIGGER b3_audit_down BEFORE INSERT ON audit_events FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit store down'");
        $logged = ini_set('error_log', '/dev/null');
        try {
            $this->assertSame(0, $this->h->module->execOutcomes()->reconcile(0), 'nothing could be written');
        } finally {
            ini_set('error_log', $logged === false ? '' : $logged);
            $this->h->q('DROP TRIGGER IF EXISTS b3_audit_down');
        }
        $this->assertSame([[], []], [$this->outcomes($a), $this->outcomes($b)]);
        $this->assertSame(2, $this->h->module->execOutcomes()->reconcile(0), 'the next run writes both: the watermark did not move past them');
        $this->assertSame([1, 1], [count($this->outcomes($a)), count($this->outcomes($b))]);
    }

    /** Every place the trail can surface: the structured rows (summary, metadata, every column) and the edition's free-text lines. */
    private function everythingAudited(): string
    {
        return (string) json_encode($this->h->rows('SELECT * FROM audit_events')) . (string) json_encode($this->h->audit->records());
    }

    public function testNoSecretParameterValueOrScriptBodySecretEverReachesTheTrail(): void
    {
        // sentinels built at run time (a random part each run), so no literal looks like a credential to the secret scanners
        $secretParam = implode('-', ['sk', 'live', 'b3', bin2hex(random_bytes(10))]);
        $plainParam = implode('-', ['plain', 'b3', bin2hex(random_bytes(6))]);
        $bodySecret = implode('-', ['body', 'b3', bin2hex(random_bytes(6))]);
        $linT = $this->tokenOf($this->lin);
        // a library script with a secret parameter (sealed) and a free-form script whose TEXT and parameters hold secrets
        $s = $this->script(['name' => 'Call API', 'params' => [['name' => 'token', 'type' => 'secret'], ['name' => 'mode', 'type' => 'string']]]);
        $lib = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id'], 'params' => ['token' => $secretParam, 'mode' => $plainParam]]);
        $this->assertSame(201, $lib->http, $lib->message);
        $free = $this->freeForm($this->lin, "curl -u admin:$bodySecret https://example.invalid", ['pw' => $plainParam]);
        $refused = $this->freeForm($this->lin, "echo $bodySecret");
        $expired = $this->freeForm($this->lin, "echo $bodySecret", ['pw' => $plainParam]);
        $this->h->q("UPDATE endpoint_agent_jobs SET expires_at = '2001-01-01 00:00:00' WHERE job_id = '$expired'");
        // a denied run of the same text, and (below) a refused one on a suspended device
        $this->assertSame(403, $this->h->module->technician()->submitJob($this->viewer, $this->lin, ['type' => 'shell', 'script' => "echo $bodySecret", 'params' => ['pw' => $plainParam]])->http);

        $this->h->call('GET', 'agent_jobs', null, $linT);
        $echo = "token=$secretParam mode=$plainParam body=$bodySecret";
        $this->assertSame(200, $this->report($linT, ['job_id' => (string) $lib->data['job_id'], 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => $echo]));
        $this->assertSame(200, $this->report($linT, ['job_id' => $free, 'attempt' => 1, 'state' => 'failed', 'exit_code' => 1, 'output' => $echo]));
        $this->assertSame(200, $this->report($linT, ['job_id' => $refused, 'attempt' => 1, 'state' => 'refused', 'reason' => 'policy', 'output' => $echo]));
        $this->h->module->jobs()->sweep();
        $this->h->q("UPDATE endpoint_agent_jobs SET updated_at = NOW() - INTERVAL 5 MINUTE");
        $this->h->module->housekeeping()->run();
        $this->assertSame(201, $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->lin, 'reason' => 'stop'])->http);
        $this->assertSame(409, $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'shell', 'script' => "echo $bodySecret", 'params' => ['pw' => $plainParam]])->http);

        $this->assertCount(4, $this->h->rows("SELECT audit_id FROM audit_events WHERE event_type IN ('rmm.exec.job_finished', 'rmm.exec.job_refused')"), 'every outcome is there');
        // ... and the read API, as an unrestricted administrator, over the whole trail
        [$c, , $resp] = $this->h->tech('GET', ['exec_audit'], $this->admin, null, ['per_page' => '200']);
        $this->assertSame(200, $c);
        $this->assertGreaterThan(8, count(json_decode((string) $resp->body, true)['data']));
        $all = $this->everythingAudited() . (string) $resp->body;
        foreach ([$secretParam, $plainParam, $bodySecret, 'admin:', 'example.invalid'] as $needle) {
            $this->assertStringNotContainsString($needle, $all, "$needle must never reach the audit trail");
        }
        $this->assertStringContainsString(hash('sha256', "curl -u admin:$bodySecret https://example.invalid"), $all, 'the text is identified by its full hash only');
    }

    private function tokenOf(int $deviceId): string
    {
        return $this->tokens[$deviceId];
    }

    public function testRunPermissionDenialsAreStructuredEvenWithoutAnAuditService(): void
    {
        // free-form text without rmm.job.run_script, and a library script without rmm.job.run_saved: both refused and both in the trail
        $r = $this->h->module->technician()->submitJob($this->viewer, $this->lin, ['type' => 'shell', 'script' => 'cat /etc/hostname']);
        $this->assertSame(403, $r->http);
        $r = $this->h->module->scriptActions()->runOnDevice($this->viewer, $this->win, ['library_script_id' => 77]);
        $this->assertSame(403, $r->http);

        $denied = $this->events(ExecAudit::EVENT_DENIED);
        $this->assertCount(2, $denied);
        [$free, $lib] = [$denied[0]['metadata'], $denied[1]['metadata']];
        $this->assertSame(['run_permission', 'rmm.job.run_script', 'free_form', [$this->lin], $this->h->clientA, [$this->h->clientA], 12, 1],
            [$free['reason'], $free['ability'], $free['source'], $free['device_ids'], $free['client_id'], $free['client_ids'], $free['requested_by'], $free['v']]);
        $this->assertSame(['run_permission', 'rmm.job.run_saved', 'library', [$this->win], 77], [$lib['reason'], $lib['ability'], $lib['source'], $lib['device_ids'], $lib['script_id']]);
        $this->assertSame(['12', 'rmm_job', 'denied'], [(string) $denied[0]['actor_user_id'], $denied[0]['entity_type'], $denied[0]['action']]);
        // the free-text lines of before are unchanged
        $lines = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Job Denied'));
        $this->assertCount(2, $lines);
        $this->assertStringNotContainsString('cat /etc/hostname', json_encode($this->h->rows('SELECT * FROM audit_events')) . json_encode($lines), 'no script text anywhere');
    }

    public function testSuspensionEventsAndTheRunsTheyRefuseShareTheTrail(): void
    {
        $s = $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->lin, 'reason' => 'incident 7']);
        $this->assertSame(201, $s->http);
        $sid = (int) $s->data['suspension']['suspension_id'];
        $r = $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code]);
        $this->assertTrue($this->h->module->suspensionActions()->resume($this->admin, $sid, ['reason' => 'contained'])->ok);

        $sus = $this->events(ExecAudit::EVENT_SUSPENDED)[0];
        $this->assertSame(['suspend', 'rmm_exec_suspension', (string) $sid], [$sus['action'], $sus['entity_type'], $sus['entity_id']]);
        $this->assertSame(['device', $this->lin, [$this->lin], $this->h->clientA, 'incident 7'], [$sus['metadata']['scope_type'], $sus['metadata']['scope_id'], $sus['metadata']['device_ids'],
            $sus['metadata']['client_id'], $sus['metadata']['reason']]);
        $refused = $this->events(ExecAudit::EVENT_RUN_REFUSED);
        $this->assertCount(1, $refused);
        $this->assertSame(['suspended', $sid, 'free_form', [$this->lin], 10, 'shell'], [$refused[0]['metadata']['reason'], $refused[0]['metadata']['suspension_id'], $refused[0]['metadata']['source'],
            $refused[0]['metadata']['device_ids'], $refused[0]['metadata']['requested_by'], $refused[0]['metadata']['job_type']]);
        $res = $this->events(ExecAudit::EVENT_RESUMED)[0];
        $this->assertSame(['resume', 'contained', 'incident 7'], [$res['action'], $res['metadata']['reason'], $res['metadata']['suspended_reason']]);
        $this->assertStringContainsString('Job Refused (Execution Suspended)', (string) json_encode($this->h->audit->records()), 'the free-text line of before');
        $this->assertSame([], array_filter($this->h->rows("SELECT event_type FROM audit_events WHERE event_type NOT LIKE 'rmm.exec.%'")), 'nothing outside the trail');
    }
}
