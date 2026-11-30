<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Rmm\Exec\ExecutionContext;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * Lane B3: what the agent says it ACTUALLY ran (`actual_context`, optional `actual_user` in the final job report, PROTOCOL.md 3.3). A result whose context
 * differs from the requested one, or that does not say for a non-system job, is never accepted as reported: the job is failed with reason `context_mismatch`
 * and audited. An agent of before 1.0.0 (no new member, System jobs only) is accepted exactly as before. A refusal's reason code is the job's `context_reason`.
 */
final class JobResultContextTest extends AutomationTestCase
{
    private int $dev = 0;
    private string $token = '';

    protected function setUp(): void
    {
        parent::setUp();
        [$this->dev, $this->token] = $this->device('LIN-1', null, 'linux');
        // an agent of 1.0.0 that runs the Restricted and Current User contexts
        $this->checkin($this->token, ['job:shell', 'job:collect', 'exec:restricted', 'exec:current_user']);
        $this->h->q('DELETE FROM audit_events');
    }

    private function queue(string $context = ExecutionContext::SYSTEM, string $script = 'id'): string
    {
        $row = $this->h->module->devices()->find($this->dev);
        $this->assertNotNull($row);
        $r = $this->h->module->jobs()->create($row, 'shell', $script, [], null, false, 10, ['execution_context' => $context]);
        $this->assertTrue($r['ok'], (string) ($r['error'] ?? ''));

        return (string) $r['job_id'];
    }

    /** @param array<string,mixed> $body @return array{0:int,1:array<string,mixed>} */
    private function report(string $jobId, array $body): array
    {
        [$c, , $j] = $this->h->call('POST', 'agent_jobs', ['job_id' => $jobId, 'attempt' => 1] + $body, $this->token);

        return [$c, is_array($j) ? $j : []];
    }

    /** @return array<string,mixed> */
    private function row(string $jobId): array
    {
        return $this->h->rows("SELECT state, reason, exit_code, execution_context_requested, execution_context_actual, context_reason FROM endpoint_agent_jobs WHERE job_id = '$jobId'")[0];
    }

    /** @return list<array<string,mixed>> */
    private function outcomes(string $jobId): array
    {
        $out = [];
        foreach ($this->h->rows("SELECT * FROM audit_events WHERE entity_type = 'rmm_job' AND entity_id = '$jobId' ORDER BY audit_id") as $r) {
            $r['metadata'] = json_decode((string) $r['metadata_json'], true);
            $out[] = $r;
        }

        return $out;
    }

    public function testAResultWithoutTheNewMembersFromAnAgentOfBeforeIsAcceptedExactlyAsBefore(): void
    {
        $job = $this->queue();
        [$c, $j] = $this->report($job, ['state' => 'succeeded', 'exit_code' => 0, 'output' => 'ok']);
        $this->assertSame([200, ['ok' => true]], [$c, $j]);
        $this->assertSame(['succeeded', null, '0', 'system', null, null], array_values($this->row($job)));
        $m = $this->outcomes($job)[0]['metadata'];
        $this->assertSame(['rmm.exec.job_finished', 'system', null, null], [$this->outcomes($job)[0]['event_type'], $m['execution_context_requested'], $m['execution_context_actual'], $m['context_reason']]);
        $this->assertArrayNotHasKey('actual_user', $m);
        $this->assertCount(1, $this->bus->of(RmmEvent::JOB_COMPLETED));
        $this->assertCount(0, $this->bus->of(RmmEvent::JOB_FAILED));
    }

    public function testTheActualContextAndAccountAreRecordedWhenTheyMatch(): void
    {
        $sys = $this->queue();
        $res = $this->queue(ExecutionContext::RESTRICTED);
        $this->assertSame(200, $this->report($sys, ['state' => 'failed', 'exit_code' => 2, 'actual_context' => 'system', 'actual_user' => 'root'])[0]);
        $this->assertSame(200, $this->report($res, ['state' => 'succeeded', 'exit_code' => 0, 'actual_context' => 'restricted', 'actual_user' => "rivet-restricted\x07"])[0]);
        $this->assertSame(['failed', null, '2', 'system', 'system', null], array_values($this->row($sys)));
        $this->assertSame(['succeeded', null, '0', 'restricted', 'restricted', null], array_values($this->row($res)));
        $m = $this->outcomes($res)[0]['metadata'];
        $this->assertSame(['restricted', 'restricted', 'rivet-restricted', 'RESTRICTED'], [$m['execution_context_requested'], $m['execution_context_actual'], $m['actual_user'], $m['run_as']], 'control characters dropped');
        $this->assertSame('root', $this->outcomes($sys)[0]['metadata']['actual_user']);
        $long = $this->queue(ExecutionContext::CURRENT_USER);
        $this->assertSame(200, $this->report($long, ['state' => 'succeeded', 'exit_code' => 0, 'actual_context' => 'current_user', 'actual_user' => str_repeat('u', 300)])[0]);
        $this->assertSame(ExecutionContext::ACTUAL_USER_MAX, strlen((string) $this->outcomes($long)[0]['metadata']['actual_user']));
    }

    /** @return array<string,array{0:string,1:?string,2:string,3:?string}> case => [requested, reported actual_context, context_reason, stored actual] */
    public static function mismatches(): array
    {
        return [
            'restricted job ran as system' => [ExecutionContext::RESTRICTED, 'system', ExecutionContext::ACTUAL_DIFFERS, 'system'],
            'current user job ran restricted' => [ExecutionContext::CURRENT_USER, 'restricted', ExecutionContext::ACTUAL_DIFFERS, 'restricted'],
            'system job ran as current user' => [ExecutionContext::SYSTEM, 'current_user', ExecutionContext::ACTUAL_DIFFERS, 'current_user'],
            'restricted job does not say' => [ExecutionContext::RESTRICTED, null, ExecutionContext::ACTUAL_MISSING, null],
            'restricted job says ""' => [ExecutionContext::RESTRICTED, '', ExecutionContext::ACTUAL_MISSING, null],
            'another spelling' => [ExecutionContext::RESTRICTED, 'RESTRICTED', ExecutionContext::ACTUAL_INVALID, null],
            'not a context' => [ExecutionContext::SYSTEM, 'root; DROP TABLE x', ExecutionContext::ACTUAL_INVALID, null],
        ];
    }

    /** @dataProvider mismatches */
    #[\PHPUnit\Framework\Attributes\DataProvider('mismatches')]
    public function testAResultFromAnotherContextIsNeverAcceptedAsReported(string $requested, ?string $actual, string $why, ?string $stored): void
    {
        $job = $this->queue($requested, 'whoami');
        $this->assertSame(200, $this->report($job, ['state' => 'running'] + ($actual === null ? [] : ['actual_context' => $actual]))[0], 'running ignores it');
        $this->assertSame('running', $this->row($job)['state']);
        [$c] = $this->report($job, ['state' => 'succeeded', 'exit_code' => 0, 'output' => 'uid=0(root)', 'actual_user' => 'root'] + ($actual === null ? [] : ['actual_context' => $actual]));
        $this->assertSame(200, $c, 'recorded (as failed), so the agent does not retry');
        $this->assertSame(['failed', 'context_mismatch', '0', $requested, $stored, $why], array_values($this->row($job)), 'never the reported success');
        $this->assertSame('uid=0(root)', (string) $this->h->one("SELECT output FROM endpoint_agent_jobs WHERE job_id = '$job'"), 'the evidence is kept');
        $o = $this->outcomes($job);
        $this->assertCount(1, $o);
        $this->assertSame(['rmm.exec.context_failure', 'context_failure'], [$o[0]['event_type'], $o[0]['action']]);
        $m = $o[0]['metadata'];
        $this->assertSame(['failed', 'context_mismatch', $why, 'succeeded', $requested, $stored, 'root'], [$m['state'], $m['reason'], $m['context_reason'], $m['reported_state'], $m['execution_context_requested'],
            $m['execution_context_actual'], $m['actual_user']]);
        $this->assertSame($actual === null || $actual === '' ? null : ($actual === 'root; DROP TABLE x' ? '[invalid]' : $actual), $m['reported_context']);
        $lines = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Job Context Mismatch'));
        $this->assertCount(1, $lines);
        $this->assertStringContainsString($job, $lines[0]['description']);
        $this->assertStringNotContainsString('DROP TABLE', $lines[0]['description']);
        $this->assertCount(0, $this->bus->of(RmmEvent::JOB_COMPLETED));
        $this->assertSame('failed', $this->bus->of(RmmEvent::JOB_FAILED)[0]['state'] ?? null);
        // the agent retrying the same report is an idempotent 200, never a second audit row
        $this->assertSame(200, $this->report($job, ['state' => 'succeeded', 'exit_code' => 0] + ($actual === null ? [] : ['actual_context' => $actual]))[0]);
        $this->assertCount(1, $this->outcomes($job));
        $this->assertSame(0, $this->h->module->execOutcomes()->reconcile(0));
    }

    public function testARefusalReasonCodeIsTheJobsContextReason(): void
    {
        foreach (['context_unavailable', 'context_unsupported', 'session_unavailable', 'identity_failed', 'policy'] as $code) {
            $job = $this->queue(ExecutionContext::CURRENT_USER);
            $this->assertSame(200, $this->report($job, ['state' => 'refused', 'reason' => $code, 'actual_context' => 'system', 'actual_user' => 'root'])[0]);
            $this->assertSame(['refused', $code, null, 'current_user', null, $code], array_values($this->row($job)), $code);
            $m = $this->outcomes($job)[0]['metadata'];
            $this->assertSame(['rmm.exec.job_refused', $code, $code, null], [$this->outcomes($job)[0]['event_type'], $m['reason'], $m['context_reason'], $m['execution_context_actual']]);
            $this->assertArrayNotHasKey('actual_user', $m, 'a refusal ran nothing, as nobody');
        }
        $this->assertCount(5, array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Job Refused'), 'the free-text line of before');
    }

    /**
     * Wave B integration: the 1.0.0 agent also names the account's id (Linux uid, Windows SID) and, for current_user, the user session it was bound to
     * (`actual_user_id`, `actual_session`, PROTOCOL.md 3.3). Both are kept in the execution audit trail next to `actual_user`, bounded and without control
     * characters, never on the job row, and ignored with a refusal.
     */
    public function testTheAccountIdAndTheSessionAreRecordedWithTheAccount(): void
    {
        $cu = $this->queue(ExecutionContext::CURRENT_USER);
        $this->assertSame(200, $this->report($cu, ['state' => 'succeeded', 'exit_code' => 0, 'actual_context' => 'current_user', 'actual_user' => 'alice',
            'actual_user_id' => "1001\n", 'actual_session' => str_repeat('7', 300)])[0]);
        $this->assertSame(['succeeded', null, '0', 'current_user', 'current_user', null], array_values($this->row($cu)));
        $m = $this->outcomes($cu)[0]['metadata'];
        $this->assertSame(['alice', '1001', str_repeat('7', ExecutionContext::ACTUAL_USER_MAX)], [$m['actual_user'], $m['actual_user_id'], $m['actual_session']]);
        $res = $this->queue(ExecutionContext::RESTRICTED);
        $this->assertSame(200, $this->report($res, ['state' => 'refused', 'reason' => 'identity_failed', 'actual_user' => 'rivet-restricted', 'actual_user_id' => '999',
            'actual_session' => '3'])[0]);
        $m = $this->outcomes($res)[0]['metadata'];
        foreach (['actual_user', 'actual_user_id', 'actual_session'] as $k) {
            $this->assertArrayNotHasKey($k, $m, "a refusal ran nothing, as nobody ($k)");
        }
    }

    public function testMembersOfTheWrongTypeAreRefusedLikeAnyOtherField(): void
    {
        $job = $this->queue();
        $this->assertSame(422, $this->report($job, ['state' => 'succeeded', 'actual_context' => 5])[0]);
        $this->assertSame(422, $this->report($job, ['state' => 'succeeded', 'actual_context' => ['system']])[0]);
        $this->assertSame(422, $this->report($job, ['state' => 'succeeded', 'actual_user' => ['root']])[0]);
        $this->assertSame(422, $this->report($job, ['state' => 'succeeded', 'actual_user_id' => 0])[0]);
        $this->assertSame(422, $this->report($job, ['state' => 'succeeded', 'actual_session' => ['c1']])[0]);
        $this->assertSame('queued', $this->row($job)['state'], 'nothing was recorded');
        $this->assertSame([], $this->outcomes($job));
    }

    public function testTheContractsAuditEventNamesAreTheTrailsOwn(): void
    {
        $this->assertContains(ExecAudit::EVENT_CONTEXT_FAILURE, ExecAudit::OUTCOME_EVENTS);
        $this->assertSame(['succeeded', 'failed', 'timed_out', 'cancelled'], ExecutionContext::ACTUAL_REPORT_STATES);
    }
}
