<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Crypto\Signer;
use RivetCore\Tests\Support\RmmTestCase;

/**
 * The server-side capability gate of the execution contexts (1.0.0): a Restricted or Current User job is only created for, and only offered to, a device whose
 * agent ANNOUNCED `exec:restricted` / `exec:current_user` (strict: an agent that announced nothing, or only `job:` capabilities, is never assumed to have it), it
 * is never turned into a System job, and its context travels inside the signed object. Legacy (System) jobs are offered exactly as before.
 */
final class ExecutionContextGateTest extends RmmTestCase
{
    private int $dev = 0;
    private string $tok = '';
    private string $pub = '';

    protected function setUp(): void
    {
        parent::setUp();
        $t = $this->h->token(null, 24, 20);
        $this->h->asset(['name' => 'CTX-1', 'serial' => 'SER-CTX-1']);
        [, , $j] = $this->h->enroll($t, $this->h::device(['serial' => 'SER-CTX-1', 'hostname' => 'CTX-1']));
        $this->dev = (int) $j['device_id'];
        $this->tok = (string) $j['device_token'];
        $this->pub = (string) $j['signing_public_key'];
    }

    /** @param list<string> $caps */
    private function announce(array $caps): void
    {
        $this->h->checkin($this->tok, ['capabilities' => $caps, 'platform' => 'windows']);
    }

    /**
     * @param array<string,mixed> $opts
     * @return array{ok:bool,error?:string,code?:string,job_id?:string}
     */
    private function create(string $type, array $opts, ?string $script = 'whoami', array $extraParams = []): array
    {
        $row = $this->h->module->devices()->find($this->dev);
        $this->assertNotNull($row);

        return $this->h->module->jobs()->create($row, $type, $script, $extraParams, null, false, 1, $opts);
    }

    /** @return list<array<string,mixed>> */
    private function offered(): array
    {
        [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->tok);
        $this->assertSame(200, $c);

        return $j['jobs'];
    }

    public function testAnAgentThatAnnouncedNothingGetsNoRestrictedJob(): void
    {
        $r = $this->create('powershell', ['execution_context' => 'restricted']);
        $this->assertFalse($r['ok']);
        $this->assertSame('context_unsupported', $r['code'] ?? null);
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'), 'nothing queued, and nothing queued as System instead');
    }

    public function testJobCapabilitiesAreNotEnoughTheContextCapabilityIsStrict(): void
    {
        $this->announce(['job:powershell', 'job:collect', 'exec:current_user']);
        $r = $this->create('powershell', ['execution_context' => 'restricted']);
        $this->assertSame('context_unsupported', $r['code'] ?? null);
        $this->assertTrue($this->create('powershell', ['execution_context' => 'current_user'])['ok']);
    }

    public function testARestrictedJobIsQueuedAndOfferedWithItsSignedContext(): void
    {
        $this->announce(['job:powershell', 'exec:restricted']);
        $r = $this->create('powershell', ['execution_context' => 'restricted'], 'whoami', ['Mode' => 'x']);   // non-empty params: a decoded {} reads back as a list
        $this->assertTrue($r['ok'], (string) ($r['error'] ?? ''));
        $row = $this->h->rows("SELECT run_as, execution_context_requested, user_session FROM endpoint_agent_jobs WHERE job_id = '{$r['job_id']}'")[0];
        $this->assertSame(['RESTRICTED', 'restricted', null], [$row['run_as'], $row['execution_context_requested'], $row['user_session']]);

        $jobs = $this->offered();
        $this->assertCount(1, $jobs);
        $this->assertSame('restricted', $jobs[0]['execution_context']);
        $sig = $jobs[0]['signature'];
        unset($jobs[0]['signature']);
        $this->assertTrue(Signer::verify(Signer::jobMessage($jobs[0]), $sig, $this->pub), 'the context is covered by the signature');
    }

    public function testACurrentUserJobCarriesItsSessionAndRefusesSecrets(): void
    {
        $this->announce(['job:powershell', 'exec:current_user']);
        $r = $this->create('powershell', ['execution_context' => 'current_user', 'user_session' => 'alice']);
        $this->assertTrue($r['ok'], (string) ($r['error'] ?? ''));
        $jobs = $this->offered();
        $this->assertSame(['current_user', 'alice'], [$jobs[0]['execution_context'], $jobs[0]['user_session']]);

        // A secret parameter would be readable by the logged-on user (process environment): refused for this context.
        $s = $this->create('powershell', ['execution_context' => 'current_user', 'extra' => ['secret' => ['Pw' => 'hunter22']]], 'whoami', ['Pw' => '[redacted:secret]']);
        $this->assertFalse($s['ok']);
        $this->assertSame('invalid', $s['code'] ?? null);
        // A session selector outside current_user, and a malformed one, are refused.
        $this->assertFalse($this->create('powershell', ['execution_context' => 'system', 'user_session' => 'alice'])['ok']);
        $this->assertFalse($this->create('powershell', ['execution_context' => 'current_user', 'user_session' => "a\"b"])['ok']);
    }

    public function testOnlyScriptTypesTakeAContextAndUnknownValuesAreRefused(): void
    {
        $this->announce(['job:powershell', 'job:collect', 'job:reboot', 'exec:restricted', 'exec:current_user']);
        $this->assertSame('invalid', $this->create('collect', ['execution_context' => 'restricted'], null)['code'] ?? null);
        $this->assertFalse($this->create('powershell', ['execution_context' => 'SYSTEM'])['ok']);
        $this->assertFalse($this->create('powershell', ['execution_context' => 'sandbox'])['ok']);
        $this->assertTrue($this->create('collect', ['execution_context' => 'system'], null)['ok']);
    }

    public function testAJobWhoseAgentLostTheCapabilityFailsAndIsNeverSentAsSystem(): void
    {
        $this->announce(['job:powershell', 'exec:restricted']);
        $r = $this->create('powershell', ['execution_context' => 'restricted']);
        $this->assertTrue($r['ok']);
        // The agent was replaced by an older build that does not know the context.
        $this->announce(['job:powershell']);
        $this->assertSame([], $this->offered(), 'never offered without its context');
        $row = $this->h->rows("SELECT state, reason, context_reason, execution_context_requested FROM endpoint_agent_jobs WHERE job_id = '{$r['job_id']}'")[0];
        $this->assertSame(['failed', 'context_unsupported', 'capability_missing', 'restricted'], [$row['state'], $row['reason'], $row['context_reason'], $row['execution_context_requested']]);
    }

    public function testARowEditedToAnUnknownContextFailsInsteadOfRunning(): void
    {
        $this->announce(['job:powershell', 'exec:restricted']);
        $r = $this->create('powershell', ['execution_context' => 'restricted']);
        $this->h->q("UPDATE endpoint_agent_jobs SET execution_context_requested = 'sandbox' WHERE job_id = '{$r['job_id']}'");
        $this->assertSame([], $this->offered());
        $this->assertSame('context_invalid', $this->h->one("SELECT context_reason FROM endpoint_agent_jobs WHERE job_id = '{$r['job_id']}'"));
    }

    public function testALegacySystemJobIsOfferedExactlyAsBefore(): void
    {
        $r = $this->create('powershell', []);
        $this->assertTrue($r['ok']);
        $row = $this->h->rows("SELECT run_as, execution_context_requested FROM endpoint_agent_jobs WHERE job_id = '{$r['job_id']}'")[0];
        $this->assertSame(['SYSTEM', 'system'], [$row['run_as'], $row['execution_context_requested']]);
        $jobs = $this->offered();
        $this->assertSame(['job_id', 'device_id', 'attempt', 'type', 'script', 'params', 'timeout_s', 'max_output_bytes', 'issued_at', 'expires_at', 'signature'], array_keys($jobs[0]));
    }

    public function testThePendingCountSkipsJobsTheDeviceCannotRun(): void
    {
        $this->announce(['job:powershell', 'exec:restricted']);
        $this->assertTrue($this->create('powershell', ['execution_context' => 'restricted'])['ok']);
        $this->assertTrue($this->create('powershell', [])['ok']);
        $this->assertSame(2, $this->h->module->jobs()->pendingCount($this->dev));
        $this->announce(['job:powershell']);
        $this->assertSame(1, $this->h->module->jobs()->pendingCount($this->dev), 'the restricted job will never be offered to this agent');
    }

    public function testTheTechnicianReadModelShowsTheContext(): void
    {
        $this->announce(['job:powershell', 'exec:restricted']);
        $this->create('powershell', ['execution_context' => 'restricted']);
        $this->create('powershell', []);
        $rows = $this->h->module->readModel()->jobs($this->dev, 10, false);
        $this->assertSame(['restricted'], array_column($rows, 'execution_context'), 'a System job keeps the shape it always had (the golden transcripts pin it)');
        $this->assertEqualsCanonicalizing(['RESTRICTED', 'SYSTEM'], array_column($rows, 'run_as'));
        $this->h->q("UPDATE endpoint_agent_jobs SET context_reason = 'capability_missing' WHERE execution_context_requested = 'system'");
        $rows = $this->h->module->readModel()->jobs($this->dev, 10, false);
        $this->assertEqualsCanonicalizing(['restricted', 'system'], array_column($rows, 'execution_context'), 'a reason makes it show its context');
    }
}
