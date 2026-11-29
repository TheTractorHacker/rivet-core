<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Crypto\Signer;
use RivetCore\Rmm\Job\JobExtras;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * EXEC-B1-5: a Restricted job's secret parameters take exactly the path a System job's take (sealed in rmm_job_extra, a placeholder in the job row,
 * the real value only inside the signed job the device receives, the exact value scrubbed from the reported output, the sealed value wiped once the
 * job has its result). The agent runs a restricted job through the same output redaction as a System job (Go TestARestrictedJobIsRedactedLikeASystemJob,
 * TestRootRestrictedJobOutputAndLogsAreRedacted); this is the server half.
 */
final class RestrictedSecretScrubTest extends AutomationTestCase
{
    public function testARestrictedJobsSecretParameterIsScrubbedLikeASystemJobs(): void
    {
        [$lin, $linT] = $this->device('LIN-RS', null, 'linux');
        $this->checkin($linT, ['job:shell', 'exec:restricted'], ['platform' => 'linux']);
        $r = $this->h->module->scriptActions()->createScript($this->admin, ['name' => 'Call API', 'language' => 'bash', 'body' => "echo \"calling with \$token\"\n",
            'params' => [['name' => 'token', 'type' => 'secret']]]);
        $this->assertTrue($r->ok, $r->message);
        $sid = (int) $r->data['script']['script_id'];
        [, $pub] = $this->h->module->settings()->signingKey();

        $outputs = [];
        foreach (['system' => 'sk-live-SYSTEM0123456789', 'restricted' => 'sk-live-RESTRICTED0123456789'] as $context => $secret) {
            $run = $this->h->module->scriptActions()->runOnDevice($this->admin, $lin, ['library_script_id' => $sid, 'params' => ['token' => $secret], 'execution_context' => $context]);
            $this->assertSame(201, $run->http, $run->message);
            $jobId = (string) $run->data['job_id'];
            $row = $this->h->rows("SELECT params_json, execution_context_requested FROM endpoint_agent_jobs WHERE job_id = '$jobId'")[0];
            $this->assertSame(['token' => JobExtras::SECRET_MARK], json_decode((string) $row['params_json'], true), $context);
            $this->assertSame($context, $row['execution_context_requested']);
            $this->assertStringNotContainsString($secret, json_encode($this->h->audit->records()) ?: '');

            [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $linT);
            $this->assertSame(200, $c);
            $job = array_values(array_filter($j['jobs'], static fn (array $x): bool => $x['job_id'] === $jobId))[0];
            $this->assertSame($secret, $job['params']['token'], 'the device receives the real value');
            $this->assertSame($context === 'system' ? null : 'restricted', $job['execution_context'] ?? null);
            $sig = $job['signature'];
            unset($job['signature']);
            $this->assertTrue(Signer::verify(Signer::jobMessage($job), $sig, $pub));

            $this->h->call('POST', 'agent_jobs', ['job_id' => $jobId, 'attempt' => 1, 'state' => 'running'], $linT);
            [$c] = $this->h->call('POST', 'agent_jobs', ['job_id' => $jobId, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0,
                'output' => "calling with $secret\nb64 " . base64_encode($secret) . "\nAPI_KEY=[REDACTED]"], $linT);
            $this->assertSame(200, $c);
            $out = (string) $this->h->one("SELECT output FROM endpoint_agent_jobs WHERE job_id = '$jobId'");
            $this->assertStringNotContainsString($secret, $out, $context);
            $this->assertStringNotContainsString(base64_encode($secret), $out, $context);
            $this->assertNull($this->h->one("SELECT secret_params_enc FROM rmm_job_extra WHERE job_id = '$jobId'"), "$context: wiped once the job has its result");
            $outputs[$context] = str_replace($secret, 'S', $out);
        }
        $this->assertSame($outputs['system'], $outputs['restricted'], 'the same scrub, whatever the context');
    }

    /**
     * EXEC-B1-6 (Wave B integration): a 1.0.0 agent reports the context a job actually ran in, and as whom, with the server's members (`actual_context`,
     * `actual_user`, `actual_user_id`; PROTOCOL.md 3.3) on its running and final reports. The final one is stored as `execution_context_actual`; the
     * running one carries them too and the server ignores them there. Lane B1's original member (`execution_context_actual`) is not part of the contract:
     * a restricted result carrying only it is NOT accepted as reported (context_mismatch, actual_context_missing).
     */
    public function testAReportCarryingTheActualContextIsAccepted(): void
    {
        [$lin, $linT] = $this->device('LIN-AC', null, 'linux');
        $this->checkin($linT, ['job:shell', 'exec:restricted'], ['platform' => 'linux']);
        $r = $this->h->module->scriptActions()->createScript($this->admin, ['name' => 'Who', 'language' => 'bash', 'body' => "id -u\n", 'params' => []]);
        $this->assertTrue($r->ok, $r->message);
        $queue = function () use ($lin, $linT, $r): string {
            $run = $this->h->module->scriptActions()->runOnDevice($this->admin, $lin, ['library_script_id' => (int) $r->data['script']['script_id'], 'execution_context' => 'restricted']);
            $this->assertSame(201, $run->http, $run->message);
            [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $linT);
            $this->assertSame([200, 'restricted'], [$c, $j['jobs'][0]['execution_context'] ?? null]);

            return (string) $run->data['job_id'];
        };
        $as = ['actual_context' => 'restricted', 'actual_user' => 'rivet-restricted', 'actual_user_id' => '999'];
        $jobId = $queue();
        [$c] = $this->h->call('POST', 'agent_jobs', ['job_id' => $jobId, 'attempt' => 1, 'state' => 'running'] + $as, $linT);
        $this->assertSame(200, $c);
        [$c] = $this->h->call('POST', 'agent_jobs', ['job_id' => $jobId, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => "999\n"] + $as, $linT);
        $this->assertSame(200, $c);
        $row = $this->h->rows("SELECT state, exit_code, execution_context_requested, execution_context_actual FROM endpoint_agent_jobs WHERE job_id = '$jobId'")[0];
        $this->assertSame(['succeeded', 0, 'restricted', 'restricted'], [$row['state'], (int) $row['exit_code'], $row['execution_context_requested'], $row['execution_context_actual']]);

        $old = $queue();
        [$c] = $this->h->call('POST', 'agent_jobs', ['job_id' => $old, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => "999\n",
            'execution_context_actual' => 'restricted'], $linT);
        $this->assertSame(200, $c);
        $row = $this->h->rows("SELECT state, reason, context_reason, execution_context_actual FROM endpoint_agent_jobs WHERE job_id = '$old'")[0];
        $this->assertSame(['failed', 'context_mismatch', 'actual_context_missing', null], [$row['state'], $row['reason'], $row['context_reason'], $row['execution_context_actual']]);
    }
}
