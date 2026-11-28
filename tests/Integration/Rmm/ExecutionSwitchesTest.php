<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Job\JobService;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * Execution hardening P2 (recon 2026-11-28, section C): the instance sub-switches and job CREATION. Up to rc.79 the `jobs` switch only stopped delivery (agents got
 * 503) and every path still queued jobs that waited unseen and ran when the switch came back; the `scripts` switch stopped only the scheduler and the housekeeping
 * automation, so a manual library run still queued jobs. Now:
 *  - `jobs` off: no job of any type is created (409 `feature_disabled` from the action layer, `feature_disabled` from JobService::create()).
 *  - `scripts` off: no library script run is created or approved (manual, on a target, approval decision); free-form text and the edition's saved scripts are
 *    governed by `jobs` alone, exactly as before the library existed (the legacy defaults keep `scripts` off and free-form runs working).
 */
final class ExecutionSwitchesTest extends AutomationTestCase
{
    private int $dev = 0;
    private string $tok = '';

    protected function setUp(): void
    {
        parent::setUp();
        [$this->dev, $this->tok] = $this->device('SW-1', null, 'linux');
    }

    /** @return array<string,mixed> */
    private function script(bool $approval = false): array
    {
        $r = $this->h->module->scriptActions()->createScript($this->admin, ['name' => 'Uptime ' . bin2hex(random_bytes(2)), 'language' => 'bash', 'body' => "uptime\n", 'requires_approval' => $approval]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['script'];
    }

    private function jobCount(): int
    {
        return (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = {$this->dev}");
    }

    public function testTheJobsSwitchRefusesTheCreationOfEveryJobType(): void
    {
        $this->features(['jobs' => false]);
        $row = $this->h->module->devices()->find($this->dev);
        $this->assertNotNull($row);
        foreach ([['shell', 'uptime'], ['collect', null], ['reboot', null]] as [$type, $body]) {
            $r = $this->h->module->jobs()->create($row, $type, $body, $type === 'reboot' ? ['delay_s' => 30] : [], null, false, 1);
            $this->assertSame([false, 'feature_disabled', JobService::JOBS_OFF], [$r['ok'], $r['code'] ?? null, $r['error'] ?? null], $type);
        }
        // the technician action and the REST route: 409 feature_disabled, not the generic 422
        $r = $this->h->module->technician()->submitJob($this->tech, $this->dev, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame([false, 409, 'feature_disabled'], [$r->ok, $r->http, $r->code]);
        [$c, $j] = $this->h->tech('POST', [(string) $this->dev, 'jobs'], $this->tech, ['type' => 'collect']);
        $this->assertSame([409, 'feature_disabled'], [$c, $j['code']]);
        $r = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->dev, ['library_script_id' => $this->script()['script_id']]);
        $this->assertSame([409, 'feature_disabled'], [$r->http, $r->code]);
        $this->assertSame(0, $this->jobCount(), 'nothing waits in the queue for the switch to come back');

        // the switch back on: the same calls queue
        $this->features([]);
        $this->assertSame(201, $this->h->module->technician()->submitJob($this->tech, $this->dev, ['type' => 'shell', 'script' => 'uptime'])->http);
        $this->assertSame(1, $this->jobCount());
    }

    public function testTheScriptsSwitchStopsManualLibraryRunsButNotFreeFormText(): void
    {
        $s = $this->script();
        $this->features(['scripts' => false]);
        $actions = $this->h->module->scriptActions();
        $r = $actions->runOnDevice($this->tech, $this->dev, ['library_script_id' => $s['script_id']]);
        $this->assertSame([false, 409, 'feature_disabled', JobService::SCRIPTS_OFF], [$r->ok, $r->http, $r->code, $r->message]);
        $r = $actions->runOnTarget($this->tech, ['library_script_id' => $s['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA]]);
        $this->assertSame([409, 'feature_disabled'], [$r->http, $r->code]);
        [$c, $j] = $this->h->tech('POST', [(string) $this->dev, 'jobs'], $this->tech, ['library_script_id' => $s['script_id']]);
        $this->assertSame([409, 'feature_disabled'], [$c, $j['code']]);
        [$c, $j] = $this->h->tech('POST', ['runs'], $this->tech, ['library_script_id' => $s['script_id'], 'target' => ['type' => 'device', 'id' => $this->dev]]);
        $this->assertSame([409, 'feature_disabled'], [$c, $j['code']]);
        // the service layer refuses a library job too (a caller that went around the actions)
        $row = $this->h->module->devices()->find($this->dev);
        $this->assertNotNull($row);
        $loaded = $this->h->module->scripts()->load((int) $s['script_id'])[0];
        $this->assertNotNull($loaded);
        $prep = $this->h->module->scriptRunner()->prepare($loaded, $row, []);
        $this->assertTrue($prep['ok']);
        $d = $this->h->module->scriptRunner()->dispatch($loaded, $row, $prep, 10, 'manual');
        $this->assertSame([false, 'feature_disabled'], [$d['ok'], $d['code'] ?? null]);
        $this->assertSame(0, $this->jobCount());

        // free-form text is the `jobs` switch's business alone, as it always was
        $r = $this->h->module->technician()->submitJob($this->tech, $this->dev, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame([true, 201], [$r->ok, $r->http]);
        $this->assertSame(1, $this->jobCount());
    }

    public function testAnApprovalCannotBeGrantedWhileTheScriptsSwitchIsOffAndStaysPending(): void
    {
        $s = $this->script(true);
        $r = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->dev, ['library_script_id' => $s['script_id']]);
        $this->assertSame(202, $r->http);
        $id = (int) $r->data['approval_id'];
        $this->features(['scripts' => false]);
        $d = $this->h->module->scriptActions()->decide($this->approver, $id, true);
        $this->assertSame([409, 'feature_disabled'], [$d->http, $d->code]);
        $this->assertSame('pending_approval', $this->h->module->approvals()->get($id)['state'], 'the request is not used up');
        $this->assertSame(0, $this->jobCount());
        $this->assertTrue($this->h->module->scriptActions()->decide($this->approver, $id, false)->ok, 'rejecting needs no switch');

        $r = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->dev, ['library_script_id' => $s['script_id']]);
        $this->assertSame(409, $r->http, 'nor can a new one be asked for');
        $this->features([]);
        $r = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->dev, ['library_script_id' => $s['script_id']]);
        $this->assertSame(202, $r->http);
        $this->assertTrue($this->h->module->scriptActions()->decide($this->approver, (int) $r->data['approval_id'], true)->ok);
        $this->assertSame(1, $this->jobCount());
    }

    public function testTheLegacyDefaultsKeepFreeFormJobsWorking(): void
    {
        $this->h->module->settings()->set(['features_json' => null]);   // jobs on, scripts off: what an install that never saved the switches has
        $this->assertTrue($this->h->module->featureOn('jobs'));
        $this->assertFalse($this->h->module->featureOn('scripts'));
        $r = $this->h->module->technician()->submitJob($this->tech, $this->dev, ['type' => 'shell', 'script' => 'uptime']);
        $this->assertSame([true, 201], [$r->ok, $r->http]);
        $r = $this->h->module->technician()->submitJob($this->tech, $this->dev, ['type' => 'collect']);
        $this->assertSame([true, 201], [$r->ok, $r->http]);
        $this->assertSame(2, $this->jobCount());
        [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->tok);
        $this->assertSame([200, 2], [$c, count($j['jobs'])], 'and the agent receives them');
    }
}
