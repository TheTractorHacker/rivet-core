<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Audit\AuditService;
use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Suspension\SuspensionActions;
use RivetCore\Rmm\Suspension\SuspensionStore;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\ScratchDb;

/**
 * Execution hardening P2: the scoped emergency suspension of remote script execution (instance, client, site, group, device; migration 0057). A suspension cancels the
 * queued script jobs it reaches, refuses every new one (manual, free-form, the edition's saved scripts, library runs, bulk runs, approved runs, schedules) and never
 * delivers one; check-ins, monitoring, metrics, inventory, non-script jobs and reports keep working. Suspend and resume need `rmm.exec.suspend`, are tenant-isolated
 * and write structured audit events.
 */
final class ExecutionSuspensionTest extends AutomationTestCase
{
    private const CLIENT_ADMIN_A = 20;
    private const CLIENT_ADMIN_B = 21;

    private MysqliDatabase $auditDb;
    private ?\mysqli $auditConn = null;
    private int $site = 0;
    /** @var array<string,int> name => device id */
    private array $d = [];
    /** @var array<string,string> name => device token */
    private array $t = [];
    private RmmPrincipal $adminA;
    private RmmPrincipal $adminB;

    protected function makeHarness(): RmmHarness
    {
        $this->bus = new InMemoryRmmEvents();
        $m = ScratchDb::connect();
        $this->assertNotNull($m);
        $this->auditConn = $m;
        $this->auditDb = new MysqliDatabase($m);
        (new Migration0001AuditEvents())->up($this->auditDb);
        $this->auditDb->execute('DELETE FROM audit_events');
        $run = [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED];
        $policy = new AllowUsersPolicy([
            1 => true,
            10 => [...$run, RmmAbility::JOB_RUN_SCRIPT],
            11 => [...$run, RmmAbility::JOB_APPROVE],
            13 => [...$run, RmmAbility::JOB_APPROVE],
            12 => [RmmAbility::DEVICE_VIEW],
            16 => [...$run, RmmAbility::JOB_APPROVE, RmmAbility::DEVICE_MANAGE],
            self::CLIENT_ADMIN_A => true,
            self::CLIENT_ADMIN_B => true,
        ]);

        return new RmmHarness(null, null, ['allow_linux' => true, 'audit_service' => new AuditService($this->auditDb, new NullRequestContext())], false, null, $policy, null, $this->bus);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->h->tenancy->restrictUser(self::CLIENT_ADMIN_A, [$this->h->clientA]);
        $this->h->tenancy->restrictUser(self::CLIENT_ADMIN_B, [$this->h->clientB]);
        $this->adminA = new RmmPrincipal(self::CLIENT_ADMIN_A, 'Admin A');
        $this->adminB = new RmmPrincipal(self::CLIENT_ADMIN_B, 'Admin B');
        $this->site = $this->h->tenancy->addLocation($this->h->clientA);
        foreach (['a1' => [null, 'linux'], 'a2' => [null, 'linux'], 'b1' => [$this->h->clientB, 'linux'], 'w1' => [null, 'windows']] as $n => [$client, $os]) {
            [$this->d[$n], $this->t[$n]] = $this->device(strtoupper($n), $client, $os);
        }
        $this->h->q("UPDATE endpoint_agent_devices SET location_id = {$this->site} WHERE device_id = {$this->d['a1']}");
    }

    protected function tearDown(): void
    {
        $this->auditConn?->close();
        parent::tearDown();
    }

    private function actions(): SuspensionActions
    {
        return $this->h->module->suspensionActions();
    }

    /** @param array<string,mixed> $in @return array<string,mixed> the suspension */
    private function suspend(array $in, ?RmmPrincipal $who = null): array
    {
        $r = $this->actions()->suspend($who ?? $this->admin, $in + ['reason' => 'incident 42']);
        $this->assertSame([true, 201, 'suspended'], [$r->ok, $r->http, $r->code], $r->message);

        return $r->data['suspension'];
    }

    private function queue(string $dev, string $script = 'uptime'): string
    {
        $r = $this->h->module->technician()->submitJob($this->tech, $this->d[$dev], ['type' => $dev === 'w1' ? 'powershell' : 'shell', 'script' => $script]);
        $this->assertSame(201, $r->http, $r->message);

        return (string) $r->data['job_id'];
    }

    /** @return array{0:?string,1:?string} state, reason */
    private function job(string $id): array
    {
        $r = $this->h->rows("SELECT state, reason FROM endpoint_agent_jobs WHERE job_id = '$id'")[0] ?? null;

        return [$r['state'] ?? null, $r['reason'] ?? null];
    }

    private function trySubmit(string $dev): \RivetCore\Rmm\Technician\ActionResult
    {
        return $this->h->module->technician()->submitJob($this->tech, $this->d[$dev], ['type' => $dev === 'w1' ? 'powershell' : 'shell', 'script' => 'uptime']);
    }

    /** @return list<array<string,mixed>> */
    private function events(string $type): array
    {
        $out = [];
        foreach ($this->auditDb->fetchAll('SELECT * FROM audit_events WHERE event_type = ? ORDER BY audit_id', [$type]) as $r) {
            $r['metadata'] = json_decode((string) $r['metadata_json'], true);
            $out[] = $r;
        }

        return $out;
    }

    // ------------------------------------------------------------------ every scope level

    /** @return array<string,array{0:string,1:list<string>,2:list<string>}> scope => [type, devices reached, devices not reached] */
    public static function scopes(): array
    {
        return [
            'instance' => ['instance', ['a1', 'a2', 'b1', 'w1'], []],
            'client' => ['client', ['a1', 'a2', 'w1'], ['b1']],
            'site' => ['site', ['a1'], ['a2', 'b1', 'w1']],
            'group' => ['group', ['a2', 'b1'], ['a1', 'w1']],
            'device' => ['device', ['a2'], ['a1', 'b1', 'w1']],
        ];
    }

    /**
     * @param list<string> $reached
     * @param list<string> $spared
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('scopes')]
    public function testEachScopeLevelCancelsQueuedScriptJobsAndRefusesNewOnes(string $type, array $reached, array $spared): void
    {
        $queued = [];
        foreach (array_merge($reached, $spared) as $n) {
            $queued[$n] = $this->queue($n);
        }
        $collect = $this->h->module->technician()->submitJob($this->tech, $this->d[$reached[0]], ['type' => 'collect'])->data['job_id'];
        $in = ['scope_type' => $type];
        if ($type === 'client') {
            $in['scope_id'] = $this->h->clientA;
        } elseif ($type === 'site') {
            $in += ['scope_id' => $this->site, 'client_id' => $this->h->clientA];
        } elseif ($type === 'group') {
            $g = $this->h->module->groups()->create('Incident group');
            $this->h->module->groups()->addDevices((int) $g['group_id'], [$this->d['a2']]);
            $tag = $this->tagDevice($this->d['b1'], 'compromised');
            $this->h->module->groups()->setTags((int) $g['group_id'], [$tag]);   // membership by tag counts too
            $in['scope_id'] = (int) $g['group_id'];
        } elseif ($type === 'device') {
            $in['scope_id'] = $this->d['a2'];
        }
        $r = $this->actions()->suspend($this->admin, $in + ['reason' => 'incident 42']);
        $this->assertSame([true, 201], [$r->ok, $r->http], $r->message);
        $this->assertSame(count($reached), $r->data['cancelled_jobs']);
        $s = $r->data['suspension'];
        $this->assertSame([$type, true, count($reached)], [$s['scope_type'], $s['active'], $s['cancelled_jobs']]);

        foreach ($reached as $n) {
            $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($queued[$n]), "$type: the queued script job of $n is cancelled");
            $res = $this->trySubmit($n);
            $this->assertSame([false, 409, 'suspended', $s['suspension_id']], [$res->ok, $res->http, $res->code, $res->data['suspension_id'] ?? null], "$type: a new script job for $n is refused");
            $this->assertTrue($this->h->module->devices()->find($this->d[$n]) !== null);
            $this->assertTrue($this->actions()->deviceState($this->admin, $this->d[$n])->data['suspended'], "$type: $n reads as suspended");
        }
        foreach ($spared as $n) {
            $this->assertSame(['queued', null], $this->job($queued[$n]), "$type: $n is outside the scope");
            $this->assertSame(201, $this->trySubmit($n)->http, "$type: $n still runs scripts");
            $this->assertFalse($this->actions()->deviceState($this->admin, $this->d[$n])->data['suspended']);
        }
        $this->assertSame(['queued', null], $this->job((string) $collect), 'a non-script job is never cancelled');

        // lifting restores new runs (cancelled jobs stay cancelled)
        $l = $this->actions()->resume($this->admin, (int) $s['suspension_id'], ['reason' => 'contained']);
        $this->assertSame([true, 200, 'resumed', false], [$l->ok, $l->http, $l->code, $l->data['suspension']['active']]);
        foreach ($reached as $n) {
            $this->assertSame(201, $this->trySubmit($n)->http, "$type: $n runs scripts again");
            $this->assertSame('cancelled', $this->job($queued[$n])[0]);
        }
    }

    /** Red team 2026-12-06 (core-exec Medium): a job already delivered to the agent is not marked cancelled (the agent still runs it); it is reported as delivered and its result is accepted. */
    public function testAJobAlreadyDeliveredToTheAgentIsNotCancelledAndItsResultIsAccepted(): void
    {
        $delivered = $this->queue('a1');
        $this->queue('a2');
        [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertSame([200, [$delivered]], [$c, array_column($j['jobs'], 'job_id')], 'the agent now holds the job');
        $fresh = $this->queue('a1');   // created after the poll: not delivered
        $r = $this->actions()->suspend($this->admin, ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'incident 42']);
        $this->assertSame(201, $r->http, $r->message);
        $this->assertSame([2, 1], [$r->data['cancelled_jobs'], $r->data['delivered_jobs']], 'the undelivered jobs are cancelled, the delivered one is counted apart');
        $this->assertSame(['queued', SuspensionStore::JOB_REASON_DELIVERED], $this->job($delivered), 'it is not recorded as cancelled (the agent may start it) but fenced');
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($fresh));
        $this->assertStringContainsString('1 already delivered to an agent and may still run', json_encode($this->h->audit->records()) ?: '');
        $ev = $this->events('rmm.exec.suspended');
        $this->assertSame([2, 1], [$ev[0]['metadata']['cancelled_jobs'], $ev[0]['metadata']['delivered_jobs']]);
        // Round 3: the agent's `running` report is the start gate: a definitive 409, the job ends cancelled by the suspension and the agent does not launch it.
        $this->assertSame(409, $this->h->call('POST', 'agent_jobs', ['job_id' => $delivered, 'attempt' => 1, 'state' => 'running'], $this->t['a1'])[0]);
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($delivered));
    }

    /** The agent that polls again while suspended is not handed the held job and it is not cancelled behind its back. */
    public function testASuspendedDeviceDoesNotCancelADeliveredJobAtTheNextPoll(): void
    {
        $delivered = $this->queue('a1');
        $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertNotNull($this->h->module->suspensions()->insert('device', $this->d['a1'], $this->h->clientA, 'race', 1));
        $this->h->q("UPDATE endpoint_agent_jobs SET last_offered_at = '2000-01-01 00:00:00' WHERE job_id = '$delivered'");   // ack window over: it is a re-offer candidate
        [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertSame([200, []], [$c, $j['jobs']], 'not sent again');
        $this->assertSame(['queued', SuspensionStore::JOB_REASON_DELIVERED], $this->job($delivered), 'and not cancelled');
    }

    /** Round 2 (code review, Medium): lifting the suspension must not re-send a job the agent already held, with a new signature and no requester re-check. */
    public function testAFencedDeliveredJobIsNeverSentAgainAfterTheSuspensionIsLifted(): void
    {
        $delivered = $this->queue('a1');
        $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $s = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']]);
        $this->assertSame(['queued', SuspensionStore::JOB_REASON_DELIVERED], $this->job($delivered));
        $this->assertTrue($this->actions()->resume($this->admin, (int) $s['suspension_id'], ['reason' => 'contained'])->ok);
        $this->h->q("UPDATE endpoint_agent_jobs SET last_offered_at = '2000-01-01 00:00:00' WHERE job_id = '$delivered'");
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertSame([], $j['jobs'], 'not re-sent after the lift');
        [, , $ck] = $this->h->checkin($this->t['a1']);
        $this->assertSame(0, $ck['jobs_pending'], 'and not counted as pending');
        // the agent's start gate still answers 409 after the lift: the job is cancelled, never run
        $this->assertSame(409, $this->h->call('POST', 'agent_jobs', ['job_id' => $delivered, 'attempt' => 1, 'state' => 'running'], $this->t['a1'])[0]);
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($delivered));
    }

    /** Round 4 (L3): an agent that ran a fenced or suspended-cancelled job anyway (it never saw the 409) has its result recorded as evidence, audited, not dropped. */
    public function testAResultOfAFencedOrCancelledJobIsRecordedAsRanAfterSuspension(): void
    {
        $a = $this->queue('a1');
        $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $s = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']]);
        $this->assertSame(['queued', SuspensionStore::JOB_REASON_DELIVERED], $this->job($a));
        $this->assertSame(200, $this->h->call('POST', 'agent_jobs', ['job_id' => $a, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => 'ran'], $this->t['a1'])[0]);
        $this->assertSame(['succeeded', 'ran_after_suspension'], $this->job($a));
        $this->assertStringContainsString('Job Ran After Suspension', json_encode($this->h->audit->records()) ?: '');
        // the 409 was seen and lost: the job is cancelled by the suspension, the agent runs it and reports the result
        $b = $this->queue('a2');
        $this->h->call('GET', 'agent_jobs', null, $this->t['a2']);
        $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a2']]);
        $this->assertSame(409, $this->h->call('POST', 'agent_jobs', ['job_id' => $b, 'attempt' => 1, 'state' => 'running'], $this->t['a2'])[0]);
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($b));
        $this->assertSame(200, $this->h->call('POST', 'agent_jobs', ['job_id' => $b, 'attempt' => 1, 'state' => 'failed', 'exit_code' => 1, 'output' => 'ran anyway'], $this->t['a2'])[0]);
        $this->assertSame(['failed', 'ran_after_suspension'], $this->job($b));
    }

    /** Round 5 (HIGH 1): a suspension must hold whatever order the sweep guess and the suspension come in; a swept job never starts during a suspension. */
    public function testASweptJobNeverStartsDuringASuspensionWhicheverCameFirst(): void
    {
        $age = function (string $id): void {
            $this->h->q("UPDATE endpoint_agent_jobs SET offered_count = 9, last_offered_at = '2000-01-01 00:00:00' WHERE job_id = '$id'");
        };
        // A: delivered, then fenced by the suspension, then aged and swept
        $a = $this->queue('a1');
        $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']]);
        $age($a);
        $this->h->module->jobs()->sweep();
        [$ca, , $ba] = $this->h->call('POST', 'agent_jobs', ['job_id' => $a, 'attempt' => 1, 'state' => 'running'], $this->t['a1']);
        $this->assertSame([409, 'start_refused'], [$ca, $ba['code'] ?? null], 'A: the swept, fenced job must not start');
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($a));
        // B: delivered, swept as lost first, the suspension afterwards
        $b = $this->queue('a2');
        $this->h->call('GET', 'agent_jobs', null, $this->t['a2']);
        $age($b);
        $this->h->module->jobs()->sweep();
        $this->assertSame('failed', $this->job($b)[0], 'the sweep guessed first');
        $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a2']]);
        [$cb, , $bb] = $this->h->call('POST', 'agent_jobs', ['job_id' => $b, 'attempt' => 1, 'state' => 'running'], $this->t['a2']);
        $this->assertSame([409, 'start_refused'], [$cb, $bb['code'] ?? null], 'B: the suspension must close the guessed job');
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($b));
    }

    public function testTheUnionOfScopesDecidesAndTheOldestSuspensionIsReported(): void
    {
        $dev = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']]);
        $cli = $this->suspend(['scope_type' => 'client', 'scope_id' => $this->h->clientA]);
        $state = $this->actions()->deviceState($this->admin, $this->d['a1'])->data;
        $this->assertSame([(int) $dev['suspension_id'], (int) $cli['suspension_id']], array_column($state['suspensions'], 'suspension_id'));
        $this->assertTrue($this->actions()->resume($this->admin, (int) $dev['suspension_id'], ['reason' => 'device ok'])->ok);
        $this->assertSame([409, 'suspended', (int) $cli['suspension_id']], [$this->trySubmit('a1')->http, $this->trySubmit('a1')->code, $this->trySubmit('a1')->data['suspension_id']],
            'lifting the device suspension does not undo the client one');
        $this->assertTrue($this->actions()->resume($this->admin, (int) $cli['suspension_id'], ['reason' => 'client ok'])->ok);
        $this->assertSame(201, $this->trySubmit('a1')->http);
    }

    // ------------------------------------------------------------------ queued jobs are never delivered

    public function testAQueuedScriptJobThatSlippedInIsCancelledAtDeliveryNotSent(): void
    {
        $script = $this->queue('a1');
        $collect = (string) $this->h->module->technician()->submitJob($this->tech, $this->d['a1'], ['type' => 'collect'])->data['job_id'];
        // a suspension written straight into the store (as if the job was created while the suspension was being recorded): no cancellation pass ran
        $this->assertNotNull($this->h->module->suspensions()->insert('device', $this->d['a1'], $this->h->clientA, 'race', 1));
        $this->assertSame(['queued', null], $this->job($script));
        [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertSame(200, $c, 'the job fetch itself keeps working');
        $this->assertSame([$collect], array_column($j['jobs'], 'job_id'), 'the collect job is delivered, the script job is not');
        $this->assertSame(['cancelled', SuspensionStore::JOB_REASON], $this->job($script));
        $this->assertStringContainsString('Job Cancelled (Execution Suspended)', json_encode($this->h->audit->records()) ?: '');
        [, , $ck] = $this->h->checkin($this->t['a1']);
        $this->assertSame(0, $ck['jobs_pending'], 'nothing is pending any more');
    }

    public function testEveryCreationPathIsBlocked(): void
    {
        $lib = $this->h->module->scriptActions()->createScript($this->admin, ['name' => 'Fix', 'language' => 'bash', 'body' => "echo fix\n"])->data['script'];
        $ps = $this->h->module->scriptActions()->createScript($this->admin, ['name' => 'PS', 'language' => 'powershell', 'body' => "Get-Date\n", 'requires_approval' => true])->data['script'];
        // an approval asked for before the incident
        $pending = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->d['w1'], ['library_script_id' => $ps['script_id']]);
        $this->assertSame(202, $pending->http);
        // a schedule on client A, due now
        $sched = $this->h->module->scriptActions()->saveSchedule($this->admin, null, ['name' => 'Nightly', 'library_script_id' => $lib['script_id'], 'script_id' => $lib['script_id'],
            'target' => ['type' => 'client', 'id' => $this->h->clientA], 'kind' => 'interval', 'interval_s' => 3600]);
        $this->assertTrue($sched->ok, $sched->message);

        $inst = $this->suspend(['scope_type' => 'instance']);
        $sa = $this->h->module->scriptActions();
        // free-form text, the edition's saved script, a library script on one device
        $this->assertSame([409, 'suspended'], [$this->trySubmit('a1')->http, $this->trySubmit('a1')->code]);
        $saved = $this->h->bridge->addScript('Get-Date');
        $r = $this->h->module->technician()->submitJob($this->tech, $this->d['w1'], ['type' => 'powershell', 'script_id' => $saved]);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code]);
        $r = $sa->runOnDevice($this->tech, $this->d['a1'], ['library_script_id' => $lib['script_id']]);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code]);
        // a run on a target (bulk) and a new approval request
        $r = $sa->runOnTarget($this->tech, ['library_script_id' => $lib['script_id'], 'target' => ['type' => 'all', 'id' => 0]]);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code]);
        $r = $sa->runOnDevice($this->tech, $this->d['w1'], ['library_script_id' => $ps['script_id']]);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code], 'no approval is asked for either');
        // approving the old request is refused and does not use it up
        $r = $sa->decide($this->approver, (int) $pending->data['approval_id'], true);
        $this->assertSame([409, 'suspended'], [$r->http, $r->code]);
        $this->assertSame('pending_approval', $this->h->module->approvals()->get((int) $pending->data['approval_id'])['state']);
        // the scheduler: the run is opened, every device is skipped by the gate, nothing is queued
        $this->setClock(4000);
        $out = $this->h->module->scheduleRunner()->run();
        $this->assertSame(0, $out['jobs_created']);
        $run = $this->h->module->schedules()->runs((int) $sched->data['schedule']['schedule_id'])[0];
        $this->assertSame(2, (int) $run['skipped_gate'], 'the two linked Linux devices of client A (a bash script) are skipped');
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE type IN ('shell','python','powershell') AND state = 'queued'"));

        // a client suspension only: a bulk run on "all" skips client A and runs on client B; an approved run skips the suspended device
        $this->assertTrue($this->actions()->resume($this->admin, (int) $inst['suspension_id'], ['reason' => 'narrowing'])->ok);
        $this->suspend(['scope_type' => 'client', 'scope_id' => $this->h->clientA]);
        $r = $sa->runOnTarget($this->tech, ['library_script_id' => $lib['script_id'], 'target' => ['type' => 'all', 'id' => 0]]);
        $this->assertSame([201, 1, 2], [$r->http, $r->data['created'], $r->data['skipped_suspended']], 'b1 runs, a1 and a2 are skipped');
        $r = $sa->decide($this->approver, (int) $pending->data['approval_id'], true);
        $this->assertTrue($r->ok, $r->message);
        $this->assertSame([0, 1], [$r->data['result']['created'], $r->data['result']['skipped_suspended']]);
        $this->assertStringContainsString('skipped: script execution is suspended', json_encode($this->h->audit->records()) ?: '');
    }

    // ------------------------------------------------------------------ what keeps working

    public function testMonitoringConnectivityReportsAndOtherJobTypesAreUnaffected(): void
    {
        $running = $this->queue('a1');
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertSame($running, $j['jobs'][0]['job_id']);
        $this->assertSame(200, $this->h->call('POST', 'agent_jobs', ['job_id' => $running, 'attempt' => 1, 'state' => 'running'], $this->t['a1'])[0]);

        $this->suspend(['scope_type' => 'instance']);
        $this->assertSame(['running', null], $this->job($running), 'a running job is not touched');
        [$c, , $ck] = $this->h->checkin($this->t['a1'], ['checks' => [['key' => 'disk_c', 'status' => 'ok']], 'metrics' => ['cpu_pct' => 12.5]]);
        $this->assertSame(200, $c, 'check-in');
        $this->assertSame(1, (int) $this->h->one("SELECT COUNT(*) FROM endpoint_agent_checks WHERE device_id = {$this->d['a1']} AND check_key = 'disk_c'"), 'monitoring');
        $this->assertNotEmpty($this->h->metrics->stored(), 'metrics');
        $this->assertSame(200, $this->h->call('POST', 'agent_jobs', ['job_id' => $running, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => 'up 3 days'], $this->t['a1'])[0],
            'the result of a script that was already running is still accepted (the jobs switch would drop it)');
        $this->assertSame('succeeded', $this->job($running)[0]);
        // non-script jobs are created and delivered
        foreach (['collect' => [], 'reboot' => ['delay_s' => 30]] as $type => $params) {
            $r = $this->h->module->technician()->submitJob($this->admin, $this->d['a2'], ['type' => $type, 'params' => $params, 'confirm' => true]);
            $this->assertSame(201, $r->http, $type);
        }
        [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a2']);
        $types = array_column($j['jobs'], 'type');
        sort($types);
        $this->assertSame([200, ['collect', 'reboot']], [$c, $types]);
        [$c, , $r] = $this->h->call('GET', 'agent_update', null, $this->t['a2'], ['arch' => 'amd64', 'version' => '1.0.0']);
        $this->assertNotSame('feature_disabled', $r['code'] ?? null, 'agent updates are not switched off');
        $this->assertNotSame(503, $c);
    }

    public function testAnOldAgentThatAnnouncesNothingSeesTheSameWireAndNoScriptJobWhileSuspended(): void
    {
        $this->checkin($this->t['w1'], null);   // an agent from before capability negotiation
        $id = $this->queue('w1', 'Get-Date');
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['w1']);
        $keys = array_keys($j['jobs'][0]);
        sort($keys);
        $this->assertSame(['attempt', 'device_id', 'expires_at', 'issued_at', 'job_id', 'max_output_bytes', 'params', 'script', 'signature', 'timeout_s', 'type'], $keys, 'nothing new on the wire');
        $this->assertSame($id, $j['jobs'][0]['job_id']);
        $this->h->call('POST', 'agent_jobs', ['job_id' => $id, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => ''], $this->t['w1']);

        $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['w1']]);
        $this->assertNotNull($this->h->module->suspensions()->activeFor('device', $this->d['w1']));
        $row = $this->h->module->devices()->find($this->d['w1']);
        $this->assertNotNull($row);
        $this->assertSame('suspended', $this->h->module->jobs()->create($row, 'powershell', 'Get-Date', [], null, false, 1)['code'] ?? null);
        $collect = (string) $this->h->module->technician()->submitJob($this->tech, $this->d['w1'], ['type' => 'collect'])->data['job_id'];
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['w1']);
        $this->assertSame([$collect], array_column($j['jobs'], 'job_id'));
    }

    // ------------------------------------------------------------------ fail closed

    public function testAnUnreadableStateHoldsScriptJobsAndRefusesNewOnes(): void
    {
        $queued = $this->queue('a1');
        $this->h->q('RENAME TABLE rmm_exec_suspensions TO rmm_exec_suspensions_away');
        try {
            $r = $this->trySubmit('a1');
            $this->assertSame([409, 'suspended', 0], [$r->http, $r->code, $r->data['suspension_id']]);
            $this->assertStringContainsString('could not be read', $r->message);
            [$c, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
            $this->assertSame([200, []], [$c, $j['jobs']]);
            $this->assertSame(['queued', null], $this->job($queued), 'held, not cancelled: nothing is lost');
            $this->assertSame(201, $this->h->module->technician()->submitJob($this->tech, $this->d['a1'], ['type' => 'collect'])->http, 'other job types are unaffected');
        } finally {
            $this->h->q('RENAME TABLE rmm_exec_suspensions_away TO rmm_exec_suspensions');
        }
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t['a1']);
        $this->assertContains($queued, array_column($j['jobs'], 'job_id'), 'delivered once the state can be read again');
    }

    // ------------------------------------------------------------------ permission, tenancy, audit

    public function testSuspendAndResumeNeedTheDedicatedPermissionAndEveryDenialIsAudited(): void
    {
        foreach ([$this->tech, $this->viewer, $this->approver] as $who) {
            $r = $this->actions()->suspend($who, ['scope_type' => 'device', 'scope_id' => $this->d['a1'], 'reason' => 'x']);
            $this->assertSame([403, 'forbidden'], [$r->http, $r->code], $who->userName);
        }
        $this->assertSame([], $this->h->module->suspensions()->page(null, true, null, 10, 0)['items'], 'nothing was written');
        $denied = $this->events(SuspensionActions::EVENT_DENIED);
        $this->assertCount(3, $denied);
        $this->assertSame([10, 'rmm_exec_suspension', 'denied', 'suspend'], [(int) $denied[0]['actor_user_id'], $denied[0]['entity_type'], $denied[0]['action'], $denied[0]['metadata']['operation']]);
        $this->assertStringContainsString('Execution Suspension Denied', json_encode($this->h->audit->records()) ?: '');

        $s = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']]);
        $r = $this->actions()->resume($this->tech, (int) $s['suspension_id'], ['reason' => 'x']);
        $this->assertSame(403, $r->http);
        $this->assertTrue($this->h->module->suspensions()->find((int) $s['suspension_id'])['active']);
        $this->assertSame('resume', $this->events(SuspensionActions::EVENT_DENIED)[3]['metadata']['operation']);
        // the instance needs rmm.admin on top of rmm.exec.suspend
        $this->h->policy instanceof AllowUsersPolicy && $this->h->policy->grant(30, [RmmAbility::DEVICE_VIEW, RmmAbility::EXEC_SUSPEND]);
        $r = $this->actions()->suspend(new RmmPrincipal(30, 'Suspender'), ['scope_type' => 'instance', 'reason' => 'x']);
        $this->assertSame([403, 'forbidden'], [$r->http, $r->code]);
        $r = $this->actions()->suspend(new RmmPrincipal(30, 'Suspender'), ['scope_type' => 'client', 'scope_id' => $this->h->clientB, 'reason' => 'x']);
        $this->assertSame([201, 'suspended'], [$r->http, $r->code], 'the dedicated permission alone is enough for a client');
    }

    /** Red team 2026-12-06 (core-exec Low): a client-limited holder of rmm.exec.suspend cannot lift a suspension an unrestricted administrator placed on their client. */
    public function testAClientLimitedAdministratorCannotLiftAnUnrestrictedAdministratorsSuspension(): void
    {
        $byFleet = $this->suspend(['scope_type' => 'client', 'scope_id' => $this->h->clientA]);
        $r = $this->actions()->resume($this->adminA, (int) $byFleet['suspension_id'], ['reason' => 'trust me']);
        $this->assertSame([403, 'forbidden'], [$r->http, $r->code]);
        $this->assertTrue($this->h->module->suspensions()->find((int) $byFleet['suspension_id'])['active']);
        $this->assertSame('resume', $this->events(SuspensionActions::EVENT_DENIED)[0]['metadata']['operation'], 'the refusal is audited');
        // one the client administrator placed himself, he can lift; the fleet administrator can lift both
        $own = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a2']], $this->adminA);
        $this->assertTrue($this->actions()->resume($this->adminA, (int) $own['suspension_id'], ['reason' => 'ok'])->ok);
        $this->assertTrue($this->actions()->resume($this->admin, (int) $byFleet['suspension_id'], ['reason' => 'contained'])->ok);
        // Round 2: a suspension with no known creator (system, id 0) counts as unrestricted too
        $sys = $this->h->module->suspensions()->insert('client', $this->h->clientA, $this->h->clientA, 'automation', 0);
        $this->assertSame(403, $this->actions()->resume($this->adminA, (int) $sys, ['reason' => 'x'])->http);
    }

    public function testAClientAdministratorCannotSuspendSeeOrResumeAnotherClientsScope(): void
    {
        $sb = $this->suspend(['scope_type' => 'client', 'scope_id' => $this->h->clientB], $this->adminB);
        $siteB = $this->h->tenancy->addLocation($this->h->clientB);
        $before = count($this->events(SuspensionActions::EVENT_DENIED));
        foreach ([
            [['scope_type' => 'client', 'scope_id' => $this->h->clientB], 404],
            [['scope_type' => 'device', 'scope_id' => $this->d['b1']], 404],
            [['scope_type' => 'site', 'scope_id' => $siteB, 'client_id' => $this->h->clientB], 404],
            [['scope_type' => 'site', 'scope_id' => $siteB, 'client_id' => $this->h->clientA], 404],   // a site of B claimed for A
            [['scope_type' => 'client', 'scope_id' => 999999], 404],   // missing looks the same as foreign
            [['scope_type' => 'instance'], 403],
            [['scope_type' => 'group', 'scope_id' => (int) $this->h->module->groups()->create('Fleet')['group_id']], 403],
        ] as [$in, $http]) {
            $r = $this->actions()->suspend($this->adminA, $in + ['reason' => 'x']);
            $this->assertSame($http, $r->http, json_encode($in) ?: '');
        }
        $this->assertCount($before + 2, $this->events(SuspensionActions::EVENT_DENIED), 'the two permission refusals (instance, group) are audited; a 404 writes nothing, like every out-of-scope request');
        $this->assertSame(404, $this->actions()->resume($this->adminA, (int) $sb['suspension_id'], ['reason' => 'x'])->http);
        $this->assertSame(404, $this->actions()->get($this->adminA, (int) $sb['suspension_id'])->http);
        $this->assertSame(404, $this->actions()->deviceState($this->adminA, $this->d['b1'])->http);
        $this->assertTrue($this->h->module->suspensions()->find((int) $sb['suspension_id'])['active']);

        // his own client works, and he sees only it and the instance-wide ones
        $sa = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']], $this->adminA);
        $inst = $this->suspend(['scope_type' => 'instance']);
        $g = $this->suspend(['scope_type' => 'group', 'scope_id' => (int) $this->h->module->groups()->create('G2')['group_id']]);
        $seen = array_column($this->actions()->list($this->adminA, ['include_lifted' => true])->data['data'], 'suspension_id');
        sort($seen);
        $this->assertSame([(int) $sa['suspension_id'], (int) $inst['suspension_id']], $seen);
        $this->assertSame(404, $this->actions()->get($this->adminA, (int) $g['suspension_id'])->http, 'a group spans clients');
        $this->assertSame(403, $this->actions()->resume($this->adminA, (int) $inst['suspension_id'], ['reason' => 'x'])->http, 'nor can he lift the instance');
        $this->assertSame(4, $this->actions()->list($this->admin)->data['total']);
        $this->assertTrue($this->actions()->resume($this->adminA, (int) $sa['suspension_id'], ['reason' => 'mine'])->ok);
    }

    public function testStructuredAuditEventsCarryActorScopeReasonAndCancelledCount(): void
    {
        $this->queue('a1');
        $this->queue('a2');
        $s = $this->suspend(['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => "ransomware\x01 on A"]);
        $this->assertSame('ransomware  on A', $s['reason'], 'control characters are folded');
        $e = $this->events(SuspensionActions::EVENT_SUSPENDED);
        $this->assertCount(1, $e);
        $this->assertSame([1, 'rmm_exec_suspension', (string) $s['suspension_id'], 'suspend'], [(int) $e[0]['actor_user_id'], $e[0]['entity_type'], $e[0]['entity_id'], $e[0]['action']]);
        $this->assertSame(['client', $this->h->clientA, $this->h->clientA, 'ransomware  on A', 2], [$e[0]['metadata']['scope_type'], $e[0]['metadata']['scope_id'], $e[0]['metadata']['client_id'], $e[0]['metadata']['reason'], $e[0]['metadata']['cancelled_jobs']]);
        $this->assertSame(409, $this->actions()->suspend($this->admin, ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'again'])->http, 'one active suspension per scope');
        $this->assertSame((int) $s['suspension_id'], $this->actions()->suspend($this->admin, ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'again'])->data['suspension_id']);

        $this->assertSame(422, $this->actions()->resume($this->admin, (int) $s['suspension_id'], [])->http, 'a resume needs a reason too');
        $this->assertTrue($this->actions()->resume($this->admin, (int) $s['suspension_id'], ['reason' => 'restored from backup'])->ok);
        $e = $this->events(SuspensionActions::EVENT_RESUMED);
        $this->assertSame([1, 'restored from backup', 'ransomware  on A', 2], [(int) $e[0]['actor_user_id'], $e[0]['metadata']['reason'], $e[0]['metadata']['suspended_reason'], $e[0]['metadata']['cancelled_jobs']]);
        $this->assertSame(409, $this->actions()->resume($this->admin, (int) $s['suspension_id'], ['reason' => 'twice'])->http);
        $rec = $this->h->module->suspensions()->find((int) $s['suspension_id']);
        $this->assertSame([false, 1, 'restored from backup'], [$rec['active'], $rec['lifted_by'], $rec['lift_reason']]);
        $text = json_encode($this->h->audit->records()) ?: '';
        $this->assertStringContainsString('Execution Suspended', $text);
        $this->assertStringContainsString('Execution Resumed', $text);
        $this->assertStringNotContainsString('uptime', $text, 'no script text in the audit');
    }

    public function testAResumeIsRefusedWhenItsAuditCannotBeWritten(): void
    {
        $s = $this->suspend(['scope_type' => 'device', 'scope_id' => $this->d['a1']]);
        $this->auditDb->execute('RENAME TABLE audit_events TO audit_events_away');
        try {
            $this->actions()->resume($this->admin, (int) $s['suspension_id'], ['reason' => 'ok']);
            $this->fail('the resume must not pass without its audit');
        } catch (\Throwable) {
            $this->assertTrue($this->h->module->suspensions()->find((int) $s['suspension_id'])['active'], 'still suspended');
        } finally {
            $this->auditDb->execute('RENAME TABLE audit_events_away TO audit_events');
        }
        // a suspension, by contrast, is applied even without its audit row (the record names the actor, time and reason)
        $this->auditDb->execute('RENAME TABLE audit_events TO audit_events_away');
        try {
            $r = $this->actions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->d['a2'], 'reason' => 'audit is down']);
            $this->assertSame(201, $r->http);
        } finally {
            $this->auditDb->execute('RENAME TABLE audit_events_away TO audit_events');
        }
    }

    public function testInvalidRequestsAreRefusedBeforeAnythingIsWritten(): void
    {
        foreach ([
            ['scope_type' => 'tag', 'scope_id' => 1, 'reason' => 'x'],
            ['scope_type' => 'client', 'reason' => 'x'],
            ['scope_type' => 'client', 'scope_id' => -1, 'reason' => 'x'],
            ['scope_type' => 'client', 'scope_id' => $this->h->clientA],
            ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => '   '],
            ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => str_repeat('r', 501)],
            ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'x', 'client_id' => 1],
            ['scope_type' => 'site', 'scope_id' => $this->site, 'reason' => 'x'],
            ['scope_type' => 'instance', 'scope_id' => 5, 'reason' => 'x'],
            ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => 'x', 'enforce' => true],
            ['scope_type' => 'client', 'scope_id' => $this->h->clientA, 'reason' => ['x']],
        ] as $in) {
            $this->assertSame(422, $this->actions()->suspend($this->admin, $in)->http, json_encode($in) ?: '');
        }
        $this->assertSame(0, $this->h->module->suspensions()->page(null, true, null, 10, 0)['total']);
        $this->assertSame(404, $this->actions()->suspend($this->admin, ['scope_type' => 'group', 'scope_id' => 999, 'reason' => 'x'])->http);
        $this->assertSame(404, $this->actions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => 999999, 'reason' => 'x'])->http);
        $this->assertSame(404, $this->actions()->resume($this->admin, 999999, ['reason' => 'x'])->http);
    }
}
