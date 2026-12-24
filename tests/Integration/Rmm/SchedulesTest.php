<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Contracts\ScheduleGateInterface;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Tests\Support\AutomationTestCase;

/** Scheduled scripts: due slots become jobs once, offline-safe, capacity-aware, pinned to an approved version, with a gate for maintenance windows. */
final class SchedulesTest extends AutomationTestCase
{
    private int $d1 = 0;
    private string $t1 = '';
    private int $d2 = 0;
    /** @var array<string,mixed> */
    private array $script = [];

    protected function setUp(): void
    {
        parent::setUp();
        [$this->d1, $this->t1] = $this->device('L-1', null, 'linux');
        [$this->d2] = $this->device('L-2', null, 'linux');
        $this->script = $this->makeScript('Rotate logs');
    }

    /** @param array<string,mixed> $over @return array<string,mixed> */
    private function makeScript(string $name, array $over = []): array
    {
        $r = $this->h->module->scriptActions()->createScript($this->tech, $over + ['name' => $name, 'language' => 'bash', 'body' => "echo rotate\n", 'params' => []]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['script'];
    }

    /** @param array<string,mixed> $over @return array<string,mixed> */
    private function schedule(array $over = []): array
    {
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, $over + ['name' => 'Nightly', 'library_script_id' => $this->script['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA],
            'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['schedule'];
    }

    /** @return array<string,int> */
    private function hk(): array
    {
        return $this->h->module->housekeeping()->run();
    }

    private function jobCount(): int
    {
        return (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs');
    }

    /** @return list<int> device ids inserted directly (a big fleet without enrolling each) */
    private function fleet(int $n, ?int $client = null): array
    {
        $ids = [];
        for ($i = 0; $i < $n; ++$i) {
            $this->h->q(sprintf("INSERT INTO endpoint_agent_devices (install_id, hostname, os, arch, agent_version, asset_id, client_id, link_state, first_seen_at, last_checkin_at)
                VALUES (UUID(), 'F-%d', 'linux', 'amd64', '1.0.0', %d, %d, 'linked', UTC_TIMESTAMP(), UTC_TIMESTAMP())", $i, 9000 + $i, $client ?? $this->h->clientA));
            $ids[] = (int) $this->h->mysqli->insert_id;
        }

        return $ids;
    }

    public function testADueSlotQueuesOneJobPerDeviceOnceAndMovesOn(): void
    {
        $s = $this->schedule();
        $this->assertSame(['interval', 3600, true, 'skip'], [$s['kind'], $s['interval_s'], $s['approved'], $s['overlap']]);
        $out = $this->hk();
        $this->assertSame([1, 1, 2], [$out['schedule_due'], $out['schedule_runs_opened'], $out['schedule_jobs_created']]);
        $this->assertSame(2, $this->jobCount());
        $job = $this->jobs($this->d1)[0];
        $this->assertSame(['shell', "echo rotate\n", 300], [$job['type'], $job['script'], (int) $job['timeout_s']]);
        $x = $this->h->rows("SELECT * FROM rmm_job_extra WHERE job_id = '{$job['job_id']}'")[0];
        $this->assertSame([(int) $s['schedule_id'], 1, (int) $this->script['script_id']], [(int) $x['schedule_id'], (int) $x['script_version'], (int) $x['script_id']]);
        $this->assertNotNull($x['run_id']);
        // the same pass again, and the same slot after a crash that lost nothing: no more jobs
        $this->assertSame(0, $this->hk()['schedule_due']);
        $this->assertSame(2, $this->jobCount());
        $next = $this->h->module->schedules()->get((int) $s['schedule_id']);
        $this->assertGreaterThan(time() + 3000, strtotime((string) $next['next_run_at']));
        $run = $this->h->module->schedules()->runs((int) $s['schedule_id'])[0];
        $this->assertSame(['done', 2], [$run['state'], $run['jobs_created']]);
        $this->assertSame('schedule', $this->bus->of(RmmEvent::SCRIPT_RUN)[0]['origin']);
        // an hour later: the next slot, a new pair of jobs (the old ones are unfinished, but overlap=skip applies per device below)
        $this->h->q('UPDATE endpoint_agent_jobs SET state = "succeeded", finished_at = UTC_TIMESTAMP()');
        $this->setClock(3601);
        $this->assertSame(2, $this->hk()['schedule_jobs_created']);
        $this->assertSame(4, $this->jobCount());
    }

    public function testDeviceAutomationDisabledIsExcludedFromEveryTarget(): void
    {
        $this->h->q("UPDATE endpoint_agent_devices SET device_automation_disabled = 1 WHERE device_id = {$this->d1}");
        $this->schedule(['include_other_rmm' => false]);
        $out = $this->hk();
        $this->assertSame(1, $out['schedule_jobs_created'], 'only d2, d1 is excluded');
        $this->assertCount(0, $this->jobs($this->d1));
        $this->assertCount(1, $this->jobs($this->d2));
    }

    /** rc.38 (security review RC36 M3): the switch is retroactive for what automation queued, leaves a technician's own run alone, and is audited either way. */
    public function testTurningAutomationOffCancelsQueuedScheduledJobsKeepsAManualRunAndAuditsBothFlips(): void
    {
        $this->schedule(['include_other_rmm' => false]);
        $this->hk();   // one scheduled job on each of d1 and d2
        $manual = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->d1, ['library_script_id' => $this->script['script_id']]);
        $this->assertTrue($manual->ok, $manual->message);
        $this->assertCount(2, $this->jobs($this->d1));
        $running = $this->jobs($this->d2)[0]['job_id'];
        $this->h->q("UPDATE endpoint_agent_jobs SET state = 'running' WHERE job_id = '$running'");
        $ds = $this->h->module->deviceService();

        $this->assertTrue($ds->setAutomationDisabled($this->d1, true, 77));
        $this->assertTrue($ds->setAutomationDisabled($this->d2, true, 77));
        $states = array_column($this->h->rows("SELECT j.state, j.reason, (e.schedule_id IS NOT NULL AND e.schedule_id > 0) AS sched FROM endpoint_agent_jobs j JOIN rmm_job_extra e ON e.job_id = j.job_id WHERE j.device_id = {$this->d1} ORDER BY j.created_at, j.job_id"), null);
        $byKind = [];
        foreach ($states as $r) {
            $byKind[(int) $r['sched']] = [$r['state'], $r['reason']];
        }
        $this->assertSame(['cancelled', 'automation_disabled'], $byKind[1], 'the scheduled job was cancelled');
        $this->assertSame('queued', $byKind[0][0], "a technician's deliberate run stays queued");
        $this->assertSame('running', $this->h->one("SELECT state FROM endpoint_agent_jobs WHERE job_id = '$running'"), 'a job that already started is not touched');

        $disabled = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Device Automation Disabled'));
        $this->assertCount(2, $disabled);
        $this->assertStringContainsString('user 77', $disabled[0]['description']);
        $this->assertStringContainsString('1 queued automated job(s) cancelled', $disabled[0]['description']);
        // the same value again changes nothing and writes nothing
        $this->assertTrue($ds->setAutomationDisabled($this->d1, true, 77));
        $this->assertCount(2, array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Device Automation Disabled'));
        // and the way back is audited too
        $this->assertTrue($ds->setAutomationDisabled($this->d1, false, 77));
        $enabled = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Device Automation Enabled'));
        $this->assertCount(1, $enabled);
        $this->assertStringContainsString('user 77', $enabled[0]['description']);
        $this->assertFalse($ds->setAutomationDisabled(999999, true, 77));
    }

    public function testTheTechnicianActionPassesTheUserToTheAuditRow(): void
    {
        $r = $this->h->module->technician()->setAutomationDisabled($this->admin, $this->d1, true);
        $this->assertTrue($r->ok, $r->message);
        $row = array_values(array_filter($this->h->audit->records(), static fn (array $x): bool => $x['action'] === 'Device Automation Disabled'));
        $this->assertCount(1, $row);
        $this->assertStringContainsString('user 1', $row[0]['description']);
    }

    public function testAnIdempotencyKeyStopsAReplayedSlot(): void
    {
        $s = $this->schedule();
        $this->hk();
        $this->assertSame(2, $this->jobCount());
        // simulate the process dying after the jobs were queued but before the schedule moved on: the slot is due again
        $slot = (string) $this->h->one("SELECT slot_at FROM rmm_schedule_runs WHERE schedule_id = {$s['schedule_id']}");
        $this->h->q("UPDATE rmm_schedules SET next_run_at = '$slot' WHERE schedule_id = {$s['schedule_id']}");
        $out = $this->hk();
        $this->assertSame(1, $out['schedule_due']);
        $this->assertSame(2, $this->jobCount(), 'the same slot cannot queue a device twice');
        $this->assertSame(1, (int) $this->h->one('SELECT COUNT(*) FROM rmm_schedule_runs'));
        // and even a lost run record cannot: the per-device key is the guard
        $this->h->q('DELETE FROM rmm_schedule_runs');
        $this->h->q("UPDATE rmm_schedules SET next_run_at = '$slot' WHERE schedule_id = {$s['schedule_id']}");
        $this->hk();
        $this->assertSame(2, $this->jobCount());
    }

    public function testOverlapSkipAndQueue(): void
    {
        $skip = $this->schedule(['name' => 'Skip', 'overlap' => 'skip', 'interval_s' => 600, 'expires_s' => 86400]);
        $this->hk();
        $this->assertSame(2, $this->jobCount());
        $this->setClock(601);
        $out = $this->hk();
        $this->assertSame(0, $out['schedule_jobs_created']);
        $this->assertSame(2, $out['schedule_skipped'], 'the previous run is still queued on both devices');
        $this->assertSame(2, $this->h->module->schedules()->runs((int) $skip['schedule_id'])[0]['skipped_overlap']);
        $this->h->module->schedules()->delete((int) $skip['schedule_id']);
        $this->h->q('DELETE FROM endpoint_agent_jobs');
        $this->h->q('DELETE FROM rmm_job_extra');
        $this->schedule(['name' => 'Queue', 'overlap' => 'queue', 'interval_s' => 600, 'expires_s' => 86400]);
        $this->hk();
        $this->setClock(601);
        $this->assertSame(2, $this->hk()['schedule_jobs_created']);
        $this->assertSame(4, $this->jobCount());
    }

    public function testAnOfflineDeviceGetsItsJobWhenItReturnsAndRunsItOnce(): void
    {
        $this->schedule(['expires_s' => 86400]);
        $this->hk();
        $this->setClock(7200);   // two hours offline
        $this->h->module->jobs()->sweep();
        $this->assertSame('queued', $this->jobs($this->d1)[0]['state'], 'a job of the global one-hour expiry would be gone by now');
        $this->checkin($this->t1);
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $this->t1);
        $this->assertCount(1, $j['jobs']);
        $id = $j['jobs'][0]['job_id'];
        $this->h->call('POST', 'agent_jobs', ['job_id' => $id, 'attempt' => 1, 'state' => 'running'], $this->t1);
        $this->h->call('POST', 'agent_jobs', ['job_id' => $id, 'attempt' => 1, 'state' => 'succeeded', 'exit_code' => 0, 'output' => 'rotated'], $this->t1);
        [, , $again] = $this->h->call('GET', 'agent_jobs', null, $this->t1);
        $this->assertSame([], $again['jobs']);
        $this->assertSame(1, count($this->jobs($this->d1)), 'the next slot has not come, so the device has had exactly one job');
    }

    public function testAJobExpiresWithTheScheduleWindow(): void
    {
        $this->schedule(['expires_s' => 600]);
        $this->hk();
        $this->setClock(700);
        $this->h->module->jobs()->sweep();
        $this->assertSame('expired', $this->jobs($this->d1)[0]['state']);
    }

    public function testDowntimeIsNotMadeUpForWithABurst(): void
    {
        $s = $this->schedule(['interval_s' => 86400, 'expires_s' => 3600]);
        $this->setClock(3 * 86400 + 600);   // the cron did not run for three days
        $out = $this->hk();
        $this->assertSame([1, 1], [$out['schedule_due'], $out['schedule_runs_missed']]);
        $this->assertSame(0, $this->jobCount());
        $this->assertSame('missed', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $next = strtotime((string) $this->h->module->schedules()->get((int) $s['schedule_id'])['next_run_at']);
        $this->assertGreaterThan(time() + 3 * 86400 + 600 - 86400, $next, 'the next slot is after now, not three slots of backlog');
        $this->assertSame(0, $this->hk()['schedule_due']);
    }

    public function testCronSchedules(): void
    {
        $s = $this->schedule(['kind' => 'cron', 'cron' => '*/10 * * * *', 'interval_s' => null, 'name' => 'Cron']);
        $this->assertSame('*/10 * * * *', $s['cron']);
        $next = strtotime((string) $s['next_run_at']);
        $this->assertSame(0, $next % 600);
        $this->assertGreaterThan(time(), $next);
        $this->assertSame(0, $this->hk()['schedule_due']);
        $this->setClock(601);
        $this->assertSame(2, $this->hk()['schedule_jobs_created']);
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, (int) $s['schedule_id'], ['cron' => '0 25 * * *']);
        $this->assertSame(422, $r->http);
    }

    public function testJitterSpreadsTheDevicesOverTheWindow(): void
    {
        $this->fleet(30);
        $s = $this->schedule(['jitter_s' => 600, 'expires_s' => 7200]);
        $out = $this->hk();
        $first = $out['schedule_jobs_created'];
        $this->assertLessThan(32, $first);
        $this->assertSame('running', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state'], 'the run stays open for the whole jitter window');
        $this->setClock(300);
        $mid = $this->hk()['schedule_jobs_created'];
        $this->setClock(301);
        $late = $this->hk()['schedule_jobs_created'];
        $this->assertSame(32, $first + $mid + $late, 'every device gets exactly one job');
        $this->assertGreaterThan(0, $mid, 'and not all of them at once');
        $this->assertSame(32, $this->jobCount());
        $this->hk();
        $this->assertSame('done', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $this->assertSame(32, $this->jobCount());
    }

    public function testBigFleetsAreWorkedInBatches(): void
    {
        $this->h->module->settings()->update(['limits_json' => '{"schedule_batch":40}']);
        $this->fleet(98);
        $s = $this->schedule();
        $this->assertSame(40, $this->hk()['schedule_jobs_created']);
        $this->assertSame('running', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $this->assertSame(40, $this->hk()['schedule_jobs_created']);
        $this->assertSame(20, $this->hk()['schedule_jobs_created']);
        $this->assertSame('done', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $this->assertSame(100, $this->jobCount());
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) - COUNT(DISTINCT device_id) FROM endpoint_agent_jobs'), 'one job per device');
    }

    public function testLoadSheddingSlowsAndThenPausesTheScheduler(): void
    {
        // The runner is called directly: housekeeping re-evaluates the level from the real load signals first, which a test cannot hold at a level.
        $this->h->module->settings()->update(['limits_json' => '{"schedule_batch":40}']);
        $this->fleet(78);
        $s = $this->schedule();
        $run = fn (): array => $this->h->module->scheduleRunner()->run();
        $this->h->module->settings()->set(['shed_level' => 3]);
        $out = $run();
        $this->assertSame([1, 1], [$out['runs_opened'], $out['deferred_by_load']]);
        $this->assertSame(0, $this->jobCount(), 'level 3 queues nothing');
        $this->h->module->settings()->set(['shed_level' => 2]);
        $this->assertSame(10, $run()['jobs_created'], 'level 2: a quarter of the batch');
        $this->h->module->settings()->set(['shed_level' => 1]);
        $this->assertSame(20, $run()['jobs_created'], 'level 1: half');
        $this->h->module->settings()->set(['shed_level' => 0]);
        $this->assertSame(40, $run()['jobs_created']);
        $this->assertSame(10, $run()['jobs_created']);
        $this->assertSame('done', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
    }

    public function testTheScriptsSwitchAndTheJobsSwitchGateTheScheduler(): void
    {
        $this->schedule();
        $this->features(['scripts' => false]);
        $out = $this->hk();
        $this->assertArrayNotHasKey('schedule_due', $out);
        $this->assertSame(0, $this->jobCount());
        $this->features(['jobs' => false]);
        $this->assertSame(0, $this->hk()['schedule_jobs_created']);
        $this->features([]);
        $this->assertSame(2, $this->hk()['schedule_jobs_created']);
    }

    public function testTheMaintenanceGateCanSkipAndDefer(): void
    {
        $d1 = $this->d1;
        $gate = new class($d1) implements ScheduleGateInterface {
            public string $mode = 'skip';

            public function __construct(private readonly int $device)
            {
            }

            public function decide(array $device, array $schedule, int $slotTimestamp): string
            {
                return (int) $device['device_id'] === $this->device ? $this->mode : self::RUN;
            }
        };
        $this->h->module->setScheduleGate($gate);
        $s = $this->schedule(['expires_s' => 600]);
        $out = $this->hk();
        $this->assertSame([1, 1], [$out['schedule_jobs_created'], $out['schedule_skipped']]);
        $this->assertSame([], $this->jobs($this->d1), 'skipped for this slot');
        $this->assertSame(1, $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['skipped_gate']);

        // deferred: nothing now, the run stays open, and it is asked again
        $this->h->module->schedules()->delete((int) $s['schedule_id']);
        $this->h->q('DELETE FROM rmm_job_extra');
        $this->h->q('DELETE FROM endpoint_agent_jobs');
        $gate->mode = 'defer';
        $s = $this->schedule(['name' => 'Deferred', 'expires_s' => 600]);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertCount(1, $this->jobs($this->d2));
        $this->assertSame('running', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $gate->mode = 'run';
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1), 'the maintenance window ended: it runs');
        $this->assertSame('done', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        // a deferral that never ends is dropped when the run window closes
        $gate->mode = 'defer';
        $this->h->module->schedules()->delete((int) $s['schedule_id']);
        $this->h->q('DELETE FROM rmm_job_extra');
        $this->h->q('DELETE FROM endpoint_agent_jobs');
        $s = $this->schedule(['name' => 'Never', 'expires_s' => 600]);
        $this->hk();
        $this->setClock(700);
        $this->hk();
        $this->assertSame('expired', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $this->assertSame([], $this->jobs($this->d1));
    }

    // ------------------------------------------------------------------ archived clients

    public function testAnArchivedClientGetsNoTimedRunAndMissesNothingToMakeUpFor(): void
    {
        [$other] = $this->device('B-1', $this->h->clientB, 'linux');
        $tag = (int) $this->h->module->tags()->create('archived-target')['tag_id'];
        $group = (int) $this->h->module->groups()->create('archived-group')['group_id'];
        $this->h->q("INSERT INTO rmm_device_tags (device_id, tag_id) VALUES ({$this->d1}, $tag)");
        $this->h->q("INSERT INTO rmm_group_devices (group_id, device_id) VALUES ($group, {$this->d1})");
        foreach ([['all', 0], ['client', $this->h->clientA], ['device', $this->d1], ['tag', $tag], ['group', $group]] as $i => [$type, $id]) {
            $this->schedule(['name' => "Target $type", 'target' => ['type' => $type, 'id' => $id], 'expires_s' => 600, 'jitter_s' => $i === 0 ? 300 : 0]);
        }
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->hk();
        $this->setClock(301);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertSame([], $this->jobs($this->d2));
        $this->assertCount(1, $this->jobs($other), 'the other client is not affected');
        // the times that passed are over: nothing runs when the client is active again, until the next time
        $this->setClock(3 * 3600);
        $this->hk();
        $this->setClock(10);
        $this->hk();
        $this->h->tenancy->unarchiveClient($this->h->clientA);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->setClock(3700);
        $this->hk();
        $this->assertNotSame([], $this->jobs($this->d1), 'the next time runs again');
    }

    public function testARunThatIsStillOpenDoesNotCatchUpWhenTheClientIsActiveAgain(): void
    {
        [$other] = $this->device('B-1', $this->h->clientB, 'linux');
        $gate = new class($other) implements ScheduleGateInterface {
            public function __construct(private readonly int $device)
            {
            }

            public function decide(array $device, array $schedule, int $slotTimestamp): string
            {
                return (int) $device['device_id'] === $this->device ? self::DEFER : self::RUN;
            }
        };
        $this->h->module->setScheduleGate($gate);
        $s = $this->schedule(['target' => ['type' => 'all'], 'expires_s' => 600]);
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->hk();
        $this->assertSame('running', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $this->h->tenancy->unarchiveClient($this->h->clientA);
        $this->hk();
        $this->assertSame(0, $this->jobCount());
    }

    public function testAJobThatHasNotStartedWhenTheClientIsArchivedIsCancelledARunningOneIsNot(): void
    {
        $this->schedule(['expires_s' => 86400]);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
        $this->h->q("UPDATE endpoint_agent_jobs SET state = 'running', offered_count = 1, started_at = UTC_TIMESTAMP() WHERE device_id = {$this->d2}");
        $this->h->tenancy->archiveClient($this->h->clientA);
        $r = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->d1, ['library_script_id' => $this->script['script_id']]);
        $this->assertTrue($r->ok, 'a person still starts a script on one computer: ' . $r->message);
        $this->hk();
        $this->assertSame([['cancelled', 'client_archived'], ['queued', null]], array_map(static fn (array $j): array => [$j['state'], $j['reason']], $this->h->rows("SELECT j.state, j.reason FROM endpoint_agent_jobs j JOIN rmm_job_extra e ON e.job_id = j.job_id
            WHERE j.device_id = {$this->d1} ORDER BY e.schedule_id IS NULL")), 'the scheduled job ends, the one a person started stays');
        $this->assertSame('running', $this->jobs($this->d2)[0]['state']);
    }

    public function testABulkRunLeavesArchivedClientsOutAndOneNamedComputerStaysPossible(): void
    {
        [$other] = $this->device('B-1', $this->h->clientB, 'linux');
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->h->module->activeSelection()->forget();
        $run = fn (array $target) => $this->h->module->scriptActions()->runOnTarget($this->admin, ['library_script_id' => $this->script['script_id'], 'target' => $target]);
        $r = $run(['type' => 'all']);
        $this->assertSame([201, 1, 1], [$r->http, $r->data['device_count'], $r->data['created']]);
        $this->assertCount(1, $this->jobs($other));
        $this->assertSame(422, $run(['type' => 'client', 'id' => $this->h->clientA])->http);
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertSame(201, $run(['type' => 'device', 'id' => $this->d1])->http);
        $this->assertCount(1, $this->jobs($this->d1));
    }

    public function testTheStateOfTheSchedulersSaysWhatIsStoppedAndSinceWhen(): void
    {
        $state = function (): array {
            [$c, $j] = $this->h->tech('GET', ['schedules', 'state'], $this->viewer);
            $this->assertSame(200, $c);
            $this->assertSame($this->h->module->schedulerWatch()->state(), $j);

            return $j;
        };
        $this->assertSame(['last_pass_at' => null, 'archived_unknown' => [], 'start_notices' => []], $state());
        $this->h->module->scheduleRunner()->run();
        $this->assertNotNull($state()['last_pass_at']);
        $this->h->q("INSERT INTO rmm_scheduler_watch (id, last_pass_at) VALUES (2, '2026-01-02 03:04:05'), (3, '2026-01-02 03:04:06')");
        $this->assertSame([['part' => 'scripts', 'since' => \RivetCore\Rmm\Support\Sql::iso('2026-01-02 03:04:05'),
            'text' => 'Script schedules are stopped for every client: it cannot be determined which client is archived.']], $state()['archived_unknown'], 'automatic updates are switched off here, so their old note means nothing');
        $this->assertSame(405, $this->h->tech('POST', ['schedules', 'state'], $this->admin, [])[0]);
    }

    public function testNothingIsQueuedWhileTheArchivedClientsAreUnknown(): void
    {
        $tenancy = new class extends \RivetCore\Testing\InMemoryRmmTenancy {
            public bool $down = true;

            public function archivedClientIds(): array
            {
                return $this->down ? throw new \RuntimeException('no answer') : [];
            }
        };
        $this->schedule();
        $m = $this->h->module;
        $runner = new \RivetCore\Rmm\Scripts\ScheduleRunner($m->sql(), $m->settings(), $m->scripts(), $m->scriptRunner(), new \RivetCore\Rmm\Scripts\TargetResolver($m->sql(), $tenancy, new \RivetCore\Rmm\Read\ActiveSelection($tenancy)), $m->jobExtras(), audit: $this->h->audit);
        $lines = fn (): array => array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Archived Clients Unknown'));
        $log = ini_set('error_log', '/dev/null');
        for ($i = 0; $i < 3; ++$i) {
            $out = $runner->run();
            $this->assertSame([0, 1, 0], [$out['runs_opened'], $out['archived_unknown'], $this->jobCount()]);
            $this->assertCount(1, $lines(), 'one line when it begins, not one per pass');
        }
        $this->assertStringContainsString('Script schedules are stopped for ALL clients', $lines()[0]['description']);
        $this->assertStringNotContainsString('no answer', $lines()[0]['description']);
        $tenancy->down = false;
        $out = $runner->run();
        $this->assertSame([2, 0], [$out['jobs_created'], $out['archived_unknown']], 'the time was still due');
        $tenancy->down = true;
        $runner->run();
        ini_set('error_log', (string) $log);
        $this->assertCount(2, $lines(), 'it began again');
    }

    // ------------------------------------------------------------------ why nobody ran

    /** One computer per reason, all in one group; returns the group id. The two Linux computers of the fixture are not in it. */
    private function mixedGroup(): int
    {
        $group = (int) $this->h->module->groups()->create('Mixed')['group_id'];
        $n = 0;
        $add = function (string $set, ?int $client = null) use ($group, &$n): int {
            [$id] = $this->fleet(1, $client);
            $this->h->q("UPDATE endpoint_agent_devices SET hostname = 'M-" . ++$n . "'" . ($set === '' ? '' : ", $set") . " WHERE device_id = $id");
            $this->h->q("INSERT INTO rmm_group_devices (group_id, device_id) VALUES ($group, $id)");

            return $id;
        };
        $add('revoked_at = UTC_TIMESTAMP()');
        $add('retired_at = UTC_TIMESTAMP()');
        $add("link_state = 'pending', asset_id = NULL");
        $add('device_automation_disabled = 1');
        $add('device_automation_disabled = 1');
        $add("os = 'windows'");
        $add('device_automation_disabled = 1', $this->h->clientB);
        $archived = $this->h->tenancy->addClient('Former');
        $add('', $archived);
        $this->h->tenancy->archiveClient($archived);
        $this->h->module->activeSelection()->forget();

        return $group;
    }

    /** @param list<array{reason:string,count:int,text:string}> $reasons @return array<string,int> */
    private static function counts(array $reasons): array
    {
        return array_column($reasons, 'count', 'reason');
    }

    public function testARunThatReachesNobodySaysWhyWithNumbers(): void
    {
        $group = $this->mixedGroup();
        $in = ['library_script_id' => $this->script['script_id'], 'target' => ['type' => 'group', 'id' => $group], 'include_other_rmm' => false];
        $r = $this->h->module->scriptActions()->runOnTarget($this->admin, $in);
        $this->assertSame([422, 'invalid', 'No device of this target can run that script. 3 managed by another RMM left out (include_other_rmm is false).'], [$r->http, $r->code, $r->message], 'code and message as before');
        $this->assertSame(['not_enrolled' => 2, 'not_linked' => 1, 'archived_client' => 1, 'automation_disabled' => 3, 'wrong_os' => 1], self::counts($r->data['reasons']));
        $this->assertSame('No computer of this target can run the script: 2 are no longer enrolled, 1 is not linked to an asset, 1 belongs to an archived client, 3 are managed by another RMM, 1 has an operating system this script is not for.', $r->data['detail']);

        // a person of client B hears of the one computer there and nothing of the others
        $r = $this->h->module->scriptActions()->runOnTarget($this->scoped, $in);
        $this->assertSame([422, ['automation_disabled' => 1]], [$r->http, self::counts($r->data['reasons'])]);
        $this->h->q("DELETE gd FROM rmm_group_devices gd JOIN endpoint_agent_devices d ON d.device_id = gd.device_id WHERE d.client_id = {$this->h->clientB}");
        $r = $this->h->module->scriptActions()->runOnTarget($this->scoped, $in);
        $this->assertSame([422, [], 'No computer of this target can run the script.', 'No device of this target can run that script.'], [$r->http, $r->data['reasons'], $r->data['detail'], $r->message], 'no number and no hint');
        // included, as a run is by default, they run and are no reason
        $why = $this->h->module->targets()->explain('group', $group, null, ['linux'], 'shell', 'system', false, true);
        $this->assertSame([2, '', false], [$why['can_run'], $why['text'], isset(self::counts($why['reasons'])['automation_disabled'])]);
    }

    public function testSuspendedComputersAndOldAgentsAreNamedWhenNothingWasQueued(): void
    {
        $s = $this->h->module->suspensions()->insert('device', $this->d1, $this->h->clientA, 'test', 1);
        $this->assertNotNull($s);
        $run = fn (array $over = []) => $this->h->module->scriptActions()->runOnTarget($this->admin, $over + ['library_script_id' => $this->script['script_id'], 'target' => ['type' => 'device', 'id' => $this->d1]]);
        $r = $run();
        $this->assertSame([201, 0, ['suspended' => 1]], [$r->http, $r->data['created'], self::counts($r->data['reasons'])]);
        $this->assertStringContainsString('1 is suspended from running scripts', $r->data['detail']);
        $this->h->module->suspensions()->lift($s, 1, 'over');
        $r = $run(['execution_context' => 'restricted']);
        $this->assertSame([0, ['agent_too_old' => 1]], [$r->data['created'], self::counts($r->data['reasons'])]);
        $r = $run();
        $this->assertSame([1, false], [$r->data['created'], isset($r->data['reasons'])], 'nothing to explain');
    }

    public function testTheScheduleSaysWhyNobodyRan(): void
    {
        $s = $this->schedule(['target' => ['type' => 'group', 'id' => $this->mixedGroup()], 'include_other_rmm' => false]);
        $id = (int) $s['schedule_id'];
        $svc = $this->h->module->schedules();
        $this->assertNull($svc->lastResult($id), 'it never ran');
        $this->hk();
        $r = $svc->lastResult($id);
        $this->assertSame([0, 0, 3], [$r['jobs_created'], $r['can_run'], self::counts($r['reasons'])['automation_disabled']]);
        $this->assertStringStartsWith('No computer of this target can run the script: 2 are no longer enrolled,', $r['text']);
        $this->assertSame(['automation_disabled' => 1], self::counts($svc->lastResult($id, [$this->h->clientB])['reasons']));
        $this->assertSame([], $svc->lastResult($id, [])['reasons']);
        // the archived client also counts for a schedule on one computer
        $this->h->tenancy->archiveClient($this->h->clientA);
        $s = $this->schedule(['name' => 'One', 'target' => ['type' => 'device', 'id' => $this->d1]]);
        $this->hk();
        $this->assertSame(['archived_client' => 1], self::counts($svc->lastResult((int) $s['schedule_id'])['reasons']));
    }

    // ------------------------------------------------------------------ what a schedule is pinned to

    public function testALaterEditOfTheScriptDoesNotChangeWhatTheScheduleRuns(): void
    {
        $this->schedule();
        $this->h->module->scripts()->update((int) $this->script['script_id'], ['body' => "echo version two\n"], 10);
        $this->hk();
        $this->assertSame("echo rotate\n", $this->jobs($this->d1)[0]['script']);
        $this->assertSame(1, (int) $this->h->one('SELECT script_version FROM rmm_job_extra LIMIT 1'));
    }

    public function testAScriptEditedUnderAScheduleStopsIt(): void
    {
        $s = $this->schedule();
        $this->h->q("UPDATE rmm_script_versions SET body = 'rm -rf /', body_sha256 = '" . hash('sha256', 'rm -rf /') . "' WHERE script_id = {$this->script['script_id']}");
        $this->hk();
        $this->assertSame(0, $this->jobCount());
        $this->assertFalse($this->h->module->schedules()->get((int) $s['schedule_id'])['enabled']);
        $this->assertSame('failed', $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['state']);
        $this->assertNotEmpty(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Schedule Stopped'));
    }

    public function testARetiredScriptStopsItsSchedule(): void
    {
        $s = $this->schedule();
        $this->h->module->scriptActions()->retireScript($this->tech, (int) $this->script['script_id']);
        $this->hk();
        $this->assertSame(0, $this->jobCount());
        $this->assertFalse($this->h->module->schedules()->get((int) $s['schedule_id'])['enabled']);
    }

    public function testAScheduleForAScriptThatNeedsApprovalWaitsForIt(): void
    {
        $sec = $this->makeScript('Needs OK', ['requires_approval' => true]);
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, ['name' => 'Gated', 'library_script_id' => $sec['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA],
            'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0]);
        $this->assertSame([true, 201, 'pending_approval'], [$r->ok, $r->http, $r->code]);
        $sid = (int) $r->data['schedule']['schedule_id'];
        $aid = (int) $r->data['approval_id'];
        $this->assertFalse($r->data['schedule']['approved']);
        $this->assertSame(0, $this->hk()['schedule_due'], 'an unapproved schedule is not even due');
        $this->assertSame(0, $this->jobCount());
        $this->assertSame('schedule', $this->h->module->approvals()->get($aid)['kind']);
        $this->assertSame(403, $this->h->module->scriptActions()->decide($this->admin, $aid, true)->http, 'the requester cannot approve it');
        $d = $this->h->module->scriptActions()->decide($this->approver, $aid, true);
        $this->assertSame([true, 'approved'], [$d->ok, $d->code]);
        $this->assertTrue($this->h->module->schedules()->get($sid)['approved']);
        $this->assertSame(2, $this->hk()['schedule_jobs_created']);
        // changing what it runs withdraws the approval
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, $sid, ['target' => ['type' => 'device', 'id' => $this->d1]]);
        $this->assertSame('pending_approval', $r->code);
        $this->assertFalse($this->h->module->schedules()->get($sid)['approved']);
        // renaming it does not
        $d = $this->h->module->scriptActions()->decide($this->approver, (int) $r->data['approval_id'], true);
        $this->assertTrue($d->ok);
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, $sid, ['name' => 'Gated, renamed']);
        $this->assertSame('ok', $r->code);
        $this->assertTrue($this->h->module->schedules()->get($sid)['approved']);
    }

    /** CORE-DS-42: cadence, timeout, expiry, jitter and overlap are part of what was approved; changing one asks again. */
    public function testChangingHowOftenOrHowLongAnApprovedScheduleRunsWithdrawsTheApproval(): void
    {
        $sec = $this->makeScript('Needs OK 2', ['requires_approval' => true]);
        $a = $this->h->module->scriptActions();
        $r = $a->saveSchedule($this->admin, null, ['name' => 'Monthly', 'library_script_id' => $sec['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA], 'kind' => 'cron', 'cron' => '0 0 1 * *']);
        $this->assertSame('pending_approval', $r->code, $r->message);
        $sid = (int) $r->data['schedule']['schedule_id'];
        $this->assertTrue($a->decide($this->approver, (int) $r->data['approval_id'], true)->ok);
        $this->assertTrue($this->h->module->schedules()->get($sid)['approved']);
        foreach ([['kind' => 'interval', 'interval_s' => 60], ['timeout_s' => 5], ['expires_s' => 600], ['jitter_s' => 30], ['overlap' => 'queue']] as $change) {
            $r = $a->saveSchedule($this->admin, $sid, $change);
            $this->assertSame('pending_approval', $r->code, json_encode($change) . ' ' . $r->message);
            $this->assertFalse($this->h->module->schedules()->get($sid)['approved'], json_encode($change));
            $this->assertTrue($a->decide($this->approver, (int) $r->data['approval_id'], true)->ok);
        }
        // the same values again are not a change
        $r = $a->saveSchedule($this->admin, $sid, ['timeout_s' => 5, 'jitter_s' => 30]);
        $this->assertSame('ok', $r->code);
    }

    public function testABigTargetNeedsApprovalToo(): void
    {
        $this->h->module->settings()->update(['limits_json' => '{"approval_bulk_threshold":1}']);
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, ['name' => 'Big', 'library_script_id' => $this->script['script_id'], 'target' => ['type' => 'all'], 'kind' => 'interval', 'interval_s' => 3600]);
        $this->assertSame('pending_approval', $r->code);
        $this->assertSame(2, $r->data['device_count']);
    }

    public function testValidationAndWhoMayManageSchedules(): void
    {
        $a = $this->h->module->scriptActions();
        $base = ['name' => 'V', 'library_script_id' => $this->script['script_id'], 'target' => ['type' => 'all'], 'kind' => 'interval', 'interval_s' => 3600];
        $this->assertSame(403, $a->saveSchedule($this->tech, null, $base)->http);
        $this->assertSame(403, $a->saveSchedule($this->approver, null, $base)->http);
        foreach ([
            [['kind' => 'weekly'], 'kind must be'],
            [['interval_s' => 10], 'interval_s is'],
            [['interval_s' => 'x'], 'whole number'],
            [['kind' => 'cron', 'cron' => 'nonsense'], 'five fields'],
            [['jitter_s' => 99999], 'jitter_s'],
            [['expires_s' => 5], 'expires_s'],
            [['overlap' => 'both'], 'overlap'],
            [['timeout_s' => 0], 'timeout_s'],
            [['target' => ['type' => 'tag', 'id' => 9999]], 'tag does not exist'],
            [['target' => ['type' => 'moon']], 'target.type must be'],
            [['library_script_id' => 9999], 'Script not found'],
            [['name' => ''], 'needs a name'],
            [['params' => ['nope' => 1]], 'Unknown parameter'],
        ] as [$over, $needle]) {
            $r = $a->saveSchedule($this->admin, null, $over + $base);
            $this->assertSame(422, $r->http, json_encode($over) ?: '');
            $this->assertStringContainsString($needle, $r->message);
        }
        $this->assertTrue($a->saveSchedule($this->admin, null, $base)->ok);
        $this->assertSame(422, $a->saveSchedule($this->admin, null, $base)->http, 'duplicate name');
        $this->assertSame(404, $a->saveSchedule($this->admin, 9999, ['name' => 'x'])->http);
        $this->assertSame(403, $a->deleteSchedule($this->tech, 1)->http);
    }

    public function testADestructiveScriptNeedsAnExplicitConfirmation(): void
    {
        $w = $this->makeScript('Wipe', ['destructive' => true]);
        $a = $this->h->module->scriptActions();
        $in = ['name' => 'Wipe it', 'library_script_id' => $w['script_id'], 'target' => ['type' => 'all'], 'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0];
        $this->assertSame(422, $a->saveSchedule($this->admin, null, $in)->http);
        $this->assertTrue($a->saveSchedule($this->admin, null, $in + ['confirm' => true])->ok);
        $this->hk();
        $this->assertSame(1, (int) $this->jobs($this->d1)[0]['destructive']);
    }

    public function testParametersAndFieldPlaceholdersAreResolvedPerDeviceAtRunTime(): void
    {
        $f = $this->h->module->fieldActions()->define($this->admin, ['name' => 'site_code', 'scope' => 'device', 'type' => 'text'])->data['field'];
        $this->h->module->fieldActions()->setValue($this->admin, (int) $f['field_id'], $this->d1, 'NYC');
        $sc = $this->makeScript('Tag it', ['params' => [['name' => 'code', 'type' => 'string', 'required' => true]]]);
        $this->schedule(['library_script_id' => $sc['script_id'], 'params' => ['code' => '{{field.site_code}}']]);
        $out = $this->hk();
        $this->assertSame([1, 1], [$out['schedule_jobs_created'], $out['schedule_skipped']], 'the device without a value is skipped, the other one runs');
        $this->assertSame(['code' => 'NYC'], json_decode((string) $this->jobs($this->d1)[0]['params_json'], true));
        $this->assertSame([], $this->jobs($this->d2));
        $this->assertSame(1, $this->h->module->schedules()->runs((int) $this->h->module->schedules()->all()[0]['schedule_id'])[0]['skipped_other']);
    }

    public function testASecretParameterOfAScheduleMustBeAPlaceholder(): void
    {
        $sc = $this->makeScript('Tok', ['params' => [['name' => 'token', 'type' => 'secret']]]);
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, ['name' => 'T', 'library_script_id' => $sc['script_id'], 'params' => ['token' => 'literal'], 'target' => ['type' => 'all'], 'kind' => 'interval', 'interval_s' => 3600]);
        $this->assertSame(422, $r->http);
        $this->assertStringContainsString('must be a {{field.name}} placeholder', $r->message);
    }

    public function testPerDeviceHistory(): void
    {
        $s = $this->schedule();
        $this->hk();
        foreach ([$this->d1 => 0, $this->d2 => 3] as $dev => $exit) {
            $job = $this->jobs($dev)[0];
            $this->h->q("UPDATE endpoint_agent_jobs SET state = '" . ($exit === 0 ? 'succeeded' : 'failed') . "', exit_code = $exit, started_at = UTC_TIMESTAMP(), finished_at = UTC_TIMESTAMP() WHERE job_id = '{$job['job_id']}'");
        }
        $this->setClock(3601);
        $this->hk();
        $h = $this->h->module->schedules()->history((int) $s['schedule_id']);
        $this->assertCount(4, $h);
        $mine = $this->h->module->schedules()->history((int) $s['schedule_id'], $this->d2);
        $this->assertCount(2, $mine);
        $this->assertSame(['queued', 'failed'], array_column($mine, 'state'));
        $this->assertSame([null, 3], array_column($mine, 'exit_code'));
        $this->assertSame('L-2', $mine[0]['hostname']);
        [$c, $j] = $this->h->tech('GET', ['schedules', (string) $s['schedule_id'], 'history'], $this->viewer, null, ['device_id' => (string) $this->d2]);
        $this->assertSame([200, 2], [$c, count($j['data'])]);
    }

    public function testScopedViewersOnlySeeHistoryOfTheirOwnDevices(): void
    {
        $s = $this->schedule(['target' => ['type' => 'all']]);
        [$b] = $this->device('B-9', $this->h->clientB, 'linux');
        $this->hk();
        [$c, $j] = $this->h->tech('GET', ['schedules', (string) $s['schedule_id'], 'history'], $this->scoped);
        $this->assertSame([200, [$b]], [$c, array_column($j['data'], 'device_id')]);
    }

    public function testTheScheduleRoutes(): void
    {
        [$c, $j] = $this->h->tech('POST', ['schedules'], $this->admin, ['name' => 'Api', 'library_script_id' => $this->script['script_id'], 'target' => ['type' => 'device', 'id' => $this->d1], 'kind' => 'interval', 'interval_s' => 7200]);
        $this->assertSame([201, 1], [$c, $j['device_count']]);
        $id = (string) $j['schedule']['schedule_id'];
        [$c, $j] = $this->h->tech('GET', ['schedules'], $this->viewer);
        $this->assertSame([200, 'Api'], [$c, $j['data'][0]['name']]);
        [$c, $j] = $this->h->tech('GET', ['schedules', $id], $this->viewer);
        $this->assertSame([200, 'Rotate logs'], [$c, $j['schedule']['script_name']]);
        [$c] = $this->h->tech('POST', ['schedules'], $this->tech, ['name' => 'X']);
        $this->assertSame(403, $c);
        [$c, $j] = $this->h->tech('PATCH', ['schedules', $id], $this->admin, ['enabled' => false]);
        $this->assertSame([200, false], [$c, $j['schedule']['enabled']]);
        [$c, $j] = $this->h->tech('GET', ['schedules', $id, 'history'], $this->viewer);
        $this->assertSame([200, []], [$c, $j['data']]);
        [$c] = $this->h->tech('DELETE', ['schedules', $id], $this->admin);
        $this->assertSame(200, $c);
        [$c] = $this->h->tech('GET', ['schedules', $id], $this->viewer);
        $this->assertSame(404, $c);
        [$c] = $this->h->tech('GET', ['schedules', $id, 'history'], $this->viewer);
        $this->assertSame(404, $c);
    }

    public function testOldRunsAndSidecarsArePruned(): void
    {
        $this->schedule();
        $this->hk();
        $this->setClock(400 * 86400);
        $out = $this->hk();
        $this->assertGreaterThan(0, $out['schedule_rows_pruned']);
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_job_extra WHERE created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 200 DAY)'));
    }
}
