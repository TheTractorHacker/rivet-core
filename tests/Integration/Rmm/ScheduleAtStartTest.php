<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Contracts\ScheduleGateInterface;
use RivetCore\Rmm\Migration\Migration0083ScheduleAtStart;
use RivetCore\Tests\Support\AutomationTestCase;

/** Script schedules that also run when a computer starts, from the check-in to the job. The computers are simulated: check-ins with the sample times and uptimes an agent would send. */
final class ScheduleAtStartTest extends AutomationTestCase
{
    private const SECRET_LINE = 'net use k: secret-key-93af';

    private int $d1 = 0;
    private string $t1 = '';
    private int $d2 = 0;
    private string $t2 = '';
    /** @var array<string,mixed> */
    private array $script = [];

    protected function setUp(): void
    {
        parent::setUp();
        [$this->d1, $this->t1] = $this->device('K-1');
        [$this->d2, $this->t2] = $this->device('K-2');
        $r = $this->h->module->scriptActions()->createScript($this->tech, ['name' => 'Kiosk', 'language' => 'powershell', 'body' => self::SECRET_LINE . "\n", 'params' => []]);
        $this->assertTrue($r->ok, $r->message);
        $this->script = $r->data['script'];
    }

    /** @param array<string,mixed> $over @return array<string,mixed> a daily schedule, far from now, that also runs at a start */
    private function schedule(array $over = []): array
    {
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, $over + ['name' => 'Kiosk daily', 'library_script_id' => $this->script['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA],
            'kind' => 'interval', 'interval_s' => 2592000, 'on_start' => true]);
        $this->assertTrue($r->ok, $r->message);
        $this->hk();   // the scheduler tells the check-ins that there is a start schedule

        return $r->data['schedule'];
    }

    /** @return array<string,int> */
    private function hk(): array
    {
        return $this->h->module->housekeeping()->run();
    }

    /** Let time pass with the server running: the scheduler runs every five minutes. */
    private function pass(int $seconds): void
    {
        for ($left = $seconds; $left > 0; $left -= 300) {
            $this->setClock(min(300, $left));
            $this->hk();
        }
    }

    /** @param list<int> $buffered ages in seconds of the older samples @param array<string,mixed> $over */
    private function ci(string $token, int $uptime, array $buffered = [], int $age = 0, array $over = []): void
    {
        $this->h->rateCalls = [];   // the test clock moves, the harness's rate windows do not
        $at = fn (int $age): string => gmdate('Y-m-d\TH:i:s\Z', $this->h->clock->now()->getTimestamp() - $age);
        $this->checkin($token, null, $over + ['collected_at' => $at($age), 'metrics' => ['cpu_pct' => 5.0, 'uptime_s' => $uptime],
            'buffered' => array_map(static fn (int $a): array => ['collected_at' => $at($a), 'metrics' => ['cpu_pct' => 5.0]], $buffered)]);
    }

    /** @return list<string> the state of every job of the device */
    private function states(int $device): array
    {
        return array_column($this->jobs($device), 'state');
    }

    private function finish(int $device, string $state = 'succeeded'): void
    {
        $now = gmdate('Y-m-d H:i:s', $this->h->clock->now()->getTimestamp());
        $this->h->q("UPDATE endpoint_agent_jobs SET state = '$state', started_at = COALESCE(started_at, '$now'), finished_at = '$now' WHERE device_id = $device AND state IN ('queued','running')");
    }

    private function starts(): int
    {
        return (int) $this->h->one("SELECT COUNT(*) FROM rmm_device_starts WHERE kind <> 'up'");
    }

    public function testARebootRunsTheScriptOnThatComputerOnly(): void
    {
        $s = $this->schedule();
        $this->assertSame([true, 'UTC'], [$s['on_start'], $s['timezone']]);
        $this->ci($this->t1, 40000);
        $this->ci($this->t2, 40000);
        $this->pass(300);
        $this->assertSame([[], []], [$this->states($this->d1), $this->states($this->d2)], 'running computers do not start');
        $this->ci($this->t1, 45);
        $this->ci($this->t2, 40300);
        $this->assertSame(1, $this->starts());
        $out = $this->hk();
        $this->assertSame([1, 1, 1], [$out['schedule_starts'], $out['schedule_start_jobs'], $out['schedule_jobs_created']]);
        $this->assertSame([['queued'], []], [$this->states($this->d1), $this->states($this->d2)]);
        $this->assertSame(0, $this->starts());
        // the job carries the pinned version and the run says why it exists
        $job = $this->jobs($this->d1)[0];
        $this->assertSame(['powershell', self::SECRET_LINE . "\n"], [$job['type'], $job['script']]);
        $svc = $this->h->module->schedules();
        $run = $svc->runs((int) $s['schedule_id'])[0];
        $this->assertSame(['start', 'done', 1], [$run['trigger'], $run['state'], $run['jobs_created']]);
        $this->assertSame('start', $svc->history((int) $s['schedule_id'])[0]['trigger']);
        // nothing more from the same start
        $this->finish($this->d1);
        $this->setClock(60);
        $this->ci($this->t1, 105);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
        // the daily time is untouched
        $this->assertSame($s['next_run_at'], $svc->get((int) $s['schedule_id'])['next_run_at']);
    }

    public function testAStartOfAComputerOfAnArchivedClientRunsNothingNowOrLater(): void
    {
        foreach (['client' => $this->h->clientA, 'device' => $this->d1] as $type => $id) {
            $this->schedule(['name' => "On $type", 'target' => ['type' => $type, 'id' => $id]]);
        }
        $this->ci($this->t1, 40000);
        $this->h->tenancy->archiveClient($this->h->clientA);
        $this->pass(300);
        $this->ci($this->t1, 45);
        $this->assertSame(1, $this->starts(), 'the start is noted');
        $this->hk();
        $this->assertSame([[], 0], [$this->jobs($this->d1), $this->starts()]);
        $this->h->tenancy->unarchiveClient($this->h->clientA);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->pass(1200);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertCount(2, $this->jobs($this->d1), 'a new start runs again');
    }

    /** A computer managed by another RMM starts only the schedules that include such computers, also when it is archived and active again in between. */
    public function testAStartFollowsTheSettingForComputersManagedByAnotherRmm(): void
    {
        $on = (int) $this->schedule(['name' => 'With'])['schedule_id'];
        $off = (int) $this->schedule(['name' => 'Without', 'include_other_rmm' => false])['schedule_id'];
        $this->h->q("UPDATE endpoint_agent_devices SET device_automation_disabled = 1 WHERE device_id = {$this->d1}");
        $of = fn (int $device): array => array_map(intval(...), array_column($this->h->rows("SELECT e.schedule_id FROM rmm_job_extra e JOIN endpoint_agent_jobs j ON j.job_id = e.job_id WHERE e.device_id = $device ORDER BY e.schedule_id"), 'schedule_id'));
        $start = function (): void {
            foreach ([$this->t1, $this->t2] as $t) {
                $this->ci($t, 90000);
            }
            $this->pass(1200);
            $this->h->q('DELETE FROM endpoint_agent_jobs');
            $this->h->q('DELETE FROM rmm_job_extra');
            foreach ([$this->t1, $this->t2] as $t) {
                $this->ci($t, 20);
            }
            $this->hk();
        };
        $start();
        $this->assertSame([[$on], [$on, $off]], [$of($this->d1), $of($this->d2)]);
        // switched over: the next start follows
        $a = $this->h->module->scriptActions();
        $this->assertTrue($a->setScheduleOtherRmm($this->admin, $on, false)->ok);
        $this->assertTrue($a->setScheduleOtherRmm($this->admin, $off, true)->ok);
        $start();
        $this->assertSame([[$off], [$on, $off]], [$of($this->d1), $of($this->d2)]);
        // the archived client wins over the setting
        $this->h->tenancy->archiveClient($this->h->clientA);
        $start();
        $this->assertSame([[], []], [$of($this->d1), $of($this->d2)]);
    }

    public function testFastStartupIsAStartAndAShortNetworkDropIsNot(): void
    {
        $this->schedule();
        $this->ci($this->t1, 1000);
        $this->ci($this->t2, 1000);
        $this->pass(600);
        $this->ci($this->t2, 1600);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d2), 'ten minutes without a contact');
        $this->pass(36000);
        $this->ci($this->t1, 1000 + 36600);   // switched off for the night, the uptime ran on
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
    }

    public function testALongConnectionLossOfARunningComputerIsNotAStart(): void
    {
        $this->schedule();
        $this->ci($this->t1, 1000);
        $this->pass(7200);
        $this->ci($this->t1, 1000 + 7200, range(6900, 300, 300));
        $this->assertSame(0, $this->starts());
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        // eight hours: the agent has only its newest samples left (99 besides the latest one, or fewer when they are large)
        $up = 8200;
        foreach ([99, 20] as $left) {
            $this->pass(28800);
            $this->ci($this->t1, $up += 28800, range($left * 60, 60, 60));
            $this->assertSame(0, $this->starts());
        }
    }

    public function testWhenTheServerWasAwayTheFleetHasNotStarted(): void
    {
        $this->schedule();
        $this->ci($this->t1, 1000);
        $this->ci($this->t2, 1000);
        $this->setClock(7200);   // no scheduler pass for two hours: the server was away
        $this->ci($this->t1, 8200);
        $this->ci($this->t2, 90);   // this one really was restarted meanwhile
        $out = $this->hk();
        $this->assertSame([1, 1], [$out['schedule_starts'], $out['schedule_start_jobs']]);
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertCount(1, $this->jobs($this->d2));
        // a night off with a short server update in it is still a start
        $this->finish($this->d2);
        $this->pass(18000);
        $this->setClock(1200);
        $this->pass(18000);
        $this->ci($this->t1, 8200 + 37200);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
    }

    public function testRepeatedRebootsAndAJumpingUptimeAreLimited(): void
    {
        $this->schedule();
        $this->ci($this->t1, 90000);
        for ($i = 0; $i < 60; ++$i) {   // an hour of nonsense, one check-in a minute
            $this->setClock(60);
            $this->ci($this->t1, $i % 2 === 0 ? 5 : 90000);
            $this->hk();
            $this->finish($this->d1);
        }
        $n = count($this->jobs($this->d1));
        $this->assertGreaterThanOrEqual(3, $n);
        $this->assertLessThanOrEqual(4, $n, 'at most one start run in 15 minutes');
    }

    public function testAStartSoonAfterAnotherIsNotLost(): void
    {
        $this->schedule();
        $this->ci($this->t1, 90000);
        $this->setClock(60);
        $this->ci($this->t1, 10);
        $this->hk();
        $this->finish($this->d1, 'failed');   // the computer restarted while the script ran (updates)
        $this->setClock(240);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1), 'too soon');
        $this->assertSame(1, $this->starts(), 'but remembered');
        $this->pass(900);
        $this->assertCount(2, $this->jobs($this->d1));
        $this->assertSame(0, $this->starts());
    }

    public function testAMissedDailyRunThatWaitsServesTheStart(): void
    {
        foreach (['skip', 'queue'] as $overlap) {
            $s = $this->schedule(['name' => "Daily $overlap", 'overlap' => $overlap, 'interval_s' => 86400, 'start_in_s' => 3600, 'expires_s' => 86400, 'target' => ['type' => 'device', 'id' => $this->d1]]);
            $this->ci($this->t1, 90000);
            $this->pass(36000);   // off; the daily run comes after an hour and waits
            $this->assertSame(['queued'], $this->states($this->d1));
            $this->ci($this->t1, 20);
            $out = $this->hk();
            $this->assertSame([1, 0], [$out['schedule_starts'], $out['schedule_start_jobs']], $overlap);
            $this->assertSame(['queued'], $this->states($this->d1), 'no second one');
            $this->assertSame(1, $this->h->module->schedules()->runs((int) $s['schedule_id'])[0]['skipped_overlap']);
            $this->h->module->schedules()->delete((int) $s['schedule_id']);
            $this->h->q('DELETE FROM endpoint_agent_jobs');
        }
    }

    public function testAMissedRunTheComputerAlreadyDidAfterItsStartCountsToo(): void
    {
        $this->schedule(['interval_s' => 86400, 'start_in_s' => 3600, 'expires_s' => 86400]);
        $this->ci($this->t1, 90000);
        $this->pass(36000);
        $this->ci($this->t1, 20);
        $this->setClock(10);
        $this->finish($this->d1);   // fetched, run and reported before the scheduler ran again
        $this->hk();
        $this->assertSame(['succeeded'], $this->states($this->d1));
    }

    public function testAJobTheRestartInterruptedDoesNotSwallowTheStart(): void
    {
        $this->schedule(['interval_s' => 86400, 'start_in_s' => 0]);
        $this->ci($this->t1, 90000);
        $now = gmdate('Y-m-d H:i:s', $this->h->clock->now()->getTimestamp());
        $this->h->q("UPDATE endpoint_agent_jobs SET state = 'running', started_at = '$now' WHERE device_id = {$this->d1}");
        $this->setClock(200);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertSame(['running'], $this->states($this->d1), 'the agent has not reported the interrupted job yet');
        $this->finish($this->d1, 'failed');
        $this->hk();
        $this->assertCount(2, $this->jobs($this->d1));
    }

    public function testOutsideTheTargetNothingRuns(): void
    {
        [$b, $tb] = $this->device('B-1', $this->h->clientB);
        [$l, $tl] = $this->device('L-1', null, 'linux');
        $this->schedule(['include_other_rmm' => false]);
        $this->h->q("UPDATE endpoint_agent_devices SET device_automation_disabled = 1 WHERE device_id = {$this->d2}");
        foreach ([$tb, $tl, $this->t2, $this->t1] as $t) {
            $this->ci($t, 90000);
        }
        $this->setClock(120);
        foreach ([$tb, $tl, $this->t2, $this->t1] as $t) {
            $this->ci($t, 20);
        }
        $this->assertSame(1, $this->hk()['schedule_start_jobs']);
        $this->assertSame([[], [], [], ['queued']], [$this->states($b), $this->states($l), $this->states($this->d2), $this->states($this->d1)], 'another client, another platform, managed by another RMM and not included, and the one it is for');
        $this->assertSame(0, $this->starts());
    }

    public function testAnUnapprovedScheduleRunsAtNoStartAndTheNewFieldsAreApproved(): void
    {
        $a = $this->h->module->scriptActions();
        $sc = $a->createScript($this->tech, ['name' => 'Gated', 'language' => 'powershell', 'body' => self::SECRET_LINE, 'params' => [], 'requires_approval' => true])->data['script'];
        $r = $a->saveSchedule($this->admin, null, ['name' => 'Gated', 'library_script_id' => $sc['script_id'], 'target' => ['type' => 'all'], 'kind' => 'cron', 'cron' => '0 5 * * *', 'on_start' => true, 'timezone' => 'America/Chicago']);
        $this->assertSame('pending_approval', $r->code);
        $sid = (int) $r->data['schedule']['schedule_id'];
        $this->schedule(['name' => 'Another', 'target' => ['type' => 'device', 'id' => $this->d2]]);   // so the check-ins do look for starts
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $this->assertSame(1, $this->starts());
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertStringContainsString('also when a computer starts', (string) $this->h->module->approvals()->get((int) $r->data['approval_id'])['summary']);
        $req = json_decode((string) $this->h->one("SELECT request_json FROM rmm_approvals WHERE approval_id = {$r->data['approval_id']}"), true);
        $this->assertSame([true, 'America/Chicago'], [$req['on_start'], $req['timezone']]);
        // approving does not run the start of before
        $this->setClock(5);
        $this->assertTrue($a->decide($this->approver, (int) $r->data['approval_id'], true)->ok);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        // each of the two fields is a change that needs a new approval; the same values are not
        $this->assertSame('ok', $a->saveSchedule($this->admin, $sid, ['on_start' => true, 'timezone' => 'America/Chicago', 'name' => 'Renamed'])->code);
        foreach ([['on_start' => false], ['on_start' => true], ['timezone' => 'America/Denver']] as $change) {
            $r = $a->saveSchedule($this->admin, $sid, $change);
            $this->assertSame('pending_approval', $r->code, (string) json_encode($change));
            $this->assertTrue($a->decide($this->approver, (int) $r->data['approval_id'], true)->ok);
        }
        $this->setClock(1000);
        $this->hk();
        $this->ci($this->t1, 10);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1), 'approved: the next start runs it');
    }

    public function testACreatorWithoutRightsAndASuspendedComputerGetNoJob(): void
    {
        $s = $this->schedule();
        $sid = (int) $s['schedule_id'];
        $this->h->q("UPDATE rmm_schedules SET created_by = 12 WHERE schedule_id = $sid");   // may only look
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertSame(1, $this->h->module->schedules()->runs($sid)[0]['skipped_other']);
        $this->assertCount(1, array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Schedule Skipped'));

        $this->h->q("UPDATE rmm_schedules SET created_by = 1 WHERE schedule_id = $sid");
        $r = $this->h->module->suspensionActions()->suspend($this->admin, ['scope_type' => 'device', 'scope_id' => $this->d1, 'reason' => 'incident']);
        $this->assertTrue($r->ok, $r->message);
        $this->pass(1200);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertNotContains('queued', $this->states($this->d1));
        $this->assertSame(1, $this->h->module->schedules()->runs($sid)[0]['skipped_gate']);
        $this->assertSame(0, $this->starts(), 'and it is not made up for later');
    }

    public function testAMaintenanceWindowDelaysTheStartRunWithoutEmptyRunRecords(): void
    {
        $gate = new class implements ScheduleGateInterface {
            public string $mode = self::DEFER;

            public function decide(array $device, array $schedule, int $slotTimestamp): string
            {
                return $this->mode;
            }
        };
        $this->h->module->setScheduleGate($gate);
        $s = $this->schedule();
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->pass(600);
        $this->assertSame([[], 1, []], [$this->jobs($this->d1), $this->starts(), $this->h->module->schedules()->runs((int) $s['schedule_id'])]);
        $gate->mode = $gate::RUN;
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
        // a window that outlasts expires_s ends the wait
        $this->finish($this->d1);
        $gate->mode = $gate::DEFER;
        $this->pass(1200);
        $this->ci($this->t1, 20);
        $this->h->q('UPDATE rmm_schedules SET expires_s = 600');
        $this->pass(4200);
        $this->assertSame(0, $this->starts());
        $gate->mode = $gate::RUN;
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
    }

    public function testLoadSheddingAndTheSwitches(): void
    {
        $this->schedule();
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $run = fn (): array => $this->h->module->scheduleRunner()->run();
        $this->h->module->settings()->set(['shed_level' => 3]);
        $this->assertSame(0, $run()['start_jobs']);
        $this->assertSame(1, $this->starts(), 'level 3: later');
        $this->h->module->settings()->set(['shed_level' => 0]);
        $this->assertSame(1, $run()['start_jobs']);
        $this->finish($this->d1);
        $this->features(['scripts' => false]);
        $this->setClock(1000);
        $this->ci($this->t1, 10);
        $this->assertSame(0, $this->starts(), 'switched off: a start is not even noted');
    }

    public function testAPassThatIsRepeatedDoesNotQueueTwice(): void
    {
        $this->schedule();
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $row = $this->h->rows('SELECT * FROM rmm_device_starts')[0];
        $this->hk();
        $this->finish($this->d1);
        // the process died after the job was committed and before the start was removed
        $this->h->q("INSERT INTO rmm_device_starts (device_id, kind, detected_at, since_at, silent_from, silent_until, gap_min_s) VALUES ({$row['device_id']}, 'boot', '{$row['detected_at']}', '{$row['detected_at']}', '{$row['silent_from']}', '{$row['silent_until']}', 900)");
        $this->setClock(1000);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
        $this->assertSame(0, $this->starts());
    }

    public function testAChangedScriptStopsTheScheduleAtAStartToo(): void
    {
        $s = $this->schedule();
        $this->ci($this->t1, 90000);
        $this->h->q("UPDATE rmm_script_versions SET body = 'x', body_sha256 = '" . hash('sha256', 'x') . "' WHERE script_id = {$this->script['script_id']}");
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        $this->assertFalse($this->h->module->schedules()->get((int) $s['schedule_id'])['enabled']);
    }

    public function testTheScriptTextIsInNoAuditLineRunRecordOrEvent(): void
    {
        $s = $this->schedule();
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $this->hk();
        $this->assertCount(1, $this->jobs($this->d1));
        $svc = $this->h->module->schedules();
        $seen = json_encode([$this->h->audit->records(), $this->bus, $svc->get((int) $s['schedule_id']), $svc->runs((int) $s['schedule_id']), $svc->history((int) $s['schedule_id']),
            $this->h->rows('SELECT * FROM rmm_device_starts'), $this->h->rows('SELECT * FROM rmm_schedule_runs'), $this->h->rows('SELECT * FROM rmm_job_extra'), $this->h->rows('SELECT * FROM audit_events')]) . print_r($this->bus, true);
        $this->assertStringNotContainsString('secret-key-93af', $seen);
    }

    public function testTheFirstCheckinOfANewComputerIsNotAStart(): void
    {
        $this->schedule();
        [$n, $tn] = $this->device('NEW-1');
        $this->ci($tn, 30);
        $this->hk();
        $this->assertSame([], $this->jobs($n));
        $this->setClock(300);
        $this->ci($tn, 15);
        $this->hk();
        $this->assertCount(1, $this->jobs($n), 'its first restart is');
    }

    public function testACheckinCostsNothingMore(): void
    {
        $cost = function (int $uptime): int {
            $this->setClock(60);
            $before = $this->h->counting->statements;
            $this->ci($this->t1, $uptime);

            return $this->h->counting->statements - $before;
        };
        $this->ci($this->t1, 1000);
        $without = $cost(1060);
        $this->assertSame(1060, json_decode((string) $this->h->one("SELECT last_metrics_json FROM endpoint_agent_devices WHERE device_id = {$this->d1}"), true)['uptime_s'], 'kept without a schedule, in the same statement');
        $this->schedule();
        $cost(1120);
        $this->assertSame($without, $cost(1180), 'no statement for a computer that keeps running');
        $this->assertSame($without + 1, $cost(10), 'one for a start');
        // the last start schedule is gone: the check-ins stop looking
        $this->h->q('UPDATE rmm_schedules SET enabled = 0');
        $this->hk();
        $this->setClock(300);
        $this->assertSame($without, $cost(10));
        $this->assertSame(0, $this->starts());
    }

    public function testAScheduleThatFailsDoesNotHoldUpTheOthers(): void
    {
        $gate = new class implements ScheduleGateInterface {
            public int $failing = 0;

            public function decide(array $device, array $schedule, int $slotTimestamp): string
            {
                return $schedule['schedule_id'] === $this->failing ? throw new \RuntimeException('broken') : self::RUN;
            }
        };
        $this->h->module->setScheduleGate($gate);
        $gate->failing = (int) $this->schedule(['name' => 'Broken'])['schedule_id'];
        $good = (int) $this->schedule(['name' => 'Good'])['schedule_id'];
        $this->ci($this->t1, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $log = ini_set('error_log', '/dev/null');
        try {
            $this->hk();
            $this->hk();
        } finally {
            ini_set('error_log', (string) $log);
        }
        $this->assertSame([$good], array_map('intval', array_column($this->h->rows('SELECT schedule_id FROM rmm_job_extra'), 'schedule_id')), 'the good one once');
        $this->assertSame(1, $this->starts());
        $gate->failing = 0;
        $this->hk();
        $this->assertCount(2, $this->jobs($this->d1), 'and the other one when it works again');
    }

    public function testWhatAPassCosts(): void
    {
        $run = function (): int {
            $before = $this->h->counting->statements;
            $this->h->module->scheduleRunner()->run();

            return $this->h->counting->statements - $before;
        };
        $this->schedule();
        $this->ci($this->t1, 90000);
        $idle = $run();
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $one = $run();
        $this->assertSame(6, $idle, 'the two of a pass before, three to look, one for the noted starts');
        $this->assertLessThanOrEqual(25, $one);
    }

    public function testStartsWithoutAJobAreLimitedLikeTheOthers(): void
    {
        $s = $this->schedule();
        $sid = (int) $s['schedule_id'];
        $this->h->q("UPDATE rmm_schedules SET created_by = 12 WHERE schedule_id = $sid");   // may only look
        $this->ci($this->t1, 90000);
        for ($i = 0; $i < 60; ++$i) {
            $this->setClock(60);
            $this->ci($this->t1, $i % 2 === 0 ? 5 : 90000);
            $this->hk();
        }
        $this->assertSame([], $this->jobs($this->d1));
        $runs = $this->h->module->schedules()->runs($sid);
        $this->assertLessThanOrEqual(4, count($runs));
        $this->assertCount(count($runs), array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Schedule Skipped'));
    }

    /**
     * A fleet by its rows: every computer checked in every five minutes until $from, and (unless it stays away) again from $back on. The scheduler never noticed a thing.
     *
     * @param list<int|null> $spread seconds after now at which computer n comes back; null = it was there all the time
     * @param bool $ran an outage: the computers were running, and three of four agents bring the backlog that shows it (the first, fifth ... lost it: the worst case)
     * @return list<int>
     */
    private function fleet(array $spread, int $silence, int $drop = 0, ?int $client = null, bool $ran = false): array
    {
        $now = $this->h->clock->now()->getTimestamp();
        $sql = static fn (int $t): string => "'" . gmdate('Y-m-d H:i:s', $t) . "'";
        $ids = [];
        foreach ($spread as $n => $back) {
            $this->h->q("INSERT INTO endpoint_agent_devices (install_id, hostname, os, arch, agent_version, asset_id, client_id, link_state, first_seen_at, last_checkin_at)
                VALUES (UUID(), 'F-$n', 'windows', 'amd64', '1.0.0', " . (9000 + $n) . ', ' . ($client ?? $this->h->clientA) . ", 'linked', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
            $ids[] = $id = (int) $this->h->mysqli->insert_id;
            $last = $now - $silence - ($n % 5) * 50 - $n * $drop;
            $rows = [];
            for ($k = 0; $k < 6; ++$k) {
                $rows[] = "($id, $k, {$sql($last - $k * 300)})";
            }
            for ($t = $last + 300, $k = 10; $back === null && $t < $now + 1500; $t += 300, ++$k) {
                $rows[] = "($id, $k, {$sql($t)})";
            }
            $this->h->q('INSERT INTO endpoint_agent_checkins (device_id, seq, received_at) VALUES ' . implode(',', $rows));
            if ($back !== null) {
                $this->fleetBack[$id] = [$now + $back, $last, $ran && $n % 4 !== 0];
            }
        }

        return $ids;
    }

    /** @var array<int,array{0:int,1:int,2:bool}> */
    private array $fleetBack = [];

    /** Let $seconds pass with a scheduler pass a minute; the computers of the fleet come back when their time has come. */
    private function fleetPass(int $seconds, string $kind = 'gap', int $step = 60): void
    {
        for ($i = 0; $i < $seconds; $i += $step) {
            $this->setClock($step);
            $now = $this->h->clock->now()->getTimestamp();
            foreach ($this->fleetBack as $id => [$back, $last, $up]) {
                if ($back <= $now) {
                    [$at, $from] = [gmdate('Y-m-d H:i:s', $now), gmdate('Y-m-d H:i:s', $last)];
                    $this->h->q("INSERT INTO endpoint_agent_checkins (device_id, seq, received_at) VALUES ($id, 1000, '$at')");
                    $this->h->q("INSERT INTO rmm_device_starts (device_id, kind, detected_at, since_at, silent_from, silent_until, gap_min_s) VALUES ($id, '" . ($up ? 'up' : $kind) . "', '$at', '$at', '$from', '$at', 900)");
                    unset($this->fleetBack[$id]);
                }
            }
            $this->h->module->scheduleRunner()->run();
        }
    }

    public function testAnOutageTheSchedulerDoesNotSeeStartsNothingOnTheSilenceAlone(): void
    {
        $this->schedule();
        mt_srand(3);
        $this->fleetPass(60);
        foreach ([5, 200] as $n) {
            foreach ([7200, 28800, 259200] as $silence) {
                $this->h->q("UPDATE rmm_scheduler_watch SET away_json = '[]'");   // the scheduler ran all the time
                $this->fleet(array_map(static fn (): int => mt_rand(0, 900), range(1, $n)), $silence, ran: true);
                $this->fleetPass(3000);
                $this->assertSame(0, $this->starts(), "$n computers, $silence s");
                $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'), "$n computers, $silence s");
                $this->h->q('DELETE FROM endpoint_agent_checkins');
            }
        }
    }

    public function testAPowerCutRunsOnEveryComputerThatRestarted(): void
    {
        $this->schedule();
        $this->fleetPass(60);
        $this->h->q("UPDATE rmm_scheduler_watch SET away_json = '[]'");
        $this->fleet(array_map(static fn (int $i): int => $i * 20, range(0, 39)), 7200);
        $this->fleetPass(900, 'boot');
        $this->assertSame(40, (int) $this->h->one('SELECT COUNT(DISTINCT device_id) FROM endpoint_agent_jobs'));
    }

    public function testAFewComputersOfAFleetAreStartedAtOnceAndAnOrdinaryMorningToo(): void
    {
        $this->schedule();
        $this->fleetPass(60);
        $this->h->q("UPDATE rmm_scheduler_watch SET away_json = '[]'");
        // four kiosks are switched on together, eight other computers were there all night
        $this->fleet([0, 0, 30, 60, ...array_fill(0, 8, null)], 36000);
        $this->fleetPass(180);
        $this->assertSame(4, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'), 'without a delay');
        // everybody left and came at a different time
        $this->h->q('DELETE FROM endpoint_agent_checkins');
        $this->h->q('DELETE FROM endpoint_agent_jobs');
        $this->fleet(array_map(static fn (int $i): int => $i * 120, range(0, 9)), 36000, 900);
        $this->fleetPass(1500);
        $this->assertSame(10, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'));
    }

    /** Four kiosks on a power timer, or with Fast Startup, are the whole fleet: they are off and on at the same minute every day. That is a start, not an outage. */
    public function testASmallFleetThatIsSwitchedOnTogetherStartsAtOnce(): void
    {
        $this->schedule();
        foreach ([[0, 0, 0, 0], [0, 10, 20, 90], array_fill(0, 30, 30)] as $times) {
            $this->quiet();
            $ids = $this->fleet($times, 36000);
            $this->fleetPass(180);
            $this->assertSame(count($ids), $this->started($ids), count($ids) . ' computers');
        }
        // one stays off today: decided after twenty minutes at the latest
        $this->quiet();
        $ids = $this->fleet([0, 0, 90000], 36000);
        $this->fleetPass(1500);
        $this->assertSame(2, $this->started($ids));
    }

    /** From the check-ins: the computers are off when the first start schedule is made, or are switched off after it. */
    public function testComputersThatWereOffWhenTheScheduleWasMadeAreRecognisedToo(): void
    {
        [$d3, $t3] = $this->device('K-3');
        [$d4, $t4] = $this->device('K-4');
        $all = [$this->d1 => $this->t1, $this->d2 => $this->t2, $d3 => $t3, $d4 => $t4];
        foreach (['a power timer: a real restart' => 45, 'Fast Startup: the uptime runs on' => null] as $how => $fresh) {
            foreach (['schedule first' => true, 'off first' => false] as $order => $scheduleFirst) {
                foreach ([60, 36000] as $off) {
                    if ($fresh === null && $off === 60) {
                        continue;   // too short to see, as documented
                    }
                    $this->h->q('DELETE FROM rmm_schedules');
                    $this->hk();
                    $this->pass(300);
                    foreach ($all as $token) {
                        $this->ci($token, 500000);
                    }
                    if ($scheduleFirst) {
                        $this->schedule(['name' => "$how $order $off"]);
                        $this->pass(300);
                        foreach ($all as $token) {
                            $this->ci($token, 500300);
                        }
                    }
                    $this->pass($off);
                    if (!$scheduleFirst) {
                        $this->schedule(['name' => "$how $order $off"]);
                    }
                    $this->h->q('DELETE FROM endpoint_agent_jobs');
                    foreach ($all as $token) {
                        $this->ci($token, $fresh ?? 500300 + $off);
                    }
                    $this->hk();
                    $this->assertSame(4, $this->started(array_keys($all)), "$how, $order, off for $off s");
                }
            }
        }
    }

    /** @return array<int,string> device id => token: K-1, K-2 and more, up to $n */
    private function kiosks(int $n): array
    {
        $all = [$this->d1 => $this->t1, $this->d2 => $this->t2];
        for ($i = 3; $i <= $n; ++$i) {
            [$id, $token] = $this->device("K-$i");
            $all[$id] = $token;
        }

        return $all;
    }

    /** Fast Startup, and the network went away before the computers did: the first request of the morning is the undelivered one of last night, with older samples. */
    #[\PHPUnit\Framework\Attributes\TestWith([3, 1])]
    #[\PHPUnit\Framework\Attributes\TestWith([4, 0])]
    #[\PHPUnit\Framework\Attributes\TestWith([4, 2])]
    #[\PHPUnit\Framework\Attributes\TestWith([4, 4])]
    public function testAnUndeliveredCheckinOfLastNightIsNoSignOfAnOutage(int $computers, int $late): void
    {
        $all = $this->kiosks($computers);
        $this->schedule();
        foreach ($all as $token) {
            $this->ci($token, 500000);
        }
        $this->pass(36000);
        foreach (array_slice($all, 0, $late) as $token) {
            $this->ci($token, 500240, [35940, 35880, 35820, 35780], 35760);
        }
        foreach (array_slice($all, $late) as $token) {
            $this->ci($token, 536000);
        }
        $this->pass(300);
        foreach ($all as $token) {
            $this->ci($token, 536300);
        }
        $this->hk();
        $this->assertSame($computers, $this->started(array_keys($all)));
        $this->assertSame(0, (int) $this->h->one("SELECT COUNT(*) FROM rmm_schedule_runs WHERE run_trigger = 'held'"));
    }

    /** The other side: the server could not be reached, every computer ran on and also sends its old request first. One agent lost its backlog: that is no start. */
    public function testAnOutageWithUndeliveredCheckinsStartsNothing(): void
    {
        $all = $this->kiosks(12);
        $this->schedule();
        foreach ($all as $token) {
            $this->ci($token, 500000);
        }
        $this->pass(7200);
        $tokens = array_values($all);
        $lost = array_pop($tokens);
        $this->ci($lost, 507200);
        $this->assertSame(1, $this->starts());
        foreach ($tokens as $token) {
            $this->ci($token, 500300, [7140, 7080, 7020, 6960], 6900);
        }
        for ($i = 0; $i < 4; ++$i) {   // the old requests are in, the next check-ins are not
            $this->setClock(60);
            $this->hk();
        }
        $this->setClock(60);
        foreach ($tokens as $token) {
            $this->ci($token, 507500, range(6900, 300, 300));
        }
        $this->pass(3600);
        $this->assertSame([0, 0], [$this->starts(), (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs')]);
        $this->assertSame(1, (int) $this->h->one("SELECT SUM(held_back) FROM rmm_schedule_runs WHERE run_trigger = 'held'"));
    }

    public function testASmallFleetThatWasSwitchedOffTogetherIsDecidedAfterTwentyMinutes(): void
    {
        $this->schedule();
        $this->fleetPass(60);
        $this->h->q("UPDATE rmm_scheduler_watch SET away_json = '[]'");
        // five off at the same time, but only two come back together
        $this->fleet([0, 60, 9000, 12000, 15000], 36000);
        $this->fleetPass(900);
        $this->assertSame([2, 0], [$this->starts(), (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs')], 'it could still be an outage');
        $this->fleetPass(600);
        $this->assertSame([0, 2], [$this->starts(), (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs')]);
    }

    /** @param list<int> $devices @return int how many of them have a job */
    private function started(array $devices): int
    {
        return (int) $this->h->one('SELECT COUNT(DISTINCT device_id) FROM endpoint_agent_jobs WHERE device_id IN (' . implode(',', $devices) . ')');
    }

    /** The scheduler has run all the time; nothing of an earlier case is left. */
    private function quiet(): void
    {
        foreach (['endpoint_agent_checkins', 'endpoint_agent_jobs', 'rmm_job_extra', 'rmm_schedule_runs', 'rmm_device_starts'] as $t) {
            $this->h->q("DELETE FROM $t");
        }
        $this->fleetPass(60);
        $this->h->q("UPDATE rmm_scheduler_watch SET away_json = '[]'");
    }

    public function testAnotherClientThatGoesHomeTogetherHoldsNobodyElseBack(): void
    {
        $this->schedule(['target' => ['type' => 'all']]);
        [$a, $b, $c] = [$this->h->clientA, $this->h->clientB, 77];
        // the site of A loses its connection, the kiosk of B is switched on at the same time, the server of C was there all night
        $this->quiet();
        $of = [$this->fleet([0, 30, 60, 90, 120, 150], 36000, 0, $a, true), $this->fleet([60], 36000, 0, $b), $this->fleet([null], 36000, 0, $c)];
        $this->fleetPass(240);
        $this->assertSame([0, 1], [$this->started($of[0]), $this->started($of[1])], 'without a delay for B');
        // a department of its own size is judged by its own computers
        $this->quiet();
        $of = [$this->fleet(array_fill(0, 8, 30), 36000, 0, $a, true), $this->fleet([30, null, null], 36000, 0, $b)];
        $this->fleetPass(240);
        $this->assertSame([0, 1], [$this->started($of[0]), $this->started($of[1])]);
        // only these two clients and both silent: an outage, as the computers of A show
        $this->quiet();
        $of = [$this->fleet([0, 30, 60, 90, 120, 150], 36000, 0, $a, true), $this->fleet([60], 36000, 0, $b)];
        $this->fleetPass(2400);
        $this->assertSame([0, 0, 0], [$this->started($of[0]), $this->started($of[1]), $this->starts()]);
        // the same times, but nobody was running: both simply open in the morning
        $this->quiet();
        $of = [$this->fleet([0, 30, 60, 90, 120, 150], 36000, 0, $a), $this->fleet([60], 36000, 0, $b)];
        $this->fleetPass(240);
        $this->assertSame([6, 1], [$this->started($of[0]), $this->started($of[1])], 'without a delay');
    }

    public function testATotalOutageStartsNothingForSmallClientsEither(): void
    {
        $this->schedule(['target' => ['type' => 'all']]);
        $this->quiet();
        mt_srand(5);
        $late = static fn (int $n): array => array_map(static fn (): int => mt_rand(0, 900), range(1, $n));
        $all = [];
        foreach ([[6, $this->h->clientA], [1, $this->h->clientB], [2, 71], [1, 72], [1, 73]] as [$n, $client]) {
            $all = [...$all, ...$this->fleet($late($n), 28800, 0, $client, $n > 1)];
        }
        $this->fleet([null, null], 28800, 0, 74);   // a client in the same building as the server never lost it
        $this->fleetPass(3000);
        $this->assertSame([0, 0], [$this->started($all), $this->starts()]);
    }

    public function testHeldBackStartsAreShownOnceForEachEvent(): void
    {
        $one = (int) $this->schedule()['schedule_id'];
        $two = (int) $this->schedule(['name' => 'Other', 'target' => ['type' => 'all']])['schedule_id'];
        $none = (int) $this->schedule(['name' => 'Elsewhere', 'target' => ['type' => 'client', 'id' => $this->h->clientB]])['schedule_id'];
        $this->quiet();
        $this->fleet([0, 0, 60, 120, 600, 700], 36000, ran: true);
        $this->fleetPass(2400);
        $svc = $this->h->module->schedules();
        foreach ([$one, $two] as $id) {
            $runs = $svc->runs($id);
            $this->assertCount(1, $runs);
            $this->assertSame(['held', 2, 0], [$runs[0]['trigger'], $runs[0]['held_back'], $runs[0]['jobs_created']]);
            $this->assertSame('Not started: 2 computers came back together after a silence, which looks like an outage. The scheduled times are not affected.', $runs[0]['note']);
        }
        $this->assertSame([[], null], [$svc->runs($none), $svc->startNotice($none)]);
        $lines = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Starts Held Back'));
        $this->assertCount(1, $lines, 'one line for the event');
        $this->assertStringNotContainsString('secret-key-93af', (string) json_encode($lines));
        [$c, $j] = $this->h->tech('GET', ['schedules', (string) $one], $this->viewer);
        $this->assertSame([200, 2, $runs[0]['note']], [$c, $j['start_notice']['computers'], $j['start_notice']['text']]);
        // a week later the page no longer mentions it
        $this->setClock(8 * 86400);
        $this->assertNull($svc->startNotice($one));
    }

    public function testManyDifferentShutdownTimesAreSpreadOverThePasses(): void
    {
        $this->schedule();
        $this->quiet();
        $ids = $this->fleet(array_fill(0, 120, 60), 7200, 700);   // 120 different questions
        $this->fleetPass(60);
        $this->assertSame(\RivetCore\Rmm\Scripts\FleetSilence::MAX_QUESTIONS, $this->started($ids));
        $this->fleetPass(60);
        $this->fleetPass(60);
        $this->assertSame([120, 0], [$this->started($ids), $this->starts()]);
    }

    /** A maintenance window for the computers of one client. */
    private function gate(?int $deferClient = null): object
    {
        $gate = new class($deferClient) implements ScheduleGateInterface {
            public function __construct(public ?int $client)
            {
            }

            public function decide(array $device, array $schedule, int $slotTimestamp): string
            {
                return (int) $device['client_id'] === $this->client ? self::DEFER : self::RUN;
            }
        };
        $this->h->module->setScheduleGate($gate);

        return $gate;
    }

    public function testNobodyIsStarvedByTheCapOnTheQuestions(): void
    {
        $this->gate($this->h->clientA);   // a maintenance window for all of client A
        $this->schedule(['target' => ['type' => 'all']]);
        $this->quiet();
        $this->fleet(array_fill(0, 60, 60), 7200, 700);   // sixty that wait for it, each with a question of its own, and all with lower ids
        $this->fleetPass(120);
        [$late] = $this->fleet([60], 100000, 0, $this->h->clientB);
        $this->fleetPass(120);
        $this->assertSame(1, $this->started([$late]));
        // the same when all of them arrive in one pass
        $this->quiet();
        $this->fleet(array_fill(0, 60, 60), 7200, 700);
        [$late] = $this->fleet([60], 100000, 0, $this->h->clientB);
        $this->fleetPass(60);
        $this->assertSame([0, 11], [$this->started([$late]), (int) $this->h->one('SELECT COUNT(*) FROM rmm_device_starts WHERE checked_at IS NULL')], 'not asked yet, and left as they are');
        $this->fleetPass(60);
        $this->assertSame(1, $this->started([$late]));
        // a start that was cleared asks nothing again
        $this->assertSame(60, (int) $this->h->one('SELECT COUNT(*) FROM rmm_device_starts WHERE cleared = 1'));
        $before = $this->h->counting->statements;
        $this->h->module->scheduleRunner()->run();
        $with = $this->h->counting->statements - $before;
        $this->h->q('UPDATE rmm_device_starts SET cleared = 0');
        $before = $this->h->counting->statements;
        $this->h->module->scheduleRunner()->run();
        $this->assertGreaterThan($with, $this->h->counting->statements - $before);
    }

    public function testAStartThatWaitedTooLongLeavesATrace(): void
    {
        $this->gate($this->h->clientA);
        $short = (int) $this->schedule(['expires_s' => 600])['schedule_id'];
        $long = (int) $this->schedule(['name' => 'Patient', 'expires_s' => 86400])['schedule_id'];
        $this->quiet();
        $this->ci($this->t1, 90000);
        $this->ci($this->t2, 90000);
        $this->setClock(120);
        $this->ci($this->t1, 20);
        $this->ci($this->t2, 20);
        $this->pass(6000);
        $svc = $this->h->module->schedules();
        $runs = $svc->runs($short);
        $this->assertSame([1, 'held', 2], [count($runs), $runs[0]['trigger'], $runs[0]['held_back']], 'once, although the other schedule still waits');
        $this->assertSame('Not started: 2 computers waited too long, for example for a maintenance window. The scheduled times are not affected.', $svc->startNotice($short)['text'] ?? '');
        $this->assertSame([[], 2], [$svc->runs($long), $this->starts()]);
        $this->assertCount(1, array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Starts Held Back'));
    }

    public function testASilenceTheServersAbsenceExplainsLeavesATrace(): void
    {
        $id = (int) $this->schedule()['schedule_id'];
        $this->ci($this->t1, 1000);
        $this->setClock(7200);
        $this->ci($this->t1, 8200);
        $this->hk();
        $this->assertSame('Not started: 1 computer came back after a silence in which the server was away. The scheduled times are not affected.', $this->h->module->schedules()->startNotice($id)['text'] ?? '');
    }

    public function testAViewerLimitedToSomeClientsSeesOnlyTheirCounts(): void
    {
        $id = (int) $this->schedule(['target' => ['type' => 'all']])['schedule_id'];
        $get = function (\RivetCore\Rmm\Authz\RmmPrincipal $who) use ($id): array {
            [$c, $j] = $this->h->tech('GET', ['schedules', (string) $id], $who);
            $this->assertSame(200, $c);

            return [$j['start_notice']['computers'] ?? null, array_map(static fn (array $r): array => [$r['trigger'], $r['jobs_created'], $r['held_back']], $j['runs']), $j['start_notice']['text'] ?? ''];
        };
        // an outage at the site of A: the viewer of B learns nothing
        $this->quiet();
        $this->fleet(array_fill(0, 6, 30), 36000, ran: true);
        $this->fleetPass(120);
        $this->assertSame([2, [['held', 0, 2]]], array_slice($get($this->admin), 0, 2), 'the two whose agents lost the backlog; the others were running');
        $this->assertSame([null, [], ''], $get($this->scoped));
        $this->assertSame([], $this->h->tech('GET', ['schedules', 'state'], $this->scoped)[1]['start_notices']);
        // the site of A and one of B: one
        $this->quiet();
        $this->fleet(array_fill(0, 6, 30), 36000, ran: true);
        $this->fleet([30], 36000, 0, $this->h->clientB);
        $this->fleetPass(120);
        $this->assertSame([3, [['held', 0, 3]]], array_slice($get($this->admin), 0, 2));
        $this->assertSame([1, [['held', 0, 1]], 'Not started: 1 computer came back after a silence, which looks like an outage. The scheduled times are not affected.'], $get($this->scoped));
        // the same in one list for all schedules
        $list = fn (\RivetCore\Rmm\Authz\RmmPrincipal $who): array => array_map(static fn (array $n): array => [$n['schedule_id'], $n['computers']], $this->h->tech('GET', ['schedules', 'state'], $who)[1]['start_notices'] ?? ['none']);
        $this->assertSame([[[$id, 3]], [[$id, 1]]], [$list($this->admin), $list($this->scoped)]);
        // jobs of a start: only the own ones, and no record without one
        $this->quiet();
        $this->fleet([30, 30, ...array_fill(0, 8, null)], 36000);
        $this->fleetPass(60);
        $this->assertSame([[['start', 2, 0]], []], [$get($this->admin)[1], $get($this->scoped)[1]]);
        $this->quiet();
        $this->fleet([30, 30, ...array_fill(0, 8, null)], 36000);
        $this->fleet([30, null, null], 36000, 0, $this->h->clientB);
        $this->fleetPass(60);
        $this->assertSame([[['start', 3, 0]], [['start', 1, 0]]], [$get($this->admin)[1], $get($this->scoped)[1]]);
    }

    public function testEachEventHasItsOwnLineAndRecord(): void
    {
        $id = (int) $this->schedule(['target' => ['type' => 'all']])['schedule_id'];
        $this->quiet();
        // two groups that went at different times and are back within minutes; each is the larger part of what was there at its time
        $this->fleet(array_fill(0, 5, 30), 36000, ran: true);
        $this->fleet(array_fill(0, 5, 300), 20000, ran: true);
        $this->fleetPass(1800);
        $runs = $this->h->module->schedules()->runs($id);
        $this->assertSame([2, 2], array_column($runs, 'held_back'));
        $this->assertCount(2, array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Starts Held Back'));
    }

    public function testASchedulerThatRunsEveryTenMinutesStillStartsAfterTheWait(): void
    {
        $this->schedule(['expires_s' => 60]);
        $this->quiet();
        $ids = $this->fleet([60, 60, 9000, 12000, 15000], 36000);   // five off together, two come back
        $this->fleetPass(1200, 'gap', 600);
        $this->assertSame([0, 2], [$this->started($ids), $this->starts()]);
        $this->fleetPass(1200, 'gap', 600);
        $this->assertSame([2, 0], [$this->started($ids), $this->starts()]);
    }

    public function testEveryAbsenceOfTheServerCountsAndAWaitingRestartLendsNothing(): void
    {
        $this->schedule();
        $this->ci($this->t1, 90000);
        // two hours in which the server is there for five minutes at a time only
        $this->setClock(300);
        for ($i = 0; $i < 6; ++$i) {
            $this->setClock(1200);
            $this->hk();
            $this->setClock(120);
            $this->hk();
        }
        $this->ci($this->t1, 90000 + 300 + 7920);
        $this->assertSame(1, $this->starts());
        $this->hk();
        $this->assertSame([], $this->jobs($this->d1));
        // a restart that waits (the last start run is recent) and then a silence: two rows, each judged by itself
        $this->setClock(60);
        $this->ci($this->t1, 10);
        $this->hk();
        $this->finish($this->d1);
        $this->setClock(120);
        $this->ci($this->t1, 5);
        $this->hk();
        $this->assertSame(['boot'], array_column($this->h->rows('SELECT kind FROM rmm_device_starts'), 'kind'));
        $this->setClock(3600);   // the server is away
        $this->ci($this->t1, 3605);
        $this->assertSame(['boot', 'gap'], array_column($this->h->rows('SELECT kind FROM rmm_device_starts ORDER BY kind'), 'kind'));
        $this->hk();
        $this->assertSame(0, $this->starts());
        $this->assertCount(2, $this->jobs($this->d1), 'the restart is served, the silence is not a second start');
    }

    public function testTheTimeZoneOfACronSchedule(): void
    {
        $a = $this->h->module->scriptActions();
        $base = ['name' => 'Zone', 'library_script_id' => $this->script['script_id'], 'target' => ['type' => 'all'], 'kind' => 'cron', 'cron' => '0 5 * * *'];
        [$c, $j] = $this->h->tech('POST', ['schedules'], $this->admin, $base + ['timezone' => 'America/New_York', 'on_start' => true]);
        $this->assertSame([201, 'America/New_York', true], [$c, $j['schedule']['timezone'], $j['schedule']['on_start']]);
        $local = static fn (string $t, string $z): string => (new \DateTimeImmutable($t))->setTimezone(new \DateTimeZone($z))->format('H:i');
        $this->assertSame('05:00', $local($j['schedule']['next_run_at'], 'America/New_York'));
        $id = (int) $j['schedule']['schedule_id'];
        $s = $a->saveSchedule($this->admin, $id, ['timezone' => 'Asia/Tokyo'])->data['schedule'];
        $this->assertSame('05:00', $local($s['next_run_at'], 'Asia/Tokyo'), 'a new zone moves the next run');
        $this->assertSame($s['next_run_at'], $a->saveSchedule($this->admin, $id, ['on_start' => false])->data['schedule']['next_run_at'], 'the other field does not');
        // due: the runner moves on in the same zone
        $this->h->q("UPDATE rmm_schedules SET next_run_at = UTC_TIMESTAMP() WHERE schedule_id = $id");
        $this->hk();
        $this->assertSame('05:00', $local((string) $this->h->module->schedules()->get($id)['next_run_at'], 'Asia/Tokyo'));
        foreach ([['timezone' => 'Mars/Olympus'], ['timezone' => '+02:00'], ['timezone' => 5], ['on_start' => 'yes'], ['on_start' => []]] as $bad) {
            $this->assertSame(422, $a->saveSchedule($this->admin, null, $bad + ['name' => 'Bad'] + $base)->http, (string) json_encode($bad));
        }
        $s = $a->saveSchedule($this->admin, null, ['name' => 'Old form'] + $base)->data['schedule'];
        $this->assertSame([false, 'UTC'], [$s['on_start'], $s['timezone']]);
        $this->assertSame('05:00', $local($s['next_run_at'], 'UTC'));
    }

    public function testTheMigrationKeepsExistingRowsAndCanRunAgain(): void
    {
        $s = $this->schedule(['on_start' => false, 'start_in_s' => 0]);
        $sid = (int) $s['schedule_id'];
        // back to the tables of before
        foreach (['ALTER TABLE rmm_schedules DROP COLUMN on_start, DROP COLUMN timezone', 'ALTER TABLE endpoint_agent_settings DROP COLUMN start_schedules', 'DROP TABLE rmm_device_starts', 'DROP TABLE rmm_scheduler_watch',
            'ALTER TABLE rmm_schedule_runs ADD UNIQUE KEY uniq_slot (schedule_id, slot_at)', 'ALTER TABLE rmm_schedule_runs DROP INDEX uniq_slot_trigger', 'ALTER TABLE rmm_schedule_runs DROP COLUMN run_trigger'] as $sql) {
            $this->h->q($sql);
        }
        $before = $this->h->rows("SELECT * FROM rmm_schedules WHERE schedule_id = $sid")[0];
        $runs = $this->h->rows('SELECT * FROM rmm_schedule_runs');
        $m = new Migration0083ScheduleAtStart();
        $m->up($this->h->db);
        $m->up($this->h->db);
        $after = $this->h->rows("SELECT * FROM rmm_schedules WHERE schedule_id = $sid")[0];
        $this->assertSame([0, 'UTC'], [(int) $after['on_start'], $after['timezone']]);
        $this->assertSame($before, array_diff_key($after, ['on_start' => 1, 'timezone' => 1]));
        $this->assertSame($runs[0] + ['run_trigger' => 'time'], $this->h->rows('SELECT * FROM rmm_schedule_runs')[0]);
        $keys = array_values(array_unique(array_column($this->h->rows('SHOW INDEX FROM rmm_schedule_runs'), 'Key_name')));
        $this->assertContains('uniq_slot_trigger', $keys);
        $this->assertNotContains('uniq_slot', $keys);
        $this->assertSame(1, (int) $this->h->one('SELECT COUNT(*) FROM rmm_scheduler_watch'));
        $this->assertSame(0, (int) $this->h->one('SELECT start_schedules FROM endpoint_agent_settings'));
    }
}
