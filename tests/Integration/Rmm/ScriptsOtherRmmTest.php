<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Rmm\Migration\Migration0084ScheduleOtherRmm;
use RivetCore\Rmm\Scripts\ScheduleService;
use RivetCore\Rmm\Scripts\ScriptLanguage;
use RivetCore\Tests\Support\AutomationTestCase;

/**
 * Computers managed by another RMM (`device_automation_disabled`) and scripts: a run a person starts reaches them, a schedule does when its `include_other_rmm`
 * is on (new schedules) and not when it is off (schedules from before the setting). Patching and software deployment: PatchSchedulerTest, PatchConfigureTest,
 * DeploySchedulerTest and AutoInstallTest keep proving that they skip these computers.
 */
final class ScriptsOtherRmmTest extends AutomationTestCase
{
    /** own (client A), other (client A, flagged), otherB (client B, flagged), a flagged Windows computer the bash script cannot run on */
    private int $own = 0;
    private int $other = 0;
    private int $otherB = 0;
    private int $win = 0;
    private int $scriptId = 0;

    protected function setUp(): void
    {
        parent::setUp();
        [$this->own] = $this->device('L-OWN', null, 'linux');
        [$this->other] = $this->device('L-OTHER', null, 'linux');
        [$this->otherB] = $this->device('L-OTHER-B', $this->h->clientB, 'linux');
        [$this->win] = $this->device('W-OTHER');
        $this->h->q("UPDATE endpoint_agent_devices SET device_automation_disabled = 1 WHERE device_id IN ({$this->other}, {$this->otherB}, {$this->win})");
        $this->scriptId = $this->script('Rotate logs');
    }

    /** @param array<string,mixed> $over */
    private function script(string $name, array $over = []): int
    {
        $r = $this->h->module->scriptActions()->createScript($this->tech, $over + ['name' => $name, 'language' => 'bash', 'body' => "echo rotate\n", 'params' => []]);
        $this->assertTrue($r->ok, $r->message);

        return (int) $r->data['script']['script_id'];
    }

    /** @param array<string,mixed> $over @return array<string,mixed> */
    private function schedule(array $over = []): array
    {
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, $over + ['name' => 'Nightly', 'library_script_id' => $this->scriptId, 'target' => ['type' => 'client', 'id' => $this->h->clientA],
            'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['schedule'];
    }

    /** Make a schedule look like one from before the setting: written by the old INSERT, which does not name the column. */
    private function oldSchedule(string $name = 'Old'): int
    {
        $s = $this->schedule(['name' => $name . '-template']);
        $cols = implode(', ', array_diff(array_column($this->h->rows('SHOW COLUMNS FROM rmm_schedules'), 'Field'), ['schedule_id', 'name', 'include_other_rmm']));
        $this->h->q("INSERT INTO rmm_schedules (name, $cols) SELECT '$name', $cols FROM rmm_schedules WHERE schedule_id = {$s['schedule_id']}");
        $id = (int) $this->h->mysqli->insert_id;
        $this->h->q("DELETE FROM rmm_schedules WHERE schedule_id = {$s['schedule_id']}");

        return $id;
    }

    /** @return array<string,array{type:string,id:int}> one target of every type, each reaching own, other and win (client A) */
    private function targets(): array
    {
        $tag = 0;
        foreach ([$this->own, $this->other, $this->win] as $d) {
            $tag = $this->tagDevice($d, 'kiosk');
        }
        $groups = $this->h->module->groups();
        $g = (int) $groups->create('Kiosks', '', 1)['group_id'];
        // both ways into a group at once: a computer counts once
        $this->h->q("INSERT INTO rmm_group_devices (group_id, device_id) VALUES ($g, {$this->own}), ($g, {$this->other})");
        $this->h->q("INSERT INTO rmm_group_tags (group_id, tag_id) VALUES ($g, $tag)");
        $this->h->q("UPDATE endpoint_agent_devices SET location_id = 55 WHERE client_id = {$this->h->clientA}");
        $pol = (int) $this->policy('Kiosk policy', [])['policy_id'];
        foreach ([['client', $this->h->clientA], ['tag', $tag], ['group', $g], ['site', 55], ['device', $this->other]] as [$t, $id]) {
            $this->h->q("INSERT INTO rmm_policy_assignments (policy_id, scope_type, scope_id) VALUES ($pol, '$t', $id)");
        }

        return ['client' => ['type' => 'client', 'id' => $this->h->clientA], 'tag' => ['type' => 'tag', 'id' => $tag], 'group' => ['type' => 'group', 'id' => $g],
            'site' => ['type' => 'site', 'id' => 55], 'policy' => ['type' => 'policy', 'id' => $pol], 'device' => ['type' => 'device', 'id' => $this->other], 'all' => ['type' => 'all', 'id' => 0]];
    }

    private function jobCount(int $device): int
    {
        return count($this->jobs($device));
    }

    /** @param list<string> $seg @param array<string,mixed>|null $body @return array{0:int,1:array<string,mixed>} */
    private function api(string $method, array $seg, \RivetCore\Rmm\Authz\RmmPrincipal $who, ?array $body = null): array
    {
        [$c, $j] = $this->h->tech($method, $seg, $who, $body);

        return [$c, (array) $j];
    }

    public function testRunNowReachesThemOnEveryTargetType(): void
    {
        $a = $this->h->module->scriptActions();
        $n = 0;
        foreach ($this->targets() as $type => $t) {
            $expect = match ($type) {
                'device' => [1, 1], 'all' => [3, 2], default => [2, 1],
            };
            $in = ['library_script_id' => $this->scriptId, 'target' => $t];
            $p = $a->previewTarget($this->tech, $in);
            $this->assertTrue($p->ok, $p->message);
            $this->assertSame([...$expect, 0], [$p->data['device_count'], $p->data['other_rmm_count'], $p->data['skipped_other_rmm']], "$type preview");
            $r = $a->runOnTarget($this->tech, $in);
            $this->assertTrue($r->ok, "$type: {$r->message}");
            $this->assertSame([...$expect, $expect[0], 0], [$r->data['device_count'], $r->data['other_rmm_count'], $r->data['created'], $r->data['skipped_other_rmm']], $type);
            $this->assertSame(++$n, $this->jobCount($this->other), $type);
            // left out on request
            $p = $a->previewTarget($this->tech, $in + ['include_other_rmm' => false]);
            $this->assertSame([$expect[0] - $expect[1], 0, $expect[1]], [$p->data['device_count'], $p->data['other_rmm_count'], $p->data['skipped_other_rmm']], "$type without");
            $r = $a->runOnTarget($this->tech, $in + ['include_other_rmm' => false]);
            $this->assertSame($type !== 'device', $r->ok, $type);
            $this->assertSame($n, $this->jobCount($this->other), $type);
        }
        $this->assertSame(0, $this->jobCount($this->win), 'the platform check is unchanged');
        $this->assertSame(422, $a->runOnTarget($this->tech, ['library_script_id' => $this->scriptId, 'target' => ['type' => 'all'], 'include_other_rmm' => 'yes'])->http);
        $this->assertStringContainsString('managed by another RMM', implode("\n", array_column($this->h->audit->records(), 'description')));
    }

    /** The list read uses its own, grouped SQL: it must agree with the rules a run uses, for every type and both settings. */
    public function testTheGroupedCountsAgreeWithTheTargetRules(): void
    {
        $r = $this->h->module->targets();
        $specs = [];
        foreach ($this->targets() as $t) {
            foreach ([true, false] as $inc) {
                foreach ([[], ScriptLanguage::platforms('bash')] as $plat) {
                    $specs[] = $t + ['platforms' => $plat, 'include_other_rmm' => $inc];
                }
            }
        }
        foreach ([null, [$this->h->clientA], [$this->h->clientB], []] as $visible) {
            foreach ($r->reachMany($specs, $visible) as $k => $got) {
                $s = $specs[$k];
                $with = $r->count($s['type'], $s['id'], $visible, $s['platforms'], true);
                $without = $r->count($s['type'], $s['id'], $visible, $s['platforms']);
                $this->assertSame($s['include_other_rmm'] ? [$with, $with - $without, 0] : [$without, 0, $with - $without], array_values($got), json_encode([$s, $visible]) ?: '');
            }
        }
    }

    public function testRunOnOneDevice(): void
    {
        $a = $this->h->module->technician();
        $this->assertTrue($a->submitJob($this->tech, $this->other, ['library_script_id' => $this->scriptId])->ok);
        $this->assertTrue($a->submitJob($this->tech, $this->other, ['library_script_id' => $this->scriptId, 'include_other_rmm' => true])->ok);
        $this->assertSame(422, $a->submitJob($this->tech, $this->other, ['library_script_id' => $this->scriptId, 'include_other_rmm' => false])->http);
        $this->assertTrue($a->submitJob($this->tech, $this->own, ['library_script_id' => $this->scriptId, 'include_other_rmm' => false])->ok);
        $this->assertSame(2, $this->jobCount($this->other));
    }

    /** Nothing after job creation knows the flag: the job is handed out at the next check-in. */
    public function testTheJobIsOfferedAtCheckIn(): void
    {
        [$id, $token] = $this->device('L-KIOSK', null, 'linux');
        $this->assertTrue($this->h->module->deviceService()->setAutomationDisabled($id, true, 1));
        $this->schedule(['target' => ['type' => 'device', 'id' => $id]]);
        $this->h->module->housekeeping()->run();
        $this->assertTrue($this->h->module->scriptActions()->runOnTarget($this->tech, ['library_script_id' => $this->scriptId, 'target' => ['type' => 'device', 'id' => $id]])->ok);
        $this->assertCount(2, $this->jobs($id));
        $this->assertSame(2, $this->checkin($token)['jobs_pending']);
        [, , $j] = $this->h->call('GET', 'agent_jobs', null, $token);
        $this->assertCount(2, $j['jobs']);
    }

    public function testANewScheduleIncludesThemAndAnOldOneDoesNot(): void
    {
        $old = $this->oldSchedule();
        $this->assertFalse($this->h->module->schedules()->get($old)['include_other_rmm']);
        $this->assertSame(1, $this->h->module->housekeeping()->run()['schedule_jobs_created']);
        $this->assertSame([1, 0], [$this->jobCount($this->own), $this->jobCount($this->other)]);
        // an unrelated edit does not switch it on
        $this->assertTrue($this->h->module->scriptActions()->saveSchedule($this->admin, $old, ['name' => 'Old renamed'])->ok);
        $this->assertFalse($this->h->module->schedules()->get($old)['include_other_rmm']);

        $new = $this->schedule(['name' => 'New']);
        $this->assertTrue($new['include_other_rmm']);
        $this->assertSame(2, $this->h->module->housekeeping()->run()['schedule_jobs_created']);
        $this->assertSame(1, $this->jobCount($this->other));
    }

    public function testTheMigrationKeepsExistingSchedulesOffAndCanRunTwice(): void
    {
        $id = (int) $this->schedule()['schedule_id'];
        $this->h->q('ALTER TABLE rmm_schedules DROP COLUMN include_other_rmm');
        $this->assertFalse($this->h->module->schedules()->get($id)['include_other_rmm'], 'files updated, database not yet: off');
        (new Migration0084ScheduleOtherRmm())->up($this->h->db);
        $this->assertFalse($this->h->module->schedules()->get($id)['include_other_rmm']);
        $this->assertTrue($this->h->module->scriptActions()->setScheduleOtherRmm($this->admin, $id, true)->ok);
        (new Migration0084ScheduleOtherRmm())->up($this->h->db);
        $this->assertTrue($this->h->module->schedules()->get($id)['include_other_rmm'], 'a second run changes nothing');
    }

    public function testSwitchingTheSettingWithOneCall(): void
    {
        $id = $this->oldSchedule();
        [$c, $j] = $this->api('GET', ['schedules', (string) $id], $this->admin);
        $this->assertSame([200, false, 1, 0, 1], [$c, $j['schedule']['include_other_rmm'], $j['schedule']['device_count'], $j['schedule']['other_rmm_count'], $j['schedule']['skipped_other_rmm']]);
        [$c] = $this->api('PATCH', ['schedules', (string) $id], $this->tech, ['include_other_rmm' => true]);
        $this->assertSame(403, $c, 'the same permission as any schedule change');
        [$c] = $this->api('PATCH', ['schedules', (string) $id], $this->admin, ['include_other_rmm' => 1]);
        $this->assertSame(422, $c);
        [$c, $j] = $this->api('PATCH', ['schedules', (string) $id], $this->admin, ['include_other_rmm' => true]);
        $this->assertSame([200, true, true, 2, 1, 0], [$c, $j['schedule']['include_other_rmm'], $j['schedule']['approved'], $j['device_count'], $j['other_rmm_count'], $j['skipped_other_rmm']]);
        $audit = array_values(array_filter($this->h->audit->records(), static fn (array $r): bool => $r['action'] === 'Schedule Updated'));
        $this->assertStringContainsString('computers managed by another RMM included', $audit[count($audit) - 1]['description']);
        $this->assertSame(2, $this->h->module->housekeeping()->run()['schedule_jobs_created']);
        $this->assertSame(1, $this->jobCount($this->other));
        $this->assertTrue($this->h->module->scriptActions()->setScheduleOtherRmm($this->admin, $id, false)->ok);
        $this->setClock(3601);
        $this->h->q("UPDATE endpoint_agent_jobs SET state = 'succeeded', finished_at = UTC_TIMESTAMP()");
        $this->assertSame(1, $this->h->module->housekeeping()->run()['schedule_jobs_created']);
        $this->assertSame(1, $this->jobCount($this->other));
    }

    public function testSwitchingItOnAsksForTheApprovalATargetChangeWouldNeed(): void
    {
        $this->h->module->settings()->update(['limits_json' => '{"approval_bulk_threshold":1}']);
        $id = $this->oldSchedule();
        $this->h->q("UPDATE rmm_schedules SET approved_at = UTC_TIMESTAMP(), approval_id = NULL WHERE schedule_id = $id");
        $r = $this->h->module->scriptActions()->setScheduleOtherRmm($this->admin, $id, true);
        $this->assertSame('pending_approval', $r->code, $r->message);
        $this->assertSame(0, $this->h->module->housekeeping()->run()['schedule_jobs_created'], 'it waits');
        $req = $this->h->module->approvals()->requestOf((int) $r->data['approval_id']);
        $this->assertTrue($req['include_other_rmm'], 'frozen in what is approved');
        $d = $this->h->module->scriptActions()->decide($this->approver, (int) $r->data['approval_id'], true);
        $this->assertTrue($d->ok, $d->message);
        $this->assertSame(2, $this->h->module->housekeeping()->run()['schedule_jobs_created']);
    }

    public function testAnApprovedRunReachesWhatItsApproverSaw(): void
    {
        $sid = $this->script('Needs approval', ['requires_approval' => true]);
        $a = $this->h->module->scriptActions();
        foreach ([fn () => $a->runOnTarget($this->tech, ['library_script_id' => $sid, 'target' => ['type' => 'client', 'id' => $this->h->clientA]]), fn () => $a->runOnDevice($this->tech, $this->other, ['library_script_id' => $sid])] as $i => $run) {
            $r = $run();
            $this->assertSame('pending_approval', $r->code, $r->message);
            $this->assertSame([[2, 1][$i], 1], [$r->data['device_count'], $r->data['other_rmm_count']]);
            $d = $a->decide($this->approver, (int) $r->data['approval_id'], true);
            $this->assertTrue($d->ok, $d->message);
            $this->assertSame([[2, 1][$i], 1], [$d->data['result']['created'], $d->data['result']['other_rmm_count']]);
            $this->assertSame($i + 1, $this->jobCount($this->other));
        }
    }

    /** A single-device run asked for with include_other_rmm false keeps that choice while it waits. */
    public function testAWaitingRunOnOneDeviceKeepsTheChoice(): void
    {
        $sid = $this->script('Needs approval', ['requires_approval' => true]);
        $a = $this->h->module->scriptActions();
        $r = $a->runOnDevice($this->tech, $this->own, ['library_script_id' => $sid, 'include_other_rmm' => false]);
        $this->assertSame('pending_approval', $r->code, $r->message);
        $this->h->q("UPDATE endpoint_agent_devices SET device_automation_disabled = 1 WHERE device_id = {$this->own}");
        $d = $a->decide($this->approver, (int) $r->data['approval_id'], true);
        $this->assertTrue($d->ok, $d->message);
        $this->assertSame([0, 0], [$d->data['result']['created'], $this->jobCount($this->own)], 'another RMM took it over meanwhile');
    }

    /** Switching the setting off behaves like a target change: what is already queued stays, the next slot leaves the computers out. */
    public function testSwitchingItOffLeavesQueuedJobsLikeATargetChange(): void
    {
        $a = $this->h->module->scriptActions();
        $off = (int) $this->schedule(['name' => 'Off'])['schedule_id'];
        $moved = (int) $this->schedule(['name' => 'Moved'])['schedule_id'];
        $this->h->module->housekeeping()->run();
        $this->assertSame(2, $this->jobCount($this->other));
        $this->assertTrue($a->setScheduleOtherRmm($this->admin, $off, false)->ok);
        $this->assertTrue($a->saveSchedule($this->admin, $moved, ['target' => ['type' => 'device', 'id' => $this->own]])->ok);
        $this->assertSame(['queued', 'queued'], array_column($this->jobs($this->other), 'state'));
    }

    /** The approver's own client scope is checked against the flagged computers too. */
    public function testAnApproverWhoCannotSeeAFlaggedComputerCannotApprove(): void
    {
        $sid = $this->script('Needs approval', ['requires_approval' => true]);
        $a = $this->h->module->scriptActions();
        $tag = $this->tagDevice($this->otherB, 'mixed');
        $this->tagDevice($this->other, 'mixed');
        $r = $a->runOnTarget($this->tech, ['library_script_id' => $sid, 'target' => ['type' => 'tag', 'id' => $tag]]);
        $this->assertSame('pending_approval', $r->code, $r->message);
        $this->assertSame(403, $a->decide($this->scoped, (int) $r->data['approval_id'], true)->http);
        $this->assertSame(0, $this->jobCount($this->otherB));
    }

    public function testCountsCoverOnlyTheComputersThePersonMaySee(): void
    {
        $this->schedule(['name' => 'Everyone', 'target' => ['type' => 'all']]);
        $this->schedule(['name' => 'Everyone without', 'target' => ['type' => 'all'], 'include_other_rmm' => false]);
        $row = static fn (array $s): array => [$s['name'], $s['include_other_rmm'], $s['device_count'], $s['other_rmm_count'], $s['skipped_other_rmm']];
        [$c, $j] = $this->api('GET', ['schedules'], $this->admin);
        $this->assertSame(200, $c);
        $this->assertSame([['Everyone', true, 3, 2, 0], ['Everyone without', false, 1, 0, 2]], array_map($row, $j['data']));
        [, $j] = $this->api('GET', ['schedules'], $this->scoped);
        $this->assertSame([['Everyone', true, 1, 1, 0], ['Everyone without', false, 0, 0, 1]], array_map($row, $j['data']));
        [$c, $j] = $this->api('POST', ['runs', 'preview'], $this->scoped, ['library_script_id' => $this->scriptId, 'target' => ['type' => 'all']]);
        $this->assertSame([200, 1, 1, 0], [$c, $j['device_count'], $j['other_rmm_count'], $j['skipped_other_rmm']]);
        $this->assertSame(422, $this->api('POST', ['runs', 'preview'], $this->scoped, ['target' => ['type' => 'client', 'id' => $this->h->clientA]])[0], 'another client does not exist for them');
        $this->assertSame(403, $this->api('POST', ['runs', 'preview'], $this->viewer, ['target' => ['type' => 'all']])[0]);
        [$c, $j] = $this->api('POST', ['runs'], $this->scoped, ['library_script_id' => $this->scriptId, 'target' => ['type' => 'all']]);
        $this->assertSame([201, 1, 1, 1], [$c, $j['device_count'], $j['other_rmm_count'], $j['created']]);
        $this->assertSame(0, $this->jobCount($this->other));
    }

    public function testMarkingAComputerKeepsTheJobsOfAScheduleThatIncludesIt(): void
    {
        $keep = $this->schedule(['name' => 'Includes']);
        $drop = $this->schedule(['name' => 'Leaves out', 'include_other_rmm' => false]);
        $this->h->module->housekeeping()->run();
        $this->h->module->deviceService()->setAutomationDisabled($this->own, true, 1);
        $states = [];
        foreach ($this->h->rows("SELECT e.schedule_id, j.state FROM endpoint_agent_jobs j JOIN rmm_job_extra e ON e.job_id = j.job_id WHERE j.device_id = {$this->own}") as $r) {
            $states[(int) $r['schedule_id']] = $r['state'];
        }
        $this->assertSame('queued', $states[(int) $keep['schedule_id']]);
        $this->assertSame('cancelled', $states[(int) $drop['schedule_id']]);
    }

    /** A caller that does not ask for them (any use of the resolver outside scripts) never gets them. */
    public function testTheResolverLeavesThemOutByDefault(): void
    {
        $t = $this->h->module->targets();
        $this->assertSame(1, $t->count('client', $this->h->clientA, null));
        $this->assertSame([$this->own], array_map(static fn (array $d): int => (int) $d['device_id'], $t->devices('all', 0, null, [], 0, 100)));
        $this->assertInstanceOf(ScheduleService::class, $this->h->module->schedules());
    }
}
