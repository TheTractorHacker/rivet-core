<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Audit\AuditService;
use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Migration\Migration0056ExecutionContext;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\ScratchDb;

/**
 * The compatibility switch `exec_approval_enforcement` (instance row of `rmm_exec_policy`, migration 0056, default OFF for every install).
 *
 * OFF: a System script run is decided exactly as before 1.0.0. The access policy here is a LEGACY one: it grants only the abilities that existed in rc.79 and denies
 * every 1.0.0 ability to everybody, administrators included (what RivetIT's `default => false` does until the edition maps them). Runs still queue at once, the policy
 * is never even asked about `rmm.script.*`, and only a script flagged `requires_approval` or a bulk run waits, for ONE other person with `rmm.job.approve`.
 *
 * ON: the chain of ExecutionApprovalChainTest. Restricted and Current User are new: their abilities apply whatever the switch says. Only an administrator whose access
 * is not limited to some clients can flip it, every flip is audited, and a flip never lowers what a pending request needs.
 */
final class ExecApprovalEnforcementTest extends AutomationTestCase
{
    private const NEW_ABILITIES = [RmmAbility::SCRIPT_RUN_SYSTEM, RmmAbility::SCRIPT_RUN_RESTRICTED, RmmAbility::SCRIPT_RUN_CURRENT_USER, RmmAbility::SCRIPT_APPROVE_FINAL, RmmAbility::EXEC_SUSPEND, RmmAbility::AUDIT_READ];

    /** The members of every signed job object before 1.0.0 (Core rc.55 to rc.79). */
    private const LEGACY_JOB_MEMBERS = ['attempt', 'device_id', 'expires_at', 'issued_at', 'job_id', 'max_output_bytes', 'params', 'script', 'signature', 'timeout_s', 'type'];

    private RmmPrincipal $mappedTech;
    private RmmPrincipal $limitedAdmin;
    private int $lin = 0;
    private string $linT = '';
    private int $lin2 = 0;
    private MysqliDatabase $auditDb;

    /** @return list<string> every ability that existed in rc.79 */
    private static function legacyAbilities(): array
    {
        return array_values(array_diff(RmmAbility::all(), self::NEW_ABILITIES));
    }

    protected function makeHarness(): RmmHarness
    {
        $this->bus = new InMemoryRmmEvents();
        $run = [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED];
        $policy = new AllowUsersPolicy([
            1 => self::legacyAbilities(),                                         // administrator (legacy mapping: no 1.0.0 ability)
            2 => self::legacyAbilities(),                                         // a second administrator
            10 => [...$run, RmmAbility::JOB_RUN_SCRIPT],                          // technician (legacy)
            11 => [...$run, RmmAbility::JOB_APPROVE],                             // approver (legacy: no approve_final)
            13 => [...$run, RmmAbility::JOB_APPROVE],                             // another approver
            12 => [RmmAbility::DEVICE_VIEW],                                      // viewer
            14 => [...$run, RmmAbility::JOB_RUN_SCRIPT, RmmAbility::SCRIPT_RUN_SYSTEM],   // technician once the edition mapped the System ability
            15 => self::legacyAbilities(),                                        // administrator limited to Dept B
            16 => [...$run, RmmAbility::JOB_APPROVE, RmmAbility::DEVICE_MANAGE],
        ]);
        $m = ScratchDb::connect();
        $this->assertNotNull($m);
        $this->auditDb = new MysqliDatabase($m);
        (new Migration0001AuditEvents())->up($this->auditDb);
        $this->auditDb->execute('DELETE FROM audit_events');

        return new RmmHarness(null, null, ['allow_linux' => true, 'audit_service' => new AuditService($this->auditDb, new NullRequestContext())], false, null, $policy, null, $this->bus);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->mappedTech = new RmmPrincipal(14, 'MappedTech');
        $this->limitedAdmin = new RmmPrincipal(15, 'LimitedAdmin');
        $this->h->tenancy->restrictUser(15, [$this->h->clientB]);
        [$this->lin, $this->linT] = $this->device('EN-LIN', null, 'linux');
        [$this->lin2] = $this->device('EN-LIN-2', null, 'linux');
        $this->checkin($this->linT);
    }

    private function access(): AllowUsersPolicy
    {
        $p = $this->h->policy;
        $this->assertInstanceOf(AllowUsersPolicy::class, $p);

        return $p;
    }

    /** @param array<string,mixed> $over @return array<string,mixed> */
    private function script(array $over = []): array
    {
        $r = $this->h->module->scriptActions()->createScript($this->tech, $over + ['name' => 'Enf ' . bin2hex(random_bytes(3)), 'language' => 'bash', 'body' => "uptime\n"]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['script'];
    }

    /** @return list<array<string,mixed>> structured audit rows of one event type */
    private function events(string $type): array
    {
        return $this->auditDb->fetchAll('SELECT * FROM audit_events WHERE event_type = ? ORDER BY audit_id', [$type]);
    }

    /** @return list<string> */
    private function auditActions(): array
    {
        return array_column($this->h->audit->records(), 'action');
    }

    /** @return list<string> the 1.0.0 abilities the access policy was asked about */
    private function newAbilitiesAsked(): array
    {
        return array_values(array_unique(array_filter(array_column($this->access()->asked, 1), static fn (string $a): bool => in_array($a, self::NEW_ABILITIES, true))));
    }

    // ------------------------------------------------------------------ OFF (the default): exactly the rules of before 1.0.0

    public function testEveryInstallStartsWithTheSwitchOff(): void
    {
        $this->assertFalse($this->h->module->execPolicy()->enforced(), 'no instance row: off');
        (new Migration0056ExecutionContext())->up($this->h->db);   // the seed of a fresh install (the harness empties the table)
        $row = $this->h->rows('SELECT * FROM rmm_exec_policy WHERE client_id = 0')[0];
        $this->assertSame(0, (int) $row['exec_approval_enforcement']);
        $this->assertFalse($this->h->module->execPolicy()->enforced());
        [$c, $j] = $this->h->tech('GET', ['exec_policy'], $this->admin);
        $this->assertSame([200, false, 'legacy'], [$c, $j['policy']['exec_approval_enforcement'], $j['policy']['system_approval']]);
    }

    public function testOffALegacyCallerWithLegacyAbilitiesQueuesSystemRunsExactlyAsBefore(): void
    {
        $this->access()->asked = [];
        // Free-form text through the technician REST API (what the golden transcripts pin for an administrator), here by a technician.
        [$c, $j] = $this->h->tech('POST', [(string) $this->lin, 'jobs'], $this->tech, ['type' => 'shell', 'script' => "id -un\n"]);
        $this->assertSame([201, 'queued'], [$c, $j['state']], json_encode($j) ?: '');
        // A library run on a device and on a target, and the edition's saved-script path.
        $s = $this->script();
        $r = $this->h->module->scriptActions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']]);
        $this->assertSame([true, 201, 'queued'], [$r->ok, $r->http, $r->code], $r->message);
        $t = $this->h->module->scriptActions()->runOnTarget($this->tech, ['library_script_id' => $s['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA]]);
        $this->assertSame([true, 201, 2], [$t->ok, $t->http, $t->data['created']], $t->message);
        $saved = $this->h->bridge->addScript("echo saved\n");
        $e = $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'shell', 'script_id' => $saved]);
        $this->assertSame([true, 201], [$e->ok, $e->http], $e->message);

        $this->assertSame([], $this->newAbilitiesAsked(), 'with the switch off a System run never asks the policy about rmm.script.* (no run_system, no approve_final)');
        $this->assertNotContains('Execution Self-Approved', $this->auditActions());
        foreach ($this->jobs($this->lin) as $row) {
            $this->assertSame(['SYSTEM', 'system', null, null, null], [$row['run_as'], $row['execution_context_requested'], $row['execution_context_actual'], $row['context_reason'], $row['user_session']]);
        }
        // The device receives job objects with exactly the members (and so the signatures) of before.
        [, , $jobs] = $this->h->call('GET', 'agent_jobs', null, $this->linT);
        $this->assertCount(4, $jobs['jobs']);
        foreach ($jobs['jobs'] as $job) {
            $keys = array_keys($job);
            sort($keys);
            $this->assertSame(self::LEGACY_JOB_MEMBERS, $keys);
        }
        // The technician job list keeps its legacy shape too (no execution-context members on a System job).
        [, $list] = $this->h->tech('GET', [(string) $this->lin, 'jobs'], $this->tech);
        foreach ($list['data'] as $row) {
            $this->assertArrayNotHasKey('execution_context', $row);
        }
    }

    public function testOffOnlyTheTriggersOfBeforeAskForOneOtherPersonWithoutFinalApproval(): void
    {
        $flagged = $this->script(['requires_approval' => true]);
        $a = $this->h->module->scriptActions();
        // A technician's flagged run: one other person with rmm.job.approve, as before.
        $r = $a->runOnDevice($this->tech, $this->lin, ['library_script_id' => $flagged['script_id']]);
        $this->assertSame([202, 'pending_approval', ['second']], [$r->http, $r->code, $r->data['chain']]);
        $id = (int) $r->data['approval_id'];
        $this->assertSame(403, $a->decide($this->tech, $id, true)->http, 'never the requester');
        $d = $a->decide($this->approver, $id, true);
        $this->assertSame([true, 'approved', 1], [$d->ok, $d->code, $d->data['result']['created']], 'an approver WITHOUT rmm.script.approve_final approves it: there is no final stage');
        // An administrator's flagged run: one other person too, never himself.
        $r2 = $a->runOnDevice($this->admin, $this->lin, ['library_script_id' => $flagged['script_id']]);
        $this->assertSame([202, ['second']], [$r2->http, $r2->data['chain']]);
        $own = $a->decide($this->admin, (int) $r2->data['approval_id'], true);
        $this->assertSame([403, 'own_request'], [$own->http, $own->code]);
        $this->assertSame('approved', $a->decide($this->approver2, (int) $r2->data['approval_id'], true)->code);
        // An administrator's unflagged run happens at once, without any self-approval.
        $plain = $this->script();
        $this->assertSame(201, $a->runOnDevice($this->admin, $this->lin, ['library_script_id' => $plain['script_id']])->http);
        // A bulk run over the threshold asks for one other person.
        $this->h->module->settings()->update(['limits_json' => ['approval_bulk_threshold' => 1]]);
        $b = $a->runOnTarget($this->tech, ['library_script_id' => $plain['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA]]);
        $this->assertSame([202, ['second']], [$b->http, $b->data['chain']]);
        $this->assertSame('approved', $a->decide($this->approver, (int) $b->data['approval_id'], true)->code);

        $this->assertSame([], $this->newAbilitiesAsked());
        // The requires_approval bypass stays closed whatever the switch says: clearing the flag needs rmm.admin.
        $clear = $a->updateScript($this->tech, (int) $flagged['script_id'], ['requires_approval' => false]);
        $this->assertSame(403, $clear->http);
    }

    public function testOffSchedulesStartAtOnceAndRunWithoutTheNewAbilities(): void
    {
        $s = $this->script();
        $r = $this->h->module->scriptActions()->saveSchedule($this->admin, null, ['name' => 'Nightly', 'library_script_id' => $s['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA],
            'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0]);
        $this->assertSame([true, 'ok'], [$r->ok, $r->code], $r->message);
        $this->h->module->housekeeping()->run();
        $this->assertCount(1, $this->jobs($this->lin));
        $this->assertCount(1, $this->jobs($this->lin2));
        $this->assertSame([], $this->newAbilitiesAsked());
    }

    // ------------------------------------------------------------------ Restricted / Current User: new, so their abilities always apply

    public function testTheNewContextsNeedTheirAbilityWhateverTheSwitchSays(): void
    {
        $this->checkin($this->linT, ['job:shell', 'exec:restricted']);
        foreach ([false, true] as $on) {
            $this->h->enforceExecApprovals($on);
            $r = $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'shell', 'script' => "id\n", 'execution_context' => 'restricted']);
            $this->assertSame([403, 'Your role cannot run scripts in the Restricted context.'], [$r->http, $r->message], $on ? 'on' : 'off');
        }
        $this->access()->grant(10, [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED, RmmAbility::JOB_RUN_SCRIPT, RmmAbility::SCRIPT_RUN_RESTRICTED]);
        $this->h->module->authorizer()->forget();
        foreach ([false, true] as $on) {
            $this->h->enforceExecApprovals($on);
            $r = $this->h->module->technician()->submitJob($this->tech, $this->lin, ['type' => 'shell', 'script' => "id\n", 'execution_context' => 'restricted']);
            $this->assertSame([201, 'queued'], [$r->http, $r->code], ($on ? 'on' : 'off') . ': ' . $r->message);
        }
    }

    // ------------------------------------------------------------------ ON: the chain as built

    public function testOnTheChainAppliesAndALegacyPolicyCannotRunSystemScriptsUntilItMapsThem(): void
    {
        $this->h->enforceExecApprovals();
        $this->assertTrue($this->h->module->execPolicy()->enforced());
        // A technician and an administrator of a policy that does not know the 1.0.0 abilities.
        [$c, $j] = $this->h->tech('POST', [(string) $this->lin, 'jobs'], $this->tech, ['type' => 'shell', 'script' => "id -un\n"]);
        $this->assertSame([403, 'Your role cannot run scripts in the System context.'], [$c, $j['error']]);
        $s = $this->script();
        $this->assertSame(403, $this->h->module->scriptActions()->runOnDevice($this->admin, $this->lin, ['library_script_id' => $s['script_id']])->http);
        $this->assertContains('Job Denied', $this->auditActions());
        $this->assertSame([], $this->jobs($this->lin));
        // Once the edition maps rmm.script.run_system: the technician's run waits for a second person, then a final approval.
        $r = $this->h->module->scriptActions()->runOnDevice($this->mappedTech, $this->lin, ['library_script_id' => $s['script_id']]);
        $this->assertSame([202, ['second', 'final']], [$r->http, $r->data['chain']]);
        $id = (int) $r->data['approval_id'];
        $this->assertSame('pending_approval', $this->h->module->scriptActions()->decide($this->approver, $id, true)->code);
        $this->assertSame([403, 'Your role cannot give the final approval of a run.'], [$this->h->module->scriptActions()->decide($this->approver2, $id, true)->http,
            $this->h->module->scriptActions()->decide($this->approver2, $id, true)->message]);
        $f = $this->h->module->scriptActions()->decide($this->admin, $id, true);
        $this->assertSame([true, 'approved'], [$f->ok, $f->code], 'an administrator (rmm.admin) gives the final approval');
        $this->assertCount(1, $this->jobs($this->lin));
    }

    public function testAFlipNeverLowersWhatAPendingRequestNeeds(): void
    {
        $a = $this->h->module->scriptActions();
        $flagged = $this->script(['requires_approval' => true]);
        // Asked while off (one other person); the switch is turned on before it is decided: the stricter chain of today applies.
        $id = (int) $a->runOnDevice($this->mappedTech, $this->lin, ['library_script_id' => $flagged['script_id']])->data['approval_id'];
        $this->h->enforceExecApprovals();
        $this->assertSame('pending_approval', $a->decide($this->approver, $id, true)->code, 'raised to the System chain');
        $this->assertSame([true, 1], [$a->decide($this->admin, $id, true)->ok, (int) $this->h->module->approvals()->get($id)['result']['created']]);
        // A legacy technician's request that is approved after the switch went on is not run: the requester's grant is re-checked when it is queued, and he
        // does not hold rmm.script.run_system.
        $this->h->enforceExecApprovals(false);
        $idL = (int) $a->runOnDevice($this->tech, $this->lin, ['library_script_id' => $flagged['script_id']])->data['approval_id'];
        $this->h->enforceExecApprovals();
        $this->assertSame('pending_approval', $a->decide($this->approver, $idL, true)->code);
        $done = $a->decide($this->admin, $idL, true);
        $this->assertSame([true, 0, 1], [$done->ok, $done->data['result']['created'], $done->data['result']['skipped_denied']]);
        // Asked while on (the chain); the switch is turned off before it is decided: what the request froze still applies.
        $plain = $this->script();
        $id2 = (int) $a->runOnDevice($this->mappedTech, $this->lin, ['library_script_id' => $plain['script_id']])->data['approval_id'];
        $this->h->enforceExecApprovals(false);
        $this->assertSame('pending_approval', $a->decide($this->approver, $id2, true)->code, 'never fewer approvals than it froze');
        $this->assertSame('approved', $a->decide($this->admin, $id2, true)->code);
        $this->assertCount(2, $this->jobs($this->lin));
    }

    // ------------------------------------------------------------------ who may flip it, and the audit

    public function testOnlyAnUnrestrictedAdministratorCanFlipTheSwitchAndEveryFlipIsAudited(): void
    {
        foreach ([$this->tech, $this->approver, $this->limitedAdmin] as $who) {
            // REST: a caller without rmm.admin is refused before the body is read (CORE-API-7); the limited administrator reaches the service.
            [$c, $j] = $this->h->tech('PUT', ['exec_policy'], $who, ['exec_approval_enforcement' => true]);
            $this->assertSame([403, 'forbidden'], [$c, $j['code']], $who->userName);
            // The service (what an edition's settings page calls) refuses and audits every one of them.
            $r = $this->h->module->execPolicySettings()->set($who, 0, null, null, null, true);
            $this->assertSame([403, 'forbidden'], [$r->http, $r->code], $who->userName);
        }
        $this->assertFalse($this->h->module->execPolicy()->enforced());
        $this->assertCount(4, $this->events('rmm.exec.policy_denied'), 'the three service calls and the limited administrator\'s REST call');
        $this->assertSame(4, count(array_keys($this->auditActions(), 'Execution Policy Denied', true)));
        $this->assertSame([], $this->events('rmm.exec.policy_changed'));
        // It is an instance setting: never on a client's row, and a boolean.
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['client_id' => $this->h->clientB, 'exec_approval_enforcement' => true]);
        $this->assertSame(422, $c);
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['exec_approval_enforcement' => 'yes']);
        $this->assertSame(422, $c);
        $this->assertFalse($this->h->module->execPolicyStore()->set($this->h->clientB, 'none', null, null, 1, true), 'the store refuses it on a client row too');
        $this->assertFalse($this->h->module->execPolicy()->enforced());

        // An unrestricted administrator turns it on, then off: one audit event each, written before the change, naming the flip.
        [$c, $j] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['exec_approval_enforcement' => true]);
        $this->assertSame([200, false, true], [$c, $j['old']['exec_approval_enforcement'], $j['new']['exec_approval_enforcement']]);
        $this->assertTrue($this->h->module->execPolicy()->enforced());
        [, $g] = $this->h->tech('GET', ['exec_policy'], $this->admin);
        $this->assertSame([true, 'chain'], [$g['policy']['exec_approval_enforcement'], $g['policy']['system_approval']]);
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['exec_approval_enforcement' => false]);
        $this->assertSame(200, $c);
        $this->assertFalse($this->h->module->execPolicy()->enforced());
        // A change of something else leaves the switch as it is.
        $this->h->enforceExecApprovals();
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['restricted_approval' => 'second']);
        $this->assertSame(200, $c);
        $this->assertTrue($this->h->module->execPolicy()->enforced(), 'not given = left as it is');

        $actions = $this->auditActions();
        $this->assertContains('Execution Approval Enforcement Enabled', $actions);
        $this->assertContains('Execution Approval Enforcement Disabled', $actions);
        $this->assertContains('Execution Policy Changed', $actions);
        $changed = array_map(static fn (array $e): array => json_decode((string) $e['metadata_json'], true), $this->events('rmm.exec.policy_changed'));
        $this->assertCount(3, $changed);
        $this->assertSame([[false, true, true], [true, false, true], [true, true, false]],
            array_map(static fn (array $m): array => [$m['old']['exec_approval_enforcement'], $m['new']['exec_approval_enforcement'], $m['enforcement_changed']], $changed));
        $this->assertSame(['1', '1', '1'], array_map(static fn (array $e): string => (string) $e['actor_user_id'], $this->events('rmm.exec.policy_changed')));
    }

    /** Red team 2026-12-06 (core-exec Medium): a PUT that only flips a switch used to reset the instance Restricted/Current User modes to none. */
    public function testAPutThatOnlyFlipsASwitchKeepsTheInstanceModes(): void
    {
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['restricted_approval' => 'chain', 'current_user_approval' => 'second']);
        $this->assertSame(200, $c);
        foreach ([['exec_approval_enforcement' => true], ['allow_admin_self_approval' => true], ['exec_approval_enforcement' => false]] as $body) {
            [$c, $j] = $this->h->tech('PUT', ['exec_policy'], $this->admin, $body);
            $this->assertSame(200, $c);
            $this->assertSame(['chain', 'second'], [$j['new']['restricted_approval'], $j['new']['current_user_approval']], json_encode($body) . ': the reply says what is stored');
            $row = $this->h->module->execPolicyStore()->row(0);
            $this->assertSame(['chain', 'second'], [$row['restricted_approval'], $row['current_user_approval']], json_encode($body) . ': the stored modes are untouched');
        }
        // The reverse: a mode-only change keeps the switches (already so), and `none` stays the explicit way down.
        [$c] = $this->h->tech('PATCH', ['exec_policy'], $this->admin, ['restricted_approval' => 'none']);
        $this->assertSame(200, $c);
        $row = $this->h->module->execPolicyStore()->row(0);
        $this->assertSame(['none', 'second', true], [$row['restricted_approval'], $row['current_user_approval'], $row['allow_admin_self_approval']]);
    }

    /** Red team 2026-12-06 (core-exec Low): a client row can raise the instance default, never lower it. */
    public function testAClientRowCannotLowerTheInstanceDefault(): void
    {
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['restricted_approval' => 'chain', 'current_user_approval' => 'second']);
        $this->assertSame(200, $c);
        $r = $this->h->module->execPolicySettings()->set($this->limitedAdmin, $this->h->clientB, 'none', 'none');
        $this->assertSame(200, $r->http, 'the write is allowed (a row below the default is harmless)');
        $this->assertSame('chain', $this->h->module->execPolicy()->mode('restricted', [$this->h->clientB]));
        $this->assertSame('second', $this->h->module->execPolicy()->mode('current_user', [$this->h->clientB]));
        // Raising still works.
        $this->h->module->execPolicySettings()->set($this->limitedAdmin, $this->h->clientB, null, 'chain');
        $this->assertSame('chain', $this->h->module->execPolicy()->mode('current_user', [$this->h->clientB]));
        $this->assertSame('chain', $this->h->module->execPolicy()->mode('restricted', [$this->h->clientB]));
    }

    /** Round 2 (code review, Low): a PATCH of one mode of a client row keeps the other, and one with neither keeps the row. */
    public function testAClientRowKeepsTheModeThatWasNotSent(): void
    {
        $b = $this->h->clientB;
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['client_id' => $b, 'restricted_approval' => 'chain', 'current_user_approval' => 'second']);
        $this->assertSame(200, $c);
        [$c] = $this->h->tech('PATCH', ['exec_policy'], $this->admin, ['client_id' => $b, 'restricted_approval' => 'second']);
        $this->assertSame(200, $c);
        $row = $this->h->module->execPolicyStore()->row($b);
        $this->assertSame(['second', 'second'], [$row['restricted_approval'], $row['current_user_approval']], 'current_user was not sent: kept');
        [$c] = $this->h->tech('PATCH', ['exec_policy'], $this->admin, ['client_id' => $b]);
        $this->assertSame(200, $c);
        $this->assertNotNull($this->h->module->execPolicyStore()->row($b), 'neither sent: the row stays');
        [$c] = $this->h->tech('PATCH', ['exec_policy'], $this->admin, ['client_id' => $b, 'restricted_approval' => null, 'current_user_approval' => null]);
        $this->assertSame(200, $c);
        $this->assertNull($this->h->module->execPolicyStore()->row($b), 'both sent as null: the row is removed (inherit)');
    }

    // ------------------------------------------------------------------ fail closed, and a table made by a pre-release 0056

    public function testAnUnreadablePolicyEnforcesAndATableWithoutTheColumnReadsAsOff(): void
    {
        $this->h->q('RENAME TABLE rmm_exec_policy TO rmm_exec_policy_away');
        try {
            $this->assertTrue($this->h->module->execPolicy()->enforced(), 'fail closed: the strict rules when the policy cannot be read');
            [$c] = $this->h->tech('POST', [(string) $this->lin, 'jobs'], $this->tech, ['type' => 'shell', 'script' => "id\n"]);
            $this->assertSame(403, $c, 'a legacy technician cannot run a System script while nobody can tell whether the chain is on');
        } finally {
            $this->h->q('RENAME TABLE rmm_exec_policy_away TO rmm_exec_policy');
        }
        $this->h->enforceExecApprovals();
        // A table created by a pre-release 0056 has no column: nobody can have turned the chain on, so it reads as off ...
        $this->h->q('ALTER TABLE rmm_exec_policy DROP COLUMN exec_approval_enforcement');
        $this->assertFalse($this->h->module->execPolicy()->enforced());
        // ... and running 0056 again adds the column, last, off, and is idempotent.
        (new Migration0056ExecutionContext())->up($this->h->db);
        (new Migration0056ExecutionContext())->up($this->h->db);
        $col = $this->h->db->fetchOne("SELECT COLUMN_DEFAULT, IS_NULLABLE, ORDINAL_POSITION, (SELECT MAX(ORDINAL_POSITION) FROM information_schema.COLUMNS c2 WHERE c2.TABLE_SCHEMA = c.TABLE_SCHEMA AND c2.TABLE_NAME = c.TABLE_NAME) AS last_pos
            FROM information_schema.COLUMNS c WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'rmm_exec_policy' AND COLUMN_NAME = 'exec_approval_enforcement'");
        $this->assertNotNull($col);
        $this->assertSame(['0', 'NO', (int) $col['last_pos']], [(string) $col['COLUMN_DEFAULT'], $col['IS_NULLABLE'], (int) $col['ORDINAL_POSITION']]);
        $this->assertFalse($this->h->module->execPolicy()->enforced());
        $this->assertSame(1, (int) $this->h->one('SELECT COUNT(*) FROM rmm_exec_policy WHERE client_id = 0'));
    }
}
