<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Audit\AuditService;
use RivetCore\Audit\Migration\Migration0001AuditEvents;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Crypto\CanonicalJson;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\AutomationTestCase;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\RmmHarness;
use RivetCore\Tests\Support\ScratchDb;

/**
 * Execution-context permissions and the approval chain (1.0.0, docs/rmm/EXECUTION_CONTEXTS.md), end to end through ScriptActions, TechnicianActions and the REST
 * API: a technician's System run needs a second person and then the final approval of an administrator or a holder of `rmm.script.approve_final`, three
 * different people; an administrator's System run needs one other final approval unless `allow_admin_self_approval` is on (off by default); Restricted and
 * Current User need only the permission unless the client's policy says more. The bypasses of before are closed and every denial and step is audited.
 */
final class ExecutionApprovalChainTest extends AutomationTestCase
{
    private RmmPrincipal $admin2;
    private RmmPrincipal $finalHolder;
    private RmmPrincipal $noContext;
    private RmmPrincipal $restrictedTech;
    private RmmPrincipal $finalB;
    private int $win = 0;
    private string $winT = '';
    private int $lin = 0;
    private string $linT = '';
    private int $linB = 0;
    private string $linBT = '';
    private MysqliDatabase $auditDb;

    protected function makeHarness(): RmmHarness
    {
        $this->bus = new InMemoryRmmEvents();
        $run = [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED];
        $ctx = [RmmAbility::SCRIPT_RUN_SYSTEM, RmmAbility::SCRIPT_RUN_RESTRICTED, RmmAbility::SCRIPT_RUN_CURRENT_USER];
        $policy = new AllowUsersPolicy([
            1 => true,                                                                                  // administrator
            2 => true,                                                                                  // a second administrator
            10 => [...$run, RmmAbility::JOB_RUN_SCRIPT, ...$ctx],                                       // technician
            11 => [...$run, RmmAbility::JOB_APPROVE, ...$ctx],                                          // approver (second stage only)
            13 => [...$run, RmmAbility::JOB_APPROVE, ...$ctx],                                          // another approver
            12 => [RmmAbility::DEVICE_VIEW],                                                            // viewer
            16 => [...$run, RmmAbility::JOB_APPROVE, ...$ctx],                                          // approver limited to Dept B
            20 => [...$run, RmmAbility::JOB_APPROVE, RmmAbility::SCRIPT_APPROVE_FINAL, ...$ctx],        // final approval without being an administrator
            21 => [...$run, RmmAbility::JOB_RUN_SCRIPT],                                                // may run scripts, in no context
            22 => [...$run, RmmAbility::JOB_RUN_SCRIPT, RmmAbility::SCRIPT_RUN_RESTRICTED],             // Restricted only
            23 => [...$run, RmmAbility::JOB_APPROVE, RmmAbility::SCRIPT_APPROVE_FINAL, ...$ctx],        // final approval, limited to Dept B
            24 => $run,                                                                                 // may only run saved scripts (cannot run or approve free-form text)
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
        // The chain as built: these tests run with exec_approval_enforcement ON (off, the default, is ExecApprovalEnforcementTest's subject).
        $this->h->enforceExecApprovals();
        $this->admin2 = new RmmPrincipal(2, 'Admin2');
        $this->finalHolder = new RmmPrincipal(20, 'FinalHolder');
        $this->noContext = new RmmPrincipal(21, 'NoContext');
        $this->restrictedTech = new RmmPrincipal(22, 'RestrictedTech');
        $this->finalB = new RmmPrincipal(23, 'FinalB');
        $this->h->tenancy->restrictUser(23, [$this->h->clientB]);
        [$this->win, $this->winT] = $this->device('CH-WIN');
        [$this->lin, $this->linT] = $this->device('CH-LIN', null, 'linux');
        [$this->linB, $this->linBT] = $this->device('CH-LIN-B', $this->h->clientB, 'linux');
    }

    /** @param array<string,mixed> $over @return array<string,mixed> */
    private function script(array $over = []): array
    {
        $r = $this->actions()->createScript($this->tech, $over + ['name' => 'Chain ' . bin2hex(random_bytes(3)), 'language' => 'bash', 'body' => "id -un\n"]);
        $this->assertTrue($r->ok, $r->message);

        return $r->data['script'];
    }

    private function actions(): \RivetCore\Rmm\Technician\ScriptActions
    {
        return $this->h->module->scriptActions();
    }

    /** @param list<string> $caps */
    private function announce(string $token, array $caps): void
    {
        $this->checkin($token, ['job:shell', 'job:powershell', ...$caps]);
    }

    /** @return list<array<string,mixed>> structured audit rows of one event type */
    private function events(string $type): array
    {
        return $this->auditDb->fetchAll('SELECT * FROM audit_events WHERE event_type = ? ORDER BY audit_id', [$type]);
    }

    private function auditActions(): string
    {
        return implode('|', array_column($this->h->audit->records(), 'action'));
    }

    // ------------------------------------------------------------------ System: the chain

    public function testATechniciansSystemRunNeedsASecondPersonThenAFinalApprovalFromThreeDifferentPeople(): void
    {
        $s = $this->script();
        $r = $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']]);
        $this->assertSame([true, 202, 'pending_approval', ['second', 'final'], 'system'], [$r->ok, $r->http, $r->code, $r->data['chain'], $r->data['execution_context']]);
        $id = (int) $r->data['approval_id'];
        $a = $this->h->module->approvals()->get($id);
        $this->assertSame(['system', 'second_final', 0, 'second'], [$a['execution_context'], $a['chain'], $a['stage'], $a['next_stage']]);
        $this->assertSame([], $this->jobs($this->lin), 'nothing runs before the last approval');

        // The requester can never decide it (here the technician does not even hold rmm.job.approve).
        $own = $this->actions()->decide($this->tech, $id, true);
        $this->assertSame([403, 'forbidden'], [$own->http, $own->code]);
        // The second person.
        $d = $this->actions()->decide($this->approver, $id, true, 'looks fine');
        $this->assertSame([true, 'pending_approval', 'final'], [$d->ok, $d->code, $d->data['next_stage']]);
        $this->assertSame([], $this->jobs($this->lin), 'still nothing: the final approval is missing');
        // An approver without final-approval status cannot give the final approval, and neither the second approver again.
        $other = $this->actions()->decide($this->approver2, $id, true);
        $this->assertSame([403, 'forbidden', 'Your role cannot give the final approval of a run.'], [$other->http, $other->code, $other->message]);
        $this->assertSame(403, $this->actions()->decide($this->approver, $id, true)->http);
        $this->assertSame('pending_approval', $this->h->module->approvals()->get($id)['state']);
        // An administrator gives the final approval: it runs, as System, as the requester.
        $f = $this->actions()->decide($this->admin, $id, true);
        $this->assertSame([true, 'approved', 1], [$f->ok, $f->code, $f->data['result']['created']]);
        $jobs = $this->jobs($this->lin);
        $this->assertCount(1, $jobs);
        $this->assertSame(['system', 'SYSTEM', 10], [$jobs[0]['execution_context_requested'], $jobs[0]['run_as'], (int) $jobs[0]['created_by']]);
        $done = $this->h->module->approvals()->get($id);
        $this->assertSame(['approved', 2, 1], [$done['state'], $done['stage'], $done['decided_by']]);
        $this->assertSame([['second', 11, 'approve'], ['final', 1, 'approve']], array_map(static fn (array $st): array => [$st['stage'], $st['by'], $st['decision']], $done['steps']));

        // Audited, as free text and as structured rows with the full hash and the approvers.
        $this->assertStringContainsString('Approval Step Granted', $this->auditActions());
        $this->assertStringContainsString('Approval Granted', $this->auditActions());
        $step = json_decode((string) $this->events('rmm.exec.approval_step')[0]['metadata_json'], true);
        $this->assertSame(['second', 11, 'final', 'system'], [$step['stage'], $step['approver'], $step['next_stage'], $step['execution_context']]);
        $this->assertSame((string) $s['current']['body_sha256'], $step['body_sha256'], 'the FULL SHA-256');
        $granted = json_decode((string) $this->events('rmm.exec.approval_granted')[0]['metadata_json'], true);
        $this->assertSame([11, 1], $granted['approvers']);
        $reasons = array_map(static fn (array $e): string => (string) json_decode((string) $e['metadata_json'], true)['reason'], $this->events('rmm.exec.denied'));
        $this->assertSame(['approve_permission', 'final_approval_permission', 'final_approval_permission'], $reasons, 'every refused decision is audited');
    }

    public function testTheSameApproverCannotGiveTwoStagesAndANonAdministratorCanHoldFinalApproval(): void
    {
        $s = $this->script();
        $id = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->data['approval_id'];
        $this->assertTrue($this->actions()->decide($this->finalHolder, $id, true)->ok, 'a final-approval holder may give the second approval too');
        $again = $this->actions()->decide($this->finalHolder, $id, true);
        $this->assertSame([403, 'own_stage'], [$again->http, $again->code], 'but not both stages of the same request');
        $this->assertSame([], $this->jobs($this->lin));

        $id2 = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->data['approval_id'];
        $this->assertTrue($this->actions()->decide($this->approver, $id2, true)->ok);
        $f = $this->actions()->decide($this->finalHolder, $id2, true);
        $this->assertSame([true, 'approved'], [$f->ok, $f->code], 'rmm.script.approve_final gives the final approval without rmm.admin');
        $this->assertCount(1, $this->jobs($this->lin));
    }

    public function testARejectionAtAnyStageEndsTheRequest(): void
    {
        $s = $this->script();
        $id = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->data['approval_id'];
        $this->assertTrue($this->actions()->decide($this->approver, $id, true)->ok);
        $r = $this->actions()->decide($this->admin, $id, false, 'no');
        $this->assertSame([true, 'rejected'], [$r->ok, $r->code]);
        $this->assertSame(409, $this->actions()->decide($this->admin2, $id, true)->http);
        $this->assertSame([], $this->jobs($this->lin));
        $this->assertCount(1, $this->events('rmm.exec.approval_rejected'));
    }

    public function testAnAdministratorsSystemRunNeedsOneOtherFinalApproval(): void
    {
        $s = $this->script();
        $r = $this->actions()->runOnDevice($this->admin, $this->lin, ['library_script_id' => $s['script_id']]);
        $this->assertSame([202, ['final']], [$r->http, $r->data['chain']]);
        $id = (int) $r->data['approval_id'];
        $this->assertSame(403, $this->actions()->decide($this->approver, $id, true)->http, 'the final approval needs final-approval status');
        $own = $this->actions()->decide($this->admin, $id, true);
        $this->assertSame([403, 'own_request'], [$own->http, $own->code], 'no self-approval while allow_admin_self_approval is off (the default)');
        $this->assertSame('approved', $this->actions()->decide($this->admin2, $id, true)->code);
        $this->assertCount(1, $this->jobs($this->lin));
    }

    public function testSelfApprovalIsAnInstanceSwitchItIsAuditedAndNeverSatisfiesARunsOwnTriggers(): void
    {
        $this->h->allowAdminSelfApproval();
        $s = $this->script();
        $r = $this->actions()->runOnDevice($this->admin, $this->lin, ['library_script_id' => $s['script_id']]);
        $this->assertSame([201, 'queued'], [$r->http, $r->code]);
        $this->assertStringContainsString('Execution Self-Approved', $this->auditActions());
        $self = json_decode((string) $this->events('rmm.exec.self_approved')[0]['metadata_json'], true);
        $this->assertSame([1, 1, 'system'], [$self['requested_by'], $self['approved_by'], $self['execution_context']]);
        // A technician never self-approves.
        $this->assertSame(202, $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->http);
        // A script flagged requires_approval still needs a second person.
        $flagged = $this->script(['requires_approval' => true]);
        $f = $this->actions()->runOnDevice($this->admin, $this->lin, ['library_script_id' => $flagged['script_id']]);
        $this->assertSame([202, ['second']], [$f->http, $f->data['chain']]);
        $this->assertTrue($this->actions()->decide($this->approver, (int) $f->data['approval_id'], true)->ok);
    }

    // ------------------------------------------------------------------ Restricted / Current User: permission, capability, per-client policy

    public function testRestrictedIsOnePersonByDefaultAndTheClientPolicyCanRaiseIt(): void
    {
        $this->announce($this->linT, ['exec:restricted']);
        $this->announce($this->linBT, ['exec:restricted']);
        $s = $this->script();
        $r = $this->actions()->runOnDevice($this->restrictedTech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted']);
        $this->assertSame([201, 'restricted'], [$r->http, $r->data['execution_context']], 'the permission is enough by default');
        $this->assertSame(['restricted', 'RESTRICTED'], [$this->jobs($this->lin)[0]['execution_context_requested'], $this->jobs($this->lin)[0]['run_as']]);

        $set = $this->h->module->execPolicySettings();
        $this->assertSame(403, $set->set($this->tech, $this->h->clientA, 'second', null)->http, 'administrators only');
        $this->assertTrue($set->set($this->admin, $this->h->clientA, 'second', null)->ok);
        $p = $this->actions()->runOnDevice($this->restrictedTech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted']);
        $this->assertSame([202, ['second']], [$p->http, $p->data['chain']]);
        $this->assertSame('approved', $this->actions()->decide($this->approver, (int) $p->data['approval_id'], true)->code);
        $this->assertSame('restricted', $this->jobs($this->lin)[1]['execution_context_requested'], 'approved as frozen: Restricted');
        // Dept B keeps the instance default.
        $this->assertSame(201, $this->actions()->runOnDevice($this->restrictedTech, $this->linB, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted'])->http);
        // The full chain, configured for a client.
        $this->assertTrue($set->set($this->admin, $this->h->clientA, 'chain', null)->ok);
        $c = $this->actions()->runOnDevice($this->restrictedTech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted']);
        $this->assertSame(['second', 'final'], $c->data['chain']);
        // The instance switch: an administrator whose access is limited to some clients may not touch it; every change is audited.
        $this->assertSame(403, $set->set($this->scoped, 0, null, null, true)->http);
        $this->assertGreaterThanOrEqual(2, count($this->events('rmm.exec.policy_changed')));
        $this->assertStringContainsString('Execution Policy Denied', $this->auditActions());
    }

    public function testEachContextNeedsItsOwnPermission(): void
    {
        $this->announce($this->linT, ['exec:restricted', 'exec:current_user']);
        $s = $this->script();
        $r = $this->actions()->runOnDevice($this->noContext, $this->lin, ['library_script_id' => $s['script_id']]);
        $this->assertSame([403, 'Your role cannot run scripts in the System context.'], [$r->http, $r->message]);
        $this->assertSame(403, $this->actions()->runOnDevice($this->restrictedTech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'current_user'])->http);
        $this->assertSame(201, $this->actions()->runOnDevice($this->restrictedTech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted'])->http);
        $this->assertSame(403, $this->h->module->technician()->submitJob($this->noContext, $this->win, ['type' => 'powershell', 'script' => 'whoami'])->http);
        $this->assertSame(403, $this->actions()->runOnTarget($this->noContext, ['library_script_id' => $s['script_id'], 'target' => ['type' => 'client', 'id' => $this->h->clientA]])->http);
        $denied = $this->events('rmm.exec.denied');
        $this->assertGreaterThanOrEqual(4, count($denied));
        $m = json_decode((string) $denied[0]['metadata_json'], true);
        $this->assertSame(['context_permission', 'rmm.script.run_system', 'system', 21], [$m['reason'], $m['ability'], $m['execution_context'], $m['requested_by']]);
        $this->assertStringContainsString('Job Denied', $this->auditActions());
    }

    public function testAMissingCapabilityIsRefusedBeforeAnyApprovalAndNeverDowngraded(): void
    {
        $s = $this->script();
        $r = $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted']);
        $this->assertSame([422, 'context_unsupported'], [$r->http, $r->code]);
        $f = $this->h->module->technician()->submitJob($this->tech, $this->win, ['type' => 'powershell', 'script' => 'whoami', 'execution_context' => 'current_user']);
        $this->assertSame([422, 'context_unsupported'], [$f->http, $f->code]);
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM rmm_approvals'));
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'));
        $this->assertSame(422, $this->h->module->technician()->submitJob($this->tech, $this->win, ['type' => 'collect', 'execution_context' => 'restricted'])->http, 'only script jobs take a context');
    }

    // ------------------------------------------------------------------ free-form and edition-saved scripts: the same gate

    public function testFreeFormAndEditionSavedScriptsGoThroughTheSameChainWithTheirTextFrozen(): void
    {
        $tech = $this->h->module->technician();
        $r = $tech->submitJob($this->tech, $this->win, ['type' => 'powershell', 'script' => 'Get-Date', 'params' => ['Mode' => 'x']]);
        $this->assertSame([202, 'pending_approval', ['second', 'final']], [$r->http, $r->code, $r->data['chain']]);
        $this->assertSame(0, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'));
        $id = (int) $r->data['approval_id'];
        $a = $this->h->module->approvals()->get($id);
        $this->assertSame(['adhoc', 1], [$a['kind'], $a['device_count']]);
        // The approver reads exactly the text that will run.
        [$c, $j] = $this->h->tech('GET', ['approvals', (string) $id], $this->approver);
        $this->assertSame([200, 'Get-Date', 'free_form', hash('sha256', 'Get-Date')], [$c, $j['approval']['request']['script'], $j['approval']['request']['source'], $j['approval']['request']['body_sha256']]);
        [, $v] = $this->h->tech('GET', ['approvals', (string) $id], $this->viewer);
        $this->assertArrayNotHasKey('request', $v['approval'] ?? [], 'not to a viewer');
        // Red team 2026-12-06 (core-exec Info): rmm.job.run_saved alone neither runs nor approves free-form text, so it does not read it; the requester and run_script holders do.
        [$c3, $only] = $this->h->tech('GET', ['approvals', (string) $id], new RmmPrincipal(24, 'SavedOnly'));
        $this->assertSame(200, $c3);
        $this->assertArrayNotHasKey('request', $only['approval'] ?? [], 'not to a holder of run_saved only');
        [, $req] = $this->h->tech('GET', ['approvals', (string) $id], $this->tech);
        $this->assertSame('Get-Date', $req['approval']['request']['script'] ?? null, 'the requester reads what they asked to run');
        [$c2, $j2] = $this->h->tech('POST', ['approvals', (string) $id, 'approve'], $this->approver, []);
        $this->assertSame([200, 'pending_approval', 'final'], [$c2, $j2['state'], $j2['next_stage']]);
        $this->assertTrue($this->actions()->decide($this->admin, $id, true)->ok);
        // Round 2: once decided the frozen text is no longer served
        [, $done] = $this->h->tech('GET', ['approvals', (string) $id], $this->approver);
        $this->assertArrayNotHasKey('request', $done['approval'] ?? [], 'only while the request is pending');
        $job = $this->jobs($this->win)[0];
        $this->assertSame(['Get-Date', 'powershell', 'system', 10], [$job['script'], $job['type'], $job['execution_context_requested'], (int) $job['created_by']]);

        // An edition-saved script: the body is read once, frozen, approved, and that body runs (a later edit of the edition's table changes nothing).
        $saved = $this->h->bridge->addScript('Write-Output saved');
        $s = $tech->submitJob($this->tech, $this->win, ['type' => 'powershell', 'script_id' => $saved]);
        $this->assertSame(202, $s->http);
        $sid = (int) $s->data['approval_id'];
        $this->assertTrue($this->actions()->decide($this->approver, $sid, true)->ok);
        $this->assertTrue($this->actions()->decide($this->finalHolder, $sid, true)->ok);
        $this->assertEqualsCanonicalizing(['Get-Date', 'Write-Output saved'], array_column($this->jobs($this->win), 'script'));
        // A request that would fail is refused before an approval exists.
        $this->assertSame(422, $tech->submitJob($this->tech, $this->lin, ['type' => 'powershell', 'script' => 'Get-Date'])->http, 'a PowerShell job on a Linux device');
    }

    public function testAFreeFormRestrictedRunIsOnePerson(): void
    {
        $this->announce($this->winT, ['exec:restricted']);
        $r = $this->h->module->technician()->submitJob($this->restrictedTech, $this->win, ['type' => 'powershell', 'script' => 'whoami', 'execution_context' => 'restricted']);
        $this->assertSame([201, 'queued'], [$r->http, $r->code]);
        $this->assertSame('restricted', $this->jobs($this->win)[0]['execution_context_requested']);
        [$c, $j] = $this->h->tech('POST', [(string) $this->win, 'jobs'], $this->restrictedTech, ['type' => 'powershell', 'script' => 'whoami', 'execution_context' => 'restricted']);
        $this->assertSame([201, 'queued'], [$c, $j['state']]);
    }

    // ------------------------------------------------------------------ bypass attempts

    public function testAnApprovedRequestCannotBeRepointedToAnotherContext(): void
    {
        $this->announce($this->linT, ['exec:restricted']);
        $this->h->module->execPolicySettings()->set($this->admin, $this->h->clientA, 'second', null);
        $s = $this->script();
        $id = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted'])->data['approval_id'];
        $row = $this->h->rows("SELECT request_json FROM rmm_approvals WHERE approval_id = $id")[0];
        $req = json_decode((string) $row['request_json'], true);
        $this->assertSame(['restricted', ['second']], [$req['execution_context'], $req['approval_chain']], 'the context and the chain are inside the hashed request');

        // 1. Edit the request to System: the hash no longer matches.
        $tampered = CanonicalJson::encode(['execution_context' => 'system'] + $req);
        $this->h->db->execute('UPDATE rmm_approvals SET request_json = ? WHERE approval_id = ?', [$tampered, $id]);
        $t = $this->actions()->decide($this->approver, $id, true);
        $this->assertSame([409, 'conflict'], [$t->http, $t->code]);
        // 2. Re-hash the edit too (an attacker with database access): the row's copy no longer matches... so edit that as well: then the chain of a System
        //    request is enforced (second AND final), the one-person Restricted approval is not enough.
        $this->h->db->execute('UPDATE rmm_approvals SET request_sha256 = ?, execution_context = ? WHERE approval_id = ?', [hash('sha256', $tampered), 'system', $id]);
        $d = $this->actions()->decide($this->approver, $id, true);
        $this->assertSame([true, 'pending_approval'], [$d->ok, $d->code], 'a System request needs the final approval whatever chain it froze');
        $this->assertSame([], $this->jobs($this->lin));
        // 3. Only the row's copy edited: refused.
        $id2 = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted'])->data['approval_id'];
        $this->h->db->execute("UPDATE rmm_approvals SET execution_context = 'system' WHERE approval_id = ?", [$id2]);
        $this->assertSame(409, $this->actions()->decide($this->approver, $id2, true)->http);
        $this->assertGreaterThanOrEqual(2, count($this->events('rmm.exec.approval_tampered')));
        // Untouched: approved and run as frozen.
        $id3 = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id'], 'execution_context' => 'restricted'])->data['approval_id'];
        $this->assertTrue($this->actions()->decide($this->approver, $id3, true)->ok);
        $this->assertSame(['restricted'], array_column($this->jobs($this->lin), 'execution_context_requested'));
    }

    public function testATechnicianCannotClearRequiresApprovalToRunAlone(): void
    {
        $s = $this->script(['requires_approval' => true]);
        $r = $this->actions()->updateScript($this->tech, (int) $s['script_id'], ['requires_approval' => false]);
        $this->assertSame([403, 'forbidden'], [$r->http, $r->code]);
        $this->assertTrue($this->h->module->scripts()->get((int) $s['script_id'])['requires_approval'], 'unchanged');
        $this->assertSame(403, $this->actions()->updateScript($this->tech, (int) $s['script_id'], ['destructive' => false, 'requires_approval' => false])->http);
        $this->assertSame('flag_lowering_needs_admin', json_decode((string) $this->events('rmm.exec.denied')[0]['metadata_json'], true)['reason']);
        $this->assertTrue($this->actions()->updateScript($this->tech, (int) $s['script_id'], ['description' => 'only text'])->ok, 'other settings still change');
        $this->assertTrue($this->actions()->updateScript($this->tech, (int) $s['script_id'], ['requires_approval' => true])->ok, 'raising is anyone\'s');
        $this->assertTrue($this->actions()->updateScript($this->admin, (int) $s['script_id'], ['requires_approval' => false])->ok, 'an administrator may lower it');
        $this->assertStringContainsString('Script Flag Cleared', $this->auditActions());
    }

    public function testAPendingScheduleIsNotApprovedByClearingTheFlagAndEditingIt(): void
    {
        $this->announce($this->linT, ['exec:restricted']);
        $s = $this->script(['requires_approval' => true, 'execution_context' => 'restricted']);
        $this->assertSame('restricted', $s['current']['execution_context'], 'a version carries its default context');
        $r = $this->actions()->saveSchedule($this->admin, null, ['name' => 'Flagged', 'library_script_id' => $s['script_id'], 'target' => ['type' => 'device', 'id' => $this->lin], 'kind' => 'interval', 'interval_s' => 3600]);
        $this->assertSame([true, 'pending_approval', ['second']], [$r->ok, $r->code, $r->data['chain']]);
        $sid = (int) $r->data['schedule']['schedule_id'];
        $this->assertSame('restricted', $r->data['schedule']['execution_context']);
        // Before 1.0.0: clear the flag, touch the schedule, and it was approved with nobody deciding the request.
        $this->assertTrue($this->actions()->updateScript($this->admin, (int) $s['script_id'], ['requires_approval' => false])->ok);
        $e = $this->actions()->saveSchedule($this->admin, $sid, ['name' => 'Flagged, renamed']);
        $this->assertTrue($e->ok, $e->message);
        $this->assertFalse($this->h->module->schedules()->get($sid)['approved'], 'still waiting for its approval');
        $this->assertSame('approved', $this->actions()->decide($this->approver, (int) $r->data['approval_id'], true)->code);
        $this->assertTrue($this->h->module->schedules()->get($sid)['approved']);
    }

    public function testASystemScheduleNeedsTheFinalApprovalAndRunsInItsContextOnlyWhileItsCreatorMay(): void
    {
        $s = $this->script();
        $r = $this->actions()->saveSchedule($this->admin, null, ['name' => 'Sys', 'library_script_id' => $s['script_id'], 'target' => ['type' => 'device', 'id' => $this->lin], 'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0]);
        $this->assertSame(['pending_approval', ['final']], [$r->code, $r->data['chain']]);
        $this->assertSame(403, $this->actions()->decide($this->approver, (int) $r->data['approval_id'], true)->http);
        $this->assertSame('approved', $this->actions()->decide($this->admin2, (int) $r->data['approval_id'], true)->code);
        $this->h->module->housekeeping()->run();
        $this->assertSame(['system'], array_column($this->jobs($this->lin), 'execution_context_requested'));

        // A Restricted schedule (one person) stops queueing when its creator loses the Restricted permission.
        $this->announce($this->linT, ['exec:restricted']);
        $this->h->q('DELETE FROM endpoint_agent_jobs');
        $this->h->module->schedules()->delete((int) $r->data['schedule']['schedule_id']);
        $this->h->policy->grant(2, [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED, RmmAbility::SCRIPT_RUN_RESTRICTED, RmmAbility::ADMIN]);
        $ok = $this->actions()->saveSchedule($this->admin2, null, ['name' => 'Res', 'library_script_id' => $s['script_id'], 'execution_context' => 'restricted', 'target' => ['type' => 'device', 'id' => $this->lin], 'kind' => 'interval', 'interval_s' => 3600, 'start_in_s' => 0]);
        $this->assertSame([true, 'ok'], [$ok->ok, $ok->code], $ok->message);
        $this->h->module->housekeeping()->run();
        $this->assertSame(['restricted'], array_column($this->jobs($this->lin), 'execution_context_requested'));
        $this->h->policy->grant(2, [RmmAbility::DEVICE_VIEW, RmmAbility::JOB_RUN_SAVED, RmmAbility::ADMIN]);
        $this->h->q('DELETE FROM endpoint_agent_jobs');
        $this->setClock(3700);
        $this->h->module->authorizer()->forget();
        $this->h->module->housekeeping()->run();
        $this->assertSame([], $this->jobs($this->lin), 'the creator lost the Restricted permission: nothing is queued');
        $this->assertStringContainsString('Schedule Skipped', $this->auditActions());
        // Saving a schedule in a context the caller may not run in is refused (and audited).
        $no = $this->actions()->saveSchedule($this->admin2, null, ['name' => 'Sys2', 'library_script_id' => $s['script_id'], 'target' => ['type' => 'device', 'id' => $this->lin], 'kind' => 'interval', 'interval_s' => 3600]);
        $this->assertSame(403, $no->http);
    }

    public function testARequestMadeBeforeExecutionContextsNowNeedsWhatItsContextNeeds(): void
    {
        $s = $this->script();
        $id = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->data['approval_id'];
        // Rewrite it as a pre-1.0.0 request: no context, no chain, the old single chain, and a valid hash.
        $req = json_decode((string) $this->h->rows("SELECT request_json FROM rmm_approvals WHERE approval_id = $id")[0]['request_json'], true);
        unset($req['execution_context'], $req['approval_chain'], $req['client_ids']);
        $json = CanonicalJson::encode($req);
        $this->h->db->execute("UPDATE rmm_approvals SET request_json = ?, request_sha256 = ?, chain = 'single' WHERE approval_id = ?", [$json, hash('sha256', $json), $id]);
        $d = $this->actions()->decide($this->approver, $id, true);
        $this->assertSame([true, 'pending_approval'], [$d->ok, $d->code], 'one approval used to be enough; a technician\'s System run now needs the final one too');
        $this->assertSame('approved', $this->actions()->decide($this->admin, $id, true)->code);
    }

    // ------------------------------------------------------------------ tenancy and unauthorized callers

    public function testApproversAreHeldToTheirClients(): void
    {
        $s = $this->script();
        $id = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->data['approval_id'];
        $this->assertSame(404, $this->actions()->decide($this->scoped, $id, true)->http, 'a Dept A request does not exist for a Dept B approver');
        $this->assertTrue($this->actions()->decide($this->approver, $id, true)->ok);
        $this->assertSame(404, $this->actions()->decide($this->finalB, $id, true)->http, 'nor for a Dept B final approver');
        [$c] = $this->h->tech('GET', ['approvals', (string) $id], $this->finalB);
        $this->assertSame(404, $c);

        $b = (int) $this->actions()->runOnDevice($this->tech, $this->linB, ['library_script_id' => $s['script_id']])->data['approval_id'];
        $this->assertTrue($this->actions()->decide($this->scoped, $b, true)->ok);
        $this->assertSame('approved', $this->actions()->decide($this->finalB, $b, true)->code, 'inside their client they may');
        // A run whose clients the final approver does not all hold.
        $all = $this->actions()->runOnTarget($this->tech, ['library_script_id' => $s['script_id'], 'target' => ['type' => 'all']]);
        $this->assertSame(202, $all->http);
        $frozen = $this->h->module->approvals()->requestOf((int) $all->data['approval_id']);
        $this->assertEqualsCanonicalizing([$this->h->clientA, $this->h->clientB], $frozen['client_ids'] ?? null, 'the clients reached are frozen');
        $this->assertTrue($this->actions()->decide($this->approver, (int) $all->data['approval_id'], true)->ok);
        $this->assertSame(403, $this->actions()->decide($this->finalB, (int) $all->data['approval_id'], true)->http, 'it reaches Dept A too');
        // And a technician restricted to Dept B cannot run on a Dept A device at all.
        $this->assertSame(404, $this->actions()->runOnDevice($this->scoped, $this->lin, ['library_script_id' => $s['script_id']])->http);
    }

    public function testUnauthorizedCallersAreRefused(): void
    {
        $s = $this->script();
        $id = (int) $this->actions()->runOnDevice($this->tech, $this->lin, ['library_script_id' => $s['script_id']])->data['approval_id'];
        $this->assertSame(403, $this->actions()->decide($this->viewer, $id, true)->http);
        $this->assertSame(403, $this->actions()->decide($this->noContext, $id, true)->http, 'no rmm.job.approve');
        [$c] = $this->h->tech('POST', ['approvals', (string) $id, 'approve'], null, []);
        $this->assertSame(401, $c);
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->tech, ['restricted_approval' => 'none']);
        $this->assertSame(403, $c, 'checked before the body is read');
        [$c, $j] = $this->h->tech('GET', ['exec_policy'], $this->admin);
        $this->assertSame([200, 'chain', 'none', false], [$c, $j['policy']['system_approval'], $j['policy']['restricted_approval'], $j['policy']['allow_admin_self_approval']]);
        [$c, $j] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['client_id' => $this->h->clientB, 'current_user_approval' => 'chain']);
        $this->assertSame([200, 'chain'], [$c, $j['new']['current_user_approval']]);
        [$c] = $this->h->tech('PUT', ['exec_policy'], $this->admin, ['client_id' => $this->h->clientB, 'current_user_approval' => 'everyone']);
        $this->assertSame(422, $c);
        $this->assertSame('pending_approval', $this->h->module->approvals()->get($id)['state']);
    }
}
