<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Technician;

use RivetCore\Rmm\Approvals\ApprovalService;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Scripts\ApprovedRunExecutor;
use RivetCore\Rmm\Scripts\BulkRunner;
use RivetCore\Rmm\Scripts\ScheduleService;
use RivetCore\Rmm\Scripts\ScriptRunner;
use RivetCore\Rmm\Scripts\ScriptService;
use RivetCore\Rmm\Scripts\TargetResolver;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;

/**
 * Technician and administrator actions of the Phase 2 automation area: the script library, running a library script on a device or on a target,
 * approvals, and scheduled scripts. Same decision order as {@see TechnicianActions}: no view access at all -> 403; a device that is missing or outside
 * the caller's clients -> the same 404; a missing grant -> 403.
 *
 *  - read the library (without text): `rmm.device.view`; read a script's text: `rmm.job.run_saved`; write the library: `rmm.job.run_script`
 *    (whoever can run free-form text may publish it); re-sign after a key rotation, manage schedules: `rmm.admin`.
 *  - run a library script on a device or a target: `rmm.job.run_saved` for each client reached. A script flagged `requires_approval`, or a run on more
 *    devices than the `approval_bulk_threshold` limit, waits for someone else with `rmm.job.approve` for every client reached.
 *  - A destructive script still needs `confirm`.
 *  - A run, and the approval of one, needs the `jobs` and `scripts` sub-switches on (409 `feature_disabled` otherwise).
 *
 * Script text never reaches the audit log: a line carries the script's name, version and the first 16 characters of the SHA-256 of its text.
 *
 * @api
 */
final class ScriptActions
{
    public function __construct(
        private readonly DeviceRepository $devices,
        private readonly RmmAuthorizer $authz,
        private readonly RmmSettings $settings,
        private readonly ScriptService $scripts,
        private readonly ScriptRunner $runner,
        private readonly BulkRunner $bulk,
        private readonly TargetResolver $targets,
        private readonly ApprovalService $approvals,
        private readonly ScheduleService $schedules,
        private readonly ApprovedRunExecutor $executor,
        private readonly RmmAuditInterface $audit,
        private readonly ?RmmEventPublisher $events = null,
    ) {
    }

    private ?\RivetCore\Rmm\Patch\PatchActions $patchActions = null;

    /** Phase 4: the second person's decision on a patch approval is made here, with the same approvals endpoint as every other request. */
    public function setPatchActions(?\RivetCore\Rmm\Patch\PatchActions $patches): void
    {
        $this->patchActions = $patches;
    }

    private ?\RivetCore\Rmm\Suspension\ExecutionGate $executionGate = null;

    /**
     * The emergency suspension of script execution: with a gate a run on a suspended device, and every run or approval while the whole instance is suspended, is
     * refused with 409 `suspended` BEFORE an approval is asked for or used up (job creation refuses it anyway; this answers early and clearly).
     */
    public function setExecutionGate(?\RivetCore\Rmm\Suspension\ExecutionGate $gate): void
    {
        $this->executionGate = $gate;
    }

    /** @param array<string,mixed> $s a suspension of {@see \RivetCore\Rmm\Suspension\ExecutionGate} */
    private static function suspended(array $s): ActionResult
    {
        return ActionResult::fail(409, 'suspended', \RivetCore\Rmm\Suspension\ExecutionGate::message($s), ['suspension_id' => (int) $s['suspension_id']]);
    }

    private ?\RivetCore\Rmm\Deploy\DeployActions $deployActions = null;

    /** Phase 5: the second person's decision on a software approval is made here, with the same approvals endpoint as every other request. */
    public function setDeployActions(?\RivetCore\Rmm\Deploy\DeployActions $deploy): void
    {
        $this->deployActions = $deploy;
    }

    private function role(int $userId, string $ability): ?ActionResult
    {
        $why = $this->authz->check($userId, $ability, 0);

        return $why === null ? null : ActionResult::fail(403, 'forbidden', $why);
    }

    /**
     * A library run needs both the `jobs` and the `scripts` sub-switch (409 `feature_disabled` otherwise, before an approval is asked for or a job is queued). Up to
     * 1.0.0-rc.79 the `scripts` switch stopped only the scheduler and the housekeeping automation: a manual run still queued jobs while it was off.
     */
    private function switchesOff(): ?ActionResult
    {
        if (!$this->settings->featureOn('jobs')) {
            return ActionResult::fail(409, 'feature_disabled', \RivetCore\Rmm\Job\JobService::JOBS_OFF);
        }

        return $this->settings->featureOn('scripts') ? null : ActionResult::fail(409, 'feature_disabled', \RivetCore\Rmm\Job\JobService::SCRIPTS_OFF);
    }

    /** Library scripts are shared by every client and get signed with the instance key: a user limited to some clients may run them, not change them (CORE-03). */
    private function fleetWide(int $userId): ?ActionResult
    {
        return $this->authz->visibleClientIds($userId) === null ? null
            : ActionResult::fail(403, 'forbidden', 'Library scripts are shared by every client; ask an administrator whose access is not limited to some clients.');
    }

    // ------------------------------------------------------------------ the library

    /**
     * @param array<string,mixed> $in see {@see ScriptService::create()}
     */
    public function createScript(RmmPrincipal $who, array $in): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_RUN_SCRIPT)) !== null) {
            return $e;
        }
        if (($e = $this->fleetWide($who->userId)) !== null) {
            return $e;   // CORE-24: a library script runs on any client's devices, so creating one is as fleet-wide as changing or retiring one
        }
        try {
            $s = $this->scripts->create($in, $who->userId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail(422, 'invalid', $ex->getMessage());
        }
        $this->audit->record('Script Created', "{$who->userName} created library script \"{$s['name']}\" (#{$s['script_id']}) version {$s['current_version']}, sha256 " . substr((string) ($s['current']['body_sha256'] ?? ''), 0, 16), 0, (int) $s['script_id']);

        return ActionResult::ok('Script saved.', 201, 'ok', ['script' => $s]);
    }

    /**
     * @param array<string,mixed> $in
     */
    public function updateScript(RmmPrincipal $who, int $scriptId, array $in): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_RUN_SCRIPT)) !== null) {
            return $e;
        }
        if (($e = $this->fleetWide($who->userId)) !== null) {
            return $e;
        }
        $before = $this->scripts->get($scriptId);
        if ($before === null) {
            return ActionResult::fail(404, 'not_found', 'Script not found.');
        }
        try {
            $s = $this->scripts->update($scriptId, $in, $who->userId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail(422, 'invalid', $ex->getMessage());
        }
        $this->audit->record('Script Updated', "{$who->userName} changed library script \"{$s['name']}\" (#$scriptId)" . ($s['current_version'] !== $before['current_version'] ? " to version {$s['current_version']}, sha256 " . substr((string) ($s['current']['body_sha256'] ?? ''), 0, 16) : ' (settings only)'), 0, $scriptId);

        return ActionResult::ok('Script saved.', 200, 'ok', ['script' => $s]);
    }

    public function retireScript(RmmPrincipal $who, int $scriptId, bool $retire = true): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_RUN_SCRIPT)) !== null) {
            return $e;
        }
        if (($e = $this->fleetWide($who->userId)) !== null) {
            return $e;
        }
        if (!$this->scripts->setRetired($scriptId, $retire)) {
            return $this->scripts->get($scriptId) === null ? ActionResult::fail(404, 'not_found', 'Script not found.') : ActionResult::fail(409, 'conflict', 'Nothing changed.');
        }
        $this->audit->record($retire ? 'Script Retired' : 'Script Restored', "{$who->userName} " . ($retire ? 'retired' : 'restored') . " library script #$scriptId", 0, $scriptId);

        return ActionResult::ok($retire ? 'Script retired.' : 'Script restored.');
    }

    /** After the signing key was rotated: sign the stored text again with the current key. */
    public function resignScript(RmmPrincipal $who, int $scriptId): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::ADMIN)) !== null) {
            return $e;
        }
        if (($e = $this->fleetWide($who->userId)) !== null) {
            return $e;   // TEN-7: the signature is the one every client's devices verify
        }
        try {
            $n = $this->scripts->resign($scriptId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail(404, 'not_found', $ex->getMessage());
        }
        $this->audit->record('Script Resigned', "{$who->userName} re-signed $n version(s) of library script #$scriptId", 0, $scriptId);

        return ActionResult::ok("Re-signed $n version(s).", 200, 'ok', ['versions' => $n]);
    }

    // ------------------------------------------------------------------ running

    /**
     * Run a library script on one device.
     *
     * @param array<string,mixed> $in {library_script_id, script_version?, params?, timeout_s?, confirm?}
     */
    public function runOnDevice(RmmPrincipal $who, int $deviceId, array $in): ActionResult
    {
        $view = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0);
        if ($view !== null) {
            return ActionResult::fail(403, 'forbidden', $view);
        }
        $dev = $this->devices->find($deviceId);
        if ($dev === null || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, (int) $dev['client_id']) !== null) {
            return ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        $client = (int) $dev['client_id'];
        $asset = (int) ($dev['asset_id'] ?? 0);
        $denied = $this->authz->check($who->userId, RmmAbility::JOB_RUN_SAVED, $client);
        if ($denied !== null) {
            $this->audit->record('Job Denied', "User {$who->userId} denied library script job on device $deviceId: $denied", $client, $asset);

            return ActionResult::fail(403, 'forbidden', $denied);
        }
        if (($off = $this->switchesOff()) !== null) {
            return $off;
        }
        if ($dev['link_state'] !== 'linked') {
            return ActionResult::fail(409, 'conflict', 'Only a device linked to an asset can receive jobs. Approve it first.');
        }
        if ($this->executionGate !== null && ($s = $this->executionGate->check($dev)) !== null) {
            $this->audit->record('Job Refused (Execution Suspended)', "User {$who->userId} was refused a library script run on device $deviceId: script execution is suspended (suspension #" . (int) $s['suspension_id'] . ')', $client, $asset);

            return self::suspended($s);
        }
        [$loaded, $res] = $this->loadFor($in);
        if ($loaded === null) {
            return $res ?? ActionResult::fail(422, 'invalid', 'Script not found.');
        }
        $script = $loaded['script'];
        if ((int) $script['destructive'] === 1 && empty($in['confirm'])) {
            return ActionResult::fail(422, 'confirmation_required', 'This script is destructive. Confirm it explicitly.');
        }
        $params = $this->paramsOf($in);
        if (is_string($params)) {
            return ActionResult::fail(422, 'invalid', $params);
        }
        $timeout = isset($in['timeout_s']) && is_numeric($in['timeout_s']) ? (int) $in['timeout_s'] : null;
        if ((int) $script['requires_approval'] === 1) {
            return $this->requestRun($who, $loaded, ['type' => 'device', 'id' => $deviceId], $params, $timeout, 1, $client, $asset, [$deviceId]);
        }
        $prep = $this->runner->prepare($loaded, $dev, $params, $timeout);
        if (!$prep['ok']) {
            return ActionResult::fail(422, 'invalid', $prep['error']);
        }
        $r = $this->runner->dispatch($loaded, $dev, $prep, $who->userId, 'manual');
        if (!$r['ok']) {
            return TechnicianActions::refusal($r);
        }
        $this->audit->record('Script Run', "{$who->userName} ran library script \"{$script['name']}\" version {$loaded['version']['version']} (sha256 " . substr((string) $loaded['version']['body_sha256'], 0, 16) . ") on device $deviceId, job " . ($r['job_id'] ?? ''), $client, $asset);

        return ActionResult::ok('Job queued.', 201, 'queued', ['job_id' => $r['job_id'] ?? '']);
    }

    /**
     * Run a library script on a target (device, tag, group, client, site, policy or all). The devices reached are the live linked ones inside the
     * caller's clients.
     *
     * @param array<string,mixed> $in {library_script_id, script_version?, target:{type,id}, params?, timeout_s?, confirm?}
     */
    public function runOnTarget(RmmPrincipal $who, array $in): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_RUN_SAVED)) !== null) {
            return $e;
        }
        if (($off = $this->switchesOff()) !== null) {
            return $off;
        }
        if ($this->executionGate !== null && ($s = $this->executionGate->instanceWide()) !== null) {
            $this->audit->record('Job Refused (Execution Suspended)', "User {$who->userId} was refused a library script run on a target: script execution is suspended (suspension #" . (int) $s['suspension_id'] . ')', 0, 0);

            return self::suspended($s);   // a narrower suspension only skips its own devices (counted in skipped_suspended)
        }
        [$loaded, $res] = $this->loadFor($in);
        if ($loaded === null) {
            return $res ?? ActionResult::fail(422, 'invalid', 'Script not found.');
        }
        $script = $loaded['script'];
        $visible = $this->authz->visibleClientIds($who->userId);
        [$target, $terr] = $this->targets->validateFor($in['target'] ?? null, $visible);   // TEN-9: a device or client outside the caller's scope "does not exist"
        if ($target === null) {
            return ActionResult::fail(422, 'invalid', $terr ?? 'Invalid target.');
        }
        if ((int) $script['destructive'] === 1 && empty($in['confirm'])) {
            return ActionResult::fail(422, 'confirmation_required', 'This script is destructive. Confirm it explicitly.');
        }
        $params = $this->paramsOf($in);
        if (is_string($params)) {
            return ActionResult::fail(422, 'invalid', $params);
        }
        $timeout = isset($in['timeout_s']) && is_numeric($in['timeout_s']) ? (int) $in['timeout_s'] : null;
        $platforms = \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $script['language']);
        $count = $this->targets->count($target['type'], $target['id'], $visible, $platforms);
        $limits = $this->settings->limits();
        if ($count === 0) {
            return ActionResult::fail(422, 'invalid', 'No device of this target can run that script.');
        }
        if ($count > $limits['bulk_run_max']) {
            return ActionResult::fail(422, 'too_many', "That reaches $count devices; one run is limited to {$limits['bulk_run_max']}.");
        }
        $threshold = $limits['approval_bulk_threshold'];
        if ((int) $script['requires_approval'] === 1 || ($threshold > 0 && $count > $threshold)) {
            // CR19: freeze WHICH devices the approver is shown, not only how many
            $ids = array_map(static fn (array $d): int => (int) $d['device_id'], $this->targets->devices($target['type'], $target['id'], $visible, $platforms, 0, $limits['bulk_run_max']));

            return $this->requestRun($who, $loaded, $target, $params, $timeout, $count, 0, 0, $ids);
        }
        $res = $this->bulk->run($loaded, $target, $params, $timeout, $who->userId, $visible, fn (int $client): bool => $this->authz->allowed($who->userId, RmmAbility::JOB_RUN_SAVED, $client), 'manual', null, $limits['bulk_run_max']);
        $this->audit->record('Script Run', "{$who->userName} ran library script \"{$script['name']}\" version {$loaded['version']['version']} (sha256 " . substr((string) $loaded['version']['body_sha256'], 0, 16)
            . ") on target {$target['type']} {$target['id']}: {$res['created']} job(s) of {$res['device_count']} device(s)" . ($res['skipped_suspended'] > 0 ? ", {$res['skipped_suspended']} skipped (execution suspended)" : ''), 0, (int) $script['script_id']);

        return ActionResult::ok("{$res['created']} job(s) queued.", 201, 'queued', $res);
    }

    /**
     * @param array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>} $loaded
     * @param array{type:string,id:int} $target
     * @param array<array-key,mixed> $params
     * @param list<int> $deviceIds the devices the target reached when it was asked for (frozen in the request)
     */
    private function requestRun(RmmPrincipal $who, array $loaded, array $target, array $params, ?int $timeout, int $count, int $client, int $asset, array $deviceIds = []): ActionResult
    {
        $err = $this->runner->checkStatic($loaded['schema'], $params, true);
        if ($err !== null) {
            return ActionResult::fail(422, 'invalid', $err);
        }
        $script = $loaded['script'];
        $req = ['type' => 'run', 'script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'], 'body_sha256' => (string) $loaded['version']['body_sha256'],
            'params' => $params === [] ? new \stdClass() : $params, 'timeout_s' => $timeout, 'target' => $target, 'confirmed' => (int) $script['destructive'] === 1, 'device_count' => $count] + ($deviceIds === [] ? [] : ['device_ids' => $deviceIds]);
        $summary = "Run \"{$script['name']}\" v{$loaded['version']['version']} on " . ($target['type'] === 'all' ? 'all devices' : "{$target['type']} {$target['id']}") . " ($count device" . ($count === 1 ? '' : 's') . ')';
        $a = $this->approvals->request('run', $req, $summary, $count, (int) $script['script_id'], (int) $loaded['version']['version'], $who->userId);
        $this->audit->record('Approval Requested', "{$who->userName} requested approval #{$a['approval_id']}: $summary (script sha256 " . substr((string) $loaded['version']['body_sha256'], 0, 16) . ')', $client, $asset);
        $this->events?->emitScoped(RmmEvent::APPROVAL_REQUESTED, $client, ['approval_id' => $a['approval_id'], 'kind' => 'run', 'summary' => $summary, 'device_count' => $count, 'requested_by' => $who->userId]);

        return ActionResult::ok('This run needs a second person to approve it.', 202, 'pending_approval', ['approval_id' => $a['approval_id'], 'state' => 'pending_approval', 'device_count' => $count]);
    }

    // ------------------------------------------------------------------ approvals

    /**
     * Approve or reject a pending request. Approving a run queues its jobs at once; approving a schedule lets it start.
     */
    public function decide(RmmPrincipal $who, int $approvalId, bool $approve, string $note = ''): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_APPROVE)) !== null) {
            return $e;
        }
        $a = $this->approvals->get($approvalId);
        if ($a === null) {
            return ActionResult::fail(404, 'not_found', 'Approval not found.');
        }
        // TEN-1: a request that reaches devices outside the caller's clients does not exist for the caller, to approve OR to reject (software and patch requests
        // check every client of the request themselves, in their own decideApproval()).
        if (!in_array($a['kind'], [\RivetCore\Rmm\Patch\PatchApprovalService::KIND, \RivetCore\Rmm\Deploy\DeployApprovalService::KIND], true)) {
            $reach = $this->approvalReach($who->userId, $a);
            if ($reach === 0) {
                return ActionResult::fail(404, 'not_found', 'Approval not found.');
            }
            if ($reach === 1) {
                return ActionResult::fail(403, 'forbidden', 'This request reaches devices outside the clients you can access.');   // a request he sees part of
            }
        }
        $req = $this->approvals->requestOf($approvalId);
        if ($req === null) {
            return ActionResult::fail(409, 'conflict', 'That request no longer matches its recorded hash and cannot be decided.');
        }
        if ((int) $a['requested_by'] === $who->userId) {
            return ActionResult::fail(403, 'own_request', 'A request must be approved by someone other than the person who made it.');
        }
        if ($a['kind'] === \RivetCore\Rmm\Patch\PatchApprovalService::KIND) {
            if ($this->patchActions === null) {
                return ActionResult::fail(409, 'conflict', 'Patch management is not available on this module.');
            }
            $state = $approve ? ApprovalService::APPROVED : ApprovalService::REJECTED;
            $res = $this->patchActions->decideApproval($who, $a, $req, $approve, fn (): array => $this->approvals->decide($approvalId, $who->userId, $approve, $note));
            if ($res->ok) {
                $this->events?->emitScoped(RmmEvent::APPROVAL_DECIDED, 0, ['approval_id' => $approvalId, 'kind' => $a['kind'], 'state' => $state, 'decided_by' => $who->userId]);
            }

            return $res;
        }
        if ($a['kind'] === \RivetCore\Rmm\Deploy\DeployApprovalService::KIND) {
            if ($this->deployActions === null) {
                return ActionResult::fail(409, 'conflict', 'Software deployment is not available on this module.');
            }
            $state = $approve ? ApprovalService::APPROVED : ApprovalService::REJECTED;
            $res = $this->deployActions->decideApproval($who, $a, $req, $approve, fn (): array => $this->approvals->decide($approvalId, $who->userId, $approve, $note));
            if ($res->ok) {
                $this->events?->emitScoped(RmmEvent::APPROVAL_DECIDED, 0, ['approval_id' => $approvalId, 'kind' => $a['kind'], 'state' => $state, 'decided_by' => $who->userId]);
            }

            return $res;
        }
        $target = is_array($req['target'] ?? null) ? $req['target'] : null;
        $loaded = null;
        if ($approve) {
            // The approver must be allowed to approve for every client the request reaches.
            if ($a['kind'] === 'run') {
                if (($off = $this->switchesOff()) !== null) {
                    return $off;   // approving now would queue nothing: the request stays pending until the switches are back on
                }
                if ($this->executionGate !== null && ($s = $this->executionGate->instanceWide()) !== null) {
                    return self::suspended($s);   // the same: nothing is used up while every device is suspended
                }
                [$loaded, $res] = $this->pinned($req);
                if ($loaded === null) {
                    return $res ?? ActionResult::fail(409, 'conflict', 'The script changed since this was requested. Ask again.');
                }
                $denied = $this->approverScope($who->userId, $target, $loaded);
                if ($denied !== null) {
                    return $denied;
                }
                if (($why = $this->executor->targetChanged($req, (int) $a['requested_by'], $loaded)) !== null) {
                    return ActionResult::fail(409, 'conflict', $why);   // CORE-DS-44
                }
            } else {
                $sched = $this->schedules->get((int) ($req['schedule_id'] ?? 0));
                if ($sched === null || (int) $sched['approval_id'] !== $approvalId) {
                    return ActionResult::fail(409, 'conflict', 'The schedule was changed or deleted since this was requested.');
                }
                [$loaded, $res] = $this->pinned($req);
                if ($loaded === null) {
                    return $res ?? ActionResult::fail(409, 'conflict', 'The script changed since this was requested. Ask again.');
                }
                $denied = $this->approverScope($who->userId, $target, $loaded);
                if ($denied !== null) {
                    return $denied;
                }
            }
        }
        $d = $this->approvals->decide($approvalId, $who->userId, $approve, $note);
        if (!$d['ok']) {
            $http = ['not_found' => 404, 'conflict' => 409, 'expired' => 409, 'own_request' => 403][$d['code'] ?? ''] ?? 409;

            return ActionResult::fail($http, (string) ($d['code'] ?? 'conflict'), (string) ($d['error'] ?? 'Could not decide.'));
        }
        $state = $approve ? ApprovalService::APPROVED : ApprovalService::REJECTED;
        $this->audit->record($approve ? 'Approval Granted' : 'Approval Rejected', "{$who->userName} " . ($approve ? 'approved' : 'rejected') . " request #$approvalId ({$a['summary']}) made by user {$a['requested_by']}", 0, 0);
        $this->events?->emitScoped(RmmEvent::APPROVAL_DECIDED, 0, ['approval_id' => $approvalId, 'kind' => $a['kind'], 'state' => $state, 'decided_by' => $who->userId]);
        $data = ['approval_id' => $approvalId, 'state' => $state];
        if ($approve) {
            if ($a['kind'] === 'run') {
                $data['result'] = $this->executor->execute($a, $req, $loaded, fn (int $client): bool => $this->authz->allowed((int) $a['requested_by'], RmmAbility::JOB_RUN_SAVED, $client));
            } else {
                $this->schedules->approve((int) $req['schedule_id'], $approvalId);
                $data['result'] = ['schedule_id' => (int) $req['schedule_id']];
                $this->approvals->recordResult($approvalId, $data['result']);
            }
        }

        return ActionResult::ok($approve ? 'Approved.' : 'Rejected.', 200, $state, $data);
    }

    /** The requester (or an administrator) withdraws a pending request. */
    public function cancel(RmmPrincipal $who, int $approvalId): ActionResult
    {
        $a = $this->approvals->get($approvalId);
        if ($a === null) {
            return ActionResult::fail(404, 'not_found', 'Approval not found.');
        }
        if ((int) $a['requested_by'] !== $who->userId && ($this->authz->check($who->userId, RmmAbility::ADMIN, 0) !== null || $this->approvalReach($who->userId, $a) !== 2)) {
            return ActionResult::fail(404, 'not_found', 'Approval not found.');   // TEN-1: an administrator limited to some clients withdraws only what lies inside them
        }
        if (!$this->approvals->cancel($approvalId, $who->userId)) {
            return ActionResult::fail(409, 'conflict', 'Only a pending request can be cancelled.');
        }
        $this->audit->record('Approval Cancelled', "{$who->userName} cancelled request #$approvalId", 0, 0);
        $this->events?->emitScoped(RmmEvent::APPROVAL_DECIDED, 0, ['approval_id' => $approvalId, 'kind' => $a['kind'], 'state' => ApprovalService::CANCELLED, 'decided_by' => $who->userId]);

        return ActionResult::ok('Cancelled.', 200, ApprovalService::CANCELLED);
    }

    /**
     * The script version a request froze, as long as it is still intact and unchanged.
     *
     * @param array<string,mixed> $req
     * @return array{0:?array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>},1:?ActionResult}
     */
    public function pinned(array $req): array
    {
        [$loaded, $err] = $this->scripts->load((int) ($req['script_id'] ?? 0), (int) ($req['script_version'] ?? 0));
        if ($loaded === null) {
            return [null, ActionResult::fail(409, 'conflict', $err ?? 'The script is no longer available.')];
        }
        if (!hash_equals((string) ($req['body_sha256'] ?? ''), (string) $loaded['version']['body_sha256'])) {
            return [null, ActionResult::fail(409, 'conflict', 'The script text no longer matches what was requested.')];
        }

        return [$loaded, null];
    }

    /**
     * The approver may only approve what they could see and are allowed to approve: every device of the request inside their clients, and the
     * approve grant for each of those clients.
     *
     * @param array<string,mixed>|null $target
     * @param array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>} $loaded
     */
    private function approverScope(int $userId, ?array $target, array $loaded): ?ActionResult
    {
        if ($target === null) {
            return ActionResult::fail(409, 'conflict', 'That request has no target.');
        }
        $platforms = \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $loaded['script']['language']);
        $t = ['type' => (string) $target['type'], 'id' => (int) $target['id']];
        $visible = $this->authz->visibleClientIds($userId);
        $all = $this->targets->count($t['type'], $t['id'], null, $platforms);
        if ($visible !== null && $this->targets->count($t['type'], $t['id'], $visible, $platforms) !== $all) {
            return ActionResult::fail(403, 'forbidden', 'This request reaches devices outside the ' . 'clients you can access.');
        }
        $cursor = 0;
        $seen = [];
        while (true) {
            $page = $this->targets->devices($t['type'], $t['id'], $visible, $platforms, $cursor, 500);
            if ($page === []) {
                break;
            }
            foreach ($page as $d) {
                $cursor = (int) $d['device_id'];
                $c = (int) $d['client_id'];
                if (!isset($seen[$c])) {
                    $seen[$c] = true;
                    $why = $this->authz->check($userId, RmmAbility::JOB_APPROVE, $c);
                    if ($why !== null) {
                        return ActionResult::fail(403, 'forbidden', $why);
                    }
                }
            }
            if (count($page) < 500) {
                break;
            }
        }

        return null;
    }

    /**
     * May this user see the approval request? Its summary names a target and a device count, so a caller restricted to some clients sees only their own
     * requests and those whose target lies entirely inside their clients (the same answer, a 404, as for a missing one).
     *
     * @param array<string,mixed> $approval
     */
    public function approvalVisible(int $userId, array $approval): bool
    {
        return $this->approvalReach($userId, $approval) === 2;
    }

    /**
     * How much of a request lies inside the caller's clients: 2 = all of it (or he made it, or he sees every client), 1 = some of it, 0 = none of it.
     *
     * @param array<string,mixed> $approval
     */
    private function approvalReach(int $userId, array $approval): int
    {
        $visible = $this->authz->visibleClientIds($userId);
        if ($visible === null || (int) $approval['requested_by'] === $userId) {
            return 2;
        }
        $req = $this->approvals->requestOf((int) $approval['approval_id']);
        $t = is_array($req['target'] ?? null) ? $req['target'] : null;
        if ($t === null) {
            return 0;
        }
        $type = (string) ($t['type'] ?? '');
        $id = (int) ($t['id'] ?? 0);
        if (in_array($type, ['client', 'device'], true)) {
            return $this->targetInside($visible, $type, $id) ? 2 : 0;
        }
        $platforms = [];
        if (isset($approval['script_id']) && ($s = $this->scripts->get((int) $approval['script_id'])) !== null) {
            $platforms = \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $s['language']);
        }
        $inside = $this->targets->count($type, $id, $visible, $platforms);

        return $inside === $this->targets->count($type, $id, null, $platforms) ? 2 : ($inside > 0 ? 1 : 0);
    }

    // ------------------------------------------------------------------ schedules

    /**
     * Create (`$scheduleId` null) or change a schedule. Administrators only.
     *
     * @param array<string,mixed> $in see {@see ScheduleService::save()}
     */
    public function saveSchedule(RmmPrincipal $who, ?int $scheduleId, array $in): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::ADMIN)) !== null) {
            return $e;
        }
        // TEN-2: a schedule runs on every device of its target (the runner is not limited to its author's clients), so an administrator limited to some
        // clients may only schedule on a client or a device of his own, and only change a schedule that does the same.
        if ($scheduleId !== null && ($cur = $this->schedules->get($scheduleId)) !== null && ($e = $this->scheduleWriteRefusal($who->userId, $cur)) !== null) {
            return $e;
        }
        if (($e = $this->scheduleTargetAllowed($who->userId, $in)) !== null) {
            return $e;
        }
        try {
            $r = $this->schedules->save($scheduleId, $in, $who->userId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail($ex->getMessage() === 'Schedule not found.' ? 404 : 422, $ex->getMessage() === 'Schedule not found.' ? 'not_found' : 'invalid', $ex->getMessage());
        }
        $s = $r['schedule'];
        $this->audit->record($scheduleId === null ? 'Schedule Created' : 'Schedule Updated', "{$who->userName} " . ($scheduleId === null ? 'created' : 'changed') . " schedule \"{$s['name']}\" (#{$s['schedule_id']}): script #{$s['script_id']} v{$s['script_version']} sha256 "
            . substr((string) $s['body_sha256'], 0, 16) . " on {$s['target']['type']} {$s['target']['id']} ({$r['device_count']} device(s))", 0, (int) $s['script_id']);
        $data = ['schedule' => $s, 'device_count' => $r['device_count']];
        if ($r['needs_approval']) {
            $req = ['type' => 'schedule', 'schedule_id' => (int) $s['schedule_id'], 'script_id' => (int) $s['script_id'], 'script_version' => (int) $s['script_version'], 'body_sha256' => (string) $s['body_sha256'],
                'params' => $s['params'], 'target' => $s['target'], 'kind' => $s['kind'], 'interval_s' => $s['interval_s'], 'cron' => $s['cron']];
            $summary = "Schedule \"{$s['name']}\" runs script #{$s['script_id']} v{$s['script_version']} on {$s['target']['type']} {$s['target']['id']} ({$r['device_count']} devices)";
            $a = $this->approvals->request('schedule', $req, $summary, $r['device_count'], (int) $s['script_id'], (int) $s['script_version'], $who->userId);
            $this->schedules->attachApproval((int) $s['schedule_id'], (int) $a['approval_id']);
            $this->audit->record('Approval Requested', "{$who->userName} requested approval #{$a['approval_id']}: $summary", 0, (int) $s['script_id']);
            $this->events?->emitScoped(RmmEvent::APPROVAL_REQUESTED, 0, ['approval_id' => $a['approval_id'], 'kind' => 'schedule', 'summary' => $summary, 'device_count' => $r['device_count'], 'requested_by' => $who->userId]);
            $data['approval_id'] = $a['approval_id'];
            $data['state'] = 'pending_approval';
            $data['schedule'] = $this->schedules->get((int) $s['schedule_id']);

            return ActionResult::ok('Saved. The schedule starts once a second person approves it.', $scheduleId === null ? 201 : 200, 'pending_approval', $data);
        }

        return ActionResult::ok('Saved.', $scheduleId === null ? 201 : 200, 'ok', $data);
    }

    public function deleteSchedule(RmmPrincipal $who, int $scheduleId): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::ADMIN)) !== null) {
            return $e;
        }
        $s = $this->schedules->get($scheduleId);
        if ($s === null) {
            return ActionResult::fail(404, 'not_found', 'Schedule not found.');
        }
        if (($e = $this->scheduleWriteRefusal($who->userId, $s)) !== null) {
            return $e;
        }
        if (!$this->schedules->delete($scheduleId)) {
            return ActionResult::fail(404, 'not_found', 'Schedule not found.');
        }
        $this->audit->record('Schedule Deleted', "{$who->userName} deleted schedule \"{$s['name']}\" (#$scheduleId)", 0, (int) $s['script_id']);

        return ActionResult::ok('Deleted.');
    }

    /**
     * May this user know about the schedule? A schedule on a client or a device is visible only inside the caller's clients (the same 404 as for a missing one);
     * one on a tag, group, site, policy or "all" spans clients and stays visible to everyone who may view devices (its history is filtered to the caller's clients).
     *
     * @param array<string,mixed> $schedule a row of {@see ScheduleService::get()}
     */
    public function scheduleVisible(int $userId, array $schedule): bool
    {
        $visible = $this->authz->visibleClientIds($userId);
        $type = (string) ($schedule['target']['type'] ?? $schedule['target_type'] ?? '');
        if ($visible === null || !in_array($type, ['client', 'device'], true)) {
            return true;
        }

        return $this->targetInside($visible, $type, (int) ($schedule['target']['id'] ?? $schedule['target_id'] ?? 0));
    }

    /**
     * Changing or deleting a schedule: a caller limited to some clients may only touch one on a client or a device of his own (one he cannot see is the same 404 as a
     * missing one; one that spans clients is a 403).
     *
     * @param array<string,mixed> $schedule
     */
    private function scheduleWriteRefusal(int $userId, array $schedule): ?ActionResult
    {
        if (!$this->scheduleVisible($userId, $schedule)) {
            return ActionResult::fail(404, 'not_found', 'Schedule not found.');
        }
        $type = (string) ($schedule['target']['type'] ?? $schedule['target_type'] ?? '');

        return $this->authz->visibleClientIds($userId) === null || in_array($type, ['client', 'device'], true) ? null
            : ActionResult::fail(403, 'forbidden', 'A schedule on a tag, group, site, policy or everyone reaches every client; ask an administrator whose access is not limited to some clients.');
    }

    /**
     * @param list<int> $visible
     */
    private function targetInside(array $visible, string $type, int $id): bool
    {
        if ($type === 'client') {
            return in_array($id, $visible, true);
        }
        if ($type === 'device') {
            $d = $this->devices->find($id);

            return $d !== null && in_array((int) $d['client_id'], $visible, true);
        }

        return false;
    }

    /** @param array<string,mixed> $in the schedule input: its `target`, when given, must be inside the caller's clients */
    private function scheduleTargetAllowed(int $userId, array $in): ?ActionResult
    {
        $visible = $this->authz->visibleClientIds($userId);
        if ($visible === null || !array_key_exists('target', $in)) {
            return null;
        }
        $t = is_array($in['target']) ? $in['target'] : [];
        $type = is_string($t['type'] ?? null) ? $t['type'] : '';
        if (in_array($type, ['client', 'device'], true)) {
            $id = is_int($t['id'] ?? null) ? $t['id'] : (is_string($t['id'] ?? null) && ctype_digit($t['id']) ? (int) $t['id'] : 0);

            return $this->targetInside($visible, $type, $id) ? null : ActionResult::fail(404, 'not_found', 'Target not found.');
        }

        return ActionResult::fail(403, 'forbidden', 'A schedule on a tag, group, site, policy or everyone reaches every client; ask an administrator whose access is not limited to some clients.');
    }

    // ------------------------------------------------------------------ helpers

    /**
     * @param array<string,mixed> $in
     * @return array{0:?array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>},1:?ActionResult}
     */
    private function loadFor(array $in): array
    {
        $id = isset($in['library_script_id']) && is_numeric($in['library_script_id']) ? (int) $in['library_script_id'] : 0;
        $ver = isset($in['script_version']) && is_numeric($in['script_version']) ? (int) $in['script_version'] : null;
        if ($id <= 0) {
            return [null, ActionResult::fail(422, 'invalid', 'library_script_id is required.')];
        }
        [$loaded, $err] = $this->scripts->load($id, $ver);
        if ($loaded === null) {
            return [null, ActionResult::fail($err === 'Script not found.' ? 404 : 422, $err === 'Script not found.' ? 'not_found' : 'invalid', $err ?? 'Script not found.')];
        }

        return [$loaded, null];
    }

    /**
     * @param array<string,mixed> $in
     * @return array<array-key,mixed>|string the params, or an error message
     */
    private function paramsOf(array $in): array|string
    {
        $p = $in['params'] ?? [];
        if (!is_array($p) || ($p !== [] && array_is_list($p))) {
            return 'params is an object of parameter name to value.';
        }
        foreach ($p as $v) {
            if (is_float($v) || is_array($v)) {
                return 'A parameter is text, a whole number or true/false.';
            }
        }

        return $p;
    }
}
