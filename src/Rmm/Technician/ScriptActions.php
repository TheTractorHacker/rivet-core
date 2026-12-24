<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Technician;

use RivetCore\Rmm\Approvals\ApprovalService;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Exec\ApprovalChain;
use RivetCore\Rmm\Exec\ExecAudit;
use RivetCore\Rmm\Exec\ExecPolicy;
use RivetCore\Rmm\Exec\ExecutionContext;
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
 * EXECUTION CONTEXTS AND THE APPROVAL CHAIN (1.0.0, docs/rmm/EXECUTION_CONTEXTS.md). Every run (library, target, schedule, and through
 * {@see TechnicianActions::submitJob()} free-form and edition-saved text) runs in an execution context: the one asked for (`execution_context`), else the script
 * version's default, else `system`. The requester needs the context's ability (`rmm.script.run_system` / `run_restricted` / `run_current_user`) for each client
 * reached, besides the run grant. The approvals the run needs come from {@see ExecPolicy::plan()}: System always needs the chain (a second person, then the final
 * approval of an administrator or a holder of `rmm.script.approve_final`; one final approval when the requester already has that status; none for an
 * administrator only while `allow_admin_self_approval` is on), Restricted and Current User what the clients' policy says (default: the permission alone), and a
 * script flagged `requires_approval` or a run over the bulk threshold at least a second person. The request freezes the context, the session, the chain and the
 * clients reached (all inside its hash), {@see decide()} records one stage at a time and runs the request only after the last one; nobody approves their own
 * request or two stages of the same one. Clearing a script's `requires_approval` or `destructive` flag needs `rmm.admin`.
 *
 * Script text never reaches the audit log: a line carries the script's name, version and the first 16 characters of the SHA-256 of its text; the structured
 * events of {@see ExecAudit} carry the full SHA-256.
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
        private readonly ?ExecPolicy $exec = null,
        private readonly ?ExecAudit $execAudit = null,
    ) {
    }

    private ?ExecPolicy $execFallback = null;
    private ?ExecAudit $execAuditFallback = null;

    /** The execution-context decisions (the module passes its own; without one: no client policy rows, and no device supports a non-system context). */
    public function execPolicy(): ExecPolicy
    {
        return $this->exec ?? ($this->execFallback ??= new ExecPolicy($this->authz));
    }

    public function execAudit(): ExecAudit
    {
        return $this->execAudit ?? ($this->execAuditFallback ??= new ExecAudit($this->audit));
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
        // 1.0.0: the flags that make a run wait for a second person, or ask for confirmation, are only ever LOWERED by an administrator (whoever can write the
        // library could otherwise clear `requires_approval` and run the script alone the next minute).
        $lowered = [];
        foreach (['requires_approval', 'destructive'] as $flag) {
            if (array_key_exists($flag, $in) && !(bool) $in[$flag] && !empty($before[$flag])) {
                $lowered[] = $flag;
            }
        }
        if ($lowered !== [] && ($why = $this->authz->check($who->userId, RmmAbility::ADMIN, 0)) !== null) {
            $this->execAudit()->event('denied', 'Script Update Denied', "User {$who->userId} denied clearing " . implode(' and ', $lowered) . " of library script #$scriptId: only an administrator may", $who->userId, 0, $scriptId, 'rmm_script', $scriptId,
                ['reason' => 'flag_lowering_needs_admin', 'flags' => $lowered, 'script_id' => $scriptId]);

            return ActionResult::fail(403, 'forbidden', 'Only an administrator can clear a script\'s requires_approval or destructive flag.');
        }
        try {
            $s = $this->scripts->update($scriptId, $in, $who->userId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail(422, 'invalid', $ex->getMessage());
        }
        $this->audit->record('Script Updated', "{$who->userName} changed library script \"{$s['name']}\" (#$scriptId)" . ($s['current_version'] !== $before['current_version'] ? " to version {$s['current_version']}, sha256 " . substr((string) ($s['current']['body_sha256'] ?? ''), 0, 16) : ' (settings only)'), 0, $scriptId);
        if ($lowered !== []) {
            $this->execAudit()->event('flag_lowered', 'Script Flag Cleared', "{$who->userName} cleared " . implode(' and ', $lowered) . " of library script \"{$s['name']}\" (#$scriptId)", $who->userId, 0, $scriptId, 'rmm_script', $scriptId,
                ['flags' => $lowered, 'script_id' => $scriptId]);
        }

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
     * @param array<string,mixed> $in {library_script_id, script_version?, params?, timeout_s?, confirm?, include_other_rmm? (default true; false refuses a computer managed by another RMM)}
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
            $this->execAudit()->event(ExecAudit::EVENT_DENIED, 'Job Denied', "User {$who->userId} denied library script job on device $deviceId: $denied", $who->userId, $client, $asset, 'rmm_job', null,
                ['reason' => 'run_permission', 'ability' => RmmAbility::JOB_RUN_SAVED, 'source' => 'library', 'device_id' => $deviceId, 'requested_by' => $who->userId, 'script_id' => self::intOrNull($in['library_script_id'] ?? null)]);

            return ActionResult::fail(403, 'forbidden', $denied);
        }
        if (($off = $this->switchesOff()) !== null) {
            return $off;
        }
        $otherRmm = $this->includeOtherRmm($in);
        if ($otherRmm === null) {
            return ActionResult::fail(422, 'invalid', 'include_other_rmm must be true or false.');
        }
        if ($dev['link_state'] !== 'linked') {
            return ActionResult::fail(409, 'conflict', 'Only a device linked to an asset can receive jobs. Approve it first.');
        }
        if (!$otherRmm && (int) ($dev['device_automation_disabled'] ?? 0) !== 0) {
            return ActionResult::fail(422, 'invalid', 'This computer is managed by another RMM and include_other_rmm is false.');
        }
        if ($this->executionGate !== null && ($s = $this->executionGate->check($dev)) !== null) {
            $this->execAudit()->event(ExecAudit::EVENT_RUN_REFUSED, 'Job Refused (Execution Suspended)', "User {$who->userId} was refused a library script run on device $deviceId: script execution is suspended (suspension #" . (int) $s['suspension_id'] . ')',
                $who->userId, $client, $asset, 'rmm_job', null, ['reason' => 'suspended', 'suspension_id' => (int) $s['suspension_id'], 'source' => 'library', 'device_id' => $deviceId, 'requested_by' => $who->userId,
                    'script_id' => self::intOrNull($in['library_script_id'] ?? null)]);

            return self::suspended($s);
        }
        [$loaded, $res] = $this->loadFor($in);
        if ($loaded === null) {
            return $res ?? ActionResult::fail(422, 'invalid', 'Script not found.');
        }
        $script = $loaded['script'];
        [$ctx, $session, $cres] = $this->contextFor($in, ExecutionContext::ofRow($loaded['version']));
        if ($ctx === null) {
            return $cres ?? ActionResult::fail(422, 'invalid', 'Invalid execution context.');
        }
        if (($e = $this->contextDenied($who, $ctx, $client, $asset, "library script #{$script['script_id']} on device $deviceId", ['device_id' => $deviceId, 'script_id' => (int) $script['script_id'],
            'script_version' => (int) $loaded['version']['version'], 'body_sha256' => (string) $loaded['version']['body_sha256']])) !== null) {
            return $e;
        }
        if (!$this->execPolicy()->deviceSupports($deviceId, $ctx)) {
            return self::unsupported($ctx);
        }
        if ((int) $script['destructive'] === 1 && empty($in['confirm'])) {
            return ActionResult::fail(422, 'confirmation_required', 'This script is destructive. Confirm it explicitly.');
        }
        $params = $this->paramsOf($in);
        if (is_string($params)) {
            return ActionResult::fail(422, 'invalid', $params);
        }
        $timeout = isset($in['timeout_s']) && is_numeric($in['timeout_s']) ? (int) $in['timeout_s'] : null;
        $plan = $this->execPolicy()->plan($who->userId, $ctx, [$client], (int) $script['requires_approval'] === 1);
        // Checked for THIS device before anything else (fields, parameters, platform): a run that could not be queued is refused now, not after the approvals.
        $prep = $this->runner->prepare($loaded, $dev, $params, $timeout);
        if (!$prep['ok']) {
            return ActionResult::fail(422, 'invalid', $prep['error']);
        }
        if ($plan['stages'] !== []) {
            return $this->requestRun($who, $loaded, ['type' => 'device', 'id' => $deviceId], $params, $timeout, 1, $client, $asset, [$deviceId], $ctx, $session, $plan, [$client], $otherRmm, (int) ($dev['device_automation_disabled'] ?? 0) !== 0 ? 1 : 0);
        }
        $r = $this->runner->dispatch($loaded, $dev, $prep, $who->userId, 'manual', ['execution_context' => $ctx, 'user_session' => $session]);
        if (!$r['ok']) {
            return TechnicianActions::refusal($r);
        }
        $this->selfApproved($who, $plan, $ctx, $client, $asset, "library script \"{$script['name']}\" v{$loaded['version']['version']} on device $deviceId", ['job_id' => $r['job_id'] ?? null, 'device_id' => $deviceId,
            'script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'], 'body_sha256' => (string) $loaded['version']['body_sha256']]);
        $this->execAudit()->event(ExecAudit::EVENT_RUN_QUEUED, 'Script Run', "{$who->userName} ran library script \"{$script['name']}\" version {$loaded['version']['version']} (sha256 " . substr((string) $loaded['version']['body_sha256'], 0, 16) . ") on device $deviceId" . self::ctxNote($ctx) . ', job ' . ($r['job_id'] ?? ''),
            $who->userId, $client, $asset, 'rmm_job', $r['job_id'] ?? null, ['trigger' => 'device', 'source' => 'library', 'job_id' => $r['job_id'] ?? null, 'device_id' => $deviceId, 'requested_by' => $who->userId,
                'script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'], 'script_sha256' => (string) $loaded['version']['body_sha256'], 'job_type' => $prep['type'],
                'execution_context' => $ctx, 'user_session' => $session, 'destructive' => (int) $script['destructive'] === 1, 'self_approved' => $plan['self_approved'], 'created' => empty($r['duplicate']) ? 1 : 0]);

        return ActionResult::ok('Job queued.', 201, 'queued', ['job_id' => $r['job_id'] ?? '', 'execution_context' => $ctx]);
    }

    /**
     * Run a library script on a target (device, tag, group, client, site, policy or all). The devices reached are the live linked ones inside the
     * caller's clients. Computers managed by another RMM are included, because a person starts the run (`include_other_rmm: false` leaves them out); the answer
     * says how many (`other_rmm_count` of `device_count`, or `skipped_other_rmm`).
     *
     * When nothing was queued, the data says why: `reasons` (see {@see \RivetCore\Rmm\Scripts\TargetResolver::LEFT_OUT}, only computers the caller may see) and `detail`, a
     * sentence to show ('' when a computer could have run it).
     *
     * @param array<string,mixed> $in {library_script_id, script_version?, target:{type,id}, params?, timeout_s?, confirm?, include_other_rmm?}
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
            $this->execAudit()->event(ExecAudit::EVENT_RUN_REFUSED, 'Job Refused (Execution Suspended)', "User {$who->userId} was refused a library script run on a target: script execution is suspended (suspension #" . (int) $s['suspension_id'] . ')',
                $who->userId, 0, 0, 'rmm_job', null, ['reason' => 'suspended', 'suspension_id' => (int) $s['suspension_id'], 'source' => 'library', 'requested_by' => $who->userId,
                    'script_id' => self::intOrNull($in['library_script_id'] ?? null), 'target' => is_array($in['target'] ?? null) ? self::targetOf($in['target']) : null]);

            return self::suspended($s);   // a narrower suspension only skips its own devices (counted in skipped_suspended)
        }
        [$loaded, $res] = $this->loadFor($in);
        if ($loaded === null) {
            return $res ?? ActionResult::fail(422, 'invalid', 'Script not found.');
        }
        $script = $loaded['script'];
        [$ctx, $session, $cres] = $this->contextFor($in, ExecutionContext::ofRow($loaded['version']));
        if ($ctx === null) {
            return $cres ?? ActionResult::fail(422, 'invalid', 'Invalid execution context.');
        }
        if (($e = $this->contextDenied($who, $ctx, 0, 0, "library script #{$script['script_id']} on a target", ['script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'],
            'body_sha256' => (string) $loaded['version']['body_sha256']])) !== null) {
            return $e;
        }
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
        $otherRmm = $this->includeOtherRmm($in);
        if ($otherRmm === null) {
            return ActionResult::fail(422, 'invalid', 'include_other_rmm must be true or false.');
        }
        $platforms = \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $script['language']);
        $reach = $this->targets->reach($target['type'], $target['id'], $visible, $platforms, $otherRmm);
        $count = $reach['device_count'];
        $limits = $this->settings->limits();
        if ($count === 0) {
            $why = $this->targets->explain($target['type'], $target['id'], $visible, $platforms, \RivetCore\Rmm\Scripts\ScriptLanguage::jobType((string) $script['language']), $ctx, false, $otherRmm);

            return ActionResult::fail(422, 'invalid', 'No device of this target can run that script.' . ($reach['skipped_other_rmm'] > 0 ? " {$reach['skipped_other_rmm']} managed by another RMM left out (include_other_rmm is false)." : ''), ['reasons' => $why['reasons'], 'detail' => $why['text']]);
        }
        if ($count > $limits['bulk_run_max']) {
            return ActionResult::fail(422, 'too_many', "That reaches $count devices; one run is limited to {$limits['bulk_run_max']}.");
        }
        $threshold = $limits['approval_bulk_threshold'];
        // CR19: freeze WHICH devices the approver is shown, not only how many; 1.0.0: and the clients they belong to (the approval policy is per client)
        $ids = [];
        $clients = [];
        foreach ($this->targets->devices($target['type'], $target['id'], $visible, $platforms, 0, $limits['bulk_run_max'], null, $otherRmm) as $d) {
            $ids[] = (int) $d['device_id'];
            $clients[(int) $d['client_id']] = (int) $d['client_id'];
        }
        $clients = array_values($clients);
        $plan = $this->execPolicy()->plan($who->userId, $ctx, $clients, (int) $script['requires_approval'] === 1 || ($threshold > 0 && $count > $threshold));
        if ($plan['stages'] !== []) {
            return $this->requestRun($who, $loaded, $target, $params, $timeout, $count, 0, 0, $ids, $ctx, $session, $plan, $clients, $otherRmm, $reach['other_rmm_count'], $reach['skipped_other_rmm']);
        }
        $ability = $this->execPolicy()->contextAbility($ctx);   // null: a System run while exec_approval_enforcement is off needs the run grant only
        $res = $this->bulk->run($loaded, $target, $params, $timeout, $who->userId, $visible, fn (int $client): bool => $this->authz->allowed($who->userId, RmmAbility::JOB_RUN_SAVED, $client)
            && ($ability === null || $this->authz->allowed($who->userId, $ability, $client)), 'manual', null, $limits['bulk_run_max'], $ctx, $session, $otherRmm);
        $res['skipped_other_rmm'] = $reach['skipped_other_rmm'];
        $this->selfApproved($who, $plan, $ctx, 0, 0, "library script \"{$script['name']}\" v{$loaded['version']['version']} on target {$target['type']} {$target['id']}", ['target' => $target, 'device_count' => $res['device_count'],
            'script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'], 'body_sha256' => (string) $loaded['version']['body_sha256']]);
        $this->execAudit()->event(ExecAudit::EVENT_RUN_QUEUED, 'Script Run', "{$who->userName} ran library script \"{$script['name']}\" version {$loaded['version']['version']} (sha256 " . substr((string) $loaded['version']['body_sha256'], 0, 16)
            . ") on target {$target['type']} {$target['id']}" . self::ctxNote($ctx) . ": {$res['created']} job(s) of {$res['device_count']} device(s)" . self::otherRmmNote($res) . ($res['skipped_suspended'] > 0 ? ", {$res['skipped_suspended']} skipped (execution suspended)" : ''),
            $who->userId, 0, (int) $script['script_id'], 'rmm_script', (int) $script['script_id'], ['trigger' => 'target', 'source' => 'library', 'target' => $target, 'client_ids' => $clients, 'requested_by' => $who->userId,
                'script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'], 'script_sha256' => (string) $loaded['version']['body_sha256'],
                'job_type' => \RivetCore\Rmm\Scripts\ScriptLanguage::jobType((string) $script['language']), 'execution_context' => $ctx, 'user_session' => $session, 'destructive' => (int) $script['destructive'] === 1,
                'self_approved' => $plan['self_approved'], 'device_count' => $res['device_count'], 'include_other_rmm' => $otherRmm, 'other_rmm_count' => $res['other_rmm_count'], 'skipped_other_rmm' => $res['skipped_other_rmm'], 'created' => $res['created'], 'skipped_denied' => $res['skipped_denied'], 'skipped_error' => $res['skipped_error'],
                'skipped_suspended' => $res['skipped_suspended']]);

        if ($res['created'] === 0) {
            $why = $this->targets->explain($target['type'], $target['id'], $visible, $platforms, \RivetCore\Rmm\Scripts\ScriptLanguage::jobType((string) $script['language']), $ctx, false, $otherRmm);
            $res += ['reasons' => $why['reasons'], 'detail' => $why['text']];
        }

        return ActionResult::ok("{$res['created']} job(s) queued.", 201, 'queued', $res);
    }

    /**
     * What a target reaches now, before a run or a schedule: the same permission, target rules and client scope as {@see runOnTarget()}, nothing is queued. With a
     * script only computers of its platform count.
     *
     * @param array<string,mixed> $in {target:{type,id}, library_script_id?, script_version?, include_other_rmm? (default true)}; other members are ignored, so the
     *        body of a run can be sent as it is
     * @return ActionResult data: `target`, `include_other_rmm`, `device_count` (computers reached), `other_rmm_count` (how many of those another RMM manages),
     *         `skipped_other_rmm` (left out because include_other_rmm is false)
     */
    public function previewTarget(RmmPrincipal $who, array $in): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_RUN_SAVED)) !== null) {
            return $e;
        }
        $platforms = [];
        if (isset($in['library_script_id'])) {
            [$loaded, $res] = $this->loadFor($in);
            if ($loaded === null) {
                return $res ?? ActionResult::fail(422, 'invalid', 'Script not found.');
            }
            $platforms = \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $loaded['script']['language']);
        }
        $visible = $this->authz->visibleClientIds($who->userId);
        [$target, $terr] = $this->targets->validateFor($in['target'] ?? null, $visible);
        if ($target === null) {
            return ActionResult::fail(422, 'invalid', $terr ?? 'Invalid target.');
        }
        $otherRmm = $this->includeOtherRmm($in);
        if ($otherRmm === null) {
            return ActionResult::fail(422, 'invalid', 'include_other_rmm must be true or false.');
        }

        return ActionResult::ok('Counted.', 200, 'ok', ['target' => $target, 'include_other_rmm' => $otherRmm] + $this->targets->reach($target['type'], $target['id'], $visible, $platforms, $otherRmm));
    }

    /**
     * `include_other_rmm` of a run: absent = true (a person starts it), null = not a boolean.
     *
     * @param array<string,mixed> $in
     */
    private function includeOtherRmm(array $in): ?bool
    {
        $v = array_key_exists('include_other_rmm', $in) ? $in['include_other_rmm'] : true;

        return is_bool($v) ? $v : null;
    }

    /** @param array{other_rmm_count:int,skipped_other_rmm:int} $reach */
    private static function otherRmmNote(array $reach): string
    {
        return ($reach['other_rmm_count'] > 0 ? ", {$reach['other_rmm_count']} of them managed by another RMM" : '')
            . ($reach['skipped_other_rmm'] > 0 ? ", {$reach['skipped_other_rmm']} managed by another RMM left out" : '');
    }

    /**
     * @param array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>} $loaded
     * @param array{type:string,id:int} $target
     * @param array<array-key,mixed> $params
     * @param list<int> $deviceIds the devices the target reached when it was asked for (frozen in the request)
     * @param array{stages:list<string>,self_approved:bool} $plan the approvals the run needs ({@see ExecPolicy::plan()})
     * @param list<int> $clientIds the clients the run reaches (frozen: the approval policy and the approvers' grants are per client)
     * @param bool $otherRmm whether the run includes computers managed by another RMM (frozen with the target)
     */
    private function requestRun(RmmPrincipal $who, array $loaded, array $target, array $params, ?int $timeout, int $count, int $client, int $asset, array $deviceIds, string $ctx, ?string $session, array $plan, array $clientIds,
        bool $otherRmm, int $otherRmmCount, int $skippedOtherRmm = 0): ActionResult
    {
        $err = $this->runner->checkStatic($loaded['schema'], $params, true);
        if ($err !== null) {
            return ActionResult::fail(422, 'invalid', $err);
        }
        $script = $loaded['script'];
        $req = ['type' => 'run', 'script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'], 'body_sha256' => (string) $loaded['version']['body_sha256'],
            'params' => $params === [] ? new \stdClass() : $params, 'timeout_s' => $timeout, 'target' => $target, 'confirmed' => (int) $script['destructive'] === 1, 'device_count' => $count,
            'include_other_rmm' => $otherRmm] + ($deviceIds === [] ? [] : ['device_ids' => $deviceIds])
            + self::frozenExec($ctx, $session, $plan, $clientIds);
        $summary = "Run \"{$script['name']}\" v{$loaded['version']['version']} as " . ExecutionContext::label($ctx) . ' on ' . ($target['type'] === 'all' ? 'all devices' : "{$target['type']} {$target['id']}") . " ($count device" . ($count === 1 ? '' : 's') . ($otherRmmCount > 0 ? ", $otherRmmCount managed by another RMM" : '') . ')';
        $a = $this->approvals->request('run', $req, $summary, $count, (int) $script['script_id'], (int) $loaded['version']['version'], $who->userId, ['execution_context' => $ctx, 'chain' => ApprovalChain::name($plan['stages'])]);
        $this->requested($who, $a, $summary, $ctx, $plan, $client, $asset, ['script_id' => (int) $script['script_id'], 'script_version' => (int) $loaded['version']['version'],
            'body_sha256' => (string) $loaded['version']['body_sha256'], 'target' => $target, 'device_count' => $count, 'other_rmm_count' => $otherRmmCount, 'client_ids' => $clientIds], ' (script sha256 ' . substr((string) $loaded['version']['body_sha256'], 0, 16) . ')');
        $this->events?->emitScoped(RmmEvent::APPROVAL_REQUESTED, $client, ['approval_id' => $a['approval_id'], 'kind' => 'run', 'summary' => $summary, 'device_count' => $count, 'requested_by' => $who->userId]);

        return ActionResult::ok(self::waitingMessage($plan['stages']), 202, 'pending_approval', ['approval_id' => $a['approval_id'], 'state' => 'pending_approval', 'device_count' => $count,
            'other_rmm_count' => $otherRmmCount, 'skipped_other_rmm' => $skippedOtherRmm, 'chain' => $plan['stages'], 'execution_context' => $ctx]);
    }

    /**
     * Ask for the approval of a free-form or edition-saved script ({@see TechnicianActions::submitJob()}): the request freezes the TEXT itself (with its SHA-256),
     * the job type, the parameters, the device, the context and the chain, so what the approvers read is exactly what runs.
     *
     * @param array<string,mixed> $dev the device row
     * @param array<array-key,mixed> $params
     * @param array{stages:list<string>,self_approved:bool} $plan
     */
    public function requestAdhoc(RmmPrincipal $who, array $dev, string $jobType, string $script, string $source, int $savedId, array $params, ?int $timeout, bool $destructive, string $ctx, ?string $session, array $plan): ActionResult
    {
        $deviceId = (int) $dev['device_id'];
        $client = (int) $dev['client_id'];
        $asset = (int) ($dev['asset_id'] ?? 0);
        $sha = hash('sha256', $script);
        $req = ['type' => 'adhoc', 'source' => $source, 'job_type' => $jobType, 'script' => $script, 'body_sha256' => $sha, 'params' => $params === [] ? new \stdClass() : $params, 'timeout_s' => $timeout,
            'destructive' => $destructive, 'confirmed' => $destructive, 'target' => ['type' => 'device', 'id' => $deviceId], 'device_count' => 1, 'device_ids' => [$deviceId]]
            + ($savedId > 0 ? ['saved_script_id' => $savedId] : []) + self::frozenExec($ctx, $session, $plan, [$client]);
        $what = $source === 'saved' ? "saved script #$savedId" : 'free-form ' . $jobType . ' script';
        $summary = 'Run ' . $what . ' as ' . ExecutionContext::label($ctx) . " on device $deviceId (sha256 " . substr($sha, 0, 16) . ')';
        $a = $this->approvals->request('adhoc', $req, $summary, 1, null, null, $who->userId, ['execution_context' => $ctx, 'chain' => ApprovalChain::name($plan['stages'])]);
        $this->requested($who, $a, $summary, $ctx, $plan, $client, $asset, ['source' => $source, 'saved_script_id' => $savedId > 0 ? $savedId : null, 'job_type' => $jobType, 'body_sha256' => $sha,
            'device_id' => $deviceId, 'client_ids' => [$client]], '');
        $this->events?->emitScoped(RmmEvent::APPROVAL_REQUESTED, $client, ['approval_id' => $a['approval_id'], 'kind' => 'adhoc', 'summary' => $summary, 'device_count' => 1, 'requested_by' => $who->userId]);

        return ActionResult::ok(self::waitingMessage($plan['stages']), 202, 'pending_approval', ['approval_id' => $a['approval_id'], 'state' => 'pending_approval', 'device_count' => 1,
            'chain' => $plan['stages'], 'execution_context' => $ctx]);
    }

    /**
     * What a request freezes about its execution (inside its hash).
     *
     * @param array{stages:list<string>,self_approved:bool} $plan
     * @param list<int> $clientIds
     * @return array<string,mixed>
     */
    private static function frozenExec(string $ctx, ?string $session, array $plan, array $clientIds): array
    {
        sort($clientIds);

        return ['execution_context' => $ctx] + ($session !== null ? ['user_session' => $session] : []) + ['approval_chain' => $plan['stages'], 'client_ids' => array_values(array_unique($clientIds))]
            + ($plan['self_approved'] ? ['final_self_approved' => true] : []);
    }

    /** @param list<string> $stages */
    private static function waitingMessage(array $stages): string
    {
        return match ($stages) {
            [ApprovalChain::STAGE_SECOND, ApprovalChain::STAGE_FINAL] => 'This run needs a second person to approve it, and then the final approval of an administrator.',
            [ApprovalChain::STAGE_FINAL] => 'This run needs the final approval of another administrator.',
            default => 'This run needs a second person to approve it.',
        };
    }

    /**
     * Audit lines of a new approval request: the usual free-text one and the structured one.
     *
     * @param array<string,mixed> $a the approval row
     * @param array{stages:list<string>,self_approved:bool} $plan
     * @param array<string,mixed> $meta
     */
    private function requested(RmmPrincipal $who, array $a, string $summary, string $ctx, array $plan, int $client, int $asset, array $meta, string $suffix): void
    {
        $this->execAudit()->event('approval_requested', 'Approval Requested', "{$who->userName} requested approval #{$a['approval_id']}: $summary$suffix" . ($plan['stages'] === [] ? '' : ' [needs: ' . implode(', then ', $plan['stages']) . ']'),
            $who->userId, $client, $asset, 'rmm_approval', (int) $a['approval_id'], $meta + ['approval_id' => (int) $a['approval_id'], 'kind' => (string) $a['kind'], 'requested_by' => $who->userId, 'execution_context' => $ctx,
                'chain' => $plan['stages'], 'final_self_approved' => $plan['self_approved']]);
        if ($plan['self_approved']) {
            $this->execAudit()->event('self_approved', 'Execution Self-Approved', "{$who->userName} gave the final approval of their own request #{$a['approval_id']} (allow_admin_self_approval is on); it still needs a second person", $who->userId, $client, $asset,
                'rmm_approval', (int) $a['approval_id'], ['approval_id' => (int) $a['approval_id'], 'execution_context' => $ctx]);
        }
    }

    /**
     * An administrator ran something whose final approval was their own (`allow_admin_self_approval`): audited, never silent.
     *
     * @param array{stages:list<string>,self_approved:bool} $plan
     * @param array<string,mixed> $meta
     */
    private function selfApproved(RmmPrincipal $who, array $plan, string $ctx, int $client, int $asset, string $what, array $meta): void
    {
        if (!$plan['self_approved']) {
            return;
        }
        $this->execAudit()->event('self_approved', 'Execution Self-Approved', "{$who->userName} ran $what in the " . ExecutionContext::label($ctx) . ' context on their own final approval (allow_admin_self_approval is on)',
            $who->userId, $client, $asset, 'rmm_job', $meta['job_id'] ?? null, $meta + ['execution_context' => $ctx, 'requested_by' => $who->userId, 'approved_by' => $who->userId]);
    }

    /**
     * The context a run asks for and its session selector, or the refusal.
     *
     * @param array<string,mixed> $in
     * @return array{0:?string,1:?string,2:?ActionResult}
     */
    public function contextFor(array $in, string $default): array
    {
        [$ctx, $err] = ExecutionContext::fromInput($in['execution_context'] ?? null, $default);
        if ($ctx === null) {
            return [null, null, ActionResult::fail(422, 'invalid', (string) $err)];
        }
        [$session, $serr] = ExecutionContext::sessionFromInput($in['user_session'] ?? null, $ctx);
        if ($serr !== null) {
            return [null, null, ActionResult::fail(422, 'invalid', $serr)];
        }

        return [$ctx, $session, null];
    }

    /**
     * The context's ability for the client (0 = role level), audited when it is missing.
     *
     * @param array<string,mixed> $meta
     */
    public function contextDenied(RmmPrincipal $who, string $ctx, int $client, int $asset, string $what, array $meta = []): ?ActionResult
    {
        $why = $this->execPolicy()->runDenial($who->userId, $ctx, $client);
        if ($why === null) {
            return null;
        }
        $this->execAudit()->event('denied', 'Job Denied', "User {$who->userId} denied $what in the " . ExecutionContext::label($ctx) . " context: $why", $who->userId, $client, $asset, 'rmm_job', null,
            $meta + ['reason' => 'context_permission', 'ability' => ExecutionContext::ability($ctx), 'execution_context' => $ctx, 'requested_by' => $who->userId]);

        return ActionResult::fail(403, 'forbidden', $why);
    }

    public static function unsupported(string $ctx): ActionResult
    {
        return ActionResult::fail(422, 'context_unsupported', 'This device\'s agent cannot run a script in the ' . ExecutionContext::label($ctx) . ' context (it did not announce ' . ExecutionContext::capability($ctx) . '). Update the agent, or choose another context.');
    }

    private static function ctxNote(string $ctx): string
    {
        return $ctx === ExecutionContext::SYSTEM ? '' : ' in the ' . ExecutionContext::label($ctx) . ' context';
    }

    private static function intOrNull(mixed $v): ?int
    {
        return is_int($v) || (is_string($v) && ctype_digit($v) && strlen($v) < 10) ? (int) $v : null;
    }

    /**
     * A target as the audit records it: its type and id only (never anything else the caller sent).
     *
     * @param array<array-key,mixed> $t
     * @return array{type:string,id:int}
     */
    private static function targetOf(array $t): array
    {
        return ['type' => mb_substr(is_string($t['type'] ?? null) ? $t['type'] : '', 0, 20), 'id' => (int) (self::intOrNull($t['id'] ?? null) ?? 0)];
    }

    // ------------------------------------------------------------------ approvals

    /**
     * Approve or reject a pending request. Approving a run queues its jobs at once; approving a schedule lets it start.
     */
    public function decide(RmmPrincipal $who, int $approvalId, bool $approve, string $note = ''): ActionResult
    {
        if (($e = $this->role($who->userId, RmmAbility::JOB_APPROVE)) !== null) {
            $this->execAudit()->event('denied', 'Approval Denied', "User {$who->userId} may not decide request #$approvalId: {$e->message}", $who->userId, 0, 0, 'rmm_approval', $approvalId,
                ['approval_id' => $approvalId, 'reason' => 'approve_permission', 'approver' => $who->userId]);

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
            $this->execAudit()->event('approval_tampered', 'Approval Refused', "Request #$approvalId was not decided: it no longer matches its recorded hash", $who->userId, 0, 0, 'rmm_approval', $approvalId,
                ['approval_id' => $approvalId, 'reason' => 'hash_mismatch']);

            return ActionResult::fail(409, 'conflict', 'That request no longer matches its recorded hash and cannot be decided.');
        }
        if ((int) $a['requested_by'] === $who->userId) {
            $this->execAudit()->event('denied', 'Approval Denied', "{$who->userName} may not decide their own request #$approvalId", $who->userId, 0, 0, 'rmm_approval', $approvalId,
                ['approval_id' => $approvalId, 'reason' => 'own_request', 'approver' => $who->userId]);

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
        // 1.0.0: run, schedule and adhoc requests go through their approval chain, one stage per decision.
        [$ctx, $session] = ApprovedRunExecutor::frozenContext($req);
        if ($ctx === null || ($a['execution_context'] ?? ExecutionContext::SYSTEM) !== $ctx) {
            $this->execAudit()->event('approval_tampered', 'Approval Refused', "Request #$approvalId was not decided: its recorded execution context does not match its frozen request", $who->userId, 0, 0, 'rmm_approval', $approvalId,
                ['approval_id' => $approvalId, 'reason' => 'context_mismatch']);

            return ActionResult::fail(409, 'conflict', 'That request no longer matches its recorded hash and cannot be decided.');
        }
        $target = is_array($req['target'] ?? null) ? $req['target'] : null;
        $loaded = null;
        $platforms = [];
        if ($a['kind'] === 'run' || $a['kind'] === 'schedule') {
            [$loaded, $res] = $this->pinned($req);
            if ($loaded === null && $approve) {
                return $res ?? ActionResult::fail(409, 'conflict', 'The script changed since this was requested. Ask again.');
            }
            $platforms = $loaded === null ? [] : \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $loaded['script']['language']);
        }
        $clients = $this->clientsOf($req, $platforms);
        $stages = $this->requiredStages($a, $req, $ctx, $clients);
        $index = (int) ($a['stage'] ?? 0);
        $stage = $stages[$index] ?? null;
        if ($stage === null) {
            return ActionResult::fail(409, 'conflict', 'That request is not waiting for an approval.');
        }
        $stepMeta = ['approval_id' => $approvalId, 'kind' => (string) $a['kind'], 'stage' => $stage, 'stage_index' => $index, 'chain' => $stages, 'execution_context' => $ctx,
            'requested_by' => (int) $a['requested_by'], 'client_ids' => $clients, 'body_sha256' => $req['body_sha256'] ?? null, 'script_id' => $req['script_id'] ?? null, 'script_version' => $req['script_version'] ?? null];
        if ($approve) {
            // The approver must be allowed to approve for every client the request reaches.
            if ($a['kind'] === 'run' || $a['kind'] === 'adhoc') {
                // Approving now would queue nothing: the request stays pending until the switches are back on (free-form text follows `jobs` only).
                $off = $a['kind'] === 'run' ? $this->switchesOff()
                    : ($this->settings->featureOn('jobs') ? null : ActionResult::fail(409, 'feature_disabled', \RivetCore\Rmm\Job\JobService::JOBS_OFF));
                if ($off !== null) {
                    return $off;
                }
                if ($this->executionGate !== null && ($s = $this->executionGate->instanceWide()) !== null) {
                    return self::suspended($s);   // the same: nothing is used up while every device is suspended
                }
            }
            if ($a['kind'] === 'run' && $loaded !== null) {
                $denied = $this->approverScope($who->userId, $target, $loaded, ApprovedRunExecutor::includesOtherRmm($req));
                if ($denied === null && ($why = $this->executor->targetChanged($req, (int) $a['requested_by'], $loaded)) !== null) {
                    return ActionResult::fail(409, 'conflict', $why);   // CORE-DS-44
                }
            } elseif ($a['kind'] === 'schedule') {
                $sched = $this->schedules->get((int) ($req['schedule_id'] ?? 0));
                if ($sched === null || (int) $sched['approval_id'] !== $approvalId) {
                    return ActionResult::fail(409, 'conflict', 'The schedule was changed or deleted since this was requested.');
                }
                $denied = $loaded === null ? null : $this->approverScope($who->userId, $target, $loaded, ApprovedRunExecutor::includesOtherRmm($req));
            } else {
                $denied = null;   // adhoc: one device, checked with the clients below
            }
            $denied ??= $this->approverClients($who->userId, $clients);
            if ($denied === null && $stage === ApprovalChain::STAGE_FINAL && ($why = $this->execPolicy()->finalDenial($who->userId, $clients)) !== null) {
                $denied = ActionResult::fail(403, 'forbidden', $why);
            }
            if ($denied !== null) {
                $this->execAudit()->event('denied', 'Approval Denied', "{$who->userName} may not approve the $stage stage of request #$approvalId: {$denied->message}", $who->userId, 0, 0, 'rmm_approval', $approvalId,
                    $stepMeta + ['reason' => $stage === ApprovalChain::STAGE_FINAL ? 'final_approval_permission' : 'approver_scope', 'approver' => $who->userId]);

                return $denied;
            }
        }
        $d = $this->approvals->decideStep($approvalId, $who->userId, $approve, $note, $index, $stage, count($stages));
        if (!$d['ok']) {
            $http = ['not_found' => 404, 'conflict' => 409, 'expired' => 409, 'own_request' => 403, 'own_stage' => 403][$d['code'] ?? ''] ?? 409;
            if (in_array($d['code'] ?? '', ['own_request', 'own_stage'], true)) {
                $this->execAudit()->event('denied', 'Approval Denied', "{$who->userName} may not approve request #$approvalId: " . (string) ($d['error'] ?? ''), $who->userId, 0, 0, 'rmm_approval', $approvalId,
                    $stepMeta + ['reason' => (string) $d['code'], 'approver' => $who->userId]);
            }

            return ActionResult::fail($http, (string) ($d['code'] ?? 'conflict'), (string) ($d['error'] ?? 'Could not decide.'));
        }
        if ($approve && empty($d['final'])) {
            $next = $stages[$index + 1] ?? ApprovalChain::STAGE_FINAL;
            $this->execAudit()->event('approval_step', 'Approval Step Granted', "{$who->userName} gave the $stage approval of request #$approvalId ({$a['summary']}) made by user {$a['requested_by']}; it now needs the $next approval",
                $who->userId, 0, 0, 'rmm_approval', $approvalId, $stepMeta + ['approver' => $who->userId, 'next_stage' => $next]);

            return ActionResult::ok($next === ApprovalChain::STAGE_FINAL ? 'Approved. It now needs the final approval of an administrator.' : 'Approved. It now needs another approval.', 200, ApprovalService::PENDING,
                ['approval_id' => $approvalId, 'state' => ApprovalService::PENDING, 'stage' => $stage, 'next_stage' => $next]);
        }
        $state = $approve ? ApprovalService::APPROVED : ApprovalService::REJECTED;
        $this->execAudit()->event($approve ? 'approval_granted' : 'approval_rejected', $approve ? 'Approval Granted' : 'Approval Rejected', "{$who->userName} " . ($approve ? 'approved' : 'rejected') . " request #$approvalId ({$a['summary']}) made by user {$a['requested_by']}"
            . ($approve ? " ($stage approval, the last of " . count($stages) . ')' : " at its $stage stage"), $who->userId, 0, 0, 'rmm_approval', $approvalId, $stepMeta + ['approver' => $who->userId, 'decision' => $approve ? 'approve' : 'reject',
                'approvers' => array_map(static fn (array $st): int => (int) $st['by'], (array) ($d['approval']['steps'] ?? []))]);
        $this->events?->emitScoped(RmmEvent::APPROVAL_DECIDED, 0, ['approval_id' => $approvalId, 'kind' => $a['kind'], 'state' => $state, 'decided_by' => $who->userId]);
        $data = ['approval_id' => $approvalId, 'state' => $state];
        if ($approve) {
            $fresh = $this->approvals->get($approvalId) ?? $a;
            $grant = $this->executor->requesterGrant($req, (int) $a['requested_by']);
            if ($a['kind'] === 'run' && $loaded !== null) {
                $data['result'] = $this->executor->execute($fresh, $req, $loaded, $grant);
            } elseif ($a['kind'] === 'adhoc') {
                $data['result'] = $this->executor->executeAdhoc($fresh, $req, $grant);
            } else {
                $this->schedules->approve((int) $req['schedule_id'], $approvalId);
                $data['result'] = ['schedule_id' => (int) $req['schedule_id']];
                $this->approvals->recordResult($approvalId, $data['result']);
            }
        }

        return ActionResult::ok($approve ? 'Approved.' : 'Rejected.', 200, $state, $data);
    }

    /**
     * The clients a request reaches: the ones it froze (1.0.0), or, for a request made before, the clients of the devices its target reaches now.
     *
     * @param array<string,mixed> $req
     * @param list<string> $platforms
     * @return list<int>
     */
    private function clientsOf(array $req, array $platforms): array
    {
        if (is_array($req['client_ids'] ?? null)) {
            return array_values(array_unique(array_map('intval', $req['client_ids'])));
        }
        $t = is_array($req['target'] ?? null) ? $req['target'] : null;
        if ($t === null) {
            return [];
        }
        $out = [];
        $cursor = 0;
        for ($i = 0; $i < 40; ++$i) {
            $page = $this->targets->devices((string) ($t['type'] ?? ''), (int) ($t['id'] ?? 0), null, $platforms, $cursor, 500, null, ApprovedRunExecutor::includesOtherRmm($req));
            foreach ($page as $d) {
                $cursor = (int) $d['device_id'];
                $out[(int) $d['client_id']] = (int) $d['client_id'];
            }
            if (count($page) < 500) {
                break;
            }
        }

        return array_values($out);
    }

    /**
     * The approvals a pending request needs now: what it froze, or more when the policy or the requester's own status became stricter since (never fewer). A
     * request made before 1.0.0 froze no chain: it is read as one approval by someone else, then raised to what its context needs today.
     *
     * @param array<string,mixed> $a
     * @param array<string,mixed> $req
     * @param list<int> $clients
     * @return list<string>
     */
    private function requiredStages(array $a, array $req, string $ctx, array $clients): array
    {
        $frozen = ApprovalChain::validStages($req['approval_chain'] ?? null) ?? ApprovalChain::stagesOf((string) ($a['chain'] ?? ApprovalChain::CHAIN_SINGLE));
        if ($frozen === []) {
            $frozen = [ApprovalChain::STAGE_SECOND];   // a request exists, so at least one other person decides it
        }
        $now = $this->execPolicy()->plan((int) $a['requested_by'], $ctx, $clients, true)['stages'];

        return ApprovalChain::stricterStages($frozen, $now);
    }

    /**
     * The approver needs `rmm.job.approve` for every client the request froze (on top of {@see approverScope()}, which reads the target as it is now).
     *
     * @param list<int> $clients
     */
    private function approverClients(int $userId, array $clients): ?ActionResult
    {
        foreach ($clients as $c) {
            if (!$this->authz->clientOk($userId, $c)) {
                return ActionResult::fail(403, 'forbidden', 'This request reaches devices outside the clients you can access.');
            }
            $why = $this->authz->check($userId, RmmAbility::JOB_APPROVE, $c);
            if ($why !== null) {
                return ActionResult::fail(403, 'forbidden', $why);
            }
        }

        return null;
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
    private function approverScope(int $userId, ?array $target, array $loaded, bool $otherRmm): ?ActionResult
    {
        if ($target === null) {
            return ActionResult::fail(409, 'conflict', 'That request has no target.');
        }
        $platforms = \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $loaded['script']['language']);
        $t = ['type' => (string) $target['type'], 'id' => (int) $target['id']];
        $visible = $this->authz->visibleClientIds($userId);
        $all = $this->targets->count($t['type'], $t['id'], null, $platforms, $otherRmm);
        if ($visible !== null && $this->targets->count($t['type'], $t['id'], $visible, $platforms, $otherRmm) !== $all) {
            return ActionResult::fail(403, 'forbidden', 'This request reaches devices outside the ' . 'clients you can access.');
        }
        $cursor = 0;
        $seen = [];
        while (true) {
            $page = $this->targets->devices($t['type'], $t['id'], $visible, $platforms, $cursor, 500, null, $otherRmm);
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
     * A pending patch request as the person who confirms it sees it: the summary and the number of computers are the ones of now, with the old text kept beside them
     * and the number of pairs that dropped out (see {@see \RivetCore\Rmm\Patch\PatchActions::confirmationView()}). Any other approval is returned as it is.
     *
     * @param array<string,mixed> $approval
     * @return array<string,mixed>
     */
    public function confirmationView(array $approval): array
    {
        if ($this->patchActions === null || ($approval['kind'] ?? '') !== \RivetCore\Rmm\Patch\PatchApprovalService::KIND || ($approval['state'] ?? '') !== 'pending_approval') {
            return $approval;
        }
        $req = $this->approvals->requestOf((int) $approval['approval_id']);

        return $req === null ? $approval : $this->patchActions->confirmationView($approval, $req);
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
        $other = ApprovedRunExecutor::includesOtherRmm($req);
        $inside = $this->targets->count($type, $id, $visible, $platforms, $other);

        return $inside === $this->targets->count($type, $id, null, $platforms, $other) ? 2 : ($inside > 0 ? 1 : 0);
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
        // 1.0.0: the schedule runs in an execution context (ScheduleService resolves it: asked for, the schedule's own, the version's default). Its creator needs the
        // context's ability for every client the target reaches, and the context's approval chain decides whether it waits for approvals.
        $plan = null;
        $clients = [];
        $needsFn = function (array $loaded, array $target, string $ctx, int $count, bool $otherRmm) use ($who, &$plan, &$clients): bool {
            $clients = $this->clientsOf(['target' => $target, 'include_other_rmm' => $otherRmm], \RivetCore\Rmm\Scripts\ScriptLanguage::platforms((string) $loaded['script']['language']));
            foreach ([0, ...$clients] as $c) {
                $why = $this->execPolicy()->runDenial($who->userId, $ctx, $c);
                if ($why !== null) {
                    throw new \RivetCore\Rmm\Exec\ExecDenied($why, $ctx);
                }
            }
            $threshold = $this->settings->limits()['approval_bulk_threshold'];
            $plan = $this->execPolicy()->plan($who->userId, $ctx, $clients, (int) $loaded['script']['requires_approval'] === 1 || ($threshold > 0 && $count > $threshold));

            return $plan['stages'] !== [];
        };
        try {
            $r = $this->schedules->save($scheduleId, $in, $who->userId, $needsFn);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail($ex->getMessage() === 'Schedule not found.' ? 404 : 422, $ex->getMessage() === 'Schedule not found.' ? 'not_found' : 'invalid', $ex->getMessage());
        } catch (\RivetCore\Rmm\Exec\ExecDenied $ex) {
            $why = $ex->getMessage();
            $ctx = $ex->context;
            $this->execAudit()->event('denied', 'Schedule Denied', "User {$who->userId} denied a schedule in the " . ExecutionContext::label($ctx) . " context: $why", $who->userId, 0, 0, 'rmm_schedule', $scheduleId,
                ['reason' => 'context_permission', 'ability' => ExecutionContext::ability($ctx), 'execution_context' => $ctx, 'requested_by' => $who->userId, 'client_ids' => $clients]);

            return ActionResult::fail(403, 'forbidden', $why);
        }
        $s = $r['schedule'];
        /** @var array{stages:list<string>,self_approved:bool}|null $plan */
        $plan ??= ['stages' => [ApprovalChain::STAGE_SECOND], 'self_approved' => false];
        $sctx = (string) ($s['execution_context'] ?? ExecutionContext::SYSTEM);
        $ssession = is_string($s['user_session'] ?? null) ? $s['user_session'] : null;
        $this->audit->record($scheduleId === null ? 'Schedule Created' : 'Schedule Updated', "{$who->userName} " . ($scheduleId === null ? 'created' : 'changed') . " schedule \"{$s['name']}\" (#{$s['schedule_id']}): script #{$s['script_id']} v{$s['script_version']} sha256 "
            . substr((string) $s['body_sha256'], 0, 16) . " on {$s['target']['type']} {$s['target']['id']} ({$r['device_count']} device(s)" . self::otherRmmNote($r) . '); computers managed by another RMM ' . ($s['include_other_rmm'] ? 'included' : 'left out'), 0, (int) $s['script_id']);
        $data = ['schedule' => $s, 'device_count' => $r['device_count'], 'other_rmm_count' => $r['other_rmm_count'], 'skipped_other_rmm' => $r['skipped_other_rmm']];
        if ($r['needs_approval']) {
            if ($plan['stages'] === []) {
                $plan['stages'] = [ApprovalChain::STAGE_SECOND];   // the service asked for an approval: at least one other person
            }
            $req = ['type' => 'schedule', 'schedule_id' => (int) $s['schedule_id'], 'script_id' => (int) $s['script_id'], 'script_version' => (int) $s['script_version'], 'body_sha256' => (string) $s['body_sha256'],
                'params' => $s['params'], 'target' => $s['target'], 'include_other_rmm' => (bool) $s['include_other_rmm'], 'kind' => $s['kind'], 'interval_s' => $s['interval_s'], 'cron' => $s['cron'],
                'timezone' => $s['timezone'], 'on_start' => $s['on_start']] + self::frozenExec($sctx, $ssession, $plan, $clients);
            $summary = "Schedule \"{$s['name']}\" runs script #{$s['script_id']} v{$s['script_version']} as " . ExecutionContext::label($sctx) . " on {$s['target']['type']} {$s['target']['id']} ({$r['device_count']} devices" . self::otherRmmNote($r) . ')' . ($s['on_start'] ? ', also when a computer starts' : '');
            $a = $this->approvals->request('schedule', $req, $summary, $r['device_count'], (int) $s['script_id'], (int) $s['script_version'], $who->userId, ['execution_context' => $sctx, 'chain' => ApprovalChain::name($plan['stages'])]);
            $this->schedules->attachApproval((int) $s['schedule_id'], (int) $a['approval_id']);
            $this->requested($who, $a, $summary, $sctx, $plan, 0, (int) $s['script_id'], ['schedule_id' => (int) $s['schedule_id'], 'script_id' => (int) $s['script_id'], 'script_version' => (int) $s['script_version'],
                'body_sha256' => (string) $s['body_sha256'], 'target' => $s['target'], 'device_count' => $r['device_count'], 'include_other_rmm' => (bool) $s['include_other_rmm'], 'other_rmm_count' => $r['other_rmm_count'], 'client_ids' => $clients], '');
            $this->events?->emitScoped(RmmEvent::APPROVAL_REQUESTED, 0, ['approval_id' => $a['approval_id'], 'kind' => 'schedule', 'summary' => $summary, 'device_count' => $r['device_count'], 'requested_by' => $who->userId]);
            $data['approval_id'] = $a['approval_id'];
            $data['state'] = 'pending_approval';
            $data['chain'] = $plan['stages'];
            $data['schedule'] = $this->schedules->get((int) $s['schedule_id']);

            return ActionResult::ok('Saved. The schedule starts once it is approved (' . implode(', then ', $plan['stages']) . ').', $scheduleId === null ? 201 : 200, 'pending_approval', $data);
        }
        if ($plan['self_approved'] && ($scheduleId === null || $r['material_change'])) {
            $this->execAudit()->event('self_approved', 'Execution Self-Approved', "{$who->userName} started schedule #{$s['schedule_id']} in the " . ExecutionContext::label($sctx) . ' context on their own final approval (allow_admin_self_approval is on)',
                $who->userId, 0, (int) $s['script_id'], 'rmm_schedule', (int) $s['schedule_id'], ['schedule_id' => (int) $s['schedule_id'], 'execution_context' => $sctx, 'requested_by' => $who->userId, 'approved_by' => $who->userId,
                    'script_id' => (int) $s['script_id'], 'script_version' => (int) $s['script_version'], 'body_sha256' => (string) $s['body_sha256']]);
        }

        return ActionResult::ok('Saved.', $scheduleId === null ? 201 : 200, 'ok', $data);
    }

    /**
     * Only the setting "include computers managed by another RMM" of a schedule: {@see saveSchedule()} with nothing else changed, so the same permission, audit and,
     * when the schedule then needs one, a new approval.
     */
    public function setScheduleOtherRmm(RmmPrincipal $who, int $scheduleId, bool $include): ActionResult
    {
        return $this->saveSchedule($who, $scheduleId, ['include_other_rmm' => $include]);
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
