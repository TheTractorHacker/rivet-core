<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Approvals\ApprovalService;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Exec\ExecutionContext;
use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * Queues the jobs of an APPROVED run request, as the user who asked, inside the clients that user can see. Called right after the approval is granted
 * and again by housekeeping for an approval whose execution did not finish (a crash between "approved" and "queued"): the per-device idempotency key
 * (approval and device) makes the second execution queue only the devices that are missing.
 *
 * 1.0.0: the jobs run in the execution context the request FROZE (inside its hash; the row's copy is never used), and the requester must still hold the run
 * grant AND the context's ability for each client. An `adhoc` request (free-form or edition-saved script text, frozen in the request) queues its one job here too.
 *
 * @api
 */
final class ApprovedRunExecutor
{
    /** Seconds an approved run may have no recorded result before housekeeping picks it up again. */
    public const RESUME_AFTER_S = 120;

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly ApprovalService $approvals,
        private readonly ScriptService $scripts,
        private readonly BulkRunner $bulk,
        private readonly ?RmmTenancyInterface $tenancy,
        private readonly RmmAuditInterface $audit,
        private readonly ?\RivetCore\Rmm\Authz\RmmAuthorizer $authz = null,
        private readonly ?TargetResolver $targets = null,
        private readonly ?\RivetCore\Rmm\Job\JobService $jobs = null,
    ) {
    }

    /**
     * The execution context a request froze (a request made before 1.0.0 has none: `system`), or null when it froze something that is not a context.
     *
     * @param array<string,mixed> $request
     * @return array{0:?string,1:?string} [context, user_session]
     */
    public static function frozenContext(array $request): array
    {
        $c = $request['execution_context'] ?? ExecutionContext::SYSTEM;
        if (!ExecutionContext::valid($c)) {
            return [null, null];
        }
        $s = $request['user_session'] ?? null;

        /** @var string $c */
        return [$c, $c === ExecutionContext::CURRENT_USER && is_string($s) && $s !== '' ? $s : null];
    }

    /**
     * The per-client grant the requester must still hold when an approved request is queued: the run grant of the request (`rmm.job.run_saved` for a library or
     * edition-saved script, `rmm.job.run_script` for free-form text) and the ability of its frozen context, unless the context needs none (System while
     * `exec_approval_enforcement` is off, {@see setExecPolicy()}: exactly the check of before 1.0.0). Null without an authorizer (nothing to check with).
     *
     * @param array<string,mixed> $request
     * @return (\Closure(int):bool)|null
     */
    public function requesterGrant(array $request, int $requesterId): ?\Closure
    {
        if ($this->authz === null) {
            return null;
        }
        [$context] = self::frozenContext($request);
        if ($context === null) {
            return static fn (int $client): bool => false;   // an unknown frozen context is never run
        }
        $run = ($request['type'] ?? '') === 'adhoc' && ($request['source'] ?? '') === 'free_form' ? RmmAbility::JOB_RUN_SCRIPT : RmmAbility::JOB_RUN_SAVED;
        $authz = $this->authz;
        // Without a policy (an executor built by hand) the default of a module without a policy store, like ScriptActions' and TechnicianActions' own
        // fallback: exec_approval_enforcement off, so a System run needs its run grant only.
        $ability = ($this->execPolicy ?? new \RivetCore\Rmm\Exec\ExecPolicy($authz))->contextAbility($context);

        return static fn (int $client): bool => $authz->allowed($requesterId, $run, $client) && ($ability === null || $authz->allowed($requesterId, $ability, $client));
    }

    /**
     * Whether a run or schedule request froze "also on computers managed by another RMM". A request made before that existed froze nothing and reaches what its
     * approver was shown: none of them.
     *
     * @param array<string,mixed> $request
     */
    public static function includesOtherRmm(array $request): bool
    {
        return ($request['include_other_rmm'] ?? false) === true;
    }

    private ?\RivetCore\Rmm\Exec\ExecPolicy $execPolicy = null;

    private ?\RivetCore\Rmm\Exec\ExecAudit $execAudit = null;

    /**
     * 1.0.0: the execution audit trail. With it, "Approved Run Queued" / "Approved Run Refused" are also structured `rmm.exec.run_queued` / `run_refused` rows
     * carrying the requester, every approver, the script (id, version, FULL SHA-256), the context and the counts; RmmModule sets it. Without it the free-text lines only.
     */
    public function setExecAudit(?\RivetCore\Rmm\Exec\ExecAudit $audit): void
    {
        $this->execAudit = $audit;
    }

    /**
     * Write an approved run's audit line (and, with the trail, its structured row).
     *
     * @param array<string,mixed> $approval
     * @param array<string,mixed> $meta
     */
    private function runAudit(string $event, string $action, string $line, array $approval, int $clientId, int $entityId, array $meta): void
    {
        if ($this->execAudit === null) {
            $this->audit->record($action, $line, $clientId, $entityId);

            return;
        }
        $approvers = [];
        foreach ((array) ($approval['steps'] ?? []) as $st) {
            if (is_array($st) && ($st['decision'] ?? '') === 'approve' && is_numeric($st['by'] ?? null)) {
                $approvers[] = (int) $st['by'];
            }
        }
        if ($approvers === [] && is_int($approval['decided_by'] ?? null)) {
            $approvers[] = $approval['decided_by'];   // a request decided before the approval chain existed
        }
        $this->execAudit->event($event, $action, $line, 0, $clientId, $entityId, 'rmm_approval', (int) $approval['approval_id'], $meta + ['trigger' => 'approved', 'approval_id' => (int) $approval['approval_id'],
            'approval_kind' => (string) ($approval['kind'] ?? ''), 'approval_chain' => (string) ($approval['chain'] ?? 'single'), 'requested_by' => (int) $approval['requested_by'], 'approved_by' => array_values(array_unique($approvers))]);
    }

    /** The execution policy {@see requesterGrant()} asks which ability a context needs (`exec_approval_enforcement`); RmmModule sets it. */
    public function setExecPolicy(?\RivetCore\Rmm\Exec\ExecPolicy $policy): void
    {
        $this->execPolicy = $policy;
    }

    /**
     * CORE-DS-44: the request froze the number of devices its target reached when it was asked for. A target that reaches MORE devices now (a group or tag that
     * gained members, a site that grew) is not what the second person saw: why not, or null when it is fine (or the request froze no count: made before this check).
     *
     * @param array<string,mixed> $request
     * @param array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>} $loaded
     */
    public function targetChanged(array $request, int $requesterId, array $loaded): ?string
    {
        if ($this->targets === null || !is_int($request['device_count'] ?? null) || !is_array($request['target'] ?? null)) {
            return null;
        }
        $t = $request['target'];
        $visible = $this->tenancy === null ? null : $this->tenancy->visibleClientIds($requesterId);
        $platforms = ScriptLanguage::platforms((string) $loaded['script']['language']);
        $other = self::includesOtherRmm($request);
        $now = $this->targets->count((string) ($t['type'] ?? 'device'), (int) ($t['id'] ?? 0), $visible, $platforms, $other);
        if ($now > $request['device_count']) {
            return "The target now reaches $now devices; the request was made for {$request['device_count']}. Ask again so the approver sees the real number.";
        }
        // CR19: the same number is not the same devices. Every device the target reaches now must be one the approver was shown.
        if (is_array($request['device_ids'] ?? null)) {
            $frozen = array_flip(array_map('intval', $request['device_ids']));
            foreach ($this->targets->devices((string) ($t['type'] ?? 'device'), (int) ($t['id'] ?? 0), $visible, $platforms, 0, max(1, $request['device_count'] + 1), null, $other) as $d) {
                if (!isset($frozen[(int) $d['device_id']])) {
                    return 'The devices of the target changed after the request was made (device ' . (int) $d['device_id'] . ' was not among those the approver saw). Ask again.';
                }
            }
        }

        return null;
    }

    /**
     * @param array<string,mixed> $approval
     * @param array<string,mixed> $request its frozen request
     * @param array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>} $loaded
     * @param (\Closure(int):bool)|null $allowed whether the requester may run jobs on a client (null = already decided)
     * @return array<string,mixed>
     */
    public function execute(array $approval, array $request, array $loaded, ?\Closure $allowed = null): array
    {
        $id = (int) $approval['approval_id'];
        $requester = (int) $approval['requested_by'];
        /** @var array<string,mixed> $t */
        $t = is_array($request['target'] ?? null) ? $request['target'] : [];
        $target = ['type' => (string) ($t['type'] ?? 'device'), 'id' => (int) ($t['id'] ?? 0)];
        $params = is_array($request['params'] ?? null) ? $request['params'] : [];
        $timeout = isset($request['timeout_s']) && is_int($request['timeout_s']) ? $request['timeout_s'] : null;
        $visible = $this->tenancy === null ? null : $this->tenancy->visibleClientIds($requester);
        if (($why = $this->targetChanged($request, $requester, $loaded)) !== null) {
            $res = ['created' => 0, 'device_count' => 0, 'skipped_denied' => 0, 'skipped_error' => 0, 'skipped_suspended' => 0, 'errors' => [$why], 'target_changed' => true];
            $this->approvals->recordResult($id, $res);
            $this->runAudit(\RivetCore\Rmm\Exec\ExecAudit::EVENT_RUN_REFUSED, 'Approved Run Refused', "Approved request #$id was not run: $why", $approval, 0, (int) $loaded['script']['script_id'],
                ['reason' => 'target_changed', 'source' => 'library', 'target' => $target, 'client_ids' => is_array($request['client_ids'] ?? null) ? $request['client_ids'] : [],
                    'script_id' => (int) $loaded['script']['script_id'], 'script_version' => (int) $loaded['version']['version'], 'script_sha256' => (string) $loaded['version']['body_sha256']]);

            return $res;
        }
        [$context, $session] = self::frozenContext($request);
        if ($context === null) {
            $res = ['created' => 0, 'device_count' => 0, 'skipped_denied' => 0, 'skipped_error' => 0, 'errors' => ['The request froze an unknown execution context.']];
            $this->approvals->recordResult($id, $res);

            return $res;
        }
        $res = $this->bulk->run($loaded, $target, $params, $timeout, $requester, $visible, $allowed, 'approval', $id, $this->settings->limits()['bulk_run_max'], $context, $session, self::includesOtherRmm($request));
        $this->approvals->recordResult($id, $res);
        $this->runAudit(\RivetCore\Rmm\Exec\ExecAudit::EVENT_RUN_QUEUED, 'Approved Run Queued', "Approved request #$id queued {$res['created']} job(s) of {$res['device_count']} device(s)" . ($res['other_rmm_count'] > 0 ? " ({$res['other_rmm_count']} managed by another RMM)" : '') . " for script \"{$loaded['script']['name']}\" version {$loaded['version']['version']}"
            . ($res['skipped_suspended'] > 0 ? "; {$res['skipped_suspended']} device(s) skipped: script execution is suspended there" : ''), $approval, 0, (int) $loaded['script']['script_id'],
            ['source' => 'library', 'target' => $target, 'client_ids' => is_array($request['client_ids'] ?? null) ? $request['client_ids'] : [], 'device_ids' => is_array($request['device_ids'] ?? null) ? $request['device_ids'] : [],
                'script_id' => (int) $loaded['script']['script_id'], 'script_version' => (int) $loaded['version']['version'], 'script_sha256' => (string) $loaded['version']['body_sha256'],
                'job_type' => ScriptLanguage::jobType((string) $loaded['script']['language']), 'execution_context' => $context, 'user_session' => $session, 'device_count' => $res['device_count'], 'other_rmm_count' => $res['other_rmm_count'], 'created' => $res['created'],
                'skipped_denied' => $res['skipped_denied'], 'skipped_error' => $res['skipped_error'], 'skipped_suspended' => $res['skipped_suspended']]);

        return $res;
    }

    /**
     * Queue the one job of an approved `adhoc` request: the free-form (or edition-saved) script text it froze, on the device it froze, in the context it froze,
     * as the requester. Idempotent (key `approval:<id>:device:<device>`).
     *
     * @param array<string,mixed> $approval
     * @param array<string,mixed> $request its frozen request
     * @param (\Closure(int):bool)|null $allowed whether the requester may still run it on the device's client
     * @return array<string,mixed>
     */
    public function executeAdhoc(array $approval, array $request, ?\Closure $allowed = null): array
    {
        $id = (int) $approval['approval_id'];
        $requester = (int) $approval['requested_by'];
        $res = ['created' => 0, 'device_count' => 1, 'skipped_denied' => 0, 'skipped_error' => 0, 'skipped_suspended' => 0, 'errors' => []];
        $deviceId = (int) ($request['target']['id'] ?? 0);
        $script = $request['script'] ?? null;
        [$context, $session] = self::frozenContext($request);
        $dev = $deviceId > 0 ? $this->sql->one('SELECT * FROM endpoint_agent_devices WHERE device_id = ?', [$deviceId]) : null;
        $visible = $this->tenancy === null ? null : $this->tenancy->visibleClientIds($requester);
        $why = match (true) {
            $this->jobs === null => 'Free-form runs are not available on this module.',
            !is_string($script) || !hash_equals((string) ($request['body_sha256'] ?? ''), hash('sha256', $script)) => 'The frozen script text does not match its hash.',
            $context === null => 'The request froze an unknown execution context.',
            $dev === null || ($visible !== null && !in_array((int) $dev['client_id'], $visible, true)) => 'The device no longer exists or is outside the requester\'s clients.',
            $dev['link_state'] !== 'linked' => 'The device is not linked to an asset.',
            default => null,
        };
        if ($why === null && $allowed !== null && !$allowed((int) $dev['client_id'])) {
            $res['skipped_denied'] = 1;
            $why = 'The requester may no longer run this script there.';
        }
        if ($why === null) {
            $params = is_array($request['params'] ?? null) ? $request['params'] : [];
            $r = $this->jobs->create($dev, (string) ($request['job_type'] ?? ''), $script, $params, is_int($request['timeout_s'] ?? null) ? $request['timeout_s'] : null, (bool) ($request['destructive'] ?? false), $requester,
                ['execution_context' => $context, 'user_session' => $session, 'extra' => ['approval_id' => $id, 'idem_key' => hash('sha256', "approval:$id:device:$deviceId")]]);
            if ($r['ok']) {
                $res['created'] = empty($r['duplicate']) ? 1 : 0;
                $res['job_id'] = $r['job_id'] ?? null;
            } else {
                $why = (string) ($r['error'] ?? 'The job could not be created.');
                if (($r['code'] ?? '') === 'suspended') {
                    $res['skipped_suspended'] = 1;   // like a bulk run: the device's script execution is suspended (the approval is used, nothing runs)
                }
            }
        }
        $adhocMeta = ['source' => (string) ($request['source'] ?? 'free_form'), 'device_id' => $deviceId, 'job_type' => (string) ($request['job_type'] ?? ''), 'script_sha256' => (string) ($request['body_sha256'] ?? ''),
            'execution_context' => $context, 'user_session' => $session, 'client_ids' => is_array($request['client_ids'] ?? null) ? $request['client_ids'] : []]
            + (isset($request['saved_script_id']) && is_int($request['saved_script_id']) ? ['saved_script_id' => $request['saved_script_id']] : []);
        if ($why !== null) {
            $res['skipped_error'] = $res['skipped_denied'] === 0 && $res['skipped_suspended'] === 0 ? 1 : 0;
            $res['errors'][] = $why;
            $this->runAudit(\RivetCore\Rmm\Exec\ExecAudit::EVENT_RUN_REFUSED, 'Approved Run Refused', "Approved request #$id was not run: $why", $approval, (int) ($dev['client_id'] ?? 0), (int) ($dev['asset_id'] ?? 0),
                $adhocMeta + ['reason' => $res['skipped_suspended'] === 1 ? 'suspended' : ($res['skipped_denied'] === 1 ? 'requester_grant' : 'not_runnable')]);
        } else {
            $this->runAudit(\RivetCore\Rmm\Exec\ExecAudit::EVENT_RUN_QUEUED, 'Approved Run Queued', "Approved request #$id queued its " . ExecutionContext::label((string) $context) . ' job on device ' . $deviceId . ' (script sha256 ' . (string) ($request['body_sha256'] ?? '') . ')',
                $approval, (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0), $adhocMeta + ['job_id' => $res['job_id'] ?? null, 'created' => $res['created']]);
        }
        $this->approvals->recordResult($id, $res);

        return $res;
    }

    /**
     * Finish approved runs that never recorded a result.
     *
     * @return int runs resumed
     */
    public function resume(): int
    {
        $n = 0;
        $rows = $this->sql->all("SELECT approval_id FROM rmm_approvals WHERE kind IN ('run', 'adhoc') AND state = ? AND result_json IS NULL AND decided_at <= ? ORDER BY approval_id LIMIT 10",
            [ApprovalService::APPROVED, $this->sql->utcAt(-self::RESUME_AFTER_S)]);
        foreach ($rows as $r) {
            $a = $this->approvals->get((int) $r['approval_id']);
            $req = $this->approvals->requestOf((int) $r['approval_id']);
            if ($a === null || $req === null) {
                continue;
            }
            if ($a['kind'] === 'adhoc') {
                $this->executeAdhoc($a, $req, $this->requesterGrant($req, (int) $a['requested_by']));
                ++$n;
                continue;
            }
            [$loaded] = $this->scripts->load((int) ($req['script_id'] ?? 0), (int) ($req['script_version'] ?? 0));
            if ($loaded === null || !hash_equals((string) ($req['body_sha256'] ?? ''), (string) $loaded['version']['body_sha256'])) {
                $this->approvals->recordResult((int) $r['approval_id'], ['error' => 'The script changed or was retired before the approved run could be queued.']);
                continue;
            }
            // CORE-DS-41: the same per-client grant check decide() makes, for the requester as they are now (a grant lost or an account switched off since the approval stops the run);
            // 1.0.0: that includes the ability of the context the request froze.
            $this->execute($a, $req, $loaded, $this->requesterGrant($req, (int) $a['requested_by']));
            ++$n;
        }

        return $n;
    }
}
