<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Patch;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * What a technician or administrator does with patching, shared by the REST API ({@see \RivetCore\Rmm\Http\PatchApi}) and an edition's pages.
 *
 * ORDER OF DECISIONS (a denial reveals nothing): the role cannot view devices or patches -> 403; the device is missing OR outside the caller's clients -> the same 404;
 * the caller lacks the ability for that client -> 403 with the edition's generic text, audited; the `patching` sub-switch is off -> 409 `feature_disabled` (reads still
 * answer, with `enabled` false); then strict validation. Fleet-wide objects (rings, patch policies, rules without a client) are changed only by a caller whose scope is
 * not restricted to some clients; a restricted caller may manage rules of their own clients.
 *
 * ABILITIES: `rmm.patch.view` reads, `rmm.patch.manage` scans, approves, declines, dry-runs and manages rings, rules and policies, `rmm.patch.install` runs a REAL installation
 * (an install that asks to restart the device afterwards also needs `rmm.job.reboot`). WINDOWS UPDATE CONTROL (1.0.0-rc.65): a dry run of `configure` is a manage action, a real change
 * needs the install grant (and `confirm`), and so does changing any of the three policy settings `windows_update_mode`, `windows_feature_target`, `windows_quality_defer_days`
 * (they decide what Windows installs on every device the policy reaches).
 *
 * @api
 */
final class PatchActions
{
    public function __construct(
        private readonly DeviceRepository $devices,
        private readonly RmmAuthorizer $authz,
        private readonly RmmSettings $settings,
        private readonly PatchScanService $scans,
        private readonly PatchInstallService $installs,
        private readonly PatchApprovalService $approvals,
        private readonly PatchPolicyStore $policies,
        private readonly PatchReader $reader,
        private readonly RmmAuditInterface $audit,
        private readonly ?RmmEventPublisher $events = null,
        private readonly ?PatchConfigureService $configure = null,
    ) {
    }

    // ------------------------------------------------------------------ plumbing

    /** @return array{0:?array<string,mixed>,1:?ActionResult} */
    private function deviceFor(RmmPrincipal $who, int $deviceId, string $ability): array
    {
        $role = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0);
        if ($role !== null) {
            return [null, ActionResult::fail(403, 'forbidden', $role)];
        }
        $role = $this->authz->check($who->userId, RmmAbility::PATCH_VIEW, 0);
        if ($role !== null) {
            return [null, ActionResult::fail(403, 'forbidden', $role)];
        }
        $dev = $this->devices->find($deviceId);
        $client = $dev === null ? 0 : (int) $dev['client_id'];
        if ($dev === null || !$this->authz->clientOk($who->userId, $client) || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, $client) !== null
            || $this->authz->check($who->userId, RmmAbility::PATCH_VIEW, $client) !== null) {
            return [null, ActionResult::fail(404, 'not_found', 'Device not found.')];
        }
        if ($ability !== RmmAbility::PATCH_VIEW) {
            $denied = $this->authz->check($who->userId, $ability, $client);
            if ($denied !== null) {
                $this->audit->record('Patch Denied', "User {$who->userId} denied $ability on device $deviceId: $denied", $client, (int) ($dev['asset_id'] ?? 0));

                return [null, ActionResult::fail(403, 'forbidden', $denied)];
            }
        }

        return [$dev, null];
    }

    private function featureOff(): ?ActionResult
    {
        return $this->settings->featureOn(PatchProtocol::FEATURE) ? null : ActionResult::fail(409, 'feature_disabled',
            'Patch management is switched off. An administrator can turn it on in the RMM settings: it asks every device for its list of missing updates about once a day and keeps that list.');
    }

    /**
     * The viewer's scope for a fleet read: [client ids or null for all, error].
     *
     * @return array{0:?list<int>,1:?ActionResult}
     */
    private function scope(RmmPrincipal $who, string $ability): array
    {
        foreach ([RmmAbility::DEVICE_VIEW, $ability] as $a) {
            $d = $this->authz->check($who->userId, $a, 0);
            if ($d !== null) {
                return [null, ActionResult::fail(403, 'forbidden', $d)];
            }
        }

        return [$this->authz->visibleClientIds($who->userId), null];
    }

    /** A fleet-wide object may only be changed by a caller who sees every client. */
    private function unrestricted(RmmPrincipal $who): ?ActionResult
    {
        return $this->authz->visibleClientIds($who->userId) === null ? null : ActionResult::fail(403, 'forbidden', 'Patch rings and policies apply to every client; ask an administrator whose access is not limited to some clients.');
    }

    // ------------------------------------------------------------------ one device

    public function summary(RmmPrincipal $who, int $deviceId): ActionResult
    {
        [$dev, $err] = $this->deviceFor($who, $deviceId, RmmAbility::PATCH_VIEW);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }

        return ActionResult::ok('ok', 200, 'ok', $this->reader->patchSummary($dev));
    }

    /**
     * @param array{status?:string,kind?:string,q?:string} $filters
     */
    public function updates(RmmPrincipal $who, int $deviceId, array $filters, int $limit, int $offset): ActionResult
    {
        [$dev, $err] = $this->deviceFor($who, $deviceId, RmmAbility::PATCH_VIEW);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }

        return ActionResult::ok('ok', 200, 'ok', $this->reader->deviceUpdates($deviceId, $filters, $limit, $offset) + ['summary' => $this->reader->patchSummary($dev)]);
    }

    public function history(RmmPrincipal $who, int $deviceId, int $limit, int $offset): ActionResult
    {
        [$dev, $err] = $this->deviceFor($who, $deviceId, RmmAbility::PATCH_VIEW);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }

        return ActionResult::ok('ok', 200, 'ok', $this->reader->deviceHistory($deviceId, $limit, $offset));
    }

    /** Ask the device for a fresh scan (read only on the device). */
    public function scan(RmmPrincipal $who, int $deviceId): ActionResult
    {
        [$dev, $err] = $this->deviceFor($who, $deviceId, RmmAbility::PATCH_MANAGE);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        if (($off = $this->featureOff()) !== null) {
            return $off;
        }
        if ($dev['link_state'] !== 'linked') {
            return ActionResult::fail(409, 'conflict', 'Only a device linked to an asset can be scanned. Approve it first.');
        }
        $r = $this->scans->request($dev, $who->userId);
        if (!$r['ok']) {
            $http = ($r['code'] ?? '') === 'unsupported' ? 409 : 422;

            return ActionResult::fail($http, $http === 409 ? 'unsupported' : 'invalid', (string) ($r['error'] ?? 'The scan could not be queued.'));
        }
        if (isset($r['skipped'])) {
            return ActionResult::ok('A scan is already waiting for this device.', 200, 'already_queued', ['job_id' => $r['job_id'] ?? null, 'skipped' => $r['skipped']]);
        }
        $this->audit->record('Patch Scan Queued', "{$who->userName} asked device $deviceId for a patch scan (job {$r['job_id']})", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));

        return ActionResult::ok('Queued. The device picks it up at its next check-in.', 202, 'queued', ['job_id' => $r['job_id'] ?? null]);
    }

    /**
     * Install approved updates (or list what would be installed).
     *
     * @param array<string,mixed> $in {ids?: list<string>, mode?: dry_run|install (default dry_run), confirm?, reboot_policy?: never|if_required_defer|if_required_now, confirm_reboot?, max_minutes?}
     */
    public function install(RmmPrincipal $who, int $deviceId, array $in): ActionResult
    {
        $mode = $in['mode'] ?? 'dry_run';
        if (!is_string($mode) || !in_array($mode, PatchProtocol::MODES, true)) {
            [$d] = $this->deviceFor($who, $deviceId, RmmAbility::PATCH_VIEW);

            return $d === null ? ActionResult::fail(404, 'not_found', 'Device not found.') : ActionResult::fail(422, 'invalid', 'mode must be dry_run or install.');
        }
        [$dev, $err] = $this->deviceFor($who, $deviceId, $mode === 'install' ? RmmAbility::PATCH_INSTALL : RmmAbility::PATCH_MANAGE);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        if (($off = $this->featureOff()) !== null) {
            return $off;
        }
        if ($dev['link_state'] !== 'linked') {
            return ActionResult::fail(409, 'conflict', 'Only a device linked to an asset can receive jobs. Approve it first.');
        }
        $client = (int) $dev['client_id'];
        $ids = null;
        if (array_key_exists('ids', $in) && $in['ids'] !== null) {
            if (!is_array($in['ids']) || !array_is_list($in['ids']) || $in['ids'] === [] || count($in['ids']) > PatchProtocol::IDS_MAX) {
                return ActionResult::fail(422, 'invalid', 'ids must be a list of 1 to ' . PatchProtocol::IDS_MAX . ' update ids.');
            }
            foreach ($in['ids'] as $id) {
                if (!PatchProtocol::validId($id, (string) $dev['os'])) {
                    return ActionResult::fail(422, 'invalid', 'An update id is not valid for this device.');
                }
            }
            $ids = array_values(array_unique($in['ids']));
        }
        $reboot = $in['reboot_policy'] ?? 'never';
        if (!is_string($reboot) || !in_array($reboot, PatchProtocol::REBOOT_POLICIES, true)) {
            return ActionResult::fail(422, 'invalid', 'reboot_policy must be never, if_required_defer or if_required_now.');
        }
        $mins = $in['max_minutes'] ?? PatchProtocol::MAX_MINUTES_DEFAULT;
        if (!is_int($mins) || $mins < 1 || $mins > PatchProtocol::MAX_MINUTES_MAX) {
            return ActionResult::fail(422, 'invalid', 'max_minutes must be 1 to ' . PatchProtocol::MAX_MINUTES_MAX . '.');
        }
        if ($mode === 'install') {
            if (empty($in['confirm'])) {
                return ActionResult::fail(422, 'confirmation_required', 'This installs updates on the device. Confirm it explicitly.');
            }
            if ($reboot === 'if_required_now') {
                if (empty($in['confirm_reboot'])) {
                    return ActionResult::fail(422, 'confirmation_required', 'You asked to restart the device if the updates need it. Confirm the restart explicitly.');
                }
                $why = $this->authz->check($who->userId, RmmAbility::JOB_REBOOT, $client);
                if ($why !== null) {
                    $this->audit->record('Patch Denied', "User {$who->userId} denied restart after patching on device $deviceId: $why", $client, (int) ($dev['asset_id'] ?? 0));

                    return ActionResult::fail(403, 'forbidden', $why);
                }
            }
        } else {
            $reboot = 'never';
        }
        $r = $this->installs->queue($dev, $ids, $mode, ['source' => 'manual', 'user_id' => $who->userId, 'reboot_policy' => $reboot, 'max_minutes' => $mins]);
        if (!$r['ok']) {
            $code = (string) ($r['code'] ?? 'invalid');
            $http = ['unsupported' => 409, 'not_found' => 404][$code] ?? 422;

            return ActionResult::fail($http, $http === 404 ? 'not_found' : ($code === 'unsupported' ? 'unsupported' : 'invalid'), (string) ($r['error'] ?? 'The install could not be queued.'));
        }
        if (isset($r['skipped'])) {
            $msg = $r['skipped'] === 'already_queued' ? 'An install is already waiting or running on this device.' : 'There is nothing to install: no approved update on this device.';

            return ActionResult::ok($msg, 200, (string) $r['skipped'], ['skipped' => $r['skipped'], 'queued' => 0]);
        }
        $this->audit->record($mode === 'install' ? 'Patch Install Queued' : 'Patch Dry Run Queued', "{$who->userName} queued a patch " . ($mode === 'install' ? 'INSTALL' : 'dry run') . ' of ' . ($r['queued'] ?? 0)
            . " update(s) on device $deviceId (job {$r['job_id']})", $client, (int) ($dev['asset_id'] ?? 0));

        return ActionResult::ok('Queued. The device picks it up at its next check-in.', 202, 'queued', ['job_id' => $r['job_id'] ?? null, 'mode' => $mode, 'queued' => $r['queued'] ?? 0, 'remaining' => $r['remaining'] ?? 0, 'ids' => $r['ids'] ?? []]);
    }

    /**
     * Bring a Windows device to the Windows Update state its effective patch policy asks for (`patches/configure`). Nothing the caller types reaches the device: the job carries the
     * desired state of the policy. A dry run (the default) only reports what would change; `mode` = `apply` needs the install grant and `confirm` = true, and is still a dry run while
     * the `patch_live_install` limit is off.
     *
     * @param array<string,mixed> $in {mode?: dry_run|apply (default dry_run), confirm?}
     */
    public function configure(RmmPrincipal $who, int $deviceId, array $in): ActionResult
    {
        $mode = $in['mode'] ?? 'dry_run';
        if (!is_string($mode) || !in_array($mode, PatchProtocol::CONFIGURE_MODES, true)) {
            [$d] = $this->deviceFor($who, $deviceId, RmmAbility::PATCH_VIEW);

            return $d === null ? ActionResult::fail(404, 'not_found', 'Device not found.') : ActionResult::fail(422, 'invalid', 'mode must be dry_run or apply.');
        }
        [$dev, $err] = $this->deviceFor($who, $deviceId, $mode === 'apply' ? RmmAbility::PATCH_INSTALL : RmmAbility::PATCH_MANAGE);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        if (($off = $this->featureOff()) !== null) {
            return $off;
        }
        if ($this->configure === null) {
            return ActionResult::fail(409, 'unsupported', 'Windows Update control is not available.');
        }
        if ($dev['link_state'] !== 'linked') {
            return ActionResult::fail(409, 'conflict', 'Only a device linked to an asset can receive jobs. Approve it first.');
        }
        if ($mode === 'apply' && empty($in['confirm'])) {
            return ActionResult::fail(422, 'confirmation_required', 'This changes the Windows Update policy on the device. Confirm it explicitly.');
        }
        $live = (int) $this->settings->limits()['patch_live_install'] === 1;
        $r = $this->configure->queue($dev, $mode === 'apply' && $live ? 'apply' : 'dry_run', ['source' => 'manual', 'user_id' => $who->userId]);
        if (!$r['ok']) {
            $code = (string) ($r['code'] ?? 'invalid');

            return ActionResult::fail($code === 'unsupported' ? 409 : 422, $code === 'unsupported' ? 'unsupported' : 'invalid', (string) ($r['error'] ?? 'The job could not be queued.'));
        }
        if (isset($r['skipped'])) {
            return ActionResult::ok(match ($r['skipped']) {
                'already_queued' => 'A Windows Update policy job is already waiting or running on this device.',
                'automation_disabled' => 'This device is marked as managed by another RMM: nothing is changed on it.',
                'externally_managed' => 'Windows Update on this device is managed by something else (WSUS, a group policy or MDM). Nothing is changed.',
                'not_reported' => 'The device has not reported its Windows Update state yet. Scan it first.',
                default => 'The device already matches its policy: nothing to change.',
            }, 200, (string) $r['skipped'], ['skipped' => $r['skipped']]);
        }
        $this->audit->record('Patch Configure Requested', "{$who->userName} asked for a Windows Update policy " . ($mode === 'apply' && $live ? 'change' : 'dry run') . " on device $deviceId (job {$r['job_id']})", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));

        return ActionResult::ok('Queued. The device picks it up at its next check-in.', 202, 'queued', ['job_id' => $r['job_id'] ?? null, 'mode' => $mode === 'apply' && $live ? 'apply' : 'dry_run', 'changes' => $r['changes'] ?? []]);
    }

    // ------------------------------------------------------------------ approvals

    /**
     * Approve updates. `update_ids` names them; `device_id` or `client_id` narrows to one device or client.
     *
     * @param array<string,mixed> $in
     */
    public function approve(RmmPrincipal $who, array $in): ActionResult
    {
        return $this->decide($who, $in, true);
    }

    /**
     * Decline updates (they are not approved by a rule or policy afterwards, and are not installed).
     *
     * @param array<string,mixed> $in
     */
    public function decline(RmmPrincipal $who, array $in): ActionResult
    {
        return $this->decide($who, $in, false);
    }

    /**
     * @param array<string,mixed> $in
     */
    private function decide(RmmPrincipal $who, array $in, bool $approve): ActionResult
    {
        [$visible, $err] = $this->scope($who, RmmAbility::PATCH_VIEW);
        if ($err !== null) {
            return $err;
        }
        // CORE-API-7: the role may manage patches at all, before the update ids are read or looked up (the per-client check on the matched rows follows)
        if (($denied = $this->authz->check($who->userId, RmmAbility::PATCH_MANAGE, 0)) !== null) {
            $this->audit->record('Patch Denied', "User {$who->userId} denied " . ($approve ? 'approving' : 'declining') . " updates: $denied", 0, 0);

            return ActionResult::fail(403, 'forbidden', $denied);
        }
        $f = [];
        $ids = $in['update_ids'] ?? null;
        if (!is_array($ids) || !array_is_list($ids) || $ids === [] || count($ids) > 200) {
            return ActionResult::fail(422, 'invalid', 'update_ids must be a list of 1 to 200 update ids.');
        }
        foreach ($ids as $id) {
            if (!is_string($id) || (preg_match(PatchProtocol::WINDOWS_ID_RE, $id) !== 1 && preg_match(PatchProtocol::PACKAGE_ID_RE, $id) !== 1)) {
                return ActionResult::fail(422, 'invalid', 'An update id is not valid.');
            }
        }
        $f['update_ids'] = array_values(array_unique($ids));
        foreach (['device_id', 'client_id'] as $k) {
            if (array_key_exists($k, $in) && $in[$k] !== null) {
                if (!is_int($in[$k]) || $in[$k] <= 0) {
                    return ActionResult::fail(422, 'invalid', "$k must be a whole number.");
                }
                $f[$k] = $in[$k];
            }
        }
        $reason = $in['reason'] ?? '';
        if (!is_string($reason) || mb_strlen($reason) > 200) {
            return ActionResult::fail(422, 'invalid', 'reason is at most 200 characters.');
        }
        if (($f['device_id'] ?? 0) > 0) {
            // A named device: out of scope is the same 404 as a missing one.
            [$dev, $e] = $this->deviceFor($who, $f['device_id'], RmmAbility::PATCH_MANAGE);
            if ($e !== null || $dev === null) {
                return $e ?? ActionResult::fail(404, 'not_found', 'Device not found.');
            }
        } elseif (($f['client_id'] ?? 0) > 0 && $visible !== null && !in_array($f['client_id'], $visible, true)) {
            return ActionResult::fail(404, 'not_found', 'No such update.');
        }
        if ($approve === false) {
            $f['status'] = ['available', 'approved', 'failed'];
        }
        $rows = $this->approvals->select($f, $visible);
        // Only clients where the caller may manage patches; the rest does not exist for them.
        $allowedClient = [];
        $rows = array_values(array_filter($rows, function (array $r) use ($who, &$allowedClient): bool {
            return $allowedClient[$r['client_id']] ??= $this->authz->check($who->userId, RmmAbility::PATCH_MANAGE, $r['client_id']) === null;
        }));
        if ($rows === []) {
            return ActionResult::fail(404, 'not_found', 'No such update.');   // the role-level refusal (403) already happened above, before the lookup
        }
        if (($off = $this->featureOff()) !== null) {
            return $off;
        }
        if (count($rows) > PatchApprovalService::MAX_PAIRS) {
            return ActionResult::fail(422, 'invalid', 'That reaches more than ' . PatchApprovalService::MAX_PAIRS . ' updates on devices. Narrow it to one client or device.');
        }
        // CORE-DS-40: a decision by update id alone reaches every device that reports the update, and what an update is called comes from those devices. When they do not agree on its
        // title or kind (one device can say anything), the decision is not made on a label nobody can trust: look at it per client or device, or say so explicitly.
        if (($f['device_id'] ?? 0) === 0 && ($f['client_id'] ?? 0) === 0 && ($in['acknowledge_disagreeing_reports'] ?? false) !== true) {
            $seen = [];
            foreach ($rows as $r) {
                // CRR-13: the same four things the fleet view compares (title, kind, kb, severity)
                $seen[$r['update_id']][$r['kind'] . "\0" . $r['title'] . "\0" . $r['kb'] . "\0" . $r['severity']] = true;
            }
            $bad = array_keys(array_filter($seen, static fn (array $v): bool => count($v) > 1));
            if ($bad !== []) {
                return ActionResult::fail(409, 'reports_disagree', 'The devices do not agree on what ' . implode(', ', array_slice($bad, 0, 5)) . ' is (title, kind, KB or severity). Decide per client or device, or send acknowledge_disagreeing_reports: true.');
            }
        }
        $clientForAudit = (int) $rows[0]['client_id'];
        if ($approve && $this->approvals->needsSecondPerson($rows)) {
            $a = $this->approvals->requestSecond($rows, $who->userId);
            $this->audit->record('Approval Requested', "{$who->userName} requested approval #{$a['approval_id']}: {$a['summary']}", $clientForAudit, 0);
            $this->events?->emitScoped(RmmEvent::APPROVAL_REQUESTED, $clientForAudit, ['approval_id' => $a['approval_id'], 'kind' => PatchApprovalService::KIND, 'summary' => $a['summary'], 'device_count' => $a['device_count'], 'requested_by' => $who->userId]);

            return ActionResult::ok('A second person has to approve this.', 202, 'pending_approval', ['approval_id' => $a['approval_id'], 'state' => 'pending_approval', 'matched' => count($rows)]);
        }
        $n = $approve ? $this->approvals->approve($rows, 'manual', $who->userId) : $this->approvals->decline($rows, $who->userId, $reason);
        $this->audit->record($approve ? 'Patch Approved' : 'Patch Declined', "{$who->userName} " . ($approve ? 'approved' : 'declined') . " $n update row(s) of " . count($f['update_ids']) . ' update id(s)', $clientForAudit, 0);

        return ActionResult::ok($approve ? 'Approved.' : 'Declined.', 200, $approve ? 'approved' : 'declined', ['matched' => count($rows), 'changed' => $n]);
    }

    /**
     * The second person's decision on a `patch` approval (called by the ordinary approvals endpoint).
     *
     * @param array<string,mixed> $approval the approval row ({@see \RivetCore\Rmm\Approvals\ApprovalService::get()})
     * @param array<string,mixed> $request the frozen request
     */
    public function decideApproval(RmmPrincipal $who, array $approval, array $request, bool $approve, \Closure $decide): ActionResult
    {
        $approvalId = (int) $approval['approval_id'];
        $clients = $this->approvals->clientsOf($request);
        foreach ($clients ?: [0] as $c) {
            // TEN-8: a request that reaches a client outside the caller's scope (or names none) is the same 404 as an unknown approval; only then the ability.
            if (!$this->authz->clientOk($who->userId, $c) || ($c === 0 && $this->authz->visibleClientIds($who->userId) !== null)) {
                return ActionResult::fail(404, 'not_found', 'Approval not found.');
            }
            $denied = $this->authz->check($who->userId, RmmAbility::PATCH_MANAGE, $c);
            if ($denied !== null) {
                return ActionResult::fail(403, 'forbidden', $denied);
            }
        }
        /** @var array{ok:bool,code?:string,error?:string} $d */
        $d = $decide();
        if (!$d['ok']) {
            $http = ['not_found' => 404, 'conflict' => 409, 'expired' => 409, 'own_request' => 403][$d['code'] ?? ''] ?? 409;

            return ActionResult::fail($http, (string) ($d['code'] ?? 'conflict'), (string) ($d['error'] ?? 'Could not decide.'));
        }
        $data = ['approval_id' => $approvalId, 'state' => $approve ? 'approved' : 'rejected'];
        if ($approve) {
            $data['result'] = $this->approvals->applyApproved($request, $approvalId, $who->userId);
        }
        $this->audit->record($approve ? 'Approval Granted' : 'Approval Rejected', "{$who->userName} " . ($approve ? 'approved' : 'rejected') . " patch request #$approvalId ({$approval['summary']}) made by user {$approval['requested_by']}", 0, 0);

        return ActionResult::ok($approve ? 'Approved.' : 'Rejected.', 200, $data['state'], $data);
    }

    /**
     * The approval row of a pending `patch` request with the numbers of NOW instead of the day it was made: `summary` and `device_count` are what a second person would
     * really approve (see {@see PatchApprovalService::confirmation()}); `requested_summary` and `requested_device_count` keep the old text, and `dropped` says how many
     * of the requested pairs no longer apply.
     *
     * @param array<string,mixed> $approval
     * @param array<string,mixed> $request the frozen request
     * @return array<string,mixed>
     */
    public function confirmationView(array $approval, array $request): array
    {
        $c = $this->approvals->confirmation($request);

        return ['requested_summary' => $approval['summary'], 'requested_device_count' => $approval['device_count'], 'dropped' => $c['dropped'], 'summary' => $c['summary'], 'device_count' => $c['devices']] + $approval;
    }

    // ------------------------------------------------------------------ fleet reads

    /**
     * @param array<string,mixed> $filters {client_id?, site_id?, group_id?, group_by?, overdue_days?, limit?, offset?, os?}
     */
    public function compliance(RmmPrincipal $who, array $filters): ActionResult
    {
        [$visible, $err] = $this->scope($who, RmmAbility::PATCH_VIEW);
        if ($err !== null) {
            return $err;
        }
        $client = (int) ($filters['client_id'] ?? 0);
        if ($client > 0 && $visible !== null && !in_array($client, $visible, true)) {
            return ActionResult::fail(404, 'not_found', 'No such client.');
        }

        return ActionResult::ok('ok', 200, 'ok', ['enabled' => $this->settings->featureOn(PatchProtocol::FEATURE)] + $this->reader->patchCompliance($visible, $filters));
    }

    /** Missing updates across the caller's devices, one row per update id (the approvals page). */
    public function fleetUpdates(RmmPrincipal $who, string $status, ?int $clientId, int $limit, int $offset): ActionResult
    {
        [$visible, $err] = $this->scope($who, RmmAbility::PATCH_VIEW);
        if ($err !== null) {
            return $err;
        }
        if ($clientId !== null && $clientId > 0 && $visible !== null && !in_array($clientId, $visible, true)) {
            return ActionResult::fail(404, 'not_found', 'No such client.');
        }

        return ActionResult::ok('ok', 200, 'ok', ['enabled' => $this->settings->featureOn(PatchProtocol::FEATURE)] + $this->reader->fleetUpdates($visible, $clientId, $status, $limit, $offset));
    }

    /**
     * The computers behind one row of {@see fleetUpdates()} (the update id): see {@see \RivetCore\Rmm\Read\UpdateDeviceList} for the shape. The same access as that list: the
     * caller's clients only, in the items and in the total; an update id nobody the caller may see has is the same 404 as one that does not exist.
     *
     * @param array{q:string,sort:string,dir:string,limit:int,offset:int,state:?string} $options {@see \RivetCore\Rmm\Read\UpdateDeviceList::options()}; without a state the list shows `available`, the state the row of the fleet list counts (`all` shows every state; `data.state_counts` has the number of computers in each)
     */
    public function updateDevices(RmmPrincipal $who, string $updateId, ?int $clientId, array $options): ActionResult
    {
        [$visible, $err] = $this->scope($who, RmmAbility::PATCH_VIEW);
        if ($err !== null) {
            return $err;
        }
        if ($clientId !== null && $clientId > 0 && $visible !== null && !in_array($clientId, $visible, true)) {
            return ActionResult::fail(404, 'not_found', 'No such update.');
        }
        // the row of the fleet list counts the computers where the update is `available`, so that is what the list shows unless another state (or `all`) is asked for
        $shown = $options['state'] ?? 'available';
        $options['state'] = $shown === 'all' ? null : $shown;
        $r = $updateId === '' || strlen($updateId) > 120 ? null : $this->reader->updateDevices($visible, $updateId, $clientId, $options);
        if ($r === null) {
            return ActionResult::fail(404, 'not_found', 'No such update.');
        }

        return ActionResult::ok('ok', 200, 'ok', \RivetCore\Rmm\Read\UpdateDeviceList::answer($r, $options, 'update', $updateId, ['enabled' => $this->settings->featureOn(PatchProtocol::FEATURE), 'state' => $shown, 'state_counts' => $r['counts']]));
    }

    // ------------------------------------------------------------------ rings, rules, policies

    public function listPolicies(RmmPrincipal $who): ActionResult
    {
        [$visible, $err] = $this->scope($who, RmmAbility::PATCH_VIEW);
        if ($err !== null) {
            return $err;
        }
        $rules = array_values(array_filter($this->approvals->rules(), static fn (array $r): bool => $visible === null || in_array($r['client_id'], $visible, true)));
        $policies = $this->policies->all();
        $assign = $this->visibleAssignments($this->policies->assignments(), $visible);
        foreach ($policies as &$p) {
            $p['assignments'] = array_values(array_filter($assign, static fn (array $a): bool => $a['policy_id'] === $p['policy_id']));
        }
        unset($p);

        return ActionResult::ok('ok', 200, 'ok', ['policies' => $policies, 'rings' => $this->policies->rings(), 'rules' => $rules, 'settings' => PatchPolicySettings::keys()]);
    }

    /**
     * The assignments a caller limited to some clients may know about (TEN-11): a client or device scope only when it lies inside his clients; the scopes that name
     * no device (everyone, a site, a group, a tag) stay visible.
     *
     * @param list<array<string,mixed>> $rows
     * @param list<int>|null $visible
     * @return list<array<string,mixed>>
     */
    private function visibleAssignments(array $rows, ?array $visible): array
    {
        if ($visible === null) {
            return $rows;
        }

        return array_values(array_filter($rows, function (array $a) use ($visible): bool {
            return match ((string) $a['scope_type']) {
                'client' => in_array((int) $a['scope_id'], $visible, true),
                'device' => ($d = $this->devices->find((int) $a['scope_id'])) !== null && in_array((int) $d['client_id'], $visible, true),
                default => true,
            };
        }));
    }

    public function getPolicy(RmmPrincipal $who, int $policyId): ActionResult
    {
        [, $err] = $this->scope($who, RmmAbility::PATCH_VIEW);
        if ($err !== null) {
            return $err;
        }
        $p = $this->policies->find($policyId);
        if ($p === null) {
            return ActionResult::fail(404, 'not_found', 'Policy not found.');
        }
        $p['assignments'] = $this->visibleAssignments($this->policies->assignments($policyId), $this->authz->visibleClientIds($who->userId));

        return ActionResult::ok('ok', 200, 'ok', ['policy' => $p]);
    }

    /**
     * Create (policyId null) or change a patch policy.
     *
     * @param array<string,mixed> $in {name, description?, enabled?, settings?}
     */
    public function savePolicy(RmmPrincipal $who, ?int $policyId, array $in): ActionResult
    {
        if (($e = $this->writeGate($who)) !== null) {
            return $e;
        }
        if (is_array($in['settings'] ?? null) && ($e = $this->windowsSettingsGate($who, $policyId, $in['settings'])) !== null) {
            return $e;
        }
        if (is_array($in['settings'] ?? null) && ($e = $this->approvalSettingsGate($who, $policyId, $in['settings'])) !== null) {
            return $e;
        }
        if ($policyId !== null && array_key_exists('enabled', $in) && ($stored = $this->policies->find($policyId)) !== null) {
            $values = $this->policies->values($policyId);
            if (!empty($in['enabled']) && !$stored['enabled']) {
                // CR13: switching a staged policy on is when its settings start to act: the same grants as assigning it (checked against what it will carry after this save)
                $after = is_array($in['settings'] ?? null) ? $in['settings'] : $values;
                if (($e = $this->approvalSettingsGate($who, null, $after)) !== null) {
                    return $e;
                }
            } elseif (empty($in['enabled']) && $stored['enabled'] && ($e = $this->protectiveGate($who, $values, 'switch off')) !== null) {
                return $e;   // CR5: a disabled policy no longer applies its second-person rule
            }
        }
        $confirmedBy = null;
        $wantsConfirm = is_array($in['settings'] ?? null) && !empty($in['settings']['reboot_confirm']);
        if ($wantsConfirm) {
            $already = $policyId !== null && ($this->policies->values($policyId)['reboot_confirm'] ?? false) === true;
            if (!$already) {
                $why = $this->authz->check($who->userId, RmmAbility::JOB_REBOOT, 0);
                if ($why !== null) {
                    return ActionResult::fail(403, 'forbidden', 'Letting a policy restart devices by itself needs the grant to restart devices. ' . $why);
                }
                $confirmedBy = $who->userId;
            }
        }
        try {
            $p = $this->policies->save($policyId, $in, $who->userId, $confirmedBy);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail($ex->getMessage() === 'Policy not found.' ? 404 : 422, $ex->getMessage() === 'Policy not found.' ? 'not_found' : 'invalid', $ex->getMessage());
        }
        $this->audit->record($policyId === null ? 'Patch Policy Created' : 'Patch Policy Changed', "{$who->userName} " . ($policyId === null ? 'created' : 'changed') . " patch policy #{$p['policy_id']} ({$p['name']})", 0, 0);

        return ActionResult::ok('Saved.', $policyId === null ? 201 : 200, 'saved', ['policy' => $p]);
    }

    public function deletePolicy(RmmPrincipal $who, int $policyId): ActionResult
    {
        if (($e = $this->writeGate($who)) !== null) {
            return $e;
        }
        if (($e = $this->protectiveGate($who, $this->policies->values($policyId), 'delete')) !== null) {
            return $e;   // CR5
        }
        $p = $this->policies->find($policyId);
        if ($p === null || !$this->policies->delete($policyId)) {
            return ActionResult::fail(404, 'not_found', 'Policy not found.');
        }
        $this->audit->record('Patch Policy Deleted', "{$who->userName} deleted patch policy #$policyId ({$p['name']})", 0, 0);

        return ActionResult::ok('Deleted.');
    }

    /**
     * @param array<string,mixed> $in {scope_type, scope_id?, priority?, enforce?}
     */
    public function assignPolicy(RmmPrincipal $who, int $policyId, array $in): ActionResult
    {
        if (($e = $this->writeGate($who)) !== null) {
            return $e;
        }
        // CORE-DS-10: assigning is what makes the settings of a policy act on devices, so it needs the grants the settings themselves need.
        $values = $this->policies->values($policyId);
        if (($e = $this->approvalSettingsGate($who, null, array_intersect_key($values, array_flip(['install_enabled', 'approval_mode', 'reboot_policy', 'two_person']) + array_flip(array_map(static fn (string $k): string => 'auto_days_' . $k, PatchPolicySettings::AUTO_KINDS))))) !== null) {
            return $e;
        }
        // CRR-10: normalise priority and enforce once, the way the store reads them, and refuse anything unrecognised (a string or an array must not slip past the comparison below)
        $priority = $in['priority'] ?? 100;
        if (is_string($priority) && preg_match('/^-?\d{1,9}$/D', $priority) === 1) {
            $priority = (int) $priority;
        }
        if (!is_int($priority) || $priority < 0 || $priority > 1000000) {
            return ActionResult::fail(422, 'invalid', 'priority must be a whole number from 0 to 1000000.');
        }
        $enforce = false;
        if (array_key_exists('enforce', $in)) {
            $enforce = is_bool($in['enforce']) ? $in['enforce'] : filter_var($in['enforce'], FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($enforce === null) {
                return ActionResult::fail(422, 'invalid', 'enforce must be true or false.');
            }
        }
        $in['priority'] = $priority;
        $in['enforce'] = $enforce;   // the store then reads exactly what the gate compared
        // re-posting an existing assignment with enforce off or a lower priority hands the scope to whatever more specific policy there is, so it is a weakening
        $scopeType = is_string($in['scope_type'] ?? null) ? $in['scope_type'] : '';
        $sid = $in['scope_id'] ?? 0;
        $scopeId = $scopeType === 'global' ? 0 : (is_int($sid) ? $sid : (is_string($sid) && ctype_digit($sid) ? (int) $sid : 0));
        foreach ($this->policies->assignments($policyId) as $existing) {
            if ((string) $existing['scope_type'] === $scopeType && (int) $existing['scope_id'] === $scopeId
                && ((bool) $existing['enforce'] && !$enforce || $priority < (int) $existing['priority'])
                && ($e = $this->protectiveGate($who, $values, 'weaken the assignment of')) !== null) {
                return $e;
            }
        }
        try {
            $a = $this->policies->assign($policyId, $in, $who->userId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail($ex->getMessage() === 'Policy not found.' ? 404 : 422, $ex->getMessage() === 'Policy not found.' ? 'not_found' : 'invalid', $ex->getMessage());
        }
        $this->audit->record('Patch Policy Assigned', "{$who->userName} assigned patch policy #$policyId to {$a['scope_type']} {$a['scope_id']}", 0, 0);

        return ActionResult::ok('Assigned.', 200, 'assigned', ['assignment' => $a]);
    }

    public function unassignPolicy(RmmPrincipal $who, int $policyId, int $assignmentId): ActionResult
    {
        if (($e = $this->writeGate($who)) !== null) {
            return $e;
        }
        if (($e = $this->protectiveGate($who, $this->policies->values($policyId), 'unassign')) !== null) {
            return $e;   // CR5
        }
        $a = $this->policies->unassign($policyId, $assignmentId);
        if ($a === null) {
            return ActionResult::fail(404, 'not_found', 'Assignment not found.');
        }
        $this->audit->record('Patch Policy Unassigned', "{$who->userName} removed the assignment of patch policy #$policyId from {$a['scope_type']} {$a['scope_id']}", 0, 0);

        return ActionResult::ok('Removed.');
    }

    /**
     * @param array<string,mixed> $in {name, delay_days, sort_order?, description?}
     */
    public function saveRing(RmmPrincipal $who, ?int $ringId, array $in): ActionResult
    {
        if (($e = $this->writeGate($who)) !== null) {
            return $e;
        }
        try {
            $r = $this->policies->saveRing($ringId, $in);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail($ex->getMessage() === 'Ring not found.' ? 404 : 422, $ex->getMessage() === 'Ring not found.' ? 'not_found' : 'invalid', $ex->getMessage());
        }
        $this->audit->record('Patch Ring Saved', "{$who->userName} saved patch ring {$r['name']} ({$r['delay_days']} days)", 0, 0);

        return ActionResult::ok('Saved.', $ringId === null ? 201 : 200, 'saved', ['ring' => $r]);
    }

    public function deleteRing(RmmPrincipal $who, int $ringId): ActionResult
    {
        if (($e = $this->writeGate($who)) !== null) {
            return $e;
        }
        if (!$this->policies->deleteRing($ringId)) {
            return ActionResult::fail(409, 'conflict', 'The ring does not exist or a policy or rule still uses it.');
        }
        $this->audit->record('Patch Ring Deleted', "{$who->userName} deleted patch ring #$ringId", 0, 0);

        return ActionResult::ok('Deleted.');
    }

    /**
     * @param array<string,mixed> $in see {@see PatchApprovalService::saveRule()}
     */
    public function saveRule(RmmPrincipal $who, ?int $ruleId, array $in): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::PATCH_MANAGE, 0);
        if ($denied !== null) {
            return ActionResult::fail(403, 'forbidden', $denied);
        }
        $visible = $this->authz->visibleClientIds($who->userId);
        if ($visible !== null) {
            $client = $in['client_id'] ?? 0;
            if (!is_int($client) || !in_array($client, $visible, true)) {
                return ActionResult::fail(403, 'forbidden', 'A rule for every client needs access to every client. Set client_id to one of yours.');
            }
            if ($ruleId !== null && !in_array((int) ($this->approvals->rule($ruleId)['client_id'] ?? 0), $visible, true)) {
                return ActionResult::fail(404, 'not_found', 'Rule not found.');
            }
        }
        try {
            $r = $this->approvals->saveRule($ruleId, $in, $who->userId);
        } catch (\InvalidArgumentException $ex) {
            return ActionResult::fail($ex->getMessage() === 'Rule not found.' ? 404 : 422, $ex->getMessage() === 'Rule not found.' ? 'not_found' : 'invalid', $ex->getMessage());
        }
        $this->audit->record('Patch Rule Saved', "{$who->userName} saved patch approval rule #{$r['rule_id']} ({$r['name']})", (int) $r['client_id'], 0);

        return ActionResult::ok('Saved.', $ruleId === null ? 201 : 200, 'saved', ['rule' => $r]);
    }

    public function deleteRule(RmmPrincipal $who, int $ruleId): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::PATCH_MANAGE, 0);
        if ($denied !== null) {
            return ActionResult::fail(403, 'forbidden', $denied);
        }
        $rule = $this->approvals->rule($ruleId);
        $visible = $this->authz->visibleClientIds($who->userId);
        if ($rule === null || ($visible !== null && !in_array($rule['client_id'], $visible, true)) || !$this->approvals->deleteRule($ruleId)) {
            return ActionResult::fail(404, 'not_found', 'Rule not found.');
        }
        $this->audit->record('Patch Rule Deleted', "{$who->userName} deleted patch approval rule #$ruleId", (int) $rule['client_id'], 0);

        return ActionResult::ok('Deleted.');
    }

    /**
     * Changing a Windows Update control setting (set, change or remove) needs the grant to install patches, on top of the policy write gate: it decides what Windows installs on
     * every device the policy reaches.
     *
     * @param array<array-key,mixed> $settings
     */
    private function windowsSettingsGate(RmmPrincipal $who, ?int $policyId, array $settings): ?ActionResult
    {
        $cur = $policyId === null ? [] : $this->policies->values($policyId);
        foreach (PatchPolicySettings::WINDOWS_KEYS as $k) {
            if (!array_key_exists($k, $settings) && !array_key_exists($k, $cur)) {
                continue;
            }
            $new = $settings[$k] ?? null;
            if (!array_key_exists($k, $settings) || $new === ($cur[$k] ?? null)) {
                continue;   // a `settings` object replaces all: a key left out is removed, handled below
            }
            $why = $this->authz->check($who->userId, RmmAbility::PATCH_INSTALL, 0);
            if ($why !== null) {
                $this->audit->record('Patch Denied', "User {$who->userId} denied changing the Windows Update control of a patch policy: $why", 0, 0);

                return ActionResult::fail(403, 'forbidden', 'Changing how Windows Update is controlled needs the grant to install patches. ' . $why);
            }
        }
        foreach (array_keys($cur) as $k) {
            if (in_array($k, PatchPolicySettings::WINDOWS_KEYS, true) && !array_key_exists($k, $settings)) {
                $why = $this->authz->check($who->userId, RmmAbility::PATCH_INSTALL, 0);
                if ($why !== null) {
                    return ActionResult::fail(403, 'forbidden', 'Changing how Windows Update is controlled needs the grant to install patches. ' . $why);
                }
            }
        }

        return null;
    }

    /**
     * CORE-DS-10 (CORE-10): a patch policy decides, for every device it reaches, whether approved updates install by themselves, whether a second person
     * must approve by hand, whether updates are approved automatically and whether the device restarts. Raising what happens without a person, or lowering
     * the second-person control, needs the grant that governs that act on top of the policy write gate:
     *  - install_enabled turned on (or set on a new policy): rmm.patch.install
     *  - two_person turned off or removed on a policy that had it, approval_mode auto, an auto_days_* newly set or lowered: rmm.job.approve
     *  - reboot_policy if_required_now newly set: rmm.job.reboot (whatever reboot_confirm already says)
     * The `settings` object replaces all of them, so a key left out counts as removed. A request that changes none of these needs nothing extra.
     *
     * @param array<array-key,mixed> $settings
     */
    private function approvalSettingsGate(RmmPrincipal $who, ?int $policyId, array $settings): ?ActionResult
    {
        $cur = $policyId === null ? [] : $this->policies->values($policyId);
        $need = [];
        if (($settings['install_enabled'] ?? null) === true && ($cur['install_enabled'] ?? null) !== true) {
            $need[RmmAbility::PATCH_INSTALL] = 'Turning on unattended installs needs the grant to install patches. ';
        }
        if ((($cur['two_person'] ?? null) === true && ($settings['two_person'] ?? null) !== true) || (($settings['two_person'] ?? null) === false && ($cur['two_person'] ?? null) !== false)) {
            // CR5: an explicit `false` is how a more specific policy overrides a two_person: true from a less specific one, so writing it is lowering the rule too
            $need[RmmAbility::JOB_APPROVE] = 'Switching off the second-person rule needs the grant to approve jobs. ';
        }
        if (($settings['approval_mode'] ?? null) === 'auto' && ($cur['approval_mode'] ?? null) !== 'auto') {
            $need[RmmAbility::JOB_APPROVE] = 'Approving updates automatically needs the grant to approve jobs. ';
        }
        foreach (PatchPolicySettings::AUTO_KINDS as $kind) {
            $new = $settings['auto_days_' . $kind] ?? null;
            $old = $cur['auto_days_' . $kind] ?? null;
            if (is_int($new) && (!is_int($old) || $new < $old)) {
                $need[RmmAbility::JOB_APPROVE] = 'Approving updates automatically needs the grant to approve jobs. ';
            }
        }
        if (($settings['reboot_policy'] ?? null) === 'if_required_now' && ($cur['reboot_policy'] ?? null) !== 'if_required_now') {
            $need[RmmAbility::JOB_REBOOT] = 'Letting a policy restart devices by itself needs the grant to restart devices. ';
        }
        foreach ($need as $ability => $text) {
            $why = $this->authz->check($who->userId, $ability, 0);
            if ($why !== null) {
                $this->audit->record('Patch Denied', "User {$who->userId} denied changing the approval or install settings of a patch policy: $why", 0, 0);

                return ActionResult::fail(403, 'forbidden', $text . $why);
            }
        }

        return null;
    }

    /**
     * CR5 / CRR-10: removing, unassigning, disabling or weakening the assignment of a policy takes away what it enforces on the devices it reached, so it needs the grant that
     * governs each protective value it carries: the second-person rule (two_person) or a manual approval mode need rmm.job.approve, install_enabled false needs
     * rmm.patch.install, a reboot_policy other than if_required_now needs rmm.job.reboot. Gating on the effect, not on one key, closes the case where a restrictive
     * layer sits over a permissive one.
     *
     * @param array<string,mixed> $values the policy's stored settings
     */
    private function protectiveGate(RmmPrincipal $who, array $values, string $verb): ?ActionResult
    {
        $need = [];
        if (($values['two_person'] ?? null) === true) {
            $need[RmmAbility::JOB_APPROVE] = 'requires a second person';
        }
        if (($values['approval_mode'] ?? null) === 'manual') {
            $need[RmmAbility::JOB_APPROVE] = ($need[RmmAbility::JOB_APPROVE] ?? '') === '' ? 'approves updates by hand' : 'requires a second person and approves updates by hand';
        }
        if (($values['install_enabled'] ?? null) === false) {
            $need[RmmAbility::PATCH_INSTALL] = 'turns unattended installs off';
        }
        if (isset($values['reboot_policy']) && $values['reboot_policy'] !== 'if_required_now') {
            $need[RmmAbility::JOB_REBOOT] = 'keeps devices from restarting by themselves';
        }
        foreach ($need as $ability => $what) {
            $why = $this->authz->check($who->userId, $ability, 0);
            if ($why !== null) {
                $this->audit->record('Patch Denied', "User {$who->userId} denied trying to $verb a patch policy that $what: $why", 0, 0);

                return ActionResult::fail(403, 'forbidden', "To $verb a policy that $what needs the matching grant ($ability). " . $why);
            }
        }

        return null;
    }

    private function writeGate(RmmPrincipal $who): ?ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::PATCH_MANAGE, 0);
        if ($denied !== null) {
            return ActionResult::fail(403, 'forbidden', $denied);
        }

        return $this->unrestricted($who);
    }
}
