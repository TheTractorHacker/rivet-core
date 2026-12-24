<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Deploy;

use RivetCore\Rmm\Approvals\ApprovalService;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Support\Sql;

/**
 * Two-person approval for software deployment, on the same approvals endpoint and table as scripts and patches (kind `software`). A package marked `two_person` needs a
 * second person for (a) every REAL run a person starts on a device and (b) every assignment (which is saved switched off and goes live when someone else approves it).
 * The request is frozen when it is made; what is applied is exactly what was frozen, checked again against the catalog at that moment.
 *
 * @api
 */
final class DeployApprovalService
{
    public const KIND = 'software';

    public function __construct(
        private readonly Sql $sql,
        private readonly ApprovalService $approvals,
        private readonly DeployService $service,
        private readonly DeployExpectations $expectations,
        private readonly DeviceRepository $devices,
        private readonly PackageCatalog $catalog,
    ) {
    }

    private ?\RivetCore\Rmm\Read\ActiveSelection $active = null;
    private string $clientLabel = 'client';

    /** What the edition calls a client in text a person reads (module option `client_label`). @internal */
    public function setClientLabel(string $label): void
    {
        $this->clientLabel = $label;
    }

    /** Which clients are archived. {@see \RivetCore\Rmm\RmmModule} sets it; without it every client is active. @internal */
    public function setActive(?\RivetCore\Rmm\Read\ActiveSelection $active): void
    {
        $this->active = $active;
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $v
     * @return array<string,mixed> the approval
     */
    public function requestRun(array $dev, array $v, string $action, int $userId, int $maxMinutes): array
    {
        $pkg = $this->catalog->package((int) $v['package_id']);
        $summary = ucfirst($action) . ' ' . mb_substr((string) ($pkg['name'] ?? '?'), 0, 80) . ' ' . $v['version'] . ' on ' . mb_substr((string) ($dev['hostname'] ?? 'a device'), 0, 80);

        $frozen = ['type' => 'software', 'op' => 'run', 'device_id' => (int) $dev['device_id'], 'version_id' => (int) $v['version_id'], 'action' => $action, 'max_minutes' => $maxMinutes];
        if ($action === 'install' && ($digest = $this->service->argsDigest($dev, $v)) !== '') {
            $frozen['args_sha256'] = $digest;   // CORE-DS-64: the vendor-parameter values are part of what the second person approves, though they are never shown
        }

        return $this->approvals->request(self::KIND, $frozen, $summary, 1, null, null, $userId);
    }

    /**
     * @param array<string,mixed> $assignment an assignment row, saved switched off
     * @return array<string,mixed> the approval
     */
    public function requestAssignment(array $assignment, string $packageName, int $userId): array
    {
        $summary = ucfirst((string) $assignment['action']) . ' ' . mb_substr($packageName, 0, 80) . ' on ' . $assignment['scope_type'] . ((int) $assignment['scope_id'] > 0 ? ' #' . (int) $assignment['scope_id'] : '');

        return $this->approvals->request(self::KIND, ['type' => 'software', 'op' => 'assign', 'assignment_id' => (int) $assignment['assignment_id']], $summary, 0, null, null, $userId);
    }

    /**
     * Apply an approved request: exactly what was frozen.
     *
     * @param array<string,mixed> $request
     * @param array<string,mixed> $approval the approval row
     * @return array<string,mixed>
     */
    public function applyApproved(array $request, int $approvalId, int $approverId, array $approval): array
    {
        $out = ['applied' => false];
        if (($request['op'] ?? '') === 'run') {
            $dev = $this->devices->find((int) ($request['device_id'] ?? 0));
            $v = $this->catalog->version((int) ($request['version_id'] ?? 0));
            $action = $request['action'] ?? '';
            if ($dev === null || $v === null || !is_string($action) || !in_array($action, DeployProtocol::ACTIONS, true)) {
                $out['reason'] = 'gone';
            } elseif ((int) ($dev['device_automation_disabled'] ?? 0) === 1 && $this->waitingForAutoInstall((int) $dev['device_id'], (int) $v['package_id'], $approvalId)) {
                // rc.38: the second person approved an app that AUTOMATION planned for this device, and the device has since been switched out of automation. A
                // technician's own deliberate run (no auto-install plan behind it) is not held back.
                $this->sql->run("UPDATE rmm_device_apps SET status = 'queued', reason = ?, updated_at = ? WHERE device_id = ? AND package_id = ? AND status = 'approval'",
                    ['paused: automation is switched off for this device', $this->sql->utcNow(), (int) $dev['device_id'], (int) $v['package_id']]);
                $out['reason'] = 'automation_disabled';
            } elseif ($this->active !== null && $this->waitingForAutoInstall((int) $dev['device_id'], (int) $v['package_id'], $approvalId) && ($archived = $this->archived((int) $dev['client_id'])) !== false) {
                // The same for a client that was archived since. Unknown: asked for again when it is known.
                $this->sql->run("UPDATE rmm_device_apps SET status = ?, reason = ?, updated_at = ? WHERE device_id = ? AND package_id = ? AND status = 'approval'",
                    [$archived === true ? 'skipped' : 'queued', $archived === true ? \RivetCore\Rmm\AutoInstall\AutoInstallService::archivedReason($this->clientLabel) : "paused: it cannot be determined whether the {$this->clientLabel} is archived",
                        $this->sql->utcNow(), (int) $dev['device_id'], (int) $v['package_id']]);
                $out['reason'] = $archived === true ? 'client_archived' : 'archived_unknown';
            } elseif ($this->argsChanged($request, $dev, $v, (string) $action)) {
                // CORE-DS-64: a vendor parameter that feeds the install command was changed after the run was asked for; what the second person approved is gone.
                $out['reason'] = 'parameters_changed';
                // CR15: an app AUTOMATION planned for this device waits in 'approval'; nobody can decide this request again, so put it back in the queue and a fresh request (with the new digest) is made
                $this->sql->run("UPDATE rmm_device_apps SET status = 'queued', reason = ?, updated_at = ? WHERE device_id = ? AND package_id = ? AND status = 'approval'",
                    ['the install arguments changed after approval was asked for: asking again', $this->sql->utcNow(), (int) $dev['device_id'], (int) $v['package_id']]);
            } else {
                $mins = is_int($request['max_minutes'] ?? null) ? $request['max_minutes'] : DeployProtocol::MAX_MINUTES_DEFAULT;
                $r = $this->service->queueInstall($dev, $v, $action, 'run', ['source' => 'manual', 'user_id' => (int) $approval['requested_by'], 'max_minutes' => $mins]);
                $out = ['applied' => $r['ok'] && isset($r['job_id']), 'job_id' => $r['job_id'] ?? null, 'reason' => $r['skipped'] ?? ($r['error'] ?? null)];
            }
        } elseif (($request['op'] ?? '') === 'assign') {
            $id = (int) ($request['assignment_id'] ?? 0);
            $n = $this->sql->run('UPDATE rmm_package_assignments SET enabled = 1, activated_at = ?, approval_id = ? WHERE assignment_id = ? AND enabled = 0 AND activated_at IS NULL', [$this->sql->utcNow(), $approvalId, $id]);
            $this->expectations->invalidate();
            $out = ['applied' => $n === 1, 'assignment_id' => $id];
        }
        $this->approvals->recordResult($approvalId, $out);

        return $out;
    }

    /**
     * CORE-DS-64, fail closed: for an install of a version that has placeholders the request must carry the digest it was made with and it must equal the
     * digest now (the 'unresolved' marker included). A request made before this check existed has none and is refused for such a version.
     *
     * @param array<string,mixed> $request
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $v
     */
    private function argsChanged(array $request, array $dev, array $v, string $action): bool
    {
        if ($action !== 'install') {
            return false;
        }
        $now = $this->service->argsDigest($dev, $v);
        $has = array_key_exists('args_sha256', $request);
        if ($now === '' && !$has) {
            return false;   // nothing to freeze
        }

        return !$has || !is_string($request['args_sha256']) || !hash_equals($request['args_sha256'], $now);
    }

    /** Null: the edition cannot say. */
    private function archived(int $clientId): ?bool
    {
        try {
            return $this->active?->isArchived($clientId) ?? false;
        } catch (\Throwable) {
            return null;
        }
    }

    /** Whether an auto-install plan of this device and package waits for THIS approval; a technician may have asked for the same install on their own meanwhile. */
    private function waitingForAutoInstall(int $deviceId, int $packageId, int $approvalId): bool
    {
        return $this->sql->one("SELECT 1 AS x FROM rmm_device_apps WHERE device_id = ? AND package_id = ? AND status = 'approval' AND reason = ?", [$deviceId, $packageId, self::waitingReason($approvalId)]) !== null;
    }

    /** The reason a plan shows while it waits for a second person; it names the approval. @internal */
    public static function waitingReason(int $approvalId): string
    {
        return "waiting for a second person to approve (approval #$approvalId)";
    }

    /**
     * A request was rejected: a pending assignment that waited for it is dropped.
     *
     * @param array<string,mixed> $request
     */
    public function rejected(array $request): void
    {
        if (($request['op'] ?? '') === 'assign') {
            $this->sql->run('DELETE FROM rmm_package_assignments WHERE assignment_id = ? AND enabled = 0 AND activated_at IS NULL', [(int) ($request['assignment_id'] ?? 0)]);
        } elseif (($request['op'] ?? '') === 'run') {
            // An app planned at enrollment that was waiting for this approval ({@see \RivetCore\Rmm\AutoInstall\AutoInstallService}) is done with.
            $this->sql->run("UPDATE rmm_device_apps a JOIN rmm_package_versions v ON v.package_id = a.package_id AND v.version_id = ? SET a.status = 'skipped', a.reason = 'the second person rejected it', a.updated_at = ?
                WHERE a.device_id = ? AND a.status = 'approval'", [(int) ($request['version_id'] ?? 0), $this->sql->utcNow(), (int) ($request['device_id'] ?? 0)]);
        }
    }

    /**
     * The client ids a frozen request reaches; [0] when it reaches the fleet, the package of a global, group or tag assignment.
     *
     * @param array<string,mixed> $request
     * @return list<int>
     */
    public function clientsOf(array $request): array
    {
        if (($request['op'] ?? '') === 'run') {
            $d = $this->devices->find((int) ($request['device_id'] ?? 0));

            return $d === null ? [] : [(int) $d['client_id']];
        }
        $a = $this->sql->one('SELECT scope_type, scope_id FROM rmm_package_assignments WHERE assignment_id = ?', [(int) ($request['assignment_id'] ?? 0)]);
        if ($a === null) {
            return [];
        }
        if ($a['scope_type'] === 'client') {
            return [(int) $a['scope_id']];
        }
        if ($a['scope_type'] === 'device') {
            $d = $this->devices->find((int) $a['scope_id']);

            return $d === null ? [] : [(int) $d['client_id']];
        }

        return [0];
    }
}
