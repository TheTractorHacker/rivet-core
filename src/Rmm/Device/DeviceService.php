<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Device;

use RivetCore\Rmm\Checks\CheckEvaluator;
use RivetCore\Rmm\Contracts\RmmAssetsInterface;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Contracts\RmmBridgeInterface;
use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Enrollment\EnrollmentService;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Link\RmmLinker;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmCache;
use RivetCore\Rmm\Support\Sql;

/**
 * The administrator operations on a device: revoke, allow re-enrollment, rotate the credential, retire, transfer to another
 * client, change ring, and approve or reject a pending device (delegating to {@see EnrollmentService::resolvePending()}).
 *
 * @api
 */
final class DeviceService
{
    public function __construct(
        private readonly Sql $sql,
        private readonly DeviceRepository $devices,
        private readonly RmmSettings $settings,
        private readonly JobService $jobs,
        private readonly CheckEvaluator $checks,
        private readonly RmmLinker $linker,
        private readonly RmmBridgeInterface $bridge,
        private readonly RmmAssetsInterface $assets,
        private readonly RmmTenancyInterface $tenancy,
        private readonly RmmAuditInterface $audit,
        private readonly EnrollmentService $enrollment,
        private readonly ?RmmCache $cache = null,
        private readonly ?\RivetCore\Rmm\Store\RmmDataStores $stores = null,
    ) {
    }

    /**
     * Approve a pending device by linking it to an existing asset (it may cross clients: the device follows the asset).
     *
     * @return array{ok:bool,message:string}
     */
    public function approve(int $deviceId, int $assetId, int $userId): array
    {
        return $this->enrollment->resolvePending($deviceId, 'link', $assetId, $userId);
    }

    /**
     * Approve a pending device by creating an asset for it in the device's client.
     *
     * @return array{ok:bool,message:string}
     */
    public function approveWithNewAsset(int $deviceId, int $userId): array
    {
        return $this->enrollment->resolvePending($deviceId, 'create_asset', null, $userId);
    }

    /**
     * Reject a pending device: its credential is revoked and it stays out.
     *
     * @return array{ok:bool,message:string}
     */
    public function reject(int $deviceId, int $userId): array
    {
        return $this->enrollment->resolvePending($deviceId, 'reject', null, $userId);
    }

    public function revoke(int $deviceId, string $reason, int $userId): bool
    {
        $dev = $this->devices->find($deviceId);
        if ($dev === null || $dev['revoked_at'] !== null) {
            return false;
        }
        // The credential hash stays so the device is told "revoked" (not just "unknown") on its next call.
        $this->sql->run('UPDATE endpoint_agent_devices SET revoked_at = ?, revoked_reason = ? WHERE device_id = ?', [$this->sql->utcNow(), mb_substr($reason, 0, 100), $deviceId]);
        $this->jobs->cancelAllQueued($deviceId, 'device_revoked');
        $this->credentialEnded?->__invoke($deviceId);
        $this->audit->record(($dev['kind'] ?? 'agent') === 'panel' ? 'Panel Device Revoked' : 'Device Revoked', "Device $deviceId revoked by user $userId: " . mb_substr($reason, 0, 100), (int) $dev['client_id'], (int) $dev['asset_id']);
        $this->cache?->invalidate(RmmCache::GROUP_FLEET, true);

        return true;
    }

    /** Clear a revocation so the device may enroll again with a fresh enrollment token. */
    public function allowReenroll(int $deviceId, int $userId): bool
    {
        $dev = $this->devices->find($deviceId);
        if ($dev === null || ($dev['revoked_at'] === null && $dev['retired_at'] === null)) {
            return false;
        }
        $this->sql->run("UPDATE endpoint_agent_devices SET revoked_at = NULL, revoked_reason = NULL, retired_at = NULL, link_state = IF(link_state = 'rejected', 'pending_approval', link_state), token_hash = '' WHERE device_id = ?", [$deviceId]);
        $this->audit->record('Device Re-enrollment Allowed', "Device $deviceId may re-enroll (user $userId)", (int) $dev['client_id'], (int) $dev['asset_id']);
        $this->cache?->invalidate(RmmCache::GROUP_FLEET, true);

        return true;
    }

    /** Invalidate the current credential. The agent gets 401 invalid_token and must re-enroll (a new enrollment token is needed). */
    public function rotate(int $deviceId, int $userId): bool
    {
        $dev = $this->devices->find($deviceId);
        if ($dev === null) {
            return false;
        }
        $this->sql->run("UPDATE endpoint_agent_devices SET token_hash = '', token_issued_at = NULL, token_expires_at = NULL WHERE device_id = ?", [$deviceId]);
        $this->credentialEnded?->__invoke($deviceId);
        $this->audit->record('Device Credential Rotated', "Device $deviceId credential invalidated by user $userId; re-enrollment required", (int) $dev['client_id'], (int) $dev['asset_id']);

        return true;
    }

    /** @var (\Closure(int):void)|null */
    private ?\Closure $credentialEnded = null;

    /** Be told the device id when its credential was revoked, retired or rotated. {@see \RivetCore\Rmm\RmmModule::deviceService()} sets it. @internal */
    public function onCredentialEnded(?\Closure $listener): void
    {
        $this->credentialEnded = $listener;
    }

    private ?\RivetCore\Rmm\StorageScan\StorageScanService $storageScans = null;

    /** The storage scan service, so that retiring a device also deletes its stored path listings. {@see \RivetCore\Rmm\RmmModule::deviceService()} sets it. */
    public function setStorageScans(?\RivetCore\Rmm\StorageScan\StorageScanService $scans): void
    {
        $this->storageScans = $scans;
    }

    private function forgetStorageScans(int $deviceId): void
    {
        try {
            $this->storageScans?->forget($deviceId);
        } catch (\Throwable $e) {
            error_log('rmm device retire (storage scans): ' . get_class($e) . ': ' . $e->getMessage());   // e.g. migration 0060 not applied yet: never blocks a retirement
        }
    }

    /**
     * Retirement: the credential is revoked, queued jobs are cancelled, monitoring stops (the RMM link is removed and open alerts
     * resolved). The asset is kept. A remote-access agent installed separately (MeshCentral) is NOT touched.
     */
    public function retire(int $deviceId, int $userId): bool
    {
        $dev = $this->devices->find($deviceId);
        if ($dev === null || $dev['retired_at'] !== null) {
            return false;
        }
        $now = $this->sql->utcNow();
        $this->sql->run("UPDATE endpoint_agent_devices SET retired_at = ?, revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, 'retired') WHERE device_id = ?", [$now, $now, $deviceId]);
        $this->jobs->cancelAllQueued($deviceId, 'device_retired');
        $this->credentialEnded?->__invoke($deviceId);
        $this->checks->resolveAllOpen($deviceId, 'device retired');
        $this->linker->drop($deviceId);
        $this->forgetStorageScans($deviceId);
        $this->audit->record('Device Retired', "Device $deviceId retired by user $userId", (int) $dev['client_id'], (int) $dev['asset_id']);
        $this->cache?->invalidate(RmmCache::GROUP_FLEET, true);

        return true;
    }

    /**
     * Tables keyed by `device_id` that carry their own `client_id`, so a move must rewrite it (every row, whatever its state: queued, running or finished jobs and
     * the per-device history belong to the device, same precedent as the hot-store logs and changes in {@see \RivetCore\Rmm\Store\ClientMoves}). `rmm_alert_meta` is
     * NOT in this list: only its open (unresolved) rows follow, like the alerts themselves ({@see RmmBridgeInterface::reassignAlerts()}). Tables with only a `device_id`
     * (check-ins, hypervisor data, software inventory, device state, ...) are scoped through the device row and follow automatically.
     */
    private const CLIENT_CARRYING_TABLES = [
        'endpoint_agent_jobs', 'endpoint_agent_transfers', 'rmm_deploy_state', 'rmm_device_apps', 'rmm_package_installs', 'rmm_package_jobs', 'rmm_package_history',
        'rmm_patch_available', 'rmm_patch_jobs', 'rmm_patch_history', 'rmm_patch_scans', 'rmm_storage_scans',
        'security_device_state', 'security_finding',
    ];

    /**
     * Move a device (and its asset) to another client. False when the device or the client does not exist.
     *
     * Everything that belongs to the device follows in one transaction: the asset, open alerts and their `rmm_alert_meta` rows (resolved alerts and audit rows keep
     * the client they were written under), jobs in every state, deployment, package and patch state and history, and file transfers; the stored logs and change
     * records follow through the hot-store hook. The credential, `install_id` and the agent link are NOT touched, so the machine keeps checking in with the
     * same device token and never re-enrolls. A device that already belongs to `$clientId` is a no-op: true, nothing written, no audit row (only a different, valid `$locationId` is applied, to the device and its asset, with a `Device Site Changed` audit row). A retired or revoked
     * device can be moved (its history and asset follow like any other); it stays retired or revoked.
     */
    public function transfer(int $deviceId, int $clientId, int $locationId, int $userId): bool
    {
        $dev = $this->devices->find($deviceId);
        if ($dev === null || $this->tenancy->clientName($clientId) === null) {
            return false;
        }
        if ($locationId > 0 && !$this->tenancy->locationInClient($locationId, $clientId)) {
            $locationId = 0;
        }
        if ((int) $dev['client_id'] === $clientId) {
            // Already in this client. Without a (new, valid) site that is a no-op; with one, only the site changes (device and asset), audited as such.
            if ($locationId > 0 && (int) $dev['location_id'] !== $locationId) {
                $this->sql->run('UPDATE endpoint_agent_devices SET location_id = ? WHERE device_id = ?', [$locationId, $deviceId]);
                if (!empty($dev['asset_id'])) {
                    $this->assets->moveToClient((int) $dev['asset_id'], $clientId, $locationId);
                }
                $this->audit->record('Device Site Changed', "Device $deviceId moved to site $locationId within department $clientId by user $userId", $clientId, (int) ($dev['asset_id'] ?? 0));
            }

            return true;
        }
        $this->sql->transaction(function () use ($deviceId, $clientId, $locationId, $dev): void {
            $this->sql->run('UPDATE endpoint_agent_devices SET client_id = ?, location_id = ? WHERE device_id = ?', [$clientId, $locationId, $deviceId]);
            self::moveCarriedRows($this->sql, $deviceId, $clientId);
            if (!empty($dev['asset_id'])) {
                $this->assets->moveToClient((int) $dev['asset_id'], $clientId, $locationId);
                $this->bridge->reassignAlerts($this->settings->integrationId(), (int) $dev['asset_id'], $clientId);
            }
        });
        if ($this->stores !== null) {
            (new \RivetCore\Rmm\Store\ClientMoves($this->sql, $this->stores))->apply($deviceId, $clientId);   // the hot stores keep the client with each row
        }
        $this->audit->record('Device Transferred', "Device $deviceId moved from department {$dev['client_id']} to $clientId by user $userId", $clientId, (int) $dev['asset_id']);
        $this->cache?->invalidate(RmmCache::GROUP_FLEET, true);

        return true;
    }

    /**
     * CORE-DS-68 (CORE-23): every table that carries the client of a device (jobs, transfers, deploy, patch rows) and the open alert rows follow the device to $clientId. Shared by
     * {@see transfer()} and the cross-client link of a pending device, so one list says what moves.
     */
    public static function moveCarriedRows(Sql $sql, int $deviceId, int $clientId): void
    {
        foreach (self::CLIENT_CARRYING_TABLES as $table) {
            // A Wazuh finding that is hidden (its link is suspended) belongs to the old client's connection: it must not reach the new client, so it stays with the old client, still hidden and
            // still counted there (`findings_hidden`); the link it hung on ends below.
            $keep = $table === 'security_finding' ? " AND NOT (provider = 'wazuh' AND suspended_at IS NOT NULL)" : '';
            self::moveRows($sql, "UPDATE `$table` SET client_id = ? WHERE device_id = ?$keep", [$clientId, $deviceId]);
        }
        self::moveRows($sql, 'UPDATE rmm_alert_meta SET client_id = ? WHERE device_id = ? AND resolved_at IS NULL', [$clientId, $deviceId]);
        // ClamAV alerts that are waiting to be opened for the client the device left are not carried (they would reach the new client with the old one's rows): they end here and
        // are made again for the new client for a finding that moved with the device.
        try {
            \RivetCore\Security\ClamAv\ClamAvActionAlerts::moveWaiting($sql, $deviceId, $clientId);
        } catch (\Throwable $e) {
            if ($e->getCode() !== 1146 && !str_contains($e->getMessage(), "doesn't exist")) {
                throw $e;
            }
        }
        // A Wazuh agent link belongs to the Wazuh of the client the device left: it ends here (the new client's Wazuh matches the device by host name on its next sync).
        self::moveRows($sql, 'DELETE FROM security_wazuh_link WHERE device_id = ? AND client_id <> ?', [$deviceId, $clientId]);
        // the stored list of vulnerable packages was read for the old client's link: it ends with it
        self::moveRows($sql, 'DELETE FROM security_wazuh_package WHERE device_id = ? AND client_id <> ?', [$deviceId, $clientId]);
        self::moveRows($sql, 'DELETE FROM security_wazuh_package_state WHERE device_id = ? AND client_id <> ?', [$deviceId, $clientId]);
        // a pending name match offered the device to a person under its old client: it ends too
        self::moveRows($sql, 'DELETE FROM security_wazuh_suggestion WHERE device_id = ? AND client_id <> ?', [$deviceId, $clientId]);
        // CORE-DS-63: a device and its parent must belong to the same client, so a link whose other end is now in another client ends here (it would show ids and host names across clients)
        self::moveRows($sql, 'DELETE p FROM rmm_device_parents p JOIN endpoint_agent_devices o ON ((p.device_id = ? AND o.device_id = p.parent_device_id) OR (p.parent_device_id = ? AND o.device_id = p.device_id))
            WHERE o.client_id <> ?', [$deviceId, $deviceId, $clientId]);
    }

    /**
     * One move statement; a table that does not exist on this install (module migration not applied) has nothing to move.
     *
     * @param list<int|string> $params
     */
    private static function moveRows(Sql $sql, string $query, array $params): void
    {
        try {
            $sql->run($query, $params);
        } catch (\Throwable $e) {
            if ($e->getCode() !== 1146 && !str_contains($e->getMessage(), "doesn't exist")) {
                throw $e;
            }
        }
    }

    /** False for an unknown ring or a device that does not exist. */
    public function setRing(int $deviceId, string $ring): bool
    {
        if (!in_array($ring, RmmProtocol::RINGS, true) || $this->devices->find($deviceId) === null) {
            return false;
        }
        $this->sql->run('UPDATE endpoint_agent_devices SET ring = ? WHERE device_id = ?', [$ring, $deviceId]);

        return true;
    }

    /**
     * device_automation_disabled (1.0.0-rc.31): for a device another tool already manages (a second RMM/patch
     * agent), so RivetCore's own automation never fires on it: scripts of schedules without `include_other_rmm` and patch installs
     * ({@see \RivetCore\Rmm\Scripts\TargetResolver}, {@see \RivetCore\Rmm\Patch\PatchScheduler::queueInstalls()}), and since 1.0.0-rc.38 also the software
     * deployment scheduler (detection, install and uninstall by assignment), the enrollment auto-install and the Mesh install after approval.
     * Monitoring, inventory, patch scanning, a technician's own "run now" (on one device or on a target) and schedules with `include_other_rmm` on are unaffected.
     *
     * rc.38 (security review RC36 M3): turning the switch ON also cancels the jobs that automation already queued for the device
     * (see {@see cancelAutomatedQueued()}), and every flip, either way, writes an audit row naming the user. Setting the value it already has changes
     * nothing and writes nothing. False for a device that does not exist.
     *
     * @param int|null $userId who flipped it (for the audit row); null when unknown
     */
    public function setAutomationDisabled(int $deviceId, bool $disabled, ?int $userId = null): bool
    {
        $dev = $this->devices->find($deviceId);
        if ($dev === null) {
            return false;
        }
        $was = (int) ($dev['device_automation_disabled'] ?? 0) === 1;
        $this->sql->run('UPDATE endpoint_agent_devices SET device_automation_disabled = ? WHERE device_id = ?', [$disabled ? 1 : 0, $deviceId]);
        if ($was === $disabled) {
            return true;
        }
        $by = $userId === null ? 'an administrator' : "user $userId";
        if ($disabled) {
            $n = $this->cancelAutomatedQueued($deviceId);
            $this->audit->record('Device Automation Disabled', "Automation disabled for device $deviceId by $by: patch installs, software deployment and schedules that leave out computers managed by another RMM no longer run on it" . ($n > 0 ? "; $n queued automated job(s) cancelled" : ''),
                (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
        } else {
            $this->audit->record('Device Automation Enabled', "Automation re-enabled for device $deviceId by $by", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
        }

        return true;
    }

    /** Most devices one {@see setAutomationDisabledBulk()} call takes. */
    public const BULK_MAX = 500;

    /**
     * {@see setAutomationDisabled()} for many devices (1.0.0-rc.59): each device goes through the single-device call, so queued automated jobs are cancelled when the switch
     * goes on and every actual flip writes its own audit row; a device already in the wanted state is reported as unchanged and writes nothing, so re-running is harmless.
     * Ids are de-duplicated and non-positive ones ignored. No permission check here: the technician action ({@see \RivetCore\Rmm\Technician\TechnicianActions::setAutomationDisabledBulk()}) filters first.
     *
     * @param list<int> $deviceIds
     * @return array{changed:list<int>,unchanged:list<int>,not_found:list<int>}
     * @throws \InvalidArgumentException when more than {@see BULK_MAX} distinct devices are given (nothing is changed)
     */
    public function setAutomationDisabledBulk(array $deviceIds, bool $disabled, ?int $userId = null): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $deviceIds), static fn (int $i): bool => $i > 0)));
        if (count($ids) > self::BULK_MAX) {
            throw new \InvalidArgumentException('At most ' . self::BULK_MAX . ' devices at a time.');
        }
        $out = ['changed' => [], 'unchanged' => [], 'not_found' => []];
        foreach ($ids as $id) {
            $dev = $this->devices->find($id);
            if ($dev === null) {
                $out['not_found'][] = $id;
                continue;
            }
            $was = (int) ($dev['device_automation_disabled'] ?? 0) === 1;
            $this->setAutomationDisabled($id, $disabled, $userId);
            $out[$was === $disabled ? 'unchanged' : 'changed'][] = $id;
        }

        return $out;
    }

    /**
     * Cancel the jobs of this device that are still `queued` and were queued by automation: a scheduled script run (a schedule id on the job, unless the schedule
     * has `include_other_rmm` on), a software install,
     * uninstall or detect from the deployment scheduler or the enrollment auto-install, a patch install from the patch scheduler. A job a technician queued on purpose
     * (single run, bulk run, manual software or patch action, an approved run) stays. A job already `running` is not touched. Returns how many were cancelled.
     */
    private function cancelAutomatedQueued(int $deviceId): int
    {
        $now = $this->sql->utcNow();
        $total = 0;
        foreach ([
            // a schedule that includes computers managed by another RMM keeps its jobs: it would queue them on this device now too
            'SELECT e.job_id FROM rmm_job_extra e LEFT JOIN rmm_schedules s ON s.schedule_id = e.schedule_id WHERE e.device_id = ? AND e.schedule_id > 0 AND COALESCE(s.include_other_rmm, 0) = 0',
            "SELECT job_id FROM rmm_package_jobs WHERE device_id = ? AND source IN ('scheduler','autoinstall')",
            "SELECT job_id FROM rmm_patch_jobs WHERE device_id = ? AND source = 'scheduler'",
        ] as $select) {
            try {
                $total += $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = 'automation_disabled', finished_at = ? WHERE device_id = ? AND state = 'queued' AND job_id IN ($select)",
                    [$now, $deviceId, $deviceId]);
            } catch (\Throwable) {
                // a module whose table does not exist on this install has queued nothing to cancel
            }
        }

        return $total;
    }
}
