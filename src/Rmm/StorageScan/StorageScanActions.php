<?php

declare(strict_types=1);

namespace RivetCore\Rmm\StorageScan;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Remote\RemoteJobTypes;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * What a technician does with the Storage tab: read it, ask for a scan now, and (administrators) set a client's scan policy. Shared by the REST API and an edition's pages.
 *
 * ORDER OF DECISIONS (a denial reveals nothing): the role cannot view devices -> 403; the device is missing OR outside the caller's client scope -> the same 404; the caller
 * lacks `rmm.remote.manage` (a scan lists paths): asking for a scan -> 403, audited, while the tab itself is still served WITHOUT the directory and file listings (volumes, usage
 * and trend carry no paths); the `storage_scan` sub-switch is off -> 409 `feature_disabled`; the client switched scans off -> 409
 * `client_disabled`; then the request is validated against the strict allow-list of {@see RemoteJobTypes::storageScan()}. Every scan is audited.
 *
 * @api
 */
final class StorageScanActions
{
    public function __construct(
        private readonly DeviceRepository $devices,
        private readonly RmmAuthorizer $authz,
        private readonly RmmSettings $settings,
        private readonly StorageScanService $scans,
        private readonly StorageScanReader $reader,
        private readonly RmmAuditInterface $audit,
    ) {
    }

    /**
     * @return array{0:?array<string,mixed>,1:?ActionResult}
     */
    private function gate(RmmPrincipal $who, int $deviceId, string $what, bool $needManage): array
    {
        $role = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0);
        if ($role !== null) {
            return [null, ActionResult::fail(403, 'forbidden', $role)];
        }
        $dev = $this->devices->find($deviceId);
        $client = $dev === null ? 0 : (int) $dev['client_id'];
        if ($dev === null || !$this->authz->clientOk($who->userId, $client) || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, $client) !== null) {
            return [null, ActionResult::fail(404, 'not_found', 'Device not found.')];
        }
        $denied = $needManage ? $this->authz->check($who->userId, RmmAbility::REMOTE_MANAGE, $client) : null;
        if ($denied !== null) {
            $this->audit->record('Storage Scan Denied', "User {$who->userId} denied $what on device $deviceId: $denied", $client, (int) ($dev['asset_id'] ?? 0));

            return [null, ActionResult::fail(403, 'forbidden', $denied)];
        }
        if (!$this->settings->featureOn(StorageScanProtocol::FEATURE)) {
            return [null, ActionResult::fail(409, 'feature_disabled', 'Storage scans are switched off. An administrator can turn them on in the RMM remote-tools settings.')];
        }
        if (!$this->scans->clientSettings($client)['scan_enabled']) {
            return [null, ActionResult::fail(409, 'client_disabled', 'Storage scans are switched off for this client.')];
        }

        return [$dev, null];
    }

    /** The Storage tab of a device. Empty (`empty: true`) until the first scan arrives. `paths_visible: false` when the caller lacks `rmm.remote.manage` (no directory or file lists). */
    public function tab(RmmPrincipal $who, int $deviceId): ActionResult
    {
        [$dev, $err] = $this->gate($who, $deviceId, 'storage tab', false);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }

        // The listings of directories and files are paths: only a caller who may use the remote tools sees them. Volumes, usage and trend are for everyone who sees the device.
        $paths = $this->authz->check($who->userId, RmmAbility::REMOTE_MANAGE, (int) $dev['client_id']) === null;

        return ActionResult::ok('ok', 200, 'ok', $this->reader->tab($dev, $paths));
    }

    /**
     * Scan now. Optional `depth`, `top_dirs`, `top_files`, `mounts`, `budget_s`; anything else is refused. 202 with the job id, or 200 `skipped: already_queued`.
     *
     * @param array<string,mixed> $params
     */
    public function scan(RmmPrincipal $who, int $deviceId, array $params = []): ActionResult
    {
        [$dev, $err] = $this->gate($who, $deviceId, 'storage scan', true);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        [$clean, $bad] = RemoteJobTypes::storageScan($params);
        if ($bad !== null) {
            return ActionResult::fail(422, 'invalid', $bad);
        }
        $r = $this->scans->request($dev, $who->userId, $clean, 'manual');
        $client = (int) $dev['client_id'];
        $asset = (int) ($dev['asset_id'] ?? 0);
        if (!$r['ok']) {
            $http = ($r['code'] ?? '') === 'unsupported' ? 409 : 422;

            return ActionResult::fail($http, $http === 409 ? 'unsupported' : 'invalid', (string) ($r['error'] ?? 'The scan could not be queued.'));
        }
        if (isset($r['skipped'])) {
            return ActionResult::ok('A scan is already waiting or running.', 200, 'ok', ['job_id' => $r['job_id'] ?? null, 'skipped' => $r['skipped']]);
        }
        $this->audit->record('Storage Scan Queued', "{$who->userName} queued storage_scan job {$r['job_id']} on device $deviceId.", $client, $asset);

        return ActionResult::ok('Queued. The device picks it up at its next check-in.', 202, 'queued', ['job_id' => $r['job_id']]);
    }

    /** A client's scan policy (administrators). */
    public function clientSettings(RmmPrincipal $who, int $clientId): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::ADMIN, 0);
        if ($denied !== null || !$this->authz->clientOk($who->userId, $clientId)) {
            return ActionResult::fail($denied !== null ? 403 : 404, $denied !== null ? 'forbidden' : 'not_found', $denied ?? 'Client not found.');
        }

        return ActionResult::ok('ok', 200, 'ok', $this->scans->clientSettings($clientId));
    }

    /**
     * @param array<string,mixed> $in {scan_enabled?, interval_days?, warn_pct?}
     */
    public function saveClientSettings(RmmPrincipal $who, int $clientId, array $in): ActionResult
    {
        $denied = $this->authz->check($who->userId, RmmAbility::ADMIN, 0);
        if ($denied !== null || !$this->authz->clientOk($who->userId, $clientId)) {
            return ActionResult::fail($denied !== null ? 403 : 404, $denied !== null ? 'forbidden' : 'not_found', $denied ?? 'Client not found.');
        }
        $err = $this->scans->saveClientSettings($clientId, $in, $who->userId);
        if ($err !== null) {
            return ActionResult::fail(422, 'invalid', $err);
        }
        $this->audit->record('Storage Scan Settings', "{$who->userName} changed the storage scan settings of client $clientId.", $clientId, 0);

        return ActionResult::ok('Saved.', 200, 'ok', $this->scans->clientSettings($clientId));
    }
}
