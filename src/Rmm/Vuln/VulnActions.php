<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * What a technician does with vulnerability findings: read them (per device, fleet, advisory), mute or accept a risk, rescan a device, and (administrators) sync the
 * feed now or import an offline bundle. Shared by the REST API and an edition's pages.
 *
 * ABILITY MAPPING (no new RmmAbility constants; an edition may map them to its own roles):
 *   read    `rmm.device.view` + `rmm.software.view`            (findings are derived from the software inventory)
 *   change  `rmm.software.manage`                              (mute, accept risk, delete a rule, rescan a device)
 *   admin   `rmm.admin`                                        (sync now, import a bundle)
 *
 * ORDER OF DECISIONS (a denial reveals nothing): the role cannot read -> 403; a device or client outside the caller's clients is the same 404 as a missing one; the
 * `vulnerability_scan` sub-switch is off -> 409 `feature_disabled`. Every change is audited.
 *
 * @api
 */
final class VulnActions
{
    public function __construct(
        private readonly DeviceRepository $devices,
        private readonly RmmAuthorizer $authz,
        private readonly \RivetCore\Rmm\Settings\RmmSettings $settings,
        private readonly VulnService $service,
        private readonly VulnReadModel $read,
        private readonly RmmAuditInterface $audit,
        private readonly Sql $sql,
    ) {
    }

    private function roleGate(RmmPrincipal $who, string $ability): ?ActionResult
    {
        $denied = null;
        if ($ability === RmmAbility::ADMIN) {
            $denied = $this->authz->check($who->userId, RmmAbility::ADMIN, 0);
        } else {
            foreach (array_unique([RmmAbility::DEVICE_VIEW, RmmAbility::SOFTWARE_VIEW, $ability]) as $a) {
                $denied = $this->authz->check($who->userId, $a, 0);
                if ($denied !== null) {
                    break;
                }
            }
        }
        if ($denied !== null) {
            return ActionResult::fail(403, 'forbidden', $denied);
        }
        if (!$this->settings->featureOn(VulnService::FEATURE)) {
            return ActionResult::fail(409, 'feature_disabled', 'Vulnerability scanning is switched off. An administrator can turn it on in the RMM settings (it needs the software inventory).');
        }

        return null;
    }

    /** @return array{0:?array<string,mixed>,1:?ActionResult} */
    private function deviceGate(RmmPrincipal $who, int $deviceId, string $ability): array
    {
        $err = $this->roleGate($who, $ability);
        if ($err !== null) {
            return [null, $err];
        }
        $dev = $this->devices->find($deviceId);
        $client = $dev === null ? 0 : (int) $dev['client_id'];
        if ($dev === null || !$this->authz->clientOk($who->userId, $client) || $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, $client) !== null
            || $this->authz->check($who->userId, RmmAbility::SOFTWARE_VIEW, $client) !== null || $this->authz->check($who->userId, $ability, $client) !== null) {
            return [null, ActionResult::fail(404, 'not_found', 'Device not found.')];
        }

        return [$dev, null];
    }

    /** @return list<int>|null */
    private function visible(RmmPrincipal $who): ?array
    {
        return $this->authz->visibleClientIds($who->userId);
    }

    /**
     * The fleet (or one client's) counters, the advisories and software affecting the most devices, and the time-to-fix histogram.
     */
    public function fleet(RmmPrincipal $who, ?int $clientId = null, int $limit = 20): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::SOFTWARE_VIEW);
        if ($err !== null) {
            return $err;
        }
        $scope = $this->visible($who);
        if ($clientId !== null) {
            if ($scope !== null && !in_array($clientId, $scope, true)) {
                return ActionResult::fail(404, 'not_found', 'Client not found.');
            }
            $scope = [$clientId];
        }

        return ActionResult::ok('ok', 200, 'ok', ['summary' => $this->read->fleetSummary($scope), 'top_advisories' => $this->read->topAdvisories($scope, $limit),
            'top_software' => $this->read->topSoftware($scope, $limit), 'ageing' => $this->read->ageing($scope)]);
    }

    /**
     * The computers behind one entry of the fleet's `top_software` (the software name): see {@see \RivetCore\Rmm\Read\UpdateDeviceList} for the shape. The same access as that
     * list; a name that nobody the caller may see has is the same 404 as one that does not exist.
     *
     * @param array{q:string,sort:string,dir:string,limit:int,offset:int,state:?string} $options {@see \RivetCore\Rmm\Read\UpdateDeviceList::options()}
     */
    public function softwareDevices(RmmPrincipal $who, string $software, array $options, ?int $clientId = null): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::SOFTWARE_VIEW);
        if ($err !== null) {
            return $err;
        }
        $scope = $this->visible($who);
        if ($clientId !== null && $clientId > 0) {
            $scope = $scope !== null && !in_array($clientId, $scope, true) ? [] : [$clientId];   // a client the caller may not see answers like an unknown name
        }
        $r = $software === '' || strlen($software) > 200 ? null : $this->read->softwareDevices($scope, $software, $options);
        if ($r === null) {
            return ActionResult::fail(404, 'not_found', 'No such software.');
        }

        return ActionResult::ok('ok', 200, 'ok', \RivetCore\Rmm\Read\UpdateDeviceList::answer($r, $options, 'vulnerability', $software));
    }

    /**
     * One device: counters, coverage and findings.
     *
     * @param array{status?:string,min_severity?:string,exploited?:bool} $filters
     */
    public function device(RmmPrincipal $who, int $deviceId, array $filters = [], int $limit = 500): ActionResult
    {
        [$dev, $err] = $this->deviceGate($who, $deviceId, RmmAbility::SOFTWARE_VIEW);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        $scope = $this->visible($who);

        return ActionResult::ok('ok', 200, 'ok', ['summary' => $this->read->deviceSummary($deviceId, $scope), 'findings' => $this->read->deviceFindings($deviceId, $filters, $scope, $limit) ?? []]);
    }

    public function advisory(RmmPrincipal $who, string $advisoryId): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::SOFTWARE_VIEW);
        if ($err !== null) {
            return $err;
        }
        $a = $this->read->advisoryDetail($advisoryId, $this->visible($who));

        return $a === null ? ActionResult::fail(404, 'not_found', 'Advisory not found.') : ActionResult::ok('ok', 200, 'ok', ['advisory' => $a]);
    }

    public function mutes(RmmPrincipal $who): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::SOFTWARE_VIEW);

        if ($err !== null) {
            return $err;
        }
        $scope = $this->visible($who);
        $rules = $this->read->mutes();
        if ($scope !== null) {
            // a limited user sees the global rules and the rules of the clients (and their devices) they can see, never another client's reasons
            $deviceClient = [];
            $rules = array_values(array_filter($rules, function (array $r) use ($scope, &$deviceClient): bool {
                if ($r['scope'] === 'global') {
                    return true;
                }
                if ($r['scope'] === 'client') {
                    return in_array((int) $r['scope_id'], $scope, true);
                }
                $id = (int) $r['scope_id'];
                $deviceClient[$id] ??= (int) (($this->devices->find($id)['client_id'] ?? 0));

                return in_array($deviceClient[$id], $scope, true);
            }));
        }

        return ActionResult::ok('ok', 200, 'ok', ['mutes' => $rules]);
    }

    /**
     * Mute a finding as a false positive or accept the risk until a date. A device or client rule needs access to that device or client.
     *
     * @param array<string,mixed> $in scope, scope_id, advisory_id?, software_name?, kind, reason, expires_at?
     */
    public function addMute(RmmPrincipal $who, array $in): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::SOFTWARE_MANAGE);
        if ($err !== null) {
            return $err;
        }
        $scope = (string) ($in['scope'] ?? 'global');
        $scopeId = (int) ($in['scope_id'] ?? 0);
        $client = 0;
        if ($scope === 'device') {
            $dev = $this->devices->find($scopeId);
            $client = $dev === null ? 0 : (int) $dev['client_id'];
            if ($dev === null || $this->authz->check($who->userId, RmmAbility::SOFTWARE_MANAGE, $client) !== null) {
                return ActionResult::fail(404, 'not_found', 'Device not found.');
            }
        } elseif ($scope === 'client') {
            $client = $scopeId;
            if ($this->authz->check($who->userId, RmmAbility::SOFTWARE_MANAGE, $client) !== null) {
                return ActionResult::fail(404, 'not_found', 'Client not found.');
            }
        } elseif ($this->visible($who) !== null) {
            return ActionResult::fail(403, 'forbidden', 'A rule for every client needs access to every client.');
        }
        [$id, $bad] = $this->service->mutes()->create($in, $who->userId);
        if ($id === null) {
            return ActionResult::fail(422, 'invalid', (string) $bad);
        }
        $this->audit->record('Vulnerability Rule Added', "User {$who->userId} added {$in['kind']} rule $id ($scope $scopeId).", $client, $id);
        $this->refresh($scope === 'device' ? $scopeId : null);

        return ActionResult::ok('Rule added.', 201, 'ok', ['id' => $id]);
    }

    public function deleteMute(RmmPrincipal $who, int $id): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::SOFTWARE_MANAGE);
        if ($err !== null) {
            return $err;
        }
        $r = $this->sql->one('SELECT scope, scope_id FROM rmm_vuln_mute WHERE id = ?', [$id]);
        if ($r === null) {
            return ActionResult::fail(404, 'not_found', 'Rule not found.');
        }
        $client = 0;
        if ($r['scope'] === 'device') {
            $dev = $this->devices->find((int) $r['scope_id']);
            $client = $dev === null ? 0 : (int) $dev['client_id'];
        } elseif ($r['scope'] === 'client') {
            $client = (int) $r['scope_id'];
        }
        if (($r['scope'] === 'global' && $this->visible($who) !== null) || ($r['scope'] !== 'global' && $this->authz->check($who->userId, RmmAbility::SOFTWARE_MANAGE, $client) !== null)) {
            return ActionResult::fail(404, 'not_found', 'Rule not found.');
        }
        $this->service->mutes()->delete($id);
        $this->audit->record('Vulnerability Rule Deleted', "User {$who->userId} deleted rule $id.", 0, $id);
        $this->refresh($r['scope'] === 'device' ? (int) $r['scope_id'] : null);

        return ActionResult::ok('Rule deleted.');
    }

    public function rescan(RmmPrincipal $who, int $deviceId): ActionResult
    {
        [$dev, $err] = $this->deviceGate($who, $deviceId, RmmAbility::SOFTWARE_MANAGE);
        if ($err !== null || $dev === null) {
            return $err ?? ActionResult::fail(404, 'not_found', 'Device not found.');
        }
        $r = $this->service->scanDevice($deviceId);
        $this->audit->record('Vulnerability Rescan', "User {$who->userId} rescanned device $deviceId.", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));

        return ActionResult::ok('ok', 200, 'ok', ['scan' => $r]);
    }

    /** Sync the feeds now (administrators; opens connections to the public feed hosts unless the feed mode is offline). */
    public function syncNow(RmmPrincipal $who): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::ADMIN);
        if ($err !== null) {
            return $err;
        }
        if ((int) $this->settings->limits()['vuln_feed_offline'] === 1) {
            return ActionResult::fail(409, 'offline', 'The feed mode is offline: import a bundle instead.');
        }
        $r = $this->service->sync();
        $this->audit->record('Vulnerability Feed Sync', "User {$who->userId} ran a feed sync.", 0, 0);

        return ActionResult::ok('ok', 200, 'ok', ['sync' => $r]);
    }

    /**
     * Import an offline bundle (administrators). An unsigned bundle is refused unless `$allowUnsigned`; allowing it is audited.
     *
     * @param list<string> $trustedKeys base64 Ed25519 public keys
     */
    public function importBundle(RmmPrincipal $who, string $path, bool $allowUnsigned = false, array $trustedKeys = []): ActionResult
    {
        $err = $this->roleGate($who, RmmAbility::ADMIN);
        if ($err !== null) {
            return $err;
        }
        try {
            $r = $this->service->bundle()->import($path, $allowUnsigned, $trustedKeys);
        } catch (\RuntimeException $e) {
            $this->audit->record('Vulnerability Bundle Refused', "User {$who->userId}: " . $e->getMessage(), 0, 0);

            return ActionResult::fail(422, 'invalid', $e->getMessage());
        }
        $this->audit->record($r['signed'] ? 'Vulnerability Bundle Imported' : 'Vulnerability Bundle Imported Unsigned', "User {$who->userId} imported a feed bundle ({$r['parts']} parts).", 0, 0);

        return ActionResult::ok('ok', 200, 'ok', ['import' => $r]);
    }

    /** Make the next housekeeping pass look at the devices a rule may have changed (one device: now). */
    private function refresh(?int $deviceId): void
    {
        if ($deviceId !== null) {
            $this->service->scanDevice($deviceId);

            return;
        }
        $this->sql->run('UPDATE rmm_vuln_device_state SET last_scanned_at = ?', ['2000-01-01 00:00:00']);
    }
}
