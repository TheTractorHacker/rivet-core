<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Technician;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Patch\PatchActions;
use RivetCore\Rmm\Read\AppDeviceSource;
use RivetCore\Rmm\Read\UpdateDeviceList;
use RivetCore\Rmm\Vuln\VulnActions;

/**
 * "Which computers are behind this row": one question for the three lists of the "apps to update" page, answered in one shape ({@see UpdateDeviceList}). `kind` says which list
 * the row belongs to and `key` is the row's key in it: `update` (the update id of a row of the fleet patch list), `vulnerability` (the software name of an entry of the vulnerable
 * software list) or `wazuh` (answered by the {@see AppDeviceSource} the security module hands to the module; without one, 422). Each kind has the access of its own list, in the
 * items and in the total, and an unknown key and one that only other clients' computers have are the same 404. Computers that cannot take the update now are listed and marked
 * (`blocked_by`), so the total is the number of the row.
 *
 * @api
 */
final class AppDevicesActions
{
    /** @param array<string,AppDeviceSource> $sources kind => source (only `wazuh` is taken from outside) */
    public function __construct(
        private readonly PatchActions $patches,
        private readonly VulnActions $vulns,
        private readonly RmmAuthorizer $authz,
        private readonly array $sources = [],
        private readonly ?\RivetCore\Rmm\Support\Sql $sql = null,
        private readonly ?\RivetCore\Contracts\AccessPolicyInterface $policy = null,
        private readonly ?\RivetCore\Rmm\Settings\RmmSettings $settings = null,
    ) {
    }

    /**
     * @param array<string,mixed> $query kind, key, client_id and the options of {@see UpdateDeviceList::options()}
     */
    public function devices(RmmPrincipal $who, array $query): ActionResult
    {
        $kind = $query['kind'] ?? null;
        if (!is_string($kind) || !in_array($kind, UpdateDeviceList::KINDS, true)) {
            return ActionResult::fail(422, 'invalid', 'kind must be one of ' . implode(', ', UpdateDeviceList::KINDS) . '.');
        }
        $source = $kind === 'wazuh' ? ($this->sources['wazuh'] ?? null) : null;
        // Core checks the `wazuh` switch itself before it asks the source (a switch that is off answers like a source that is not there)
        if ($kind === 'wazuh' && ($source === null || $this->settings === null || !$this->settings->featureOn('wazuh'))) {
            return ActionResult::fail(422, 'invalid', 'kind wazuh is not available here.');
        }
        $key = $query['key'] ?? null;
        if (!is_string($key) || $key === '') {
            return ActionResult::fail(422, 'invalid', 'key is required.');
        }
        if (isset($query['client_id']) && $query['client_id'] !== '' && (!is_string($query['client_id']) || !ctype_digit($query['client_id']) || strlen($query['client_id']) > 9)) {
            return ActionResult::fail(422, 'invalid', 'client_id must be a whole number.');
        }
        $client = isset($query['client_id']) && $query['client_id'] !== '' ? (int) $query['client_id'] : null;
        $states = match ($kind) {
            'update' => [...UpdateDeviceList::PATCH_STATES, 'all'],
            'vulnerability' => UpdateDeviceList::APP_STATES,
            default => $source->states(),
        };
        $o = UpdateDeviceList::options($query, $states);
        if (is_string($o)) {
            return ActionResult::fail(422, 'invalid', $o);
        }
        if ($kind === 'update') {
            return $this->patches->updateDevices($who, $key, $client, $o);
        }
        if ($kind === 'vulnerability') {
            return $this->vulns->softwareDevices($who, $key, $o, $client);
        }
        if (($denied = $this->authz->check($who->userId, RmmAbility::DEVICE_VIEW, 0)) !== null) {
            return ActionResult::fail(403, 'forbidden', $denied);
        }
        // and the Security right: the source is given only the clients the caller may see AND holds `security.view` on (never "all"), and a client outside them is the same 404
        $visible = $this->securityClients($who->userId, $client !== null && $client > 0 ? $client : null);
        if ($visible === []) {
            return ActionResult::fail(404, 'not_found', 'No such app.');
        }
        $r = $source->devices($who->userId, $visible, $key, $client !== null && $client > 0 ? $client : null, $o);
        if ($r === null) {
            return ActionResult::fail(404, 'not_found', 'No such app.');
        }
        return ActionResult::ok('ok', 200, 'ok', UpdateDeviceList::answer($r, $o, 'wazuh', $key, $r['data'] ?? []));
    }

    /**
     * The clients the source may be asked about: those the caller sees in the RMM and holds `security.view` on. A caller who sees every client is given every client that has
     * computers (not only the ones with rows in the Security tables: what only the source knows would be left out), so the answer never depends on what was synced locally.
     *
     * @return list<int>
     */
    private function securityClients(int $userId, ?int $clientId): array
    {
        $visible = $this->authz->visibleClientIds($userId);
        if ($clientId !== null) {
            $candidates = $visible === null || in_array($clientId, $visible, true) ? [$clientId] : [];
        } elseif ($visible !== null) {
            $candidates = array_values(array_unique(array_filter(array_map('intval', $visible), static fn (int $c): bool => $c > 0)));
        } else {
            $candidates = [];
            foreach ($this->sql?->all('SELECT DISTINCT client_id FROM endpoint_agent_devices WHERE client_id > 0 ORDER BY client_id') ?? [] as $r) {
                $candidates[] = (int) $r['client_id'];
            }
        }
        if ($this->policy === null) {
            return [];   // fail closed: without an access policy nobody is known to hold the Security right
        }

        return array_values(array_filter($candidates, fn (int $c): bool => $this->policy->can($userId, \RivetCore\Security\SecurityAbility::VIEW, 'client', $c)));
    }
}
