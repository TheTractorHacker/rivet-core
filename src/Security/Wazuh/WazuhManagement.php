<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecuritySystemActor;

/**
 * The actions Rivet takes on a client's Wazuh manager. Each checks the ability on `('client', $clientId)` with the edition's policy and is audited
 * (ids and names only, never a credential):
 *  - {@see syncAgents()} needs `security.manage`: maps agents to existing devices, creates no device, never links an ambiguous match.
 *  - {@see createGroup()} and {@see assignDeviceToGroup()} are manager-level and need `wazuh.manager.edit`. Whether a technician's change needs a
 *    second approval, and from which role, is configuration of the edition and is not decided here (Core only names the ability).
 * Every action needs the `wazuh` and `security_providers` switches on ($featureOn receives a switch name, e.g. `fn ($f) => $settings->featureOn($f)`); a
 * service built without one refuses everything (closed by default, like the other Security gates).
 * Group assignment is by device: the device must be linked to a Wazuh agent of this client, so one client can not touch another client's agent.
 *
 * @api
 */
final class WazuhManagement
{
    public const AUDIT_AGENTS_SYNCED = 'security.wazuh.agents_synced';
    public const AUDIT_GROUP_CREATED = 'security.wazuh.group_created';
    public const AUDIT_GROUP_ASSIGNED = 'security.wazuh.group_assigned';

    private readonly SecurityAccess $access;

    public function __construct(
        private readonly WazuhConnectionResolver $connections,
        private readonly WazuhTransport $transport,
        private readonly WazuhDeviceDirectory $directory,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        private readonly ?\Closure $featureOn = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    /** @throws WazuhException when there is no connection or Wazuh fails */
    public function syncAgents(int|SecuritySystemActor|null $actor, int $clientId): WazuhSyncResult
    {
        $this->requireSwitches();
        $this->access->require($actor, SecurityAbility::MANAGE, $clientId);
        $actorUserId = is_int($actor) ? $actor : null;
        $api = $this->api($clientId);
        $agents = $api->agents();
        $result = WazuhAgentMatcher::match($agents, $this->directory->candidates($clientId), $this->directory->links($clientId));
        foreach ($result->linked as $agentId => $deviceId) {
            $this->directory->link($clientId, $deviceId, (string) $agentId);
        }
        $this->audit->record(self::AUDIT_AGENTS_SYNCED, $actorUserId, 'client', $clientId, 'Wazuh agents synchronised', [
            'client_id' => $clientId,
            'linked' => count($result->linked),
            'already_linked' => count($result->alreadyLinked),
            'ambiguous' => count($result->ambiguous),
            'unmatched' => count($result->unmatched),
        ]);

        return $result;
    }

    /**
     * The manager's agents with the device each is linked to (null when none). Needs `security.view`.
     *
     * @return list<array{agent:WazuhAgent,device_id:?int}>
     * @throws WazuhException when there is no connection or Wazuh fails
     */
    public function agents(?int $actorUserId, int $clientId): array
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $links = $this->directory->links($clientId);

        return array_map(static fn (WazuhAgent $a): array => ['agent' => $a, 'device_id' => $links[$a->id] ?? null], $this->api($clientId)->agents());
    }

    /**
     * The manager's groups. Needs `security.view`.
     *
     * @return list<WazuhGroup>
     * @throws WazuhException when there is no connection or Wazuh fails
     */
    public function groups(?int $actorUserId, int $clientId): array
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return $this->api($clientId)->groups();
    }

    /** @throws WazuhException|\InvalidArgumentException */
    public function createGroup(?int $actorUserId, int $clientId, string $name): void
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::WAZUH_MANAGER_EDIT, $clientId);
        WazuhManagerClient::assertGroupName($name);
        $this->api($clientId)->createGroup($name);
        $this->audit->record(self::AUDIT_GROUP_CREATED, $actorUserId, 'client', $clientId, 'Wazuh group created', ['client_id' => $clientId, 'group' => $name]);
    }

    /** @throws WazuhException|\InvalidArgumentException */
    public function assignDeviceToGroup(?int $actorUserId, int $clientId, int $deviceId, string $group): void
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::WAZUH_MANAGER_EDIT, $clientId);
        WazuhManagerClient::assertGroupName($group);
        $agentId = array_search($deviceId, $this->directory->links($clientId), true);
        if ($agentId === false) {
            throw new \InvalidArgumentException('That device is not linked to a Wazuh agent of this client.');
        }
        $this->api($clientId)->assignAgentToGroup((string) $agentId, $group);
        $this->audit->record(self::AUDIT_GROUP_ASSIGNED, $actorUserId, 'client', $clientId, 'Wazuh agent assigned to a group', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => (string) $agentId, 'group' => $group]);
    }

    private function requireSwitches(): void
    {
        $on = $this->featureOn;
        if ($on === null || !$on('wazuh') || !$on('security_providers')) {
            throw new WazuhException('The Wazuh integration is switched off on this server.', WazuhException::REFUSED);
        }
    }

    private function api(int $clientId): WazuhManagerApi
    {
        $conn = $this->connections->resolve($clientId);
        if ($conn === null) {
            throw new WazuhException('Wazuh is not configured for this client.', WazuhException::REFUSED);
        }

        return new WazuhManagerClient($conn, $this->transport);
    }
}
