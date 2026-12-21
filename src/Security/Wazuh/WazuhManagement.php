<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecurityIntegrationStore;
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
        private readonly ?WazuhSyncStateStore $state = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    /**
     * Links agents to the client's devices. With a company-wide connection the manager's agents belong to several clients, so an agent is matched against
     * the devices of every served client and linked only when exactly one client has a single matching device; a name that fits devices of two clients is
     * reported as ambiguous and never linked. Agent ids are per manager, so only links under the same (global) connection count.
     *
     * The outcome is stored in `security_wazuh_sync_state` ({@see syncState()}) unless `$recordState` is false (the scheduled sync stores the whole run itself): the
     * counts under the client's own connection, or under the company-wide one (key 0) for a client that uses it. A failure to store never breaks the sync.
     *
     * @throws WazuhException when there is no connection or Wazuh fails
     */
    public function syncAgents(int|SecuritySystemActor|null $actor, int $clientId, bool $recordState = true): WazuhSyncResult
    {
        $this->requireSwitches();
        $this->access->require($actor, SecurityAbility::MANAGE, $clientId);
        $actorUserId = is_int($actor) ? $actor : null;
        $api = $this->api($clientId);
        $global = $this->usesGlobal($clientId);
        $scope = $global ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId;
        try {
            $agents = $api->agents();
        } catch (\Throwable $e) {
            if ($recordState) {
                $this->state?->recordFailure($scope, $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh sync failed.');
            }
            throw $e;
        }
        $company = null;
        if ($global) {
            $all = $this->matchGlobal($agents, $clientId);
            $r = $all[$clientId] ?? new WazuhSyncResult();
            // the host names of agents that fit no device may be another client's: this client sees how many, not which
            $result = new WazuhSyncResult($r->linked, $r->alreadyLinked, $r->ambiguous, array_map(static fn (string $_): string => '', $r->unmatched), count($agents));
            // the company-wide row counts what is linked now: other clients' agents only when they already are, this client's once it is
            $company = self::counts($all, $clientId);
        } else {
            $m = WazuhAgentMatcher::match($agents, $this->directory->candidates($clientId), $this->directory->links($clientId));
            $result = new WazuhSyncResult($m->linked, $m->alreadyLinked, $m->ambiguous, $m->unmatched, count($agents));
        }
        foreach ($result->linked as $agentId => $deviceId) {
            $this->directory->link($clientId, $deviceId, (string) $agentId);
        }
        $this->recordSync($actorUserId, $clientId, $result);
        if ($recordState) {
            $c = $company ?? self::counts([$clientId => $result], $clientId);
            $this->state?->recordSuccess($scope, count($agents), $c['matched'], $c['ambiguous'], $c['unmatched']);
        }

        return $result;
    }

    /**
     * Each agent once: how many of the manager's agents are linked to a device (already or by this pass), left for a person (ambiguous) or fit no device. `$linkNow`
     * is the one client whose new links count (the others' new links are not made by this pass); null counts every client's.
     *
     * @param array<int,WazuhSyncResult> $results client id => result
     * @return array{matched:int,ambiguous:int,unmatched:int}
     */
    private static function counts(array $results, ?int $linkNow): array
    {
        $matched = [];
        $ambiguous = [];
        $unmatched = 0;
        foreach ($results as $c => $r) {
            foreach ($r->alreadyLinked as $id) {
                $matched[(string) $id] = true;
            }
            if ($linkNow === null || $c === $linkNow) {
                foreach (array_keys($r->linked) as $id) {
                    $matched[(string) $id] = true;
                }
            }
            foreach (array_keys($r->ambiguous) as $id) {
                $ambiguous[(string) $id] = true;
            }
            $unmatched = max($unmatched, count($r->unmatched));   // the same agents for every client of one manager
        }

        return ['matched' => count($matched), 'ambiguous' => count(array_diff_key($ambiguous, $matched)), 'unmatched' => $unmatched];
    }

    /**
     * One pass for the company-wide connection: the manager's agents are read once and matched across every served client (see {@see syncAgents()}), then
     * linked. Needs `security.manage` (the system actor is accepted). Returns the result of each served client, keyed by client id. The outcome is stored once for
     * the connection under client id 0 in `security_wazuh_sync_state` (each agent counted once) unless `$recordState` is false.
     *
     * @return array<int,WazuhSyncResult>
     * @throws WazuhException when there is no company-wide connection or Wazuh fails
     */
    public function syncGlobalAgents(int|SecuritySystemActor|null $actor, bool $recordState = true): array
    {
        $this->requireSwitches();
        $scope = $this->connections instanceof WazuhGlobalScope ? $this->connections : null;
        $served = $scope?->servedClients() ?? [];
        if ($served === []) {
            throw new WazuhException('No company-wide Wazuh connection is enabled.', WazuhException::REFUSED);
        }
        foreach ($served as $c) {
            $this->access->require($actor, SecurityAbility::MANAGE, $c);
        }
        $actorUserId = is_int($actor) ? $actor : null;
        try {
            $agents = $this->api($served[0])->agents();
        } catch (\Throwable $e) {
            if ($recordState) {
                $this->state?->recordFailure(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh sync failed.');
            }
            throw $e;
        }
        $results = $this->matchGlobal($agents, null);
        foreach ($results as $clientId => $result) {
            foreach ($result->linked as $agentId => $deviceId) {
                $this->directory->link($clientId, $deviceId, (string) $agentId);
            }
            if ($result->linked !== []) {
                $this->recordSync($actorUserId, $clientId, $result);
            }
        }
        if ($recordState) {
            $c = self::counts($results, null);
            $this->state?->recordSuccess(SecurityIntegrationStore::GLOBAL_CLIENT_ID, count($agents), $c['matched'], $c['ambiguous'], $c['unmatched']);
        }

        return $results;
    }

    private function recordSync(?int $actorUserId, int $clientId, WazuhSyncResult $result): void
    {
        $this->audit->record(self::AUDIT_AGENTS_SYNCED, $actorUserId, 'client', $clientId, 'Wazuh agents synchronised', [
            'client_id' => $clientId,
            'linked' => count($result->linked),
            'already_linked' => count($result->alreadyLinked),
            'ambiguous' => count($result->ambiguous),
            'unmatched' => count($result->unmatched),
        ]);
    }

    /**
     * The result of the last sync as the caller may see it, or null when nothing was stored (or the `wazuh` switch is off). Needs `security.view` on the client
     * (client 0, the company-wide connection, is asked at the role level like the REST route's `scope=global`). Keyed by the connection's scope:
     *
     *  - client 0, or a client with a connection of its own: `scope` is `client` (own) or `global` (client 0), `client_id` the one asked for, and the whole row:
     *    `last_attempt_at`, `last_success_at` (UTC ISO 8601 or null), `agents_total`, `agents_matched`, `agents_ambiguous`, `agents_unmatched`, `findings_read`
     *    (null until a sync has succeeded), `last_error` (a short safe sentence or null).
     *  - a client that uses the company-wide connection: only what is its own. `scope` is `global`, the times and `last_error` are the company-wide row's, and
     *    `agents_matched` is the number of agents linked to this client's devices; `agents_total`, `agents_ambiguous`, `agents_unmatched` and `findings_read`
     *    are null, because they would show the other clients' numbers.
     *
     * @return array{scope:string,client_id:int,last_attempt_at:string,last_success_at:?string,agents_total:?int,agents_matched:?int,agents_ambiguous:?int,agents_unmatched:?int,findings_read:?int,last_error:?string}|null
     */
    public function syncState(?int $actorUserId, int $clientId): ?array
    {
        $on = $this->featureOn;
        if ($on === null || !$on('wazuh') || !$on('security_providers')) {
            return null;
        }
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        if ($this->state === null || $clientId < 0) {
            return null;
        }
        $shared = $this->usesGlobal($clientId);
        $row = $this->state->get($shared || $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId);
        if ($row === null) {
            return null;
        }
        if ($shared) {
            $row['agents_total'] = $row['agents_ambiguous'] = $row['agents_unmatched'] = $row['findings_read'] = null;
            $row['agents_matched'] = $row['last_success_at'] === null ? null : $this->state->linkedCount($clientId);
        }

        return ['scope' => $shared || $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? 'global' : 'client', 'client_id' => $clientId] + $row;
    }

    /** The resolver's company-wide scope, or null when its connections cannot be company-wide. */
    public function globalScope(): ?WazuhGlobalScope
    {
        return $this->connections instanceof WazuhGlobalScope ? $this->connections : null;
    }

    private function usesGlobal(int $clientId): bool
    {
        return $this->connections instanceof WazuhGlobalScope && $this->connections->usesGlobal($clientId);
    }

    /**
     * @param list<WazuhAgent> $agents
     * @return array<int,WazuhSyncResult> client id => result, for every client the company-wide connection serves (plus `$ensure`)
     */
    private function matchGlobal(array $agents, ?int $ensure): array
    {
        $clients = $this->connections instanceof WazuhGlobalScope ? $this->connections->servedClients() : [];
        if ($ensure !== null && !in_array($ensure, $clients, true)) {
            $clients[] = $ensure;
        }
        $cands = [];
        $links = [];
        $owner = [];
        foreach ($clients as $c) {
            $cands[$c] = $this->directory->candidates($c);
            $links[$c] = $this->directory->links($c);
            foreach ($links[$c] as $agentId => $_) {
                $owner[(string) $agentId] = $c;
            }
        }
        $linked = $already = $ambiguous = [];
        $unmatched = [];
        foreach ($agents as $a) {
            if (isset($owner[$a->id])) {
                $already[$owner[$a->id]][] = $a->id;
                continue;
            }
            $hitLinked = [];
            $hitAmbiguous = [];
            foreach ($clients as $c) {
                $r = WazuhAgentMatcher::match([$a], $cands[$c], $links[$c]);
                if ($r->linked !== []) {
                    $hitLinked[$c] = $r->linked[$a->id];
                } elseif ($r->ambiguous !== []) {
                    $hitAmbiguous[$c] = $r->ambiguous[$a->id];
                }
            }
            if (count($hitLinked) === 1 && $hitAmbiguous === []) {
                $c = (int) array_key_first($hitLinked);
                $linked[$c][$a->id] = $hitLinked[$c];
                $links[$c][$a->id] = $hitLinked[$c];   // the device is taken for the rest of this pass
                $owner[$a->id] = $c;
            } elseif ($hitLinked !== [] || $hitAmbiguous !== []) {
                foreach (array_keys($hitLinked + $hitAmbiguous) as $c) {
                    // only this client's own device ids: another client's ids must not reach this client's answer
                    $ambiguous[$c][$a->id] = $hitAmbiguous[$c] ?? [$hitLinked[$c]];
                }
            } else {
                $unmatched[$a->id] = $a->name;
            }
        }
        $out = [];
        foreach ($clients as $c) {
            $out[$c] = new WazuhSyncResult($linked[$c] ?? [], $already[$c] ?? [], $ambiguous[$c] ?? [], $unmatched, count($agents));
        }

        return $out;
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
        $agents = $this->api($clientId)->agents();
        if ($this->usesGlobal($clientId)) {
            // one manager serves several clients: a client sees only the agents linked to its own devices, never another client's host names
            $agents = array_values(array_filter($agents, static fn (WazuhAgent $a): bool => isset($links[$a->id])));
        }

        return array_map(static fn (WazuhAgent $a): array => ['agent' => $a, 'device_id' => $links[$a->id] ?? null], $agents);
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
            throw new WazuhException($this->connections instanceof WazuhConnectionDiagnostics ? $this->connections->whyMissing($clientId)[1] : 'Wazuh is not configured for this client.', WazuhException::REFUSED);
        }

        return new WazuhManagerClient($conn, $this->transport);
    }
}
