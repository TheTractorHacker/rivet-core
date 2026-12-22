<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\SecurityRoleResolver;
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
    public const AUDIT_DEVICE_UNLINKED = 'security.wazuh.device_unlinked';
    public const AUDIT_SUGGESTION_CONFIRMED = 'security.wazuh.suggestion_confirmed';
    public const AUDIT_SUGGESTION_REJECTED = 'security.wazuh.suggestion_rejected';
    public const AUDIT_GROUP_MAPPED = 'security.wazuh.group_mapped';

    private readonly SecurityAccess $access;

    public function __construct(
        private readonly WazuhConnectionResolver $connections,
        private readonly WazuhTransport $transport,
        private readonly WazuhDeviceDirectory $directory,
        private readonly SecurityAudit $audit = new SecurityAudit(),
        ?AccessPolicyInterface $policy = null,
        private readonly ?\Closure $featureOn = null,
        private readonly ?WazuhSyncStateStore $state = null,
        private readonly ?WazuhLinkStore $links = null,
        private readonly bool $autoMatchByName = false,
        private readonly ?SecurityRoleResolver $roles = null,
    ) {
        $this->access = new SecurityAccess($policy);
    }

    /**
     * Links agents to the client's devices. With a company-wide connection the manager's agents belong to several clients, so a host name alone does not decide
     * who owns an agent (see {@see matchGlobal()}): an agent is linked by itself only when the edition switched automatic name matching on (constructor argument
     * `$autoMatchByName`) and exactly one computer in the whole company has that name, or when a Wazuh group of the agent is mapped to a client
     * ({@see setGroupClient()}); otherwise the match is a suggestion that a person confirms ({@see suggestions()}). A name that fits devices of two clients is
     * reported as ambiguous and never linked. Agent ids are per manager: only links made by the same connection count (see {@see WazuhConnectionIdentity}), links of
     * another connection are ended, and links of agents that the manager no longer lists are pruned.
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
        $conn = $this->connection($clientId);
        $api = new WazuhManagerClient($conn, $this->transport);
        $global = $this->usesGlobal($clientId);
        $scope = $global ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId;
        // the company-wide row is the company-wide run's: a run for one client of it never writes it (only a client's own connection has a row of its own here)
        $recordState = $recordState && !$global;
        try {
            $agents = $api->agents();
        } catch (\Throwable $e) {
            if ($recordState) {
                $this->state?->recordFailure($scope, $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh sync failed.');
            }
            throw $e;
        }
        if ($global) {
            $all = $this->matchGlobal($agents, $clientId, $conn, [$clientId]);
            $r = $all[$clientId] ?? new WazuhSyncResult();
            // agents that fit no device may be another client's, and so may their number: this client's answer holds its own agents only (the fleet's size and ids stay with the administrator's company-wide run)
            $result = new WazuhSyncResult($r->linked, $r->alreadyLinked, $r->ambiguous, [], null);
        } else {
            $this->maintainLinks($clientId, $conn, $agents);
            $m = WazuhAgentMatcher::match($agents, $this->directory->candidates($clientId), $this->linksOf($clientId, $conn), $this->links?->rejectedPairs($conn->identity) ?? []);
            $result = new WazuhSyncResult($m->linked, $m->alreadyLinked, $m->ambiguous, $m->unmatched, count($agents));
        }
        $byId = self::byId($agents);
        foreach ($result->linked as $agentId => $deviceId) {
            $this->putLink($clientId, $deviceId, (string) $agentId, $conn, $byId[(string) $agentId] ?? null);
        }
        $this->recordSync($actorUserId, $clientId, $result, !$global);
        if ($recordState) {
            $c = self::counts([$clientId => $result], $clientId);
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
     * the connection under client id 0 in `security_wazuh_sync_state` (each agent counted once) unless `$recordState` is false. A user must be an administrator
     * (the `super_admin` role at the role level); the system actor is accepted.
     *
     * @return array<int,WazuhSyncResult>
     * @throws WazuhException when there is no company-wide connection or Wazuh fails
     */
    public function syncGlobalAgents(int|SecuritySystemActor|null $actor, bool $recordState = true): array
    {
        $this->requireSwitches();
        if (!$actor instanceof SecuritySystemActor) {
            // the company-wide connection serves every client: only an administrator may run it (the scheduler passes the system actor)
            $this->access->requireAdministrator($actor, SecurityIntegrationStore::GLOBAL_CLIENT_ID, $this->roles);
        }
        $scope = $this->connections instanceof WazuhGlobalScope ? $this->connections : null;
        $served = $scope?->servedClients() ?? [];
        if ($served === []) {
            throw new WazuhException('No company-wide Wazuh connection is enabled.', WazuhException::REFUSED);
        }
        foreach ($served as $c) {
            $this->access->require($actor, SecurityAbility::MANAGE, $c);
        }
        $actorUserId = is_int($actor) ? $actor : null;
        $conn = $this->connection($served[0]);
        try {
            $agents = (new WazuhManagerClient($conn, $this->transport))->agents();
        } catch (\Throwable $e) {
            if ($recordState) {
                $this->state?->recordFailure(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh sync failed.');
            }
            throw $e;
        }
        $results = $this->matchGlobal($agents, null, $conn, $served);
        $byId = self::byId($agents);
        foreach ($results as $clientId => $result) {
            foreach ($result->linked as $agentId => $deviceId) {
                $this->putLink($clientId, $deviceId, (string) $agentId, $conn, $byId[(string) $agentId] ?? null);
            }
            if ($result->linked !== []) {
                $this->recordSync($actorUserId, $clientId, $result, false);
            }
        }
        if ($recordState) {
            $c = self::counts($results, null);
            $this->state?->recordSuccess(SecurityIntegrationStore::GLOBAL_CLIENT_ID, count($agents), $c['matched'], $c['ambiguous'], $c['unmatched']);
        }

        return $results;
    }

    /** @param bool $ownManager false for a client of the company-wide connection: the manager's unmatched agents are the fleet's, not this client's, and are not stored in its audit row */
    private function recordSync(?int $actorUserId, int $clientId, WazuhSyncResult $result, bool $ownManager): void
    {
        $this->audit->record(self::AUDIT_AGENTS_SYNCED, $actorUserId, 'client', $clientId, 'Wazuh agents synchronised', [
            'client_id' => $clientId,
            'linked' => count($result->linked),
            'already_linked' => count($result->alreadyLinked),
            'ambiguous' => count($result->ambiguous),
        ] + ($ownManager ? ['unmatched' => count($result->unmatched)] : []));
    }

    /**
     * @param list<WazuhAgent> $agents
     * @return array<string,WazuhAgent>
     */
    private static function byId(array $agents): array
    {
        $out = [];
        foreach ($agents as $a) {
            $out[$a->id] = $a;
        }

        return $out;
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

    /**
     * The permission check of a sync, made before anything is claimed or written: the actor needs `security.manage` on the client; for the company-wide
     * connection (client 0) an administrator, and `security.manage` on every client it serves. The system actor is accepted.
     *
     * @throws \RivetCore\Contracts\AccessDenied
     * @throws WazuhException when the Wazuh switch is off
     */
    public function assertMaySync(int|SecuritySystemActor|null $actor, int $clientId): void
    {
        $this->requireSwitches();
        if ($clientId !== SecurityIntegrationStore::GLOBAL_CLIENT_ID) {
            $this->access->require($actor, SecurityAbility::MANAGE, $clientId);

            return;
        }
        if (!$actor instanceof SecuritySystemActor) {
            $this->access->requireAdministrator($actor, SecurityIntegrationStore::GLOBAL_CLIENT_ID, $this->roles);
        }
        foreach ($this->globalScope()?->servedClients() ?? [] as $c) {
            $this->access->require($actor, SecurityAbility::MANAGE, $c);
        }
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
     * Matches the manager's agents across every client the company-wide connection serves. An agent that is linked already (by this connection) stays with its
     * client. For the others, in this order:
     *
     *  1. A Wazuh group of the agent is mapped to a client ({@see setGroupClient()}): only that client's devices are considered, and one clean name match links.
     *     Groups mapped to different clients link nothing.
     *  2. The host name fits exactly one computer in the whole company (devices of every client count, also those of a client with a connection of its own):
     *     linked when automatic name matching is on, otherwise stored as a suggestion for a person ({@see suggestions()}) and reported as ambiguous.
     *  3. The name fits several computers, of one client or of several: ambiguous (suggestions for each candidate), never linked.
     *
     * @param list<WazuhAgent> $agents
     * @param list<int> $maintain the clients whose stale links are ended and pruned in this pass
     * @return array<int,WazuhSyncResult> client id => result, for every client the company-wide connection serves (plus `$ensure`)
     */
    private function matchGlobal(array $agents, ?int $ensure, WazuhConnection $conn, array $maintain): array
    {
        $clients = $this->connections instanceof WazuhGlobalScope ? $this->connections->servedClients() : [];
        if ($ensure !== null && !in_array($ensure, $clients, true)) {
            $clients[] = $ensure;
        }
        $cands = [];
        $links = [];
        $owner = [];
        foreach ($clients as $c) {
            if (in_array($c, $maintain, true)) {
                $this->maintainLinks($c, $conn, $agents);
            }
            $cands[$c] = $this->directory->candidates($c);
            $links[$c] = $this->linksOf($c, $conn);
            foreach ($links[$c] as $agentId => $_) {
                $owner[(string) $agentId] = $c;
            }
        }
        // computers of clients that are not served (they have a connection of their own) still count when asking "is this name unique in the company"
        $elsewhere = [];
        foreach ($this->links?->deviceClients() ?? [] as $c) {
            if (!in_array($c, $clients, true)) {
                foreach ($this->directory->candidates($c) as $d) {
                    $elsewhere[strtolower(rtrim(trim($d->hostname), '.'))] = true;
                }
            }
        }
        $map = $this->links?->groupMap() ?? [];
        $rejected = $this->links?->rejectedPairs($conn->identity) ?? [];   // what a person decided against stays decided
        $dups = WazuhAgentMatcher::duplicateNames($agents);
        $linked = $already = $ambiguous = [];
        $unmatched = [];
        $suggest = [];
        foreach ($agents as $a) {
            if (isset($owner[$a->id])) {
                $already[$owner[$a->id]][] = $a->id;
                continue;
            }
            $mapped = [];
            foreach ($a->groups as $g) {
                if (isset($map[$g])) {
                    $mapped[$map[$g]] = true;
                }
            }
            if ($mapped !== []) {
                $c = count($mapped) === 1 ? (int) array_key_first($mapped) : 0;
                $r = in_array($c, $clients, true) ? WazuhAgentMatcher::match([$a], $cands[$c], $links[$c], $rejected, $dups) : null;
                if ($r !== null && $r->linked !== []) {
                    $linked[$c][$a->id] = $r->linked[$a->id];
                    $links[$c][$a->id] = $r->linked[$a->id];
                    $owner[$a->id] = $c;
                } elseif ($r !== null && $r->ambiguous !== []) {
                    $ambiguous[$c][$a->id] = $r->ambiguous[$a->id];
                } else {
                    $unmatched[$a->id] = $a->name;
                }
                continue;
            }
            $hitLinked = [];
            $hitAmbiguous = [];
            foreach ($clients as $c) {
                $r = WazuhAgentMatcher::match([$a], $cands[$c], $links[$c], $rejected, $dups);
                if ($r->linked !== []) {
                    $hitLinked[$c] = $r->linked[$a->id];
                } elseif ($r->ambiguous !== []) {
                    $hitAmbiguous[$c] = $r->ambiguous[$a->id];
                }
            }
            $name = strtolower(rtrim(trim($a->name), '.'));
            $unique = count($hitLinked) === 1 && $hitAmbiguous === [] && !isset($elsewhere[$name]);
            if ($unique && $this->autoMatchByName) {
                $c = (int) array_key_first($hitLinked);
                $linked[$c][$a->id] = $hitLinked[$c];
                $links[$c][$a->id] = $hitLinked[$c];   // the device is taken for the rest of this pass
                $owner[$a->id] = $c;
            } elseif ($hitLinked !== [] || $hitAmbiguous !== []) {
                foreach (array_keys($hitLinked + $hitAmbiguous) as $c) {
                    // only this client's own device ids: another client's ids must not reach this client's answer
                    $ambiguous[$c][$a->id] = $hitAmbiguous[$c] ?? [$hitLinked[$c]];
                    foreach ($ambiguous[$c][$a->id] as $deviceId) {
                        $suggest[] = ['agent_id' => $a->id, 'agent_name' => $a->name, 'client_id' => $c, 'device_id' => (int) $deviceId];
                    }
                }
            } else {
                $unmatched[$a->id] = $a->name;
            }
        }
        // links that migration 0075 suspended: whoever the sync did not restore by itself is offered again, already filled in
        foreach ($this->links?->suspendedPairs($clients, $agents) ?? [] as $p) {
            $c = $p['client_id'];
            if (($linked[$c][$p['agent_id']] ?? null) === $p['device_id'] || isset($rejected[$p['agent_id'] . '|' . $p['device_id']]) || isset($owner[$p['agent_id']])) {
                continue;
            }
            $suggest[] = $p;
            $ambiguous[$c][$p['agent_id']] = array_values(array_unique([...($ambiguous[$c][$p['agent_id']] ?? []), $p['device_id']]));
        }
        $this->links?->recordSuggestions($conn->identity, $suggest);
        $out = [];
        foreach ($clients as $c) {
            $out[$c] = new WazuhSyncResult($linked[$c] ?? [], $already[$c] ?? [], $ambiguous[$c] ?? [], $unmatched, count($agents));
        }

        return $out;
    }

    /**
     * Ends the client's links that another connection made and the links of agents the manager no longer lists (when its list is certainly complete).
     *
     * @param list<WazuhAgent> $agents
     */
    private function maintainLinks(int $clientId, WazuhConnection $conn, array $agents): void
    {
        if ($this->links === null || $conn->identity === '') {
            return;
        }
        $this->links->purgeForeign($clientId, $conn->identity);
        $this->links->verifyBinding($clientId, $conn->identity, $agents);   // an agent id the manager gave to another machine is a new agent
        $this->links->pruneVanished($clientId, $conn->identity, array_map(static fn (WazuhAgent $a): string => $a->id, $agents));   // after several complete reads only; never on an empty list
    }

    /** @return array<string,int> agent id => device id of the links the connection made (links of another connection are not seen) */
    private function linksOf(int $clientId, ?WazuhConnection $conn): array
    {
        if ($this->links !== null && $conn !== null && $conn->identity !== '') {
            return $this->links->linksFor($clientId, $conn->identity);
        }

        return $this->directory->links($clientId);
    }

    private function putLink(int $clientId, int $deviceId, string $agentId, ?WazuhConnection $conn, ?WazuhAgent $agent = null): void
    {
        if ($this->links !== null && $conn !== null && $conn->identity !== '') {
            $this->links->link($clientId, $deviceId, $agentId, $conn->identity, $agent?->name, $agent?->registeredAt);

            return;
        }
        $this->directory->link($clientId, $deviceId, $agentId);
    }

    /**
     * The manager's agents with the device each is linked to (null when none). Needs `security.view`. A client that uses the company-wide connection sees only
     * the agents linked to its own devices.
     *
     * @return list<array{agent:WazuhAgent,device_id:?int}>
     * @throws WazuhException when there is no connection or Wazuh fails
     */
    public function agents(?int $actorUserId, int $clientId): array
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $conn = $this->connection($clientId);
        $links = $this->linksOf($clientId, $conn);
        $agents = (new WazuhManagerClient($conn, $this->transport))->agents();
        if ($this->usesGlobal($clientId)) {
            // one manager serves several clients: a client sees only the agents linked to its own devices, never another client's host names
            $agents = array_values(array_filter($agents, static fn (WazuhAgent $a): bool => isset($links[$a->id])));
        }

        return array_map(static fn (WazuhAgent $a): array => ['agent' => $a, 'device_id' => $links[$a->id] ?? null], $agents);
    }

    /**
     * The manager's groups. Needs `security.view`. A client that uses the company-wide connection sees only the groups its own linked agents are in, with
     * `agentCount` counting only those agents: not the other clients' group names, and not the fleet's size.
     *
     * @return list<WazuhGroup>
     * @throws WazuhException when there is no connection or Wazuh fails
     */
    public function groups(?int $actorUserId, int $clientId): array
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $conn = $this->connection($clientId);
        $client = new WazuhManagerClient($conn, $this->transport);
        if (!$this->usesGlobal($clientId)) {
            return $client->groups();
        }
        $links = $this->linksOf($clientId, $conn);
        $count = [];
        foreach ($client->agents() as $a) {
            if (isset($links[$a->id])) {
                foreach ($a->groups as $g) {
                    $count[$g] = ($count[$g] ?? 0) + 1;
                }
            }
        }
        ksort($count);

        return array_map(static fn (string $g, int $n): WazuhGroup => new WazuhGroup($g, $n), array_keys($count), array_values($count));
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
        if ($this->usesGlobal($clientId) && isset(($this->links?->groupMap() ?? [])[$group])) {
            // a mapped group decides which client owns the agents in it: on a shared manager only an administrator may move an agent into one
            $this->requireCompanyAdmin($actorUserId);
        }
        $conn = $this->connection($clientId);
        $agentId = array_search($deviceId, $this->linksOf($clientId, $conn), true);
        if ($agentId === false) {
            throw new \InvalidArgumentException('That device is not linked to a Wazuh agent of this client.');
        }
        (new WazuhManagerClient($conn, $this->transport))->assignAgentToGroup((string) $agentId, $group);
        $this->audit->record(self::AUDIT_GROUP_ASSIGNED, $actorUserId, 'client', $clientId, 'Wazuh agent assigned to a group', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => (string) $agentId, 'group' => $group]);
    }

    /**
     * Ends the link between a device and its Wazuh agent and resolves the Wazuh findings imported through it. The next sync links the agent again only by the
     * rules of the connection (a rejected suggestion is not offered again). Needs `security.manage` on the client. False when the device had no link.
     */
    public function unlinkDevice(?int $actorUserId, int $clientId, int $deviceId): bool
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        if ($this->links === null) {
            throw new WazuhException('Links cannot be changed on this server.', WazuhException::REFUSED);
        }
        $agent = $this->links->unlinkDevice($clientId, $deviceId);
        if ($agent === null) {
            return false;
        }
        $this->audit->record(self::AUDIT_DEVICE_UNLINKED, $actorUserId, 'client', $clientId, 'Wazuh agent unlinked from a device', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => $agent]);

        return true;
    }

    // ------------------------------------------------------------------ suggestions and group mapping of the company-wide connection

    /**
     * Name matches of the company-wide connection that wait for a person: one row per agent and candidate device. They show host names of every client, so they
     * need an administrator at the role level: `security.manage` and `wazuh.manager.edit` on client 0 and the `super_admin` role.
     *
     * @return list<array{id:int,agent_id:string,agent_name:string,client_id:int,device_id:int,device_hostname:?string,state:string,created_at:string}>
     */
    public function suggestions(?int $actorUserId, string $state = WazuhLinkStore::PENDING): array
    {
        $this->requireCompanyAdmin($actorUserId);
        if (!in_array($state, [WazuhLinkStore::PENDING, WazuhLinkStore::REJECTED], true)) {
            throw new \InvalidArgumentException('State is pending or rejected.');
        }

        return $this->links?->suggestions($state) ?? [];
    }

    /**
     * Links the agent of a suggestion to its device, as a person's decision (a name that fits several computers can be confirmed too, and so can a pair that was
     * rejected or unlinked before: a person changing their mind is the only thing that lifts such a decision). The suggestion must come
     * from the company-wide connection that is current now; the other suggestions for the same agent are removed. Same permissions as {@see suggestions()}.
     *
     * @throws WazuhException when the suggestion is unknown, old, or the agent is no longer on the manager
     */
    public function confirmSuggestion(?int $actorUserId, int $suggestionId): void
    {
        $this->requireCompanyAdmin($actorUserId);
        $row = $this->links?->suggestion($suggestionId);
        $served = $this->globalScope()?->servedClients() ?? [];
        if ($row === null || !in_array($row['state'], [WazuhLinkStore::PENDING, WazuhLinkStore::REJECTED], true) || $served === []) {
            throw new WazuhException('That suggestion does not exist any more.', WazuhException::REFUSED);
        }
        $conn = $this->connection($served[0]);
        if ($row['connection_key'] !== $conn->identity) {
            throw new WazuhException('That suggestion belongs to a connection that was replaced.', WazuhException::REFUSED);
        }
        $byId = self::byId((new WazuhManagerClient($conn, $this->transport))->agents());
        if (!isset($byId[$row['agent_id']])) {
            throw new WazuhException('That agent is not on the manager any more.', WazuhException::REFUSED);
        }
        $this->putLink($row['client_id'], $row['device_id'], $row['agent_id'], $conn, $byId[$row['agent_id']]);
        $this->links->consume($conn->identity, $row['agent_id']);
        $this->audit->record(self::AUDIT_SUGGESTION_CONFIRMED, $actorUserId, 'client', $row['client_id'], 'Wazuh agent match confirmed', ['client_id' => $row['client_id'], 'device_id' => $row['device_id'], 'agent_id' => $row['agent_id']]);
    }

    /** Declines a suggestion: that agent and device are not offered together again. Same permissions as {@see suggestions()}. False when it is not pending. */
    public function rejectSuggestion(?int $actorUserId, int $suggestionId): bool
    {
        $this->requireCompanyAdmin($actorUserId);
        $row = $this->links?->suggestion($suggestionId);
        if ($row === null || !$this->links->reject($suggestionId, $actorUserId)) {
            return false;
        }
        $this->audit->record(self::AUDIT_SUGGESTION_REJECTED, $actorUserId, 'client', $row['client_id'], 'Wazuh agent match rejected', ['client_id' => $row['client_id'], 'device_id' => $row['device_id'], 'agent_id' => $row['agent_id']]);

        return true;
    }

    /**
     * Maps a Wazuh group to a client (`null` removes the mapping): an agent in a mapped group is matched against that client's devices only, and a clean host
     * name match inside that client is linked without a person. Same permissions as {@see suggestions()}.
     *
     * @throws \InvalidArgumentException for a bad group name
     */
    public function setGroupClient(?int $actorUserId, string $group, ?int $clientId): void
    {
        $this->requireCompanyAdmin($actorUserId);
        WazuhManagerClient::assertGroupName($group);
        if ($clientId !== null && $clientId <= 0) {
            throw new \InvalidArgumentException('A group maps to a client or to none.');
        }
        $this->links?->setGroupClient($group, $clientId, $actorUserId);
        $this->audit->record(self::AUDIT_GROUP_MAPPED, $actorUserId, 'wazuh_group', 0, 'Wazuh group mapping changed', ['group' => $group, 'client_id' => $clientId]);
    }

    /**
     * @return array<string,int> Wazuh group name => client id. Same permissions as {@see suggestions()}.
     */
    public function groupClients(?int $actorUserId): array
    {
        $this->requireCompanyAdmin($actorUserId);

        return $this->links?->groupMap() ?? [];
    }

    private function requireCompanyAdmin(?int $actorUserId): void
    {
        $this->requireSwitches();
        $this->access->require($actorUserId, SecurityAbility::MANAGE, SecurityIntegrationStore::GLOBAL_CLIENT_ID);
        $this->access->require($actorUserId, SecurityAbility::WAZUH_MANAGER_EDIT, SecurityIntegrationStore::GLOBAL_CLIENT_ID);
        $this->access->requireAdministrator($actorUserId, SecurityIntegrationStore::GLOBAL_CLIENT_ID, $this->roles);
    }

    private function requireSwitches(): void
    {
        $on = $this->featureOn;
        if ($on === null || !$on('wazuh') || !$on('security_providers')) {
            throw new WazuhException('The Wazuh integration is switched off on this server.', WazuhException::REFUSED);
        }
    }

    private function connection(int $clientId): WazuhConnection
    {
        $conn = $this->connections->resolve($clientId);
        if ($conn === null) {
            throw new WazuhException($this->connections instanceof WazuhConnectionDiagnostics ? $this->connections->whyMissing($clientId)[1] : 'Wazuh is not configured for this client.', WazuhException::REFUSED);
        }

        return $conn;
    }

    private function api(int $clientId): WazuhManagerApi
    {
        return new WazuhManagerClient($this->connection($clientId), $this->transport);
    }
}
