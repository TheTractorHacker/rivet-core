<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Contracts\AccessDenied;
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
    public const AUDIT_LINK_RESTORED = 'security.wazuh.link_restored';
    public const AUDIT_LINK_DISCARDED = 'security.wazuh.link_discarded';
    public const AUDIT_CONNECTION_HELD = 'security.wazuh.connection_held';
    public const AUDIT_REBUILD_ACCEPTED = 'security.wazuh.rebuild_accepted';
    public const AUDIT_LINK_REFUSED = 'security.wazuh.link_refused';
    public const AUDIT_LINK_MANUAL = 'security.wazuh.link_manual';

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
        private readonly ?WazuhAgentSnapshotStore $snapshots = null,
        private readonly ?WazuhSlowMemory $slow = null,
        private readonly ?WazuhTransport $longTransport = null,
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
        $api = $this->longClient($conn);
        $global = $this->usesGlobal($clientId);
        $scope = $global ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId;
        // the company-wide row is the company-wide run's: a run for one client of it never writes it (only a client's own connection has a row of its own here)
        $recordState = $recordState && !$global;
        try {
            $agents = $api->agents();
            $this->snapshots?->write($conn->identity, $agents, $scope);
        } catch (\Throwable $e) {
            if ($recordState) {
                $this->state?->recordFailure($scope, $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh sync failed.');
            }
            throw $e;
        }
        $base = $global ? ($this->globalScope()?->servedClients() ?? [$clientId]) : [$clientId];
        // every run judges the whole connection (what "many" is measured against, and which identities changed), never one client's slice of it
        $held = $this->maintain($scope, $base, $base, $conn, $agents, $actorUserId);
        if ($held) {
            // many links changed at once: nothing is changed, linked or offered until an administrator accepts it
            $ready = $this->readableOf($clientId, $conn, $agents);
            $result = new WazuhSyncResult([], array_keys($ready['links']), [], [], $global ? null : count($agents), count($ready['waiting']));
        } elseif ($global) {
            $all = $this->matchGlobal($agents, $clientId, $conn);
            $r = $all[$clientId] ?? new WazuhSyncResult();
            // a link whose agent is another computer now (ids handed out again) is neither shown nor counted: the whole connection's run deals with it
            $ready = $this->readableOf($clientId, $conn, $agents);
            // agents that fit no device may be another client's, and so may their number: this client's answer holds its own agents only (the fleet's size and ids stay with the administrator's company-wide run)
            $result = new WazuhSyncResult($r->linked, array_values(array_filter($r->alreadyLinked, static fn (string $id): bool => isset($ready['links'][$id]))), $r->ambiguous, [], null, count($ready['waiting']));
        } else {
            $active = $this->linksOf($clientId, $conn);
            $m = WazuhAgentMatcher::match($agents, $this->directory->candidates($clientId), $this->linksOf($clientId, $conn, true), $this->links?->rejectedPairs($conn->identity) ?? [], null, $this->replaceable($clientId, $conn));
            // an agent whose link is hidden for a changed identity is neither matched nor unmatched: it waits for a person
            $ready = $this->readableOf($clientId, $conn, $agents);
            $result = new WazuhSyncResult($m->linked, array_values(array_filter($m->alreadyLinked, static fn (string $id): bool => isset($active[$id]) && isset($ready['links'][$id]))), $m->ambiguous, $m->unmatched, count($agents), count($ready['waiting']));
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
            $agents = $this->longClient($conn)->agents();
            $this->snapshots?->write($conn->identity, $agents, SecurityIntegrationStore::GLOBAL_CLIENT_ID);
        } catch (\Throwable $e) {
            if ($recordState) {
                $this->state?->recordFailure(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh sync failed.');
            }
            throw $e;
        }
        $held = $this->maintain(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $served, $served, $conn, $agents, $actorUserId);
        $results = $held ? array_map(fn (int $c): WazuhSyncResult => new WazuhSyncResult([], array_keys($this->readableOf($c, $conn, $agents)['links']), [], [], count($agents), count($this->readableOf($c, $conn, $agents)['waiting'])), array_combine($served, $served)) : $this->matchGlobal($agents, null, $conn);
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
     * Added to every answer: `hidden_links`, `findings_hidden` and `missing_agents` (what is not shown or not covered, see {@see hiddenCounts()}; for client 0 over
     * every client the connection serves), `kinds` (per kind of finding: `ok`, or why it is not read or not resolved) and `hold` (null, or `{reason, since, count}`
     * when many links changed at once and an administrator must accept it; for a client of the company-wide connection `count` is 0).
     *
     * @return array{scope:string,client_id:int,last_attempt_at:string,last_success_at:?string,agents_total:?int,agents_matched:?int,agents_ambiguous:?int,agents_unmatched:?int,findings_read:?int,last_error:?string,kinds:?array<string,string>,hold:?array{reason:string,since:string,count:int},hidden_links:int,findings_hidden:int,missing_agents:int,waiting_for_full_sync:int}|null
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
            if ($row['hold'] !== null) {
                $row['hold']['count'] = 0;   // how many links changed says how big the fleet is
            }
        }
        $row['waiting_for_full_sync'] = $this->state->waiting($shared ? $clientId : ($clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? 0 : $clientId));
        $row += $this->state->hiddenCounts($clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? ($this->globalScope()?->servedClients() ?? []) : [$clientId]);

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
     * @return array<int,WazuhSyncResult> client id => result, for every client the company-wide connection serves (plus `$ensure`)
     */
    private function matchGlobal(array $agents, ?int $ensure, WazuhConnection $conn): array
    {
        $clients = $this->connections instanceof WazuhGlobalScope ? $this->connections->servedClients() : [];
        if ($ensure !== null && !in_array($ensure, $clients, true)) {
            $clients[] = $ensure;
        }
        $cands = [];
        $links = [];
        $owner = [];
        $repl = [];
        $heldAgents = [];
        foreach ($clients as $c) {
            $cands[$c] = $this->directory->candidates($c);
            $active = $this->linksOf($c, $conn);
            $links[$c] = $this->linksOf($c, $conn, true);   // a link hidden for a changed identity still holds its agent and its computer
            $repl[$c] = $this->replaceable($c, $conn);
            foreach ($active as $agentId => $_) {
                $owner[(string) $agentId] = $c;
            }
            foreach (array_diff_key($links[$c], $active) as $agentId => $_) {
                $heldAgents[(string) $agentId] = true;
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
            if (isset($heldAgents[$a->id])) {
                continue;   // hidden until a person restores or discards it: not matched, not unmatched
            }
            $mapped = [];
            foreach ($a->groups as $g) {
                if (isset($map[$g])) {
                    $mapped[$map[$g]] = true;
                }
            }
            if ($mapped !== []) {
                $c = count($mapped) === 1 ? (int) array_key_first($mapped) : 0;
                $r = in_array($c, $clients, true) ? WazuhAgentMatcher::match([$a], $cands[$c], $links[$c], $rejected, $dups, $repl[$c]) : null;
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
                $r = WazuhAgentMatcher::match([$a], $cands[$c], $links[$c], $rejected, $dups, $repl[$c]);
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
            if (($linked[$c][$p['agent_id']] ?? null) === $p['device_id'] || isset($rejected[$p['agent_id'] . '|' . $p['device_id']]) || isset($rejected['name:' . strtolower(rtrim(trim($p['agent_name']), '.')) . '|' . $p['device_id']]) || isset($owner[$p['agent_id']])) {
                continue;
            }
            $suggest[] = $p;
            $ambiguous[$c][$p['agent_id']] = array_values(array_unique([...($ambiguous[$c][$p['agent_id']] ?? []), $p['device_id']]));
        }
        $this->links?->recordSuggestions($conn->identity, $suggest);
        $this->links?->dropStaleSuggestions($conn->identity, $agents);   // a name the manager lists twice is not offered: a confirm would be refused
        $out = [];
        foreach ($clients as $c) {
            $out[$c] = new WazuhSyncResult($linked[$c] ?? [], $already[$c] ?? [], $ambiguous[$c] ?? [], $unmatched, count($agents));
        }

        return $out;
    }

    /**
     * Keeps the links of a connection honest after a **complete** agent read, and tells whether the connection is held:
     *  - links of another connection are ended (a person changed the connection);
     *  - a link whose agent is not the one it was made with (another registration instant) is hidden, not ended ({@see WazuhLinkStore::bindingChanges()});
     *  - an agent that stayed missing for several reads over a day has its link ended **without resolving anything**;
     *  - when 3 or more links and more than 20 percent of the connection's would change at once, nothing is changed: the manager looks restored or rebuilt, the
     *    connection is held (`security_wazuh_sync_state.hold_*`), the administrator is told once (audit `security.wazuh.connection_held` and the sync note) and
     *    {@see acceptRebuild()} is the one action that takes the new state. A hold also ends by itself when the manager is back to what the links say.
     *
     * @param list<int> $clients the clients maintained now
     * @param list<int> $base every client of the connection (what "many" is measured against)
     * @param list<WazuhAgent> $agents
     * @return bool true when the connection is held
     */
    private function maintain(int $scope, array $clients, array $base, WazuhConnection $conn, array $agents, ?int $actorUserId): bool
    {
        if ($this->links === null || $conn->identity === '') {
            return false;
        }
        $key = $conn->identity;
        foreach ($clients as $c) {
            $this->links->purgeForeign($c, $key);
        }
        $this->links->dropStaleSuggestions($key, $agents);   // a suggestion for an agent that is another computer now (or whose name is listed twice) is no longer offered
        $identity = $this->links->bindingChanges($clients, $key, $agents);
        $present = array_map(static fn (WazuhAgent $a): string => $a->id, $agents);
        $due = [];
        foreach ($clients as $c) {
            foreach ($this->links->trackMissing($c, $key, $present) as $agentId) {
                $due[] = ['client_id' => $c, 'agent_id' => $agentId];
            }
        }
        $n = count($identity) + count($due);
        $held = $this->state?->hold($scope) !== null;
        if ($n >= WazuhLinkStore::HOLD_MIN_LINKS && $n * 100 > WazuhLinkStore::HOLD_PERCENT * max(1, $this->links->activeCount($base, $key))) {
            if ($this->state?->setHold($scope, 'rebuilt', $n) ?? true) {
                $this->audit->record(self::AUDIT_CONNECTION_HELD, $actorUserId, 'client', $scope, 'Wazuh connection held: many agent links changed at once', ['scope' => $scope, 'links' => $n, 'reason' => 'the manager looks restored or rebuilt']);
            }

            return true;
        }
        if ($held) {
            if ($n > 0) {
                return true;   // still held until an administrator accepts it
            }
            $this->state->clearHold($scope);   // the manager is back to what the links say
        }
        foreach ($clients as $c) {
            $this->links->suspendIdentity($c, array_values(array_map(static fn (array $r): string => $r['agent_id'], array_filter($identity, static fn (array $r): bool => $r['client_id'] === $c))));
            $this->links->endMissing($c, array_values(array_map(static fn (array $r): string => $r['agent_id'], array_filter($due, static fn (array $r): bool => $r['client_id'] === $c))));
        }

        return false;
    }

    /**
     * The shared answer to "which agents of this client may be read now": its active links minus those whose agent on the manager is not the one the link was made
     * with ({@see WazuhLinkStore::readable()}). Read-only. Every reader that goes by a linked agent id uses it.
     *
     * @param list<WazuhAgent> $agents
     * @return array{links:array<string,int>,waiting:list<array{agent_id:string,device_id:int}>}
     */
    private function readableOf(int $clientId, ?WazuhConnection $conn, array $agents): array
    {
        if ($this->links !== null && $conn !== null && $conn->identity !== '') {
            return $this->links->readable($clientId, $conn->identity, $agents);
        }

        return ['links' => $this->linksOf($clientId, $conn), 'waiting' => []];
    }

    /** @return list<int> the devices whose link is to an agent that is missing from the manager: a present agent may take them over */
    private function replaceable(int $clientId, WazuhConnection $conn): array
    {
        return $this->links === null || $conn->identity === '' ? [] : array_values($this->links->missingLinks($clientId, $conn->identity));
    }

    /** @return array<string,int> agent id => device id of the links the connection made (links of another connection are not seen) */
    private function linksOf(int $clientId, ?WazuhConnection $conn, bool $withHeld = false): array
    {
        if ($this->links !== null && $conn !== null && $conn->identity !== '') {
            return $this->links->linksFor($clientId, $conn->identity, $withHeld);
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
        $agents = (new WazuhManagerClient($conn, $this->transport))->agents();
        $links = $this->readableOf($clientId, $conn, $agents)['links'];   // an agent that is another computer now is not this client's to see
        if ($this->usesGlobal($clientId)) {
            // one manager serves several clients: a client sees only the agents linked to its own devices, never another client's host names
            $agents = array_values(array_filter($agents, static fn (WazuhAgent $a): bool => isset($links[$a->id])));
        }

        return array_map(static fn (WazuhAgent $a): array => ['agent' => $a, 'device_id' => $links[$a->id] ?? null], $agents);
    }

    /** A manual refresh within this many seconds of the stored read is answered from it (the manager is not asked again and again). */
    public const REFRESH_MIN_SECONDS = 15;

    /** After a failed live read the manager is not asked again for this long (a refused sign-in: {@see AUTH_PAUSE_SECONDS}). */
    public const FAILED_PAUSE_SECONDS = 60;
    public const AUTH_PAUSE_SECONDS = 300;

    /**
     * The agents of several clients in one answer, for the "Managed agents" page: the manager is asked **at most once per connection** (and not at all when the
     * last sync stored its list, {@see WazuhAgentSnapshotStore}), however many clients share the connection. `$refresh` asks the manager live (answered from the
     * stored list when that is younger than {@see REFRESH_MIN_SECONDS}); a connection that does not answer is shown from its stored list with its age and an `error`.
     *
     * The same rules as {@see agents()} and {@see groups()} hold for each client: `security.view` on the client (a client the caller may not see is left out, as
     * is one without a Wazuh connection), {@see readableOf()} decides which agents are the client's (a waiting, hidden or suspended link shows nothing), a client
     * of the company-wide connection sees only the agents linked to its own devices, and its groups and counts come from those agents only. An administrator also
     * gets `unlinked` (agents of a company-wide connection that no client's link owns, with name and address) and `all_groups` (every group with the fleet's
     * count); nobody else ever sees an agent of nobody they may see.
     *
     * @param list<int> $clientIds the clients to read (the caller's visible ones)
     * @return array{
     *   connections:list<array{scope:int,clients:list<int>,read_at:?\DateTimeImmutable,age_seconds:?int,live:bool,stored:bool,error:?string,waiting:int,complete:bool,agents_total:?int,paused_until:?\DateTimeImmutable}>,
     *   items:list<array{client_id:int,agent:WazuhAgent,device_id:?int}>,
     *   groups:list<WazuhGroup>,
     *   unlinked:?list<WazuhAgent>,
     *   all_groups:?list<WazuhGroup>
     * }
     * @throws WazuhException when the Wazuh switches are off
     */
    public function agentOverview(?int $actorUserId, array $clientIds, bool $refresh = false): array
    {
        $this->requireSwitches();
        $byKey = [];   // connection identity => ['conn' => WazuhConnection, 'clients' => list<int>, 'global' => bool]
        foreach (array_values(array_unique(array_filter(array_map('intval', $clientIds), static fn (int $c): bool => $c > 0))) as $c) {
            try {
                $this->access->require($actorUserId, SecurityAbility::VIEW, $c);
                $conn = $this->connections->resolve($c);
            } catch (AccessDenied|WazuhException) {
                continue;
            }
            if ($conn === null) {
                continue;
            }
            $k = $conn->identity !== '' ? $conn->identity : 'client:' . $c;
            $byKey[$k]['conn'] = $conn;
            $byKey[$k]['global'] = $this->usesGlobal($c);
            $byKey[$k]['clients'][] = $c;
        }
        $isAdmin = true;
        try {
            $this->access->requireAdministrator($actorUserId, SecurityIntegrationStore::GLOBAL_CLIENT_ID, $this->roles);
        } catch (\Throwable) {
            $isAdmin = false;
        }
        $out = ['connections' => [], 'items' => [], 'groups' => [], 'unlinked' => $isAdmin ? [] : null, 'all_groups' => $isAdmin ? [] : null];
        $groups = [];
        $allGroups = [];
        $now = time();
        foreach ($byKey as $key => $c) {
            /** @var WazuhConnection $conn */
            $conn = $c['conn'];
            $key = $conn->identity;
            $stored = $key !== '' ? $this->snapshots?->read($key) : null;
            $agents = $stored === null ? null : $stored['agents'];
            $readAt = $stored === null ? null : $stored['read_at'];
            $complete = $stored === null || $stored['complete'];
            $total = $stored === null ? null : $stored['total'];
            $live = false;
            $error = null;
            $pausedUntil = null;
            $young = $readAt !== null && $now - $readAt->getTimestamp() < self::REFRESH_MIN_SECONDS;
            if ($agents === null || ($refresh && !$young)) {
                $pause = $key !== '' ? $this->slow?->note('live:' . $key) : null;
                if ($pause !== null) {
                    // a live read failed a moment ago (a refused sign-in waits longer): the manager is not asked again, the stored list is shown
                    $pausedUntil = $pause['until'];
                    $error = ($pause['reason'] === 'auth' ? 'The manager refused the credentials. ' : 'The manager did not give its list a moment ago. ') . 'It is not asked again until ' . $pause['until']->format('H:i') . ' UTC.';
                } elseif ($this->snapshots !== null && !$this->snapshots->lock($key, $agents === null ? 5 : 0)) {
                    // somebody else is reading it right now: this request shows what is stored
                    $stored = $this->snapshots->read($key);
                    $agents = $stored === null ? null : $stored['agents'];
                    $readAt = $stored === null ? null : $stored['read_at'];
                    $complete = $stored === null || $stored['complete'];
                    $total = $stored === null ? null : $stored['total'];
                    $error = $agents === null ? 'The list is being read by someone else. Try again in a moment.' : null;
                } else {
                    try {
                        $again = $key !== '' ? $this->snapshots?->read($key) : null;   // a list stored while this request waited for the lock
                        if ($again !== null && $agents !== null && $now - $again['read_at']->getTimestamp() < self::REFRESH_MIN_SECONDS) {
                            [$agents, $readAt, $complete, $total] = [$again['agents'], $again['read_at'], $again['complete'], $again['total']];
                        } else {
                            $agents = (new WazuhManagerClient($conn, $this->transport))->agents();
                            $readAt = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
                            $live = true;
                            $complete = true;
                            $total = count($agents);
                            $this->snapshots?->write($key, $agents, $c['global'] ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $c['clients'][0]);
                            if ($key !== '') {
                                $this->slow?->clear('live:' . $key);
                            }
                        }
                    } catch (\Throwable $e) {
                        $code = $e instanceof WazuhException ? $e->getCode() : 0;
                        $error = $e instanceof WazuhException ? $e->getMessage() : 'The Wazuh manager did not answer.';
                        if ($key !== '' && $code !== WazuhException::SKIPPED && !($e instanceof WazuhException && !$e->fullShare)) {
                            // not asked again for a while: a refused sign-in is not tried again and again (the manager may block our address)
                            $secs = $code === WazuhException::AUTH ? self::AUTH_PAUSE_SECONDS : self::FAILED_PAUSE_SECONDS;
                            $this->slow?->mark('live:' . $key, $secs, $code === WazuhException::AUTH ? 'auth' : 'failed');
                            $error .= ' It is not asked again for ' . intdiv($secs, 60) . ' minute' . ($secs >= 120 ? 's' : '') . '.';
                        }
                    } finally {
                        $this->snapshots?->unlock($key);
                    }
                }
            }
            if ($error === null && $readAt !== null && !$live && $this->state !== null) {
                // the list is the stored one: if the last sync of this connection failed, say so (the age alone does not tell why it is old)
                $st = $this->state->get($c['global'] ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $c['clients'][0]);
                if ($st !== null && $st['last_error'] !== null && ($st['last_success_at'] === null || $st['last_attempt_at'] > $st['last_success_at'])) {
                    $error = 'The last sync failed: ' . $st['last_error'];
                }
            }
            $waiting = 0;
            $linkedAny = [];
            if ($agents !== null) {
                $byId = self::byId($agents);
                foreach ($c['clients'] as $client) {
                    $ready = $this->readableOf($client, $conn, $agents);
                    $waiting += count($ready['waiting']);
                    $links = $ready['links'];
                    foreach ($agents as $a) {
                        if (isset($links[$a->id])) {
                            $out['items'][] = ['client_id' => $client, 'agent' => $a, 'device_id' => $links[$a->id]];
                            foreach ($a->groups as $g) {
                                $groups[$g] = ($groups[$g] ?? 0) + 1;
                            }
                        } elseif (!$c['global']) {
                            $out['items'][] = ['client_id' => $client, 'agent' => $a, 'device_id' => null];   // a client's own manager: all its agents, as agents() lists them
                            foreach ($a->groups as $g) {
                                $groups[$g] = ($groups[$g] ?? 0) + 1;
                            }
                        }
                    }
                }
                if ($isAdmin && $c['global']) {
                    // what no client owns: every readable link of every client the connection serves (also those the caller did not ask for) takes its agent out
                    foreach ($this->globalScope()?->servedClients() ?? $c['clients'] as $served) {
                        $linkedAny += $this->readableOf($served, $conn, $agents)['links'];
                    }
                    foreach ($byId as $id => $a) {
                        if (!isset($linkedAny[$id])) {
                            $out['unlinked'][] = $a;
                        }
                    }
                    foreach ($agents as $a) {
                        foreach ($a->groups as $g) {
                            $allGroups[$g] = ($allGroups[$g] ?? 0) + 1;
                        }
                    }
                }
            }
            if (!$complete) {
                $error = ($error === null ? '' : $error . ' ') . 'The stored list is not complete: the manager has ' . (int) $total . ' agents and only the first ' . WazuhAgentSnapshotStore::MAX_AGENTS . ' are kept. Refresh to read the whole list.';
            }
            $out['connections'][] = [
                'scope' => $c['global'] ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $c['clients'][0],
                'clients' => $c['clients'],
                'read_at' => $agents === null ? null : $readAt,
                'age_seconds' => $agents === null || $readAt === null ? null : max(0, $now - $readAt->getTimestamp()),
                'live' => $live,
                'stored' => $agents !== null && !$live,
                'error' => $error,
                'waiting' => $waiting,
                'complete' => $complete,
                'agents_total' => $total,
                'paused_until' => $pausedUntil,
            ];
        }
        ksort($groups);
        ksort($allGroups);
        $out['groups'] = array_map(static fn (string $g, int $n): WazuhGroup => new WazuhGroup($g, $n), array_keys($groups), array_values($groups));
        if ($isAdmin) {
            $out['all_groups'] = array_map(static fn (string $g, int $n): WazuhGroup => new WazuhGroup($g, $n), array_keys($allGroups), array_values($allGroups));
        }

        return $out;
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
        $all = $client->agents();
        $links = $this->readableOf($clientId, $conn, $all)['links'];
        $count = [];
        foreach ($all as $a) {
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
        $api = new WazuhManagerClient($conn, $this->transport);
        $ready = $this->readableOf($clientId, $conn, $api->agents());
        $agentId = array_search($deviceId, $ready['links'], true);
        if ($agentId === false) {
            foreach ($ready['waiting'] as $w) {
                if ($w['device_id'] === $deviceId) {
                    throw new WazuhException('The agent of this device changed on the manager. It waits for a full sync.', WazuhException::REFUSED);
                }
            }
            throw new \InvalidArgumentException('That device is not linked to a Wazuh agent of this client.');
        }
        $api->assignAgentToGroup((string) $agentId, $group);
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
        $agent = $this->links->unlinkDevice($clientId, $deviceId, $this->currentKey($clientId));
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
     * One page: `$limit` rows (at most 500) with an id above `$afterId`, in id order; the next page starts after the last id.
     *
     * @return list<array{id:int,agent_id:string,agent_name:string,client_id:int,device_id:int,device_hostname:?string,state:string,created_at:string,current_agent_name:?string,current_agent_ip:?string,current_agent_state:string}>
     */
    public function suggestions(?int $actorUserId, string $state = WazuhLinkStore::PENDING, int $limit = 500, int $afterId = 0): array
    {
        $this->requireCompanyAdmin($actorUserId);
        if (!in_array($state, [WazuhLinkStore::PENDING, WazuhLinkStore::REJECTED], true)) {
            throw new \InvalidArgumentException('State is pending or rejected.');
        }

        $served = $this->globalScope()?->servedClients() ?? [];

        return $this->withCurrentAgent($this->links?->suggestions($state, max(1, min(500, $limit)), $served === [] ? null : $this->connection($served[0])->identity, $afterId) ?? []);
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
        if ($row === null || !in_array($row['state'], [WazuhLinkStore::PENDING, WazuhLinkStore::REJECTED], true)) {
            throw new WazuhException('That suggestion does not exist any more.', WazuhException::REFUSED);
        }
        // the connection that made it: the company-wide one for a client that uses it, else the client's own (a pair that was unlinked there can be linked again)
        $served = $this->globalScope()?->servedClients() ?? [];
        try {
            $conn = $this->connection(in_array($row['client_id'], $served, true) ? $served[0] : $row['client_id']);
        } catch (WazuhException) {
            $conn = null;
        }
        if ($conn === null) {
            throw new WazuhException('That suggestion does not exist any more.', WazuhException::REFUSED);
        }
        if ($row['connection_key'] !== $conn->identity) {
            throw new WazuhException('That suggestion belongs to a connection that was replaced.', WazuhException::REFUSED);
        }
        $byId = self::byId((new WazuhManagerClient($conn, $this->transport))->agents());
        if (!isset($byId[$row['agent_id']])) {
            throw new WazuhException('That agent is not on the manager any more.', WazuhException::REFUSED);
        }
        // a suggestion made before a rebuild may name an agent id that belongs to another computer now: the name it was made for (the computer's host name for an
        // older suggestion that stored none) must be the agent's name, listed once, and the address rule holds
        $expected = $row['agent_name'];
        if (WazuhLinkStore::norm($expected) === '') {
            foreach ($this->directory->candidates($row['client_id']) as $d) {
                if ($d->deviceId === $row['device_id']) {
                    $expected = $d->hostname;
                }
            }
        }
        $why = $this->bindProblem($row['client_id'], $row['device_id'], $expected, $byId[$row['agent_id']], array_values($byId));
        if ($why !== null) {
            $this->refuse($actorUserId, $row['client_id'], $row['device_id'], $row['agent_id'], 'confirm', $why);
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

    // ------------------------------------------------------------------ hidden links, the held connection

    /**
     * What is hidden or not covered for one client, as numbers only (no agent, no computer, no name): `hidden_links` suspended links that wait for a person,
     * `findings_hidden` the open findings behind them, `missing_agents` linked agents the manager did not list in the last complete read. Needs `security.view`
     * on the client, also under the company-wide connection: the numbers are the client's own.
     *
     * @return array{hidden_links:int,findings_hidden:int,missing_agents:int}
     */
    public function hiddenCounts(?int $actorUserId, int $clientId): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return $this->state?->hiddenCounts([$clientId]) ?? ['hidden_links' => 0, 'findings_hidden' => 0, 'missing_agents' => 0];
    }

    /**
     * The links that are hidden until a person decides (migration 0075, or an agent that is not the one the link was made with), for the company-wide connection
     * and for clients with a connection of their own alike: `client_id`, `device_id`, `device_hostname`, `agent_id`, `agent_name`, `reason` (`migration` or
     * `identity`), `suspended_at` and `findings_hidden`. They show host names, so this needs an administrator ({@see suggestions()}). `$clientId` narrows to one client.
     *
     * @return list<array{client_id:int,device_id:int,device_hostname:?string,agent_id:string,agent_name:string,reason:string,suspended_at:string,findings_hidden:int,current_agent_name:?string,current_agent_ip:?string,current_agent_state:string}>
     */
    public function hiddenLinks(?int $actorUserId, ?int $clientId = null): array
    {
        $this->requireCompanyAdmin($actorUserId);

        return $this->withCurrentAgent($this->requireLinks()->hiddenLinks($clientId === null ? [] : [$clientId]));
    }

    /**
     * A person confirms a hidden link: the agent must still be on the manager; the link and its findings are active again under the current connection, taking
     * the agent's current name and registration. Audited.
     *
     * @throws WazuhException when the agent is not listed
     * @throws \InvalidArgumentException `No such link`
     */
    public function restoreHiddenLink(?int $actorUserId, int $clientId, int $deviceId): void
    {
        $this->requireCompanyAdmin($actorUserId);
        $links = $this->requireLinks();
        $hidden = $links->hiddenLink($clientId, $deviceId);
        if ($hidden === null) {
            throw new \InvalidArgumentException('No such link.');
        }
        $conn = $this->connection($clientId);
        $listed = (new WazuhManagerClient($conn, $this->transport))->agents();
        $agent = self::byId($listed)[$hidden['agent_id']] ?? null;
        if ($agent === null) {
            throw new WazuhException('That agent is not on the manager any more.', WazuhException::REFUSED);
        }
        // the id alone proves nothing after a rebuild: the same name, listed once, and the address rule; a link without a stored name cannot be shown to be the same
        $why = $this->bindProblem($clientId, $deviceId, $hidden['agent_name'], $agent, $listed);
        if ($why !== null) {
            $this->refuse($actorUserId, $clientId, $deviceId, $hidden['agent_id'], 'restore', $why);
        }
        $links->restoreHidden($clientId, $deviceId, $conn->identity, $agent);
        $this->audit->record(self::AUDIT_LINK_RESTORED, $actorUserId, 'client', $clientId, 'Hidden Wazuh agent link restored', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => $hidden['agent_id'], 'reason' => $hidden['reason']]);
    }

    /**
     * A person discards a hidden link: it is ended, its findings are resolved (the person's decision) and the pair is remembered as rejected, so no sync links it
     * again until it is confirmed ({@see confirmSuggestion()}). Audited.
     *
     * @throws \InvalidArgumentException `No such link`
     */
    public function discardHiddenLink(?int $actorUserId, int $clientId, int $deviceId): void
    {
        $this->requireCompanyAdmin($actorUserId);
        $links = $this->requireLinks();
        $hidden = $links->hiddenLink($clientId, $deviceId);
        if ($hidden === null) {
            throw new \InvalidArgumentException('No such link.');
        }
        $links->unlinkDevice($clientId, $deviceId, $this->currentKey($clientId));
        $this->audit->record(self::AUDIT_LINK_DISCARDED, $actorUserId, 'client', $clientId, 'Hidden Wazuh agent link discarded', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => $hidden['agent_id'], 'reason' => $hidden['reason']]);
    }

    /**
     * Adds what the manager lists under each row's agent id now (additive): `current_agent_name`, `current_agent_ip` and `current_agent_state` (`same`: the stored
     * name is the current one; `different`: another computer has the id now; `gone`: not on the manager; `unknown`: no stored name to compare, or the manager could
     * not be read). Only called for an administrator, who may see every client's agents; the lists that a person limited to one client may read never carry it.
     *
     * @param list<array<string,mixed>> $rows each with `agent_id`, `agent_name` and `client_id`
     * @return list<array<string,mixed>>
     */
    private function withCurrentAgent(array $rows): array
    {
        $cache = [];
        foreach ($rows as $i => $r) {
            $key = $this->usesGlobal((int) $r['client_id']) ? 0 : (int) $r['client_id'];
            if (!array_key_exists($key, $cache)) {
                try {
                    $cache[$key] = self::byId((new WazuhManagerClient($this->connection((int) $r['client_id']), $this->transport))->agents());
                } catch (\Throwable) {
                    $cache[$key] = null;
                }
            }
            $a = $cache[$key][(string) $r['agent_id']] ?? null;
            $stored = WazuhLinkStore::norm((string) $r['agent_name']);
            $state = $cache[$key] === null ? 'unknown' : ($a === null ? 'gone' : ($stored === '' ? 'unknown' : ($stored === WazuhLinkStore::norm($a->name) ? 'same' : 'different')));
            $rows[$i]['current_agent_name'] = $a?->name;
            $rows[$i]['current_agent_ip'] = $a?->ip;
            $rows[$i]['current_agent_state'] = $state;
        }

        return $rows;
    }

    /**
     * The ONE check for taking an agent over for a computer on the strength of a name that was stored earlier (accepting a rebuild, restoring a hidden link,
     * confirming a suggestion): the agent's normalised name equals `$expected`, the manager lists that name exactly once, and, unless automatic matching by name
     * is on, the address the agent reports is one the computer is known by (a computer with no known address is not checked). Read-only.
     *
     * @param list<WazuhAgent> $listed every agent the manager lists
     * @return string|null why not: `no_name` (nothing to compare with), `name`, `duplicate`, `shared_name` or `address`; null when it may be taken over
     */
    private function bindProblem(int $clientId, int $deviceId, string $expected, WazuhAgent $agent, array $listed): ?string
    {
        $want = WazuhLinkStore::norm($expected);
        if ($want === '') {
            return 'no_name';
        }
        $name = WazuhLinkStore::norm($agent->name);
        if ($want !== $name) {
            return 'name';
        }
        if (count(array_filter($listed, static fn (WazuhAgent $x): bool => WazuhLinkStore::norm($x->name) === $name)) !== 1) {
            return 'duplicate';
        }
        if ($this->usesGlobal($clientId)) {
            // one manager serves several clients: another computer, of this client or another, that carries the same name makes the name no proof (both may be "dc01")
            $owners = $this->hostOwners($this->globalScope()?->servedClients() ?? [$clientId]);
            foreach ($owners[$name] ?? [] as $o) {
                if ($o !== $clientId . ':' . $deviceId) {
                    return 'shared_name';
                }
            }
        }
        if (!$this->autoMatchByName && !$this->addressFits($clientId, $deviceId, $agent)) {
            return 'address';
        }

        return null;
    }

    /**
     * A confirm that changed nothing: audited, and the answer says how to go on. A person can always link the computer to the agent by hand ({@see linkDevice()}).
     *
     * @throws WazuhException always
     */
    private function refuse(?int $actorUserId, int $clientId, int $deviceId, string $agentId, string $action, string $reason): never
    {
        $this->audit->record(self::AUDIT_LINK_REFUSED, $actorUserId, 'client', $clientId, 'Wazuh agent link refused: the agent is not shown to be the same computer', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => $agentId, 'action' => $action, 'reason' => $reason]);
        throw new WazuhException('This agent is not shown to be the same computer as the one the link was made with. Nothing was changed. If it is the right one, link the computer to the agent by hand.', WazuhException::REFUSED);
    }

    /**
     * A person picks the agent for a computer: the way out when a restore or a confirm is refused. It is a decision of an administrator (company-wide actions need
     * `super_admin`), audited, and it clears an earlier rejection of the pair. The agent must be on the manager, the computer one of the client, and the agent not
     * linked to another computer (of this client or, under the company-wide connection, of another client). A computer whose link to
     * another agent is in force is refused: unlink it first (a hidden or waiting link is what this replaces). `$expectedName` is the agent name the person saw
     * when choosing; when the agent with that id has another name now (ids handed out again), nothing is linked.
     *
     * @throws WazuhException when the agent is not on the manager, belongs to another computer, has another name than expected, or the computer is linked already
     * @throws \InvalidArgumentException when the computer is not one of the client's
     */
    public function linkDevice(?int $actorUserId, int $clientId, int $deviceId, string $agentId, ?string $expectedName = null): void
    {
        $this->requireCompanyAdmin($actorUserId);
        $this->requireSwitches();
        $links = $this->requireLinks();
        $conn = $this->connection($clientId);
        $all = $this->longClient($conn)->agents();
        $byId = self::byId($all);
        $agent = $byId[$agentId] ?? null;
        if ($agent === null) {
            throw new WazuhException('That agent is not on the manager.', WazuhException::REFUSED);
        }
        if ($expectedName !== null && mb_strtolower(trim($agent->name)) !== mb_strtolower(trim($expectedName))) {
            throw new WazuhException('The agent with that id is another computer now. Read the agent list again and choose the agent again.', WazuhException::REFUSED);
        }
        $known = false;
        foreach ($this->directory->candidates($clientId) as $d) {
            $known = $known || $d->deviceId === $deviceId;
        }
        if (!$known) {
            throw new \InvalidArgumentException('That device does not belong to this client.');
        }
        // a link that is in force and whose agent is still on the manager is ended by a person first; one whose agent is gone from the manager (the computer enrolled
        // again) or that waits for a person is what this action replaces, without resolving anything
        $theirs = array_search($deviceId, $this->readableOf($clientId, $conn, $all)['links'], true);
        $replaced = null;
        if ($theirs !== false && (string) $theirs !== $agentId) {
            if (isset($byId[(string) $theirs])) {
                throw new WazuhException('That computer is linked to another agent already. Unlink it first.', WazuhException::REFUSED);
            }
            $replaced = (string) $theirs;
        }
        $clients = $this->usesGlobal($clientId) ? ($this->globalScope()?->servedClients() ?? [$clientId]) : [$clientId];
        foreach ($clients as $c) {
            $owned = $this->linksOf($c, $conn, true)[$agentId] ?? null;
            if ($owned !== null && !($c === $clientId && $owned === $deviceId)) {
                throw new WazuhException('That agent is linked to another computer.', WazuhException::REFUSED);
            }
        }
        // every check is done: ending the old link and making the new one is one step, so a refusal never leaves a computer without its link
        $make = function () use ($clientId, $deviceId, $agentId, $conn, $agent, $links, $replaced): void {
            if ($replaced !== null) {
                $this->links?->purgeAgent($clientId, $replaced);
            }
            $this->putLink($clientId, $deviceId, $agentId, $conn, $agent);
            $links->consume($conn->identity, $agentId);
        };
        $this->links !== null ? $this->links->atomically($make) : $make();
        $this->audit->record(self::AUDIT_LINK_MANUAL, $actorUserId, 'client', $clientId, 'Wazuh agent linked to a computer by a person', ['client_id' => $clientId, 'device_id' => $deviceId, 'agent_id' => $agentId]);
    }

    /**
     * Accepts what the manager looks like now after a hold ("the manager looks restored or rebuilt", see {@see maintain()}) and ends the hold. `$clientId` 0 is the
     * company-wide connection, a client id a client's own. An administrator only. Audited.
     *
     * A changed link is taken over only when the agent is still the same computer by name: the agent's normalised name equals the name stored in the link (a link
     * from before names were stored is never guessed). For the company-wide connection the name must also point at no other computer of any client (the matcher
     * would place it nowhere else). Every other changed link is hidden ({@see WazuhLinkStore::suspendIdentity()}) and waits for a person. A new date for the whole
     * fleet with the same names is therefore taken in one click, and ids that the manager handed out again to other computers are not.
     *
     * @return array{adopted:int,waiting:int} links taken over, links now hidden until a person confirms them
     * @throws WazuhException when the connection is not held
     */
    public function acceptRebuild(?int $actorUserId, int $clientId): array
    {
        $this->requireCompanyAdmin($actorUserId);
        $links = $this->requireLinks();
        $clients = $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? ($this->globalScope()?->servedClients() ?? []) : [$clientId];
        if ($clients === [] || $this->state?->hold($clientId) === null) {
            throw new WazuhException('This connection is not held.', WazuhException::REFUSED);
        }
        $conn = $this->connection($clients[0]);
        $agents = $this->longClient($conn)->agents();
        $byId = self::byId($agents);
        $adopted = 0;
        $hide = [];
        foreach ($links->bindingChanges($clients, $conn->identity, $agents) as $change) {
            $agent = $byId[$change['agent_id']];
            $same = $this->bindProblem($change['client_id'], $change['device_id'], $change['stored_name'], $agent, $agents) === null;
            if ($same) {
                $links->adopt($change['client_id'], $agent);
                ++$adopted;
            } else {
                $hide[$change['client_id']][] = $change['agent_id'];
            }
        }
        $waiting = 0;
        foreach ($hide as $c => $ids) {
            $waiting += $links->suspendIdentity($c, $ids);
        }
        foreach ($clients as $c) {
            $links->endMissing($c, $links->dueMissing($c, $conn->identity));
        }
        $links->dropStaleSuggestions($conn->identity, $agents);
        $this->state->clearHold($clientId);
        $this->audit->record(self::AUDIT_REBUILD_ACCEPTED, $actorUserId, 'client', $clientId, 'Wazuh manager state accepted after a restore or rebuild', ['scope' => $clientId, 'links_adopted' => $adopted, 'links_waiting' => $waiting]);

        return ['adopted' => $adopted, 'waiting' => $waiting];
    }

    /** True when the device has no known address, or the agent reports one of them. */
    private function addressFits(int $clientId, int $deviceId, WazuhAgent $agent): bool
    {
        foreach ($this->directory->candidates($clientId) as $d) {
            if ($d->deviceId === $deviceId) {
                if ($d->ips === []) {
                    return true;
                }
                foreach ([$agent->ip, $agent->registerIp] as $ip) {
                    if ($ip !== null && trim($ip) !== '' && in_array(strtolower(trim($ip)), array_map(static fn (string $x): string => strtolower(trim($x)), $d->ips), true)) {
                        return true;
                    }
                }

                return false;
            }
        }

        return true;
    }

    /**
     * @param list<int> $clients
     * @return array<string,list<string>> normalised host name => "client:device" of every computer of the company that carries it (the served clients and the others)
     */
    private function hostOwners(array $clients): array
    {
        $all = $clients;
        foreach ($this->links?->deviceClients() ?? [] as $c) {
            if (!in_array($c, $all, true)) {
                $all[] = $c;
            }
        }
        $out = [];
        foreach ($all as $c) {
            foreach ($this->directory->candidates($c) as $d) {
                $out[WazuhLinkStore::norm($d->hostname)][] = $c . ':' . $d->deviceId;
            }
        }

        return $out;
    }

    /** @return array{reason:string,since:string,count:int}|null why the connection of this scope (0: company-wide, else a client's own) is held, or null. No authorization: for the sync. */
    public function hold(int $scope): ?array
    {
        return $this->state?->hold($scope);
    }

    private function requireLinks(): WazuhLinkStore
    {
        if ($this->links === null) {
            throw new WazuhException('Links cannot be changed on this server.', WazuhException::REFUSED);
        }

        return $this->links;
    }

    /** The identity of the connection that applies to the client, or null when it has none. */
    private function currentKey(int $clientId): ?string
    {
        try {
            $key = $this->connection($clientId)->identity;

            return $key === '' ? null : $key;
        } catch (WazuhException) {
            return null;
        }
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

    /**
     * The client of the actions that are a decision of a person or a sync (sync, accept a rebuild, link by hand): they use the transport's own, longer limit,
     * not the short budget of a page ({@see BudgetedWazuhTransport}). Reading a page's lists and group changes use the budgeted one.
     */
    private function longClient(WazuhConnection $conn): WazuhManagerClient
    {
        return new WazuhManagerClient($conn, $this->longTransport ?? $this->transport);
    }

    private function api(int $clientId): WazuhManagerApi
    {
        return new WazuhManagerClient($this->connection($clientId), $this->transport);
    }
}
