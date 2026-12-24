<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAudit;

/**
 * Wazuh agent links that know which connection made them (`security_wazuh_link.connection_key`, see {@see WazuhConnectionIdentity}), the suggestions of a
 * company-wide connection and its group-to-client mapping (migration 0075). Every read of links takes the connection's key and returns only that connection's
 * links; a link of another connection, or one made before the key existed, is never returned. No authorization here: {@see WazuhManagement} checks the actor.
 *
 * @api
 */
final class WazuhLinkStore
{
    public const PENDING = 'pending';
    public const REJECTED = 'rejected';
    public const MAX_SUGGESTIONS = 2000;
    /** An agent must be missing from this many complete reads in a row ... */
    public const MISSING_READS = 3;
    /** ... over at least this long, before its link is ended. */
    public const MISSING_SECONDS = 86400;

    /** Suspended by migration 0075: the same agent for the same computer restores it. */
    public const SUSPENDED_MIGRATION = 'migration';
    /** Suspended because the agent behind the id is not the one the link was made with: only a person restores or discards it. */
    public const SUSPENDED_IDENTITY = 'identity';
    /** Links changed at once before a connection is held: at least this many ... */
    public const HOLD_MIN_LINKS = 3;
    /** ... and more than this share of the connection's links (percent). */
    public const HOLD_PERCENT = 20;
    public const AUDIT_LINK_SUSPENDED = 'security.wazuh.link_suspended';
    public const AUDIT_LINK_REPLACED = 'security.wazuh.link_replaced';

    private readonly WazuhLinkPurger $purger;

    public function __construct(private readonly Sql $sql, private readonly ?SecurityAudit $audit = null)
    {
        $this->purger = new WazuhLinkPurger($sql, $audit);
    }

    /**
     * @param bool $withHeld also the links that are suspended because their agent's identity changed (a person decides those): the matcher must not offer
     *                       their agent or computer to anything else
     * @return array<string,int> agent id => device id, the links of this client made by the connection with this key
     */
    public function linksFor(int $clientId, string $connectionKey, bool $withHeld = false): array
    {
        if ($connectionKey === '') {
            return [];
        }
        $out = [];
        $held = $withHeld ? ' OR (suspended_reason = ? AND suspended_at IS NOT NULL)' : '';
        foreach ($this->sql->all('SELECT agent_id, device_id FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND (suspended_at IS NULL' . $held . ')', $withHeld ? [$clientId, $connectionKey, self::SUSPENDED_IDENTITY] : [$clientId, $connectionKey]) as $r) {
            $out[(string) $r['agent_id']] = (int) $r['device_id'];
        }

        return $out;
    }

    /** @return array<string,int> agent id => device id of the active links of this connection whose agent was missing from the last complete agent read */
    public function missingLinks(int $clientId, string $connectionKey): array
    {
        $out = [];
        foreach ($this->sql->all('SELECT agent_id, device_id FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND suspended_at IS NULL AND missing_count > 0', [$clientId, $connectionKey]) as $r) {
            $out[(string) $r['agent_id']] = (int) $r['device_id'];
        }

        return $out;
    }

    /**
     * Stores the link under the connection's key, together with the agent it was made with (`$agentName`, `$registeredAt`: a manager that reuses an id for
     * another machine changes them, see {@see bindingChanges()}). A link of this agent or device made by another connection is replaced. A link that
     * migration 0075 suspended, of the same agent and device, is restored with its findings as if it had never been suspended; a suspended link of another agent
     * or computer is ended and its findings stay (visible). A link of this computer to another agent of this connection that is missing from the manager is
     * replaced the same way: its findings stay, and are resolved only by a later complete read of the new agent. The device must belong to the client. A link
     * is a person's or the sync's decision: it clears an earlier rejection of this pair.
     */
    public function link(int $clientId, int $deviceId, string $agentId, string $connectionKey, ?string $agentName = null, ?string $registeredAt = null): void
    {
        if ($connectionKey === '') {
            throw new \InvalidArgumentException('A link needs the identity of its connection.');
        }
        if ($this->sql->val('SELECT device_id FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$deviceId, $clientId]) === null) {
            throw new \InvalidArgumentException('That device does not belong to this client.');
        }
        $agentId = mb_substr($agentId, 0, 64);
        $restore = false;
        foreach ($this->sql->all('SELECT agent_id, device_id, suspended_reason FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NOT NULL AND (agent_id = ? OR device_id = ?)', [$clientId, $agentId, $deviceId]) as $r) {
            if ((string) $r['agent_id'] === $agentId && (int) $r['device_id'] === $deviceId && in_array((string) $r['suspended_reason'], ['', self::SUSPENDED_MIGRATION], true)) {
                $restore = true;
                $this->sql->run('DELETE FROM security_wazuh_link WHERE client_id = ? AND agent_id = ?', [$clientId, $agentId]);
            } else {
                $this->purger->purgeAgents($clientId, [(string) $r['agent_id']], 'replaced_by_confirmed_link', false);   // the findings stay, visible
            }
        }
        $gone = array_map(static fn (array $r): string => (string) $r['agent_id'], $this->sql->all('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND device_id = ? AND agent_id <> ? AND connection_key = ? AND suspended_at IS NULL AND missing_count > 0', [$clientId, $deviceId, $agentId, $connectionKey]));
        if ($gone !== []) {
            $this->purger->purgeAgents($clientId, $gone, 'agent_replaced', false);
            $this->audit?->record(self::AUDIT_LINK_REPLACED, null, 'client', $clientId, 'Wazuh agent replaced by a new agent of the same computer', ['client_id' => $clientId, 'device_id' => $deviceId, 'old_agent_ids' => $gone, 'new_agent_id' => $agentId]);
        }
        $foreign = array_map(static fn (array $r): string => (string) $r['agent_id'], $this->sql->all('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND (agent_id = ? OR device_id = ?) AND connection_key <> ? AND suspended_at IS NULL', [$clientId, $agentId, $deviceId, $connectionKey]));
        if ($foreign !== []) {
            $this->purger->purgeAgents($clientId, $foreign, 'replaced_by_another_connection', false);   // audited; the findings stay
        }
        $this->sql->run(
            'INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key, agent_name, agent_registered) VALUES (?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE agent_name = IF(agent_name = \'\', VALUES(agent_name), agent_name), agent_registered = IF(agent_registered = \'\', VALUES(agent_registered), agent_registered)',
            [$clientId, $agentId, $deviceId, $this->sql->utcNow(), $connectionKey, mb_substr((string) $agentName, 0, 190), mb_substr((string) $registeredAt, 0, 40)]
        );
        if ($restore) {
            $this->sql->run("UPDATE security_finding SET suspended_at = NULL WHERE client_id = ? AND provider = 'wazuh' AND suspended_at IS NOT NULL AND external_id IN (?, ?, ?)", [$clientId, 'agent:' . $agentId . ':vulnerability', 'agent:' . $agentId . ':sca', 'agent:' . $agentId . ':fim']);
        }
        $this->sql->run('DELETE FROM security_wazuh_suggestion WHERE connection_key = ? AND agent_id = ? AND device_id = ?', [$connectionKey, $agentId, $deviceId]);   // linked again by a person or the sync: the old decision is over
    }

    /**
     * Ends the link of a device (active or suspended), resolves what was imported through it (a person's decision) and **remembers the decision**: the pair is
     * stored as rejected under the connection that made the link (`$currentKey` for a link from before the keys existed), and no sync (automatic name match,
     * group mapping or suggestion) links it again until a person confirms it. @return string|null the agent id that was unlinked
     */
    public function unlinkDevice(int $clientId, int $deviceId, ?string $currentKey = null): ?string
    {
        $row = $this->sql->one('SELECT agent_id, connection_key, agent_name FROM security_wazuh_link WHERE client_id = ? AND device_id = ?', [$clientId, $deviceId]);
        if ($row === null) {
            return null;
        }
        $agent = (string) $row['agent_id'];
        $key = (string) $row['connection_key'] !== '' ? (string) $row['connection_key'] : (string) $currentKey;
        if ($key !== '') {
            $this->sql->run(
                "INSERT INTO security_wazuh_suggestion (connection_key, agent_id, agent_name, client_id, device_id, state, created_at, decided_at) VALUES (?, ?, ?, ?, ?, 'rejected', ?, ?)
                 ON DUPLICATE KEY UPDATE state = 'rejected', client_id = VALUES(client_id), decided_at = VALUES(decided_at)",
                [$key, $agent, (string) $row['agent_name'], $clientId, $deviceId, $this->sql->utcNow(), $this->sql->utcNow()]
            );
        }
        $this->purger->purgeAgents($clientId, [$agent], 'unlinked_by_a_person');

        return $agent;
    }

    /**
     * @return array<string,true> the pairs a person decided against under this connection, as `"<agent id>|<device id>"` and as `"name:<normalised agent
     *                            name>|<device id>"` (an agent that enrols again under a new id is the same computer)
     */
    public function rejectedPairs(string $connectionKey): array
    {
        $out = [];
        foreach ($this->sql->all("SELECT agent_id, agent_name, device_id FROM security_wazuh_suggestion WHERE connection_key = ? AND state = 'rejected' LIMIT 20000", [$connectionKey]) as $r) {
            $out[(string) $r['agent_id'] . '|' . (int) $r['device_id']] = true;
            if ((string) $r['agent_name'] !== '') {
                $out['name:' . self::norm((string) $r['agent_name']) . '|' . (int) $r['device_id']] = true;
            }
        }

        return $out;
    }

    /**
     * Links of this connection whose agent is not the one the link was made with, from a **complete** agent list: the registration instant differs (compared as
     * instants, not as text: `Z` and `+00:00` are the same), or the registration is unknown on one side and the name differs. A computer that was renamed
     * keeps its agent (same registration) and only adopts the new name. A link made before these were recorded adopts the current values. Read-only apart from
     * adopting values; nothing is ended here.
     *
     * @param list<int> $clients
     * @param list<WazuhAgent> $agents
     * @return list<array{client_id:int,agent_id:string,device_id:int,stored_name:string}>
     */
    public function bindingChanges(array $clients, string $connectionKey, array $agents): array
    {
        if ($clients === []) {
            return [];
        }
        $byId = [];
        foreach ($agents as $a) {
            $byId[$a->id] = $a;
        }
        $in = implode(',', array_fill(0, count($clients), '?'));
        $changed = [];
        foreach ($this->sql->all("SELECT client_id, agent_id, device_id, agent_name, agent_registered FROM security_wazuh_link WHERE client_id IN ($in) AND connection_key = ? AND suspended_at IS NULL", [...$clients, $connectionKey]) as $r) {
            $a = $byId[(string) $r['agent_id']] ?? null;
            if ($a === null) {
                continue;
            }
            $name = self::norm((string) $r['agent_name']);
            if (self::identityDiffers((string) $r['agent_name'], (string) $r['agent_registered'], $a)) {
                $changed[] = ['client_id' => (int) $r['client_id'], 'agent_id' => (string) $r['agent_id'], 'device_id' => (int) $r['device_id'], 'stored_name' => (string) $r['agent_name']];
                continue;
            }
            if ($name === '' || (string) $r['agent_registered'] === '' || $name !== self::norm($a->name)) {
                $this->adopt((int) $r['client_id'], $a);
            }
        }

        return $changed;
    }

    /**
     * Whether the agent on the manager is no longer the one a link was made with: its registration is another instant, or (when one of the two is unknown) its
     * name is another. Read-only; shared by {@see bindingChanges()} and {@see readable()}.
     */
    public static function identityDiffers(string $storedName, string $storedRegistered, WazuhAgent $a): bool
    {
        $name = self::norm($storedName);
        $was = self::instant($storedRegistered);
        $now = self::instant($a->registeredAt);

        return $was !== null && $now !== null ? $was !== $now : ($name !== '' && $name !== self::norm($a->name));
    }

    /**
     * The agents of this client that may be read now: its active links of this connection, minus the ones whose agent on the manager is not the one the link was
     * made with (a rebuilt manager hands ids out again, so id 001 may be another client's computer). Read-only: it changes no link, no name, no date and no hold;
     * only a run of the whole connection does ({@see bindingChanges()}). Every reader that goes by a linked agent id uses this: the client's agent list, groups,
     * group assignment, device pages, the Indexer queries for findings, the findings import.
     *
     * @param list<WazuhAgent> $agents what the manager lists now
     * @return array{links:array<string,int>,waiting:list<array{agent_id:string,device_id:int}>} `links` agent id => device id that may be read, `waiting` the ones that wait for a full sync
     */
    public function readable(int $clientId, string $connectionKey, array $agents): array
    {
        if ($connectionKey === '') {
            return ['links' => [], 'waiting' => []];
        }
        $byId = [];
        foreach ($agents as $a) {
            $byId[$a->id] = $a;
        }
        $links = [];
        $waiting = [];
        foreach ($this->sql->all('SELECT agent_id, device_id, agent_name, agent_registered FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND suspended_at IS NULL', [$clientId, $connectionKey]) as $r) {
            $id = (string) $r['agent_id'];
            if (isset($byId[$id]) && self::identityDiffers((string) $r['agent_name'], (string) $r['agent_registered'], $byId[$id])) {
                $waiting[] = ['agent_id' => $id, 'device_id' => (int) $r['device_id']];
                continue;
            }
            $links[$id] = (int) $r['device_id'];
        }

        return ['links' => $links, 'waiting' => $waiting];
    }

    /**
     * Whether the agent the manager lists under this id is still the computer the link was made with. `$agent` null (not on the manager) is no conflict: the
     * link is kept as {@see readable()} keeps it. False when there is no active link for the device and agent, or when the identity differs.
     */
    public function sameComputer(int $clientId, string $connectionKey, int $deviceId, string $agentId, ?WazuhAgent $agent): bool
    {
        $r = $this->sql->one('SELECT agent_name, agent_registered FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND device_id = ? AND agent_id = ? AND suspended_at IS NULL', [$clientId, $connectionKey, $deviceId, $agentId]);

        return $r !== null && ($agent === null || !self::identityDiffers((string) $r['agent_name'], (string) $r['agent_registered'], $agent));
    }

    /** Runs the steps as one database transaction, again after a deadlock when nobody else opened one: the steps write to the database only. */
    public function atomically(callable $steps): void
    {
        \RivetCore\Database\TransactionGuard::run($this->sql->database(), $steps, $this->audit?->service());
    }

    /** The link of an agent that is gone from the manager is replaced by a person's choice: ended, nothing resolved, no rejection stored. */
    public function purgeAgent(int $clientId, string $agentId): void
    {
        $this->purger->purgeAgents($clientId, [$agentId], 'replaced_by_manual_link', false);
    }

    /** Takes the agent's current name and registration into the link (a link made before they were recorded, a renamed computer, a person accepting a change). */
    public function adopt(int $clientId, WazuhAgent $a): void
    {
        $this->sql->run('UPDATE security_wazuh_link SET agent_name = ?, agent_registered = ? WHERE client_id = ? AND agent_id = ?', [mb_substr($a->name, 0, 190), mb_substr((string) $a->registeredAt, 0, 40), $clientId, $a->id]);
    }

    /** A time the manager wrote as text, as a Unix time; null when it is not a time at all (never a reason to end anything). */
    public static function instant(?string $text): ?int
    {
        $text = trim((string) $text);
        if ($text === '') {
            return null;
        }
        try {
            return (new \DateTimeImmutable($text, new \DateTimeZone('UTC')))->getTimestamp();
        } catch (\Throwable) {
            return null;
        }
    }

    public static function norm(string $name): string
    {
        return strtolower(rtrim(trim($name), '.'));
    }

    /**
     * Hides the links (and their findings) of agents whose identity changed. Nothing is resolved and nothing is deleted: a person restores or discards them
     * ({@see hiddenLinks()}). Audited.
     *
     * @param list<string> $agentIds
     */
    public function suspendIdentity(int $clientId, array $agentIds): int
    {
        $n = 0;
        $now = $this->sql->utcNow();
        foreach ($agentIds as $agent) {
            $this->sql->run(
                "UPDATE security_finding SET suspended_at = ? WHERE client_id = ? AND provider = 'wazuh' AND suspended_at IS NULL AND external_id IN (?, ?, ?)",
                [$now, $clientId, 'agent:' . $agent . ':vulnerability', 'agent:' . $agent . ':sca', 'agent:' . $agent . ':fim']
            );
            $n += $this->sql->run("UPDATE security_wazuh_link SET suspended_at = ?, suspended_reason = ? WHERE client_id = ? AND agent_id = ? AND suspended_at IS NULL", [$now, self::SUSPENDED_IDENTITY, $clientId, $agent]);
        }
        if ($n > 0) {
            $this->audit?->record(self::AUDIT_LINK_SUSPENDED, null, 'client', $clientId, 'Wazuh agent links hidden: the agent is not the one they were made with', ['client_id' => $clientId, 'reason' => self::SUSPENDED_IDENTITY, 'count' => $n, 'agent_ids' => array_slice($agentIds, 0, 50)]);
        }

        return $n;
    }

    /**
     * Suspended links (migration 0075) of the clients that the manager still lists, whose computer still exists: what a person is asked to confirm when the
     * sync does not restore them by itself. Links hidden for a changed identity are not offered (a person discards or restores them from the hidden list).
     *
     * @param list<WazuhAgent> $agents
     * @param list<int> $clients
     * @return list<array{agent_id:string,agent_name:string,client_id:int,device_id:int}>
     */
    public function suspendedPairs(array $clients, array $agents): array
    {
        if ($clients === []) {
            return [];
        }
        $byId = [];
        foreach ($agents as $a) {
            $byId[$a->id] = $a;
        }
        $in = implode(',', array_fill(0, count($clients), '?'));
        $out = [];
        foreach ($this->sql->all(
            "SELECT l.client_id, l.agent_id, l.device_id FROM security_wazuh_link l JOIN endpoint_agent_devices d ON d.device_id = l.device_id AND d.client_id = l.client_id
              WHERE l.suspended_at IS NOT NULL AND l.suspended_reason <> ? AND l.client_id IN ($in) AND d.revoked_at IS NULL AND d.retired_at IS NULL LIMIT 5000",
            [self::SUSPENDED_IDENTITY, ...$clients]
        ) as $r) {
            $a = $byId[(string) $r['agent_id']] ?? null;
            if ($a !== null) {
                $out[] = ['agent_id' => $a->id, 'agent_name' => $a->name, 'client_id' => (int) $r['client_id'], 'device_id' => (int) $r['device_id']];
            }
        }

        return $out;
    }

    /**
     * Ends this client's links that a connection other than `$connectionKey` made (a connection that was replaced or moved, or a link from before the identity
     * existed). @return int links ended
     */
    public function purgeForeign(int $clientId, string $connectionKey): int
    {
        $ids = array_map(static fn (array $r): string => (string) $r['agent_id'], $this->sql->all('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND connection_key <> ? AND suspended_at IS NULL', [$clientId, $connectionKey]));

        return $ids === [] ? 0 : $this->purger->purgeAgents($clientId, $ids, 'other_connection');
    }

    /** @param list<int> $clients @return int the active links of this connection (the base of "many links changed at once") */
    public function activeCount(array $clients, string $connectionKey): int
    {
        if ($clients === []) {
            return 0;
        }

        return (int) $this->sql->val('SELECT COUNT(*) FROM security_wazuh_link WHERE client_id IN (' . implode(',', array_fill(0, count($clients), '?')) . ') AND connection_key = ? AND suspended_at IS NULL', [...$clients, $connectionKey]);
    }

    /**
     * Counts an absence for each of this connection's links whose agent is missing from a **complete** agent read; an agent that is listed again starts again.
     * An empty list counts nothing (an empty answer is not evidence that the fleet is gone). Returns the agents that were missing from `MISSING_READS` reads in
     * a row over at least `MISSING_SECONDS`: **due**, not yet ended ({@see endMissing()}), because many at once is a reason to stop and ask.
     *
     * @param list<string> $presentAgentIds every agent id the manager listed
     * @return list<string> agent ids that are due
     */
    public function trackMissing(int $clientId, string $connectionKey, array $presentAgentIds): array
    {
        if ($presentAgentIds === []) {
            return [];
        }
        $present = array_flip($presentAgentIds);
        $now = $this->sql->utcNow();
        $due = [];
        $back = [];
        foreach ($this->sql->all('SELECT agent_id, missing_count, missing_since FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND suspended_at IS NULL', [$clientId, $connectionKey]) as $r) {
            $agent = (string) $r['agent_id'];
            if (isset($present[$agent])) {
                if ((int) $r['missing_count'] > 0) {
                    $back[] = $agent;
                }
                continue;
            }
            $since = (string) ($r['missing_since'] ?? '') !== '' ? (string) $r['missing_since'] : $now;
            $n = (int) $r['missing_count'] + 1;
            $this->sql->run('UPDATE security_wazuh_link SET missing_count = ?, missing_since = ? WHERE client_id = ? AND agent_id = ?', [$n, $since, $clientId, $agent]);
            if ($n >= self::MISSING_READS && strtotime($since . ' UTC') <= strtotime($now . ' UTC') - self::MISSING_SECONDS) {
                $due[] = $agent;
            }
        }
        foreach ($back as $agent) {
            $this->sql->run('UPDATE security_wazuh_link SET missing_count = 0, missing_since = NULL WHERE client_id = ? AND agent_id = ?', [$clientId, $agent]);
        }

        return $due;
    }

    /** @return list<string> the agents of this connection that are missing for long enough to be ended ({@see trackMissing()}) */
    public function dueMissing(int $clientId, string $connectionKey): array
    {
        $rows = $this->sql->all('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND suspended_at IS NULL AND missing_count >= ? AND missing_since <= ?', [$clientId, $connectionKey, self::MISSING_READS, $this->sql->utcAt(-self::MISSING_SECONDS)]);

        return array_map(static fn (array $r): string => (string) $r['agent_id'], $rows);
    }

    /**
     * Ends the links of agents that stayed missing ({@see trackMissing()}). Their findings are **not** resolved (a missing agent says nothing about the
     * computer); they stay visible and are resolved later by a complete read of an agent that is present for the same computer. Audited.
     *
     * @param list<string> $agentIds
     */
    public function endMissing(int $clientId, array $agentIds): int
    {
        return $agentIds === [] ? 0 : $this->purger->purgeAgents($clientId, $agentIds, 'agent_missing_from_the_manager', false);
    }

    /**
     * @param list<int> $clients
     * @return list<array{client_id:int,device_id:int,device_hostname:?string,agent_id:string,agent_name:string,reason:string,suspended_at:string,findings_hidden:int}>
     */
    public function hiddenLinks(array $clients = []): array
    {
        $where = $clients === [] ? '' : ' AND l.client_id IN (' . implode(',', array_fill(0, count($clients), '?')) . ')';
        $out = [];
        foreach ($this->sql->all(
            "SELECT l.client_id, l.device_id, l.agent_id, l.agent_name, l.suspended_reason, l.suspended_at, d.hostname,
                    (SELECT COUNT(*) FROM security_finding f WHERE f.client_id = l.client_id AND f.provider = 'wazuh' AND f.suspended_at IS NOT NULL AND f.status = 'open'
                        AND f.external_id IN (CONCAT('agent:', l.agent_id, ':vulnerability'), CONCAT('agent:', l.agent_id, ':sca'), CONCAT('agent:', l.agent_id, ':fim'))) AS hidden
               FROM security_wazuh_link l LEFT JOIN endpoint_agent_devices d ON d.device_id = l.device_id AND d.client_id = l.client_id
              WHERE l.suspended_at IS NOT NULL$where ORDER BY l.suspended_at, l.client_id, l.device_id LIMIT 1000",
            $clients
        ) as $r) {
            $out[] = ['client_id' => (int) $r['client_id'], 'device_id' => (int) $r['device_id'], 'device_hostname' => is_string($r['hostname'] ?? null) ? $r['hostname'] : null, 'agent_id' => (string) $r['agent_id'],
                'agent_name' => (string) $r['agent_name'], 'reason' => (string) ($r['suspended_reason'] !== '' ? $r['suspended_reason'] : self::SUSPENDED_MIGRATION), 'suspended_at' => gmdate('Y-m-d\TH:i:s\Z', (int) strtotime((string) $r['suspended_at'] . ' UTC')),
                'findings_hidden' => (int) $r['hidden']];
        }

        return $out;
    }

    /** @return array{agent_id:string,agent_name:string,reason:string}|null the suspended link of a device */
    public function hiddenLink(int $clientId, int $deviceId): ?array
    {
        $r = $this->sql->one('SELECT agent_id, agent_name, suspended_reason FROM security_wazuh_link WHERE client_id = ? AND device_id = ? AND suspended_at IS NOT NULL', [$clientId, $deviceId]);

        return $r === null ? null : ['agent_id' => (string) $r['agent_id'], 'agent_name' => (string) $r['agent_name'], 'reason' => (string) $r['suspended_reason']];
    }

    /** A person confirmed a hidden link: it becomes an active link of this connection again, with its findings, adopting the agent's current identity. */
    public function restoreHidden(int $clientId, int $deviceId, string $connectionKey, WazuhAgent $agent): bool
    {
        $n = $this->sql->run(
            "UPDATE security_wazuh_link SET suspended_at = NULL, suspended_reason = '', connection_key = ?, agent_name = ?, agent_registered = ?, missing_count = 0, missing_since = NULL WHERE client_id = ? AND device_id = ? AND agent_id = ? AND suspended_at IS NOT NULL",
            [$connectionKey, mb_substr($agent->name, 0, 190), mb_substr((string) $agent->registeredAt, 0, 40), $clientId, $deviceId, $agent->id]
        );
        if ($n === 1) {
            $this->sql->run("UPDATE security_finding SET suspended_at = NULL WHERE client_id = ? AND provider = 'wazuh' AND suspended_at IS NOT NULL AND external_id IN (?, ?, ?)", [$clientId, 'agent:' . $agent->id . ':vulnerability', 'agent:' . $agent->id . ':sca', 'agent:' . $agent->id . ':fim']);
            $this->sql->run('DELETE FROM security_wazuh_suggestion WHERE connection_key = ? AND agent_id = ? AND device_id = ?', [$connectionKey, $agent->id, $deviceId]);
        }

        return $n === 1;
    }

    /** @return list<int> every client that has an enrolled device (for "is this name unique in the whole company") */
    public function deviceClients(): array
    {
        return array_map(static fn (array $r): int => (int) $r['client_id'], $this->sql->all('SELECT DISTINCT client_id FROM endpoint_agent_devices WHERE client_id > 0 AND revoked_at IS NULL AND retired_at IS NULL ORDER BY client_id LIMIT 5000'));
    }

    // ------------------------------------------------------------------ group to client mapping

    /** @return array<string,int> Wazuh group name => client id */
    public function groupMap(): array
    {
        $out = [];
        foreach ($this->sql->all('SELECT group_name, client_id FROM security_wazuh_group_map ORDER BY group_name LIMIT 5000') as $r) {
            $out[(string) $r['group_name']] = (int) $r['client_id'];
        }

        return $out;
    }

    public function setGroupClient(string $group, ?int $clientId, ?int $actorUserId): void
    {
        if ($clientId === null) {
            $this->sql->run('DELETE FROM security_wazuh_group_map WHERE group_name = ?', [$group]);

            return;
        }
        $this->sql->run(
            'INSERT INTO security_wazuh_group_map (group_name, client_id, updated_by, updated_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE client_id = VALUES(client_id), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)',
            [$group, $clientId, $actorUserId, $this->sql->utcNow()]
        );
    }

    // ------------------------------------------------------------------ suggestions

    /**
     * Records what a sync found: each entry is an agent and a device that a person may confirm. New pairs are stored as pending, a pair already rejected stays
     * rejected, and a pending pair of this connection that is not in the list any more is removed. Nothing of another connection is touched, and no rejection is ever removed here.
     *
     * @param list<array{agent_id:string,agent_name:string,client_id:int,device_id:int}> $found
     */
    public function recordSuggestions(string $connectionKey, array $found): void
    {
        $now = $this->sql->utcNow();
        $keep = [];
        foreach (array_slice($found, 0, self::MAX_SUGGESTIONS) as $f) {
            $this->sql->run(
                'INSERT IGNORE INTO security_wazuh_suggestion (connection_key, agent_id, agent_name, client_id, device_id, state, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                [$connectionKey, mb_substr($f['agent_id'], 0, 64), mb_substr($f['agent_name'], 0, 190), $f['client_id'], $f['device_id'], self::PENDING, $now]
            );
            $keep[$f['agent_id'] . '|' . $f['device_id']] = true;
        }
        foreach ($this->sql->all("SELECT id, agent_id, device_id FROM security_wazuh_suggestion WHERE state = 'pending' AND connection_key = ? LIMIT 20000", [$connectionKey]) as $r) {
            if (!isset($keep[$r['agent_id'] . '|' . $r['device_id']])) {
                $this->sql->run('DELETE FROM security_wazuh_suggestion WHERE id = ?', [(int) $r['id']]);
            }
        }
    }

    /**
     * @return list<array{id:int,agent_id:string,agent_name:string,client_id:int,device_id:int,device_hostname:?string,state:string,created_at:string}>
     */
    public function suggestions(string $state = self::PENDING, int $limit = 500, ?string $pendingKey = null, int $afterId = 0): array
    {
        $out = [];
        foreach ($this->sql->all(
            'SELECT s.id, s.agent_id, s.agent_name, s.client_id, s.device_id, s.state, s.created_at, d.hostname FROM security_wazuh_suggestion s
               LEFT JOIN endpoint_agent_devices d ON d.device_id = s.device_id AND d.client_id = s.client_id WHERE s.state = ? AND s.id > ?' . ($state === self::PENDING && $pendingKey !== null ? ' AND s.connection_key = ?' : '') . ' ORDER BY s.id LIMIT ' . max(1, min(self::MAX_SUGGESTIONS, $limit)),
            $state === self::PENDING && $pendingKey !== null ? [$state, max(0, $afterId), $pendingKey] : [$state, max(0, $afterId)]
        ) as $r) {
            $out[] = ['id' => (int) $r['id'], 'agent_id' => (string) $r['agent_id'], 'agent_name' => (string) $r['agent_name'], 'client_id' => (int) $r['client_id'], 'device_id' => (int) $r['device_id'],
                'device_hostname' => is_string($r['hostname'] ?? null) ? $r['hostname'] : null, 'state' => (string) $r['state'], 'created_at' => gmdate('Y-m-d\TH:i:s\Z', (int) strtotime((string) $r['created_at'] . ' UTC'))];
        }

        return $out;
    }

    /** @return array{id:int,connection_key:string,agent_id:string,agent_name:string,client_id:int,device_id:int,state:string}|null */
    public function suggestion(int $id): ?array
    {
        $r = $this->sql->one('SELECT id, connection_key, agent_id, agent_name, client_id, device_id, state FROM security_wazuh_suggestion WHERE id = ?', [$id]);

        return $r === null ? null : ['id' => (int) $r['id'], 'connection_key' => (string) $r['connection_key'], 'agent_id' => (string) $r['agent_id'], 'agent_name' => (string) $r['agent_name'], 'client_id' => (int) $r['client_id'], 'device_id' => (int) $r['device_id'], 'state' => (string) $r['state']];
    }

    /**
     * Drops the pending suggestions of this connection whose agent is not what was suggested any more: its name changed (a rebuilt manager hands ids out again),
     * or the manager now lists that name more than once. They are made again by the next sync if they still hold. Decisions (rejected pairs) are never touched.
     *
     * @param list<WazuhAgent> $agents
     * @return int how many were dropped
     */
    public function dropStaleSuggestions(string $connectionKey, array $agents): int
    {
        if ($connectionKey === '' || $agents === []) {
            return 0;
        }
        $byId = [];
        $count = [];
        foreach ($agents as $a) {
            $byId[$a->id] = self::norm($a->name);
            $count[self::norm($a->name)] = ($count[self::norm($a->name)] ?? 0) + 1;
        }
        $drop = [];
        foreach ($this->sql->all("SELECT id, agent_id, agent_name FROM security_wazuh_suggestion WHERE connection_key = ? AND state = 'pending'", [$connectionKey]) as $r) {
            $now = $byId[(string) $r['agent_id']] ?? null;
            if ($now === null) {
                continue;   // not on the manager: the sync's own clean-up handles it
            }
            if (($count[$now] ?? 0) > 1 || (self::norm((string) $r['agent_name']) !== '' && self::norm((string) $r['agent_name']) !== $now)) {
                $drop[] = (int) $r['id'];
            }
        }
        foreach ($drop as $id) {
            $this->sql->run("DELETE FROM security_wazuh_suggestion WHERE id = ? AND state = 'pending'", [$id]);
        }

        return count($drop);
    }

    public function reject(int $id, ?int $actorUserId): bool
    {
        return $this->sql->run("UPDATE security_wazuh_suggestion SET state = 'rejected', decided_by = ?, decided_at = ? WHERE id = ? AND state = 'pending'", [$actorUserId, $this->sql->utcNow(), $id]) === 1;
    }

    /** A confirmed suggestion is used up: every suggestion for that agent goes. */
    public function consume(string $connectionKey, string $agentId): void
    {
        $this->sql->run("DELETE FROM security_wazuh_suggestion WHERE connection_key = ? AND agent_id = ? AND state = 'pending'", [$connectionKey, $agentId]);
    }
}
