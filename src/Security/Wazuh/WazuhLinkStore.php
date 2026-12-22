<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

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

    private readonly WazuhLinkPurger $purger;

    public function __construct(private readonly Sql $sql)
    {
        $this->purger = new WazuhLinkPurger($sql);
    }

    /** @return array<string,int> agent id => device id, the links of this client made by the connection with this key */
    public function linksFor(int $clientId, string $connectionKey): array
    {
        if ($connectionKey === '') {
            return [];
        }
        $out = [];
        foreach ($this->sql->all('SELECT agent_id, device_id FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND suspended_at IS NULL', [$clientId, $connectionKey]) as $r) {
            $out[(string) $r['agent_id']] = (int) $r['device_id'];
        }

        return $out;
    }

    /**
     * Stores the link under the connection's key, together with the agent it was made with (`$agentName`, `$registeredAt`: a manager that reuses an id for
     * another machine changes them, see {@see verifyBinding()}). A link of this agent or device made by another connection is replaced. A suspended link
     * (migration 0075) of the same agent and device is restored, with its findings, as if it had never been suspended; one of another agent or device is ended.
     * The device must belong to the client. A link is a person's or the sync's decision: it clears an earlier rejection of this pair.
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
        foreach ($this->sql->all('SELECT agent_id, device_id FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NOT NULL AND (agent_id = ? OR device_id = ?)', [$clientId, $agentId, $deviceId]) as $r) {
            if ((string) $r['agent_id'] === $agentId && (int) $r['device_id'] === $deviceId) {
                $restore = true;
                $this->sql->run('DELETE FROM security_wazuh_link WHERE client_id = ? AND agent_id = ?', [$clientId, $agentId]);
            } else {
                $this->purger->purgeAgents($clientId, [(string) $r['agent_id']]);   // the computer or the agent belongs to something else now
            }
        }
        $this->sql->run('DELETE FROM security_wazuh_link WHERE client_id = ? AND (agent_id = ? OR device_id = ?) AND connection_key <> ?', [$clientId, $agentId, $deviceId, $connectionKey]);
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
     * Ends the link of a device, resolves what was imported through it and **remembers the decision**: the pair is stored as rejected, and no sync (automatic
     * name match, group mapping or suggestion) links it again until a person confirms it. @return string|null the agent id that was unlinked
     */
    public function unlinkDevice(int $clientId, int $deviceId): ?string
    {
        $row = $this->sql->one('SELECT agent_id, connection_key, agent_name FROM security_wazuh_link WHERE client_id = ? AND device_id = ?', [$clientId, $deviceId]);
        if ($row === null) {
            return null;
        }
        $agent = (string) $row['agent_id'];
        $key = (string) $row['connection_key'];
        if ($key !== '') {
            $this->sql->run(
                "INSERT INTO security_wazuh_suggestion (connection_key, agent_id, agent_name, client_id, device_id, state, created_at, decided_at) VALUES (?, ?, ?, ?, ?, 'rejected', ?, ?)
                 ON DUPLICATE KEY UPDATE state = 'rejected', client_id = VALUES(client_id), decided_at = VALUES(decided_at)",
                [$key, $agent, (string) $row['agent_name'], $clientId, $deviceId, $this->sql->utcNow(), $this->sql->utcNow()]
            );
        }
        $this->purger->purgeAgents($clientId, [$agent]);

        return $agent;
    }

    /** @return array<string,true> the pairs a person decided against under this connection, as `"<agent id>|<device id>"` */
    public function rejectedPairs(string $connectionKey): array
    {
        $out = [];
        foreach ($this->sql->all("SELECT agent_id, device_id FROM security_wazuh_suggestion WHERE connection_key = ? AND state = 'rejected' LIMIT 20000", [$connectionKey]) as $r) {
            $out[(string) $r['agent_id'] . '|' . (int) $r['device_id']] = true;
        }

        return $out;
    }

    /**
     * Compares the agents the manager lists now with the ones this client's links were made with. A link whose agent has another name or registration date
     * is not the same agent (the manager reused the id): it is ended, its findings resolved, and the matching starts over. A link made before these were
     * recorded adopts the current values. Call it with a complete agent list only.
     *
     * @param list<WazuhAgent> $agents
     * @return int links ended
     */
    public function verifyBinding(int $clientId, string $connectionKey, array $agents): int
    {
        $byId = [];
        foreach ($agents as $a) {
            $byId[$a->id] = $a;
        }
        $ended = [];
        foreach ($this->sql->all('SELECT agent_id, agent_name, agent_registered FROM security_wazuh_link WHERE client_id = ? AND connection_key = ? AND suspended_at IS NULL', [$clientId, $connectionKey]) as $r) {
            $a = $byId[(string) $r['agent_id']] ?? null;
            if ($a === null) {
                continue;
            }
            $name = self::norm((string) $r['agent_name']);
            $reg = (string) $r['agent_registered'];
            $changed = ($name !== '' && $name !== self::norm($a->name)) || ($reg !== '' && $a->registeredAt !== null && $reg !== mb_substr($a->registeredAt, 0, 40));
            if ($changed) {
                $ended[] = (string) $r['agent_id'];
            } elseif ($name === '' || $reg === '') {
                $this->sql->run(
                    'UPDATE security_wazuh_link SET agent_name = IF(agent_name = \'\', ?, agent_name), agent_registered = IF(agent_registered = \'\', ?, agent_registered) WHERE client_id = ? AND agent_id = ?',
                    [mb_substr($a->name, 0, 190), mb_substr((string) $a->registeredAt, 0, 40), $clientId, (string) $r['agent_id']]
                );
            }
        }

        return $ended === [] ? 0 : $this->purger->purgeAgents($clientId, $ended);
    }

    private static function norm(string $name): string
    {
        return strtolower(rtrim(trim($name), '.'));
    }

    /**
     * Suspended links (migration 0075) of the clients that the manager still lists, whose computer still exists: what a person is asked to confirm when the
     * sync does not restore them by itself.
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
              WHERE l.suspended_at IS NOT NULL AND l.client_id IN ($in) AND d.revoked_at IS NULL AND d.retired_at IS NULL LIMIT 5000",
            $clients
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

        return $ids === [] ? 0 : $this->purger->purgeAgents($clientId, $ids);
    }

    /**
     * Counts an absence for each of this connection's links whose agent is missing from a **complete** agent read, and ends a link only when its agent was
     * missing from `MISSING_READS` such reads in a row over at least `MISSING_SECONDS`. An agent that is listed again starts again. An empty list never ends
     * anything (an empty answer is not evidence that the fleet is gone).
     *
     * @param list<string> $presentAgentIds every agent id the manager listed
     * @return int links ended
     */
    public function pruneVanished(int $clientId, string $connectionKey, array $presentAgentIds): int
    {
        if ($presentAgentIds === []) {
            return 0;
        }
        $present = array_flip($presentAgentIds);
        $now = $this->sql->utcNow();
        $gone = [];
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
            if ($n >= self::MISSING_READS && strtotime($since . ' UTC') <= strtotime($now . ' UTC') - self::MISSING_SECONDS) {
                $gone[] = $agent;
            } else {
                $this->sql->run('UPDATE security_wazuh_link SET missing_count = ?, missing_since = ? WHERE client_id = ? AND agent_id = ?', [$n, $since, $clientId, $agent]);
            }
        }
        foreach ($back as $agent) {
            $this->sql->run('UPDATE security_wazuh_link SET missing_count = 0, missing_since = NULL WHERE client_id = ? AND agent_id = ?', [$clientId, $agent]);
        }

        return $gone === [] ? 0 : $this->purger->purgeAgents($clientId, $gone);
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
     * rejected, a pending pair of this connection that is not in the list any more is removed, and every suggestion of another connection is removed.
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
        foreach ($this->sql->all("SELECT id, agent_id, device_id, connection_key, state FROM security_wazuh_suggestion WHERE state = 'pending' OR connection_key <> ? LIMIT 20000", [$connectionKey]) as $r) {
            $stale = (string) $r['connection_key'] !== $connectionKey || ($r['state'] === self::PENDING && !isset($keep[$r['agent_id'] . '|' . $r['device_id']]));
            if ($stale) {
                $this->sql->run('DELETE FROM security_wazuh_suggestion WHERE id = ?', [(int) $r['id']]);
            }
        }
    }

    /**
     * @return list<array{id:int,agent_id:string,agent_name:string,client_id:int,device_id:int,device_hostname:?string,state:string,created_at:string}>
     */
    public function suggestions(string $state = self::PENDING, int $limit = 500): array
    {
        $out = [];
        foreach ($this->sql->all(
            'SELECT s.id, s.agent_id, s.agent_name, s.client_id, s.device_id, s.state, s.created_at, d.hostname FROM security_wazuh_suggestion s
               LEFT JOIN endpoint_agent_devices d ON d.device_id = s.device_id AND d.client_id = s.client_id WHERE s.state = ? ORDER BY s.id LIMIT ' . max(1, min(self::MAX_SUGGESTIONS, $limit)),
            [$state]
        ) as $r) {
            $out[] = ['id' => (int) $r['id'], 'agent_id' => (string) $r['agent_id'], 'agent_name' => (string) $r['agent_name'], 'client_id' => (int) $r['client_id'], 'device_id' => (int) $r['device_id'],
                'device_hostname' => is_string($r['hostname'] ?? null) ? $r['hostname'] : null, 'state' => (string) $r['state'], 'created_at' => gmdate('Y-m-d\TH:i:s\Z', (int) strtotime((string) $r['created_at'] . ' UTC'))];
        }

        return $out;
    }

    /** @return array{id:int,connection_key:string,agent_id:string,client_id:int,device_id:int,state:string}|null */
    public function suggestion(int $id): ?array
    {
        $r = $this->sql->one('SELECT id, connection_key, agent_id, client_id, device_id, state FROM security_wazuh_suggestion WHERE id = ?', [$id]);

        return $r === null ? null : ['id' => (int) $r['id'], 'connection_key' => (string) $r['connection_key'], 'agent_id' => (string) $r['agent_id'], 'client_id' => (int) $r['client_id'], 'device_id' => (int) $r['device_id'], 'state' => (string) $r['state']];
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
