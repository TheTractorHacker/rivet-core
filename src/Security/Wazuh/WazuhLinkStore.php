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
        foreach ($this->sql->all('SELECT agent_id, device_id FROM security_wazuh_link WHERE client_id = ? AND connection_key = ?', [$clientId, $connectionKey]) as $r) {
            $out[(string) $r['agent_id']] = (int) $r['device_id'];
        }

        return $out;
    }

    /** Stores the link under the connection's key. A link of this agent or device made by another connection is replaced. The device must belong to the client. */
    public function link(int $clientId, int $deviceId, string $agentId, string $connectionKey): void
    {
        if ($connectionKey === '') {
            throw new \InvalidArgumentException('A link needs the identity of its connection.');
        }
        if ($this->sql->val('SELECT device_id FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$deviceId, $clientId]) === null) {
            throw new \InvalidArgumentException('That device does not belong to this client.');
        }
        $agentId = mb_substr($agentId, 0, 64);
        $this->sql->run('DELETE FROM security_wazuh_link WHERE client_id = ? AND (agent_id = ? OR device_id = ?) AND connection_key <> ?', [$clientId, $agentId, $deviceId, $connectionKey]);
        $this->sql->run('INSERT IGNORE INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, ?, ?, ?, ?)', [$clientId, $agentId, $deviceId, $this->sql->utcNow(), $connectionKey]);
    }

    /** Ends the link of a device and resolves what was imported through it. @return string|null the agent id that was unlinked */
    public function unlinkDevice(int $clientId, int $deviceId): ?string
    {
        $agent = $this->sql->val('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND device_id = ?', [$clientId, $deviceId]);
        if ($agent === null) {
            return null;
        }
        $this->purger->purgeAgents($clientId, [(string) $agent]);

        return (string) $agent;
    }

    /**
     * Ends this client's links that a connection other than `$connectionKey` made (a connection that was replaced or moved, or a link from before the identity
     * existed). @return int links ended
     */
    public function purgeForeign(int $clientId, string $connectionKey): int
    {
        $ids = array_map(static fn (array $r): string => (string) $r['agent_id'], $this->sql->all('SELECT agent_id FROM security_wazuh_link WHERE client_id = ? AND connection_key <> ?', [$clientId, $connectionKey]));

        return $ids === [] ? 0 : $this->purger->purgeAgents($clientId, $ids);
    }

    /**
     * Ends this connection's links of agents that the manager no longer reports.
     *
     * @param list<string> $presentAgentIds every agent id the manager listed
     * @return int links ended
     */
    public function pruneVanished(int $clientId, string $connectionKey, array $presentAgentIds): int
    {
        $present = array_flip($presentAgentIds);
        $gone = [];
        foreach (array_keys($this->linksFor($clientId, $connectionKey)) as $agent) {
            if (!isset($present[(string) $agent])) {
                $gone[] = (string) $agent;
            }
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
