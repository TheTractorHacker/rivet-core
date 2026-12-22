<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

/**
 * The agent list of each Wazuh connection as the last **complete** read saw it (`security_wazuh_agent_snapshot`, migration 0080), keyed by the connection's
 * identity. The scheduled sync and every manual sync write it from the list they read anyway, so the "Managed agents" page reads one stored row instead of
 * asking the manager once per client ({@see WazuhManagement::agentOverview()}). It holds what the manager said (names, addresses, groups); who may see which
 * agent is decided by the readers, never here. Writing never throws (a failure to store must not break a sync); reading a damaged row gives null.
 *
 * @api
 */
final class WazuhAgentSnapshotStore
{
    /** More agents than this are not stored (the page then asks the manager live). */
    public const MAX_AGENTS = 20000;

    /** A list nobody refreshed for this long is dropped. */
    public const KEEP_SECONDS = 30 * 86400;

    public function __construct(private readonly Sql $sql)
    {
    }

    /** @param list<WazuhAgent> $agents the manager's complete list
     * @param int $clientId the connection's scope: the client that owns it, or 0 for the company-wide connection */
    public function write(string $connectionKey, array $agents, int $clientId = 0): void
    {
        if ($connectionKey === '') {
            return;
        }
        $total = count($agents);
        try {
            $rows = [];
            // a fleet above the limit is stored cut (the first agents) and says so: `read()` answers `complete` false and a page says the list is not complete
            foreach (array_slice($agents, 0, self::MAX_AGENTS) as $a) {
                $rows[] = [$a->id, $a->name, $a->ip, $a->registerIp, $a->status, $a->version, $a->groups, $a->osName, $a->osPlatform, $a->lastKeepAlive?->format(\DATE_ATOM), $a->registeredAt];
            }
            $json = json_encode($rows, \JSON_UNESCAPED_UNICODE | \JSON_INVALID_UTF8_SUBSTITUTE);
            if ($json === false) {
                return;
            }
            $this->sql->run(
                'INSERT INTO security_wazuh_agent_snapshot (connection_key, client_id, read_at, agents_total, agents_json) VALUES (?, ?, ?, ?, ?) '
                . 'ON DUPLICATE KEY UPDATE client_id = VALUES(client_id), read_at = VALUES(read_at), agents_total = VALUES(agents_total), agents_json = VALUES(agents_json)',
                [$connectionKey, max(0, $clientId), $this->sql->utcNow(), $total, $json],
            );
            // the list of a connection that was changed or removed has another key and is never read again: it does not stay for ever
            $this->sql->run('DELETE FROM security_wazuh_agent_snapshot WHERE read_at < ?', [gmdate('Y-m-d H:i:s', time() - self::KEEP_SECONDS)]);
        } catch (\Throwable $e) {
            error_log('security wazuh agent snapshot: ' . get_class($e));   // the class only
        }
    }

    /** @return array{read_at:\DateTimeImmutable,agents:list<WazuhAgent>,total:int,complete:bool}|null */
    public function read(string $connectionKey): ?array
    {
        if ($connectionKey === '') {
            return null;
        }
        try {
            $r = $this->sql->one('SELECT read_at, agents_total, agents_json FROM security_wazuh_agent_snapshot WHERE connection_key = ?', [$connectionKey]);
            $rows = $r === null ? null : json_decode((string) $r['agents_json'], true);
            if ($r === null || !is_array($rows)) {
                return null;
            }
            $agents = [];
            foreach ($rows as $x) {
                if (!is_array($x) || count($x) < 11) {
                    return null;
                }
                $ka = null;
                if (is_string($x[9])) {
                    try {
                        $ka = new \DateTimeImmutable($x[9]);
                    } catch (\Exception) {
                        $ka = null;
                    }
                }
                $agents[] = new WazuhAgent((string) $x[0], (string) $x[1], self::s($x[2]), self::s($x[3]), (string) $x[4], self::s($x[5]), array_values(array_filter(is_array($x[6]) ? $x[6] : [], 'is_string')), self::s($x[7]), self::s($x[8]), $ka, self::s($x[10]));
            }

            return ['read_at' => new \DateTimeImmutable((string) $r['read_at'], new \DateTimeZone('UTC')), 'agents' => $agents, 'total' => (int) $r['agents_total'], 'complete' => (int) $r['agents_total'] <= count($agents)];
        } catch (\Throwable $e) {
            error_log('security wazuh agent snapshot: ' . get_class($e));

            return null;
        }
    }

    /** The connection of this scope (the client that owns it, or 0 for the company-wide one) was created, removed or moved: its stored list goes. */
    public function forgetScope(int $clientId): void
    {
        try {
            $this->sql->run('DELETE FROM security_wazuh_agent_snapshot WHERE client_id = ?', [$clientId]);
        } catch (\Throwable) {
        }
    }

    /**
     * One live read of a connection's list at a time ({@see WazuhManagement::agentOverview()}): true when this process holds the lock now. The lock is released by
     * {@see unlock()} or when the connection of this process ends.
     */
    public function lock(string $connectionKey, int $waitSeconds = 0): bool
    {
        try {
            return (int) $this->sql->val('SELECT GET_LOCK(?, ?)', [$this->lockName($connectionKey), max(0, $waitSeconds)]) === 1;
        } catch (\Throwable) {
            return true;   // no lock service: read anyway
        }
    }

    public function unlock(string $connectionKey): void
    {
        try {
            $this->sql->run('DO RELEASE_LOCK(?)', [$this->lockName($connectionKey)]);
        } catch (\Throwable) {
        }
    }

    private function lockName(string $connectionKey): string
    {
        return 'rivetcore_wazuh_list:' . sha1((string) $this->sql->val('SELECT DATABASE()') . ':' . $connectionKey);
    }

    private static function s(mixed $v): ?string
    {
        return is_string($v) && $v !== '' ? $v : null;
    }
}
