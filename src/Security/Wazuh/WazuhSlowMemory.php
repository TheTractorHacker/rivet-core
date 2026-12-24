<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

/**
 * Remembers for a while that a Wazuh manager or Indexer should not be asked again (`security_wazuh_slow_origin`, migration 0080), so the next pages do not
 * wait for it or hammer it. Two kinds of key: the address a request goes to (scheme, host and port: no path, no credential; the manager did not answer in
 * time) and `live:<connection identity>` (a live read of the agent list failed; for a refused sign-in the pause is longer, so a wrong password is not tried
 * again and again). Shared by every process. Never throws: a failure to read or write the memory means "not paused".
 *
 * @internal
 */
final class WazuhSlowMemory
{
    public function __construct(private readonly Sql $sql)
    {
    }

    public function isSlow(string $key): bool
    {
        return $this->note($key) !== null;
    }

    /** @return array{until:\DateTimeImmutable,reason:string}|null */
    public function note(string $key): ?array
    {
        try {
            $r = $this->sql->one('SELECT until_at, reason FROM security_wazuh_slow_origin WHERE origin = ? AND until_at > ?', [mb_substr($key, 0, 190), $this->sql->utcNow()]);

            return $r === null ? null : ['until' => new \DateTimeImmutable((string) $r['until_at'], new \DateTimeZone('UTC')), 'reason' => (string) $r['reason']];
        } catch (\Throwable) {
            return null;
        }
    }

    public function mark(string $key, int $seconds, string $reason = ''): void
    {
        try {
            $until = gmdate('Y-m-d H:i:s', time() + max(1, $seconds));
            $this->sql->run('INSERT INTO security_wazuh_slow_origin (origin, until_at, reason) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE until_at = VALUES(until_at), reason = VALUES(reason)', [mb_substr($key, 0, 190), $until, mb_substr($reason, 0, 16)]);
            $this->sql->run('DELETE FROM security_wazuh_slow_origin WHERE until_at < ?', [gmdate('Y-m-d H:i:s', time() - 3600)]);
        } catch (\Throwable) {
        }
    }

    public function clear(string $key): void
    {
        try {
            $this->sql->run('DELETE FROM security_wazuh_slow_origin WHERE origin = ?', [mb_substr($key, 0, 190)]);
        } catch (\Throwable) {
        }
    }
}
