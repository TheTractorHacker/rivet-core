<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

/**
 * Remembers for a short time that a Wazuh manager or Indexer did not answer in time (`security_wazuh_slow_origin`, migration 0080), keyed by the address the
 * request goes to (scheme, host and port: no path, no credential), so the next page does not wait for it again. Shared by every process. Never throws: a
 * failure to read or write the memory means "not slow".
 *
 * @internal
 */
final class WazuhSlowMemory
{
    public function __construct(private readonly Sql $sql)
    {
    }

    public function isSlow(string $origin): bool
    {
        try {
            return $this->sql->val('SELECT 1 FROM security_wazuh_slow_origin WHERE origin = ? AND until_at > ?', [$origin, $this->sql->utcNow()]) !== null;
        } catch (\Throwable) {
            return false;
        }
    }

    public function mark(string $origin, int $seconds): void
    {
        try {
            $until = gmdate('Y-m-d H:i:s', time() + max(1, $seconds));
            $this->sql->run('INSERT INTO security_wazuh_slow_origin (origin, until_at) VALUES (?, ?) ON DUPLICATE KEY UPDATE until_at = VALUES(until_at)', [mb_substr($origin, 0, 190), $until]);
            $this->sql->run('DELETE FROM security_wazuh_slow_origin WHERE until_at < ?', [gmdate('Y-m-d H:i:s', time() - 3600)]);
        } catch (\Throwable) {
        }
    }
}
