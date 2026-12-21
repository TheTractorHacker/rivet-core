<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The table of the last Wazuh sync result, created by migration 0073: one row per Wazuh connection, keyed by the connection's scope (client id 0 for the
 * company-wide connection, otherwise the client that owns the connection). Times are UTC. A failed run changes `last_attempt_at` and `last_error` only; the counts and
 * `last_success_at` stay those of the last successful run. `last_error` is a short safe sentence, never a credential, URL or response body. CREATE TABLE IF NOT
 * EXISTS, nothing existing altered, no row written, no foreign keys.
 *
 * @internal
 */
final class SecurityWazuhSyncStateSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            'security_wazuh_sync_state' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_sync_state` (
  `client_id` int(11) NOT NULL,
  `last_attempt_at` datetime NOT NULL,
  `last_success_at` datetime DEFAULT NULL,
  `agents_total` int(11) NOT NULL DEFAULT 0,
  `agents_matched` int(11) NOT NULL DEFAULT 0,
  `agents_ambiguous` int(11) NOT NULL DEFAULT 0,
  `agents_unmatched` int(11) NOT NULL DEFAULT 0,
  `findings_read` int(11) NOT NULL DEFAULT 0,
  `last_error` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
