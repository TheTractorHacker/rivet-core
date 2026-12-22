<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The stored agent list of a Wazuh connection and the short memory of a manager that was too slow or whose live read failed (key: its address, or `live:` and the connection) ({@see \RivetCore\Security\Wazuh\WazuhSlowMemory}), created by migration 0080: one row per connection (keyed by the connection's identity), written by every complete
 * agent read ({@see \RivetCore\Security\Wazuh\WazuhAgentSnapshotStore}). Times are UTC. CREATE TABLE IF NOT EXISTS, nothing existing altered, no foreign keys.
 *
 * @internal
 */
final class SecurityWazuhAgentSnapshotSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            'security_wazuh_agent_snapshot' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_agent_snapshot` (
  `connection_key` varchar(80) NOT NULL,
  `client_id` int(11) NOT NULL DEFAULT 0,
  `read_at` datetime NOT NULL,
  `agents_total` int(11) NOT NULL DEFAULT 0,
  `agents_json` mediumtext NOT NULL,
  PRIMARY KEY (`connection_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            'security_wazuh_slow_origin' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_slow_origin` (
  `origin` varchar(190) NOT NULL,
  `until_at` datetime NOT NULL,
  `reason` varchar(16) NOT NULL DEFAULT '',
  PRIMARY KEY (`origin`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
