<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The stored list of vulnerable packages per linked computer (migration 0081): `security_wazuh_package` holds one row per computer, package and installed
 * version (never one per CVE) and `security_wazuh_package_state` how far the last read of each computer got. Package names and versions come from the
 * computers: they are stored cut and cleaned and are never trusted. Times are UTC. CREATE TABLE IF NOT EXISTS, nothing existing altered, no foreign keys.
 *
 * @internal
 */
final class SecurityWazuhPackageSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            'security_wazuh_package' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_package` (
  `device_id` int(11) NOT NULL,
  `package_key` char(40) NOT NULL,
  `client_id` int(11) NOT NULL,
  `agent_id` varchar(16) NOT NULL,
  `connection_key` varchar(80) NOT NULL DEFAULT '',
  `name` varchar(190) NOT NULL,
  `type` varchar(24) NOT NULL DEFAULT '',
  `version` varchar(100) NOT NULL DEFAULT '',
  `cve_count` int(11) NOT NULL DEFAULT 0,
  `evaluating_count` int(11) NOT NULL DEFAULT 0,
  `unknown_count` int(11) NOT NULL DEFAULT 0,
  `cve_json` text DEFAULT NULL,
  `cves_cut` tinyint(1) NOT NULL DEFAULT 0,
  `worst_severity` varchar(10) NOT NULL DEFAULT 'unknown',
  `severity_rank` tinyint(4) NOT NULL DEFAULT 0,
  `top_score` decimal(4,1) DEFAULT NULL,
  `fixed_version` varchar(100) DEFAULT NULL,
  `fix_state` varchar(8) NOT NULL DEFAULT 'none',
  `fix_values_json` text DEFAULT NULL,
  `detected_at` datetime DEFAULT NULL,
  `read_at` datetime NOT NULL,
  PRIMARY KEY (`device_id`, `package_key`),
  KEY `package_client` (`client_id`, `severity_rank`),
  KEY `package_name` (`name`, `type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            'security_wazuh_package_state' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_package_state` (
  `device_id` int(11) NOT NULL,
  `client_id` int(11) NOT NULL,
  `agent_id` varchar(16) NOT NULL,
  `connection_key` varchar(80) NOT NULL DEFAULT '',
  `read_at` datetime DEFAULT NULL,
  `attempted_at` datetime NOT NULL,
  `complete` tinyint(1) NOT NULL DEFAULT 0,
  `packages` int(11) NOT NULL DEFAULT 0,
  `cut_reason` varchar(16) NOT NULL DEFAULT '',
  `failures` int(11) NOT NULL DEFAULT 0,
  `retry_at` datetime DEFAULT NULL,
  PRIMARY KEY (`device_id`),
  KEY `package_state_client` (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
