<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The tables of the Security wiring lane, created by migration 0071: the link between a Wazuh agent and a Rivet device (the Wazuh provider keeps no table of its
 * own) and the run times of the scheduled security work (so a cron that fires every minute does the slow work every few minutes, once, across processes).
 * CREATE TABLE IF NOT EXISTS, nothing existing altered, no row written, no foreign keys.
 *
 * @internal
 */
final class SecurityWiringSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // One row per linked Wazuh agent of a client; a device links to at most one agent and an agent to at most one device.
            'security_wazuh_link' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_wazuh_link` (
  `client_id` int(11) NOT NULL,
  `agent_id` varchar(64) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `linked_at` datetime NOT NULL,
  PRIMARY KEY (`client_id`,`agent_id`),
  UNIQUE KEY `uq_security_wazuh_device` (`client_id`,`device_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // When a scheduled security task last started (name is a fixed token such as "health" or "wazuh_sync").
            'security_job_run' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_job_run` (
  `name` varchar(32) NOT NULL,
  `last_run_at` datetime NOT NULL,
  PRIMARY KEY (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
