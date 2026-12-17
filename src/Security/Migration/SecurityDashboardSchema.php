<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The tables of the Security dashboard and alerting lane, created by migration 0070: the last health answer of each provider connection (so a dashboard page never
 * calls a provider) and the alerts the module has raised (so one condition alerts once). CREATE TABLE IF NOT EXISTS, nothing existing altered, no row written, no foreign keys.
 * Do not edit a released statement, add a migration instead.
 *
 * @internal
 */
final class SecurityDashboardSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // The last health a monitor pass got for one client's connection to one provider. The message never holds a secret.
            'security_provider_health' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_provider_health` (
  `client_id` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `status` varchar(10) NOT NULL DEFAULT 'unknown',
  `message` varchar(300) NOT NULL DEFAULT '',
  `checked_at` datetime NOT NULL,
  PRIMARY KEY (`client_id`,`provider`),
  KEY `idx_security_health_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // One row per alert episode: (client, dedupe_key, episode) is unique, an episode is "active" until resolved_at is set.
            'security_alert_state' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_alert_state` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `dedupe_key` varchar(120) NOT NULL,
  `episode` int(11) NOT NULL DEFAULT 1,
  `kind` varchar(16) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `finding_id` bigint(20) DEFAULT NULL,
  `severity` varchar(10) NOT NULL DEFAULT 'error',
  `alert_id` bigint(20) NOT NULL DEFAULT 0,
  `opened_at` datetime NOT NULL,
  `resolved_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_alert_state` (`client_id`,`dedupe_key`,`episode`),
  KEY `idx_security_alert_active` (`kind`,`resolved_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
