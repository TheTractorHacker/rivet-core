<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The tables of the Security module, created by migration 0066: per-client provider connections, normalised findings and per-device provider state.
 * CREATE TABLE IF NOT EXISTS with an explicit engine, charset and collation; nothing existing is altered and nothing is inserted. No foreign keys (like every
 * Core table). The tables cost nothing until the `security_config` switch and a sub-switch are on. Do not edit a released statement, add a migration instead.
 *
 * @internal
 */
final class SecuritySchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // One connection per client and provider. settings_json holds non-secret settings only; secrets_enc is one ADR-011 envelope of the secret fields.
            'security_integration' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_integration` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `enabled` tinyint(4) NOT NULL DEFAULT 1,
  `settings_json` mediumtext DEFAULT NULL,
  `secrets_enc` mediumtext DEFAULT NULL,
  `created_by` int(11) DEFAULT NULL,
  `updated_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_integration` (`client_id`,`provider`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // The same external finding on a later sync updates the row (uq_security_finding); the summary only, never the provider's detail.
            'security_finding' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_finding` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `external_id` varchar(190) NOT NULL,
  `device_id` bigint(20) DEFAULT NULL,
  `severity` varchar(10) NOT NULL DEFAULT 'info',
  `kind` varchar(64) NOT NULL DEFAULT '',
  `title` varchar(300) NOT NULL DEFAULT '',
  `ref_url` varchar(500) NOT NULL DEFAULT '',
  `first_seen` datetime NOT NULL,
  `last_seen` datetime NOT NULL,
  `status` varchar(12) NOT NULL DEFAULT 'open',
  `status_by` int(11) DEFAULT NULL,
  `status_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_finding` (`client_id`,`provider`,`external_id`),
  KEY `idx_security_finding_status` (`client_id`,`status`,`severity`),
  KEY `idx_security_finding_device` (`client_id`,`device_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            'security_device_state' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_device_state` (
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `installed_version` varchar(64) DEFAULT NULL,
  `service_health` varchar(10) NOT NULL DEFAULT 'unknown',
  `signatures_updated_at` datetime DEFAULT NULL,
  `rules_updated_at` datetime DEFAULT NULL,
  `last_seen` datetime DEFAULT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`client_id`,`device_id`,`provider`),
  KEY `idx_security_state_provider` (`client_id`,`provider`,`service_health`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
