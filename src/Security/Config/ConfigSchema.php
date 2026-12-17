<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Tables of configuration management, created by migration 0069. CREATE TABLE IF NOT EXISTS, no rows written, no foreign keys, every table has `client_id`.
 * Do not edit a released statement, add a migration instead.
 *
 * @internal
 */
final class ConfigSchema
{
    /** @return array<string,string> */
    public static function tables(): array
    {
        $tail = ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci';

        return [
            'security_config_profile' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_profile` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `name` varchar(120) NOT NULL,
  `schema_version` int(11) NOT NULL DEFAULT 1,
  `format` varchar(8) NOT NULL,
  `layer` varchar(8) NOT NULL,
  `layer_ref` varchar(24) NOT NULL DEFAULT '',
  `body` mediumtext NOT NULL,
  `status` varchar(10) NOT NULL DEFAULT 'draft',
  `created_by` int(11) DEFAULT NULL,
  `updated_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_config_profile` (`client_id`,`provider`,`name`),
  KEY `idx_security_config_profile_layer` (`client_id`,`provider`,`layer`,`layer_ref`)
$tail
SQL,
            // Immutable: no statement of the module updates or deletes a revision row.
            'security_config_revision' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_revision` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `profile_id` bigint(20) NOT NULL,
  `number` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL,
  `schema_version` int(11) NOT NULL,
  `format` varchar(8) NOT NULL,
  `layer` varchar(8) NOT NULL,
  `layer_ref` varchar(24) NOT NULL DEFAULT '',
  `body` mediumtext NOT NULL,
  `content_hash` char(64) NOT NULL,
  `created_by` int(11) NOT NULL,
  `created_by_role` varchar(32) NOT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_config_revision` (`client_id`,`profile_id`,`number`),
  KEY `idx_security_config_revision_hash` (`client_id`,`content_hash`)
$tail
SQL,
            // One row per revision: pending, approved, rejected or not_required (the author's role needs none).
            'security_config_approval' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_approval` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `revision_id` bigint(20) NOT NULL,
  `status` varchar(12) NOT NULL,
  `requested_by` int(11) NOT NULL,
  `requested_role` varchar(32) NOT NULL,
  `decided_by` int(11) DEFAULT NULL,
  `decided_role` varchar(32) DEFAULT NULL,
  `reason` varchar(300) NOT NULL DEFAULT '',
  `created_at` datetime NOT NULL,
  `decided_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_config_approval` (`client_id`,`revision_id`),
  KEY `idx_security_config_approval_status` (`client_id`,`status`)
$tail
SQL,
            'security_config_deployment' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_deployment` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `revision_id` bigint(20) NOT NULL,
  `state` varchar(18) NOT NULL DEFAULT 'draft',
  `scheduled_at` datetime DEFAULT NULL,
  `promoted_at` datetime DEFAULT NULL,
  `rollback_of` bigint(20) DEFAULT NULL,
  `created_by` int(11) NOT NULL,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_security_config_deployment_state` (`client_id`,`state`,`scheduled_at`),
  KEY `idx_security_config_deployment_revision` (`client_id`,`revision_id`)
$tail
SQL,
            'security_config_deployment_device' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_deployment_device` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `deployment_id` bigint(20) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `wave` varchar(5) NOT NULL DEFAULT 'main',
  `state` varchar(18) NOT NULL DEFAULT 'draft',
  `previous_revision_id` bigint(20) DEFAULT NULL,
  `verified_hash` char(64) DEFAULT NULL,
  `error` varchar(300) NOT NULL DEFAULT '',
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_config_deployment_device` (`client_id`,`deployment_id`,`device_id`),
  KEY `idx_security_config_dd_device` (`client_id`,`device_id`,`state`)
$tail
SQL,
            // What a device was last VERIFIED to run per profile; drift compares the agent's reported hash to this.
            'security_config_applied' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_applied` (
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `profile_id` bigint(20) NOT NULL,
  `revision_id` bigint(20) NOT NULL,
  `content_hash` char(64) NOT NULL,
  `verified_at` datetime NOT NULL,
  PRIMARY KEY (`client_id`,`device_id`,`profile_id`)
$tail
SQL,
            // One row per device and profile: refreshed while the mismatch persists, closed when the hash matches again or a person decides.
            'security_config_drift' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_drift` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `profile_id` bigint(20) NOT NULL,
  `revision_id` bigint(20) NOT NULL,
  `expected_hash` char(64) NOT NULL,
  `reported_hash` char(64) NOT NULL,
  `status` varchar(10) NOT NULL DEFAULT 'open',
  `first_seen` datetime NOT NULL,
  `last_seen` datetime NOT NULL,
  `resolved_by` int(11) DEFAULT NULL,
  `resolved_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_security_config_drift` (`client_id`,`device_id`,`profile_id`),
  KEY `idx_security_config_drift_status` (`client_id`,`status`)
$tail
SQL,
            // Per-client module settings as JSON (the approval policy).
            'security_config_setting' => <<<SQL
CREATE TABLE IF NOT EXISTS `security_config_setting` (
  `client_id` int(11) NOT NULL,
  `name` varchar(40) NOT NULL,
  `value_json` mediumtext NOT NULL,
  `updated_by` int(11) DEFAULT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`client_id`,`name`)
$tail
SQL,
        ];
    }
}
