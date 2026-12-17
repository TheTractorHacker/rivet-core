<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

/**
 * The tables of the ClamAV provider, created by migration 0068: a ledger of the jobs it queued, quarantine records and scan schedules.
 * CREATE TABLE IF NOT EXISTS with an explicit engine, charset and collation; nothing existing is altered and nothing is inserted. No foreign keys.
 * Do not edit a released statement, add a migration instead.
 *
 * @internal
 */
final class ClamAvSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // One row per job the provider queued (ref_id: the finding a quarantine answers, or the quarantine record a restore or delete is about); a report is applied once (applied_at). Scan counters are the agent's, kept for the list view.
            'clamav_job' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `clamav_job` (
  `job_id` char(36) NOT NULL,
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `type` varchar(20) NOT NULL,
  `source` varchar(12) NOT NULL DEFAULT 'manual',
  `intent` varchar(14) NOT NULL DEFAULT '',
  `ref_id` bigint(20) DEFAULT NULL,
  `requested_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `applied_at` datetime DEFAULT NULL,
  `result` varchar(12) DEFAULT NULL,
  `scanned_files` int(11) DEFAULT NULL,
  `infected_files` int(11) DEFAULT NULL,
  `ended_at` datetime DEFAULT NULL,
  PRIMARY KEY (`job_id`),
  KEY `idx_clamav_job_device` (`device_id`,`type`,`applied_at`),
  KEY `idx_clamav_job_client` (`client_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // A file the agent moved into its quarantine. status: quarantined, restored, false_positive, deleted. The file itself never leaves the device.
            'clamav_quarantine' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `clamav_quarantine` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `item_id` char(32) NOT NULL,
  `original_path` varchar(1024) NOT NULL,
  `sha256` char(64) NOT NULL DEFAULT '',
  `size_bytes` bigint(20) NOT NULL DEFAULT 0,
  `threat` varchar(120) NOT NULL DEFAULT '',
  `status` varchar(14) NOT NULL DEFAULT 'quarantined',
  `finding_id` bigint(20) DEFAULT NULL,
  `quarantined_by` int(11) DEFAULT NULL,
  `quarantined_at` datetime NOT NULL,
  `status_by` int(11) DEFAULT NULL,
  `status_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_clamav_quarantine_item` (`device_id`,`item_id`),
  KEY `idx_clamav_quarantine_client` (`client_id`,`status`,`quarantined_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // A recurring scan of one device. Paths: one per line (the job parameter's form).
            'clamav_schedule' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `clamav_schedule` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `paths` varchar(1024) NOT NULL,
  `recurse` tinyint(4) NOT NULL DEFAULT 1,
  `interval_hours` int(11) NOT NULL DEFAULT 24,
  `enabled` tinyint(4) NOT NULL DEFAULT 1,
  `last_run_at` datetime DEFAULT NULL,
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_clamav_schedule_due` (`enabled`,`last_run_at`),
  KEY `idx_clamav_schedule_device` (`client_id`,`device_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
