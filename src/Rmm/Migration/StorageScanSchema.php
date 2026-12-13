<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

/**
 * The tables of the RMM storage scan (Storage tab), created by migration 0060. CREATE TABLE IF NOT EXISTS with an explicit engine, charset and collation; nothing existing is
 * altered and nothing is inserted. Do not edit a released statement, add a new migration instead. The tables cost nothing until the `storage_scan` sub-switch is on.
 *
 * @internal
 */
final class StorageScanSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // The last two completed scans of a device (the older one is deleted when a third arrives). result_json is the sanitised agent result: paths and sizes only.
            'rmm_storage_scans' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_storage_scans` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `device_id` int(11) NOT NULL,
  `client_id` int(11) NOT NULL DEFAULT 0,
  `job_id` char(36) NOT NULL,
  `scanned_at` datetime NOT NULL,
  `complete` tinyint(4) NOT NULL DEFAULT 1,
  `truncated` tinyint(4) NOT NULL DEFAULT 0,
  `volume_count` int(11) NOT NULL DEFAULT 0,
  `result_json` mediumtext NOT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_storage_scan_job` (`job_id`),
  KEY `idx_storage_scan_device` (`device_id`, `scanned_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // When a scan was last asked for (by a technician or the scheduler): drives the weekly schedule and keeps a device without the capability from being retried every run.
            'rmm_storage_scan_state' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_storage_scan_state` (
  `device_id` int(11) NOT NULL,
  `last_requested_at` datetime NOT NULL,
  `last_job_id` char(36) DEFAULT NULL,
  `last_source` varchar(12) NOT NULL DEFAULT 'manual',
  PRIMARY KEY (`device_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
            // Per-client settings. No row = scanning allowed, weekly, warn at 90 percent. A keyed side table: the edition's `clients` table is not edited.
            'rmm_client_storage_scan' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_client_storage_scan` (
  `client_id` int(11) NOT NULL,
  `scan_enabled` tinyint(4) NOT NULL DEFAULT 1,
  `interval_days` smallint(6) NOT NULL DEFAULT 7,
  `warn_pct` tinyint(4) NOT NULL DEFAULT 90,
  `updated_by` int(11) NOT NULL DEFAULT 0,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
