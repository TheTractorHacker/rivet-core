<?php

declare(strict_types=1);

namespace RivetCore\Security\Migration;

/**
 * The ledger of the configuration agent jobs, created by migration 0072: one row per `sec_config_apply` job (a file of a deployment on a device) or
 * `sec_config_hash` job (a file of a drift check). `batch` groups the files of one device and one request: the agent's reports are applied once every job of the
 * batch has finished, and `applied_at` is the claim that makes that happen once. CREATE TABLE IF NOT EXISTS, nothing existing altered, no row written, no foreign keys.
 *
 * @internal
 */
final class SecurityConfigJobSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            'security_config_job' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `security_config_job` (
  `job_id` char(36) NOT NULL,
  `batch` char(36) NOT NULL,
  `client_id` int(11) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `kind` varchar(5) NOT NULL,
  `deployment_id` bigint(20) NOT NULL DEFAULT 0,
  `profile_id` bigint(20) NOT NULL DEFAULT 0,
  `file` varchar(40) NOT NULL,
  `requested_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `finished_at` datetime DEFAULT NULL,
  `applied_at` datetime DEFAULT NULL,
  PRIMARY KEY (`job_id`),
  KEY `idx_security_config_job_batch` (`batch`),
  KEY `idx_security_config_job_device` (`client_id`,`device_id`,`kind`,`applied_at`),
  KEY `idx_security_config_job_dep` (`client_id`,`deployment_id`,`device_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
