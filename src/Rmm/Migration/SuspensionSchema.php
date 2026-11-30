<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

/**
 * The table of the scoped emergency suspension of script execution, created by migration 0057. CREATE TABLE IF NOT EXISTS with an explicit engine, charset and
 * collation; nothing existing is altered. Do not edit a released statement, add a new migration instead.
 *
 * One row per suspension, kept after it is lifted (the history). `active_scope` is `<scope_type>:<scope_id>` while the suspension is in force and NULL once it is
 * lifted: its UNIQUE key allows one active suspension per scope (any number of lifted ones), and `active_scope IS NOT NULL` is the index range every enforcement
 * check reads. `client_id` is the client the scope belongs to (the client itself, the client of a site, the client of a device when it was suspended) and 0 for the
 * fleet-wide scopes (instance, group): the tenant filter of every read.
 *
 * @internal
 */
final class SuspensionSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            'rmm_exec_suspensions' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_exec_suspensions` (
  `suspension_id` int(11) NOT NULL AUTO_INCREMENT,
  `scope_type` varchar(10) NOT NULL,
  `scope_id` int(11) NOT NULL DEFAULT 0,
  `client_id` int(11) NOT NULL DEFAULT 0,
  `active_scope` varchar(40) DEFAULT NULL,
  `reason` varchar(500) NOT NULL,
  `created_by` int(11) NOT NULL DEFAULT 0,
  `created_at` datetime NOT NULL,
  `cancelled_jobs` int(11) NOT NULL DEFAULT 0,
  `lifted_by` int(11) DEFAULT NULL,
  `lifted_at` datetime DEFAULT NULL,
  `lift_reason` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`suspension_id`),
  UNIQUE KEY `uniq_active_scope` (`active_scope`),
  KEY `idx_client_created` (`client_id`, `created_at`),
  KEY `idx_scope` (`scope_type`, `scope_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }
}
