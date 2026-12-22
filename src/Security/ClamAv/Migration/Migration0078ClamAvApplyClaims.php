<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Claims, spacing and pending alerts of the ClamAV result applier. Additive and idempotent (each column only when missing, CREATE TABLE IF NOT EXISTS), no row
 * is rewritten, no switch changes:
 *  - `clamav_job.apply_token`: the claim of the code that applies a job (NULL for a job claimed by an older version, which is never taken back);
 *  - `clamav_job.apply_not_before`: a failed apply is tried again not before this time (1, 5, 15, 60 minutes, then 6 hours);
 *  - `clamav_alert_pending`: an alert the host could not take (its bridge failed) waits here for the housekeeping pass, one row per subject.
 *
 * @internal
 */
final class Migration0078ClamAvApplyClaims implements MigrationInterface
{
    public function id(): string
    {
        return '0078_clamav_apply_claims';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (['apply_token' => 'char(16) DEFAULT NULL', 'apply_not_before' => 'datetime DEFAULT NULL'] as $column => $ddl) {
            $has = $database->fetchOne("SELECT COUNT(*) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'clamav_job' AND COLUMN_NAME = ?", [$column]);
            if ((int) ($has['c'] ?? 0) === 0) {
                $database->execute("ALTER TABLE `clamav_job` ADD COLUMN `$column` $ddl");
            }
        }
        $database->execute('CREATE TABLE IF NOT EXISTS `clamav_alert_pending` (
  `client_id` int(11) NOT NULL,
  `dedupe_key` varchar(190) NOT NULL,
  `device_id` bigint(20) NOT NULL,
  `finding_id` bigint(20) DEFAULT NULL,
  `severity` varchar(8) NOT NULL,
  `title` varchar(300) NOT NULL,
  `fields_json` text DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `attempts` smallint(6) NOT NULL DEFAULT 0,
  `next_try` datetime NOT NULL,
  PRIMARY KEY (`client_id`,`dedupe_key`),
  KEY `idx_clamav_alert_pending_next` (`next_try`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci');
    }
}
