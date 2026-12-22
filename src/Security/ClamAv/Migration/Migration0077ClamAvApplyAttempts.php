<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Three additive columns. `clamav_finding_detail.verified`: 1 only when the agent proved the detection with a separate scan of exactly that file (the record that makes a finding "confirmed").
 * A finding stored before this column, or reported without the proof, has 0 and reads as unverified. Additive and idempotent: the column is added only when it is
 * missing; no title is changed. `clamav_job.apply_attempts` counts the attempts to apply a job result that failed or were taken back, and `clamav_job.apply_done_at` is set
 * when an apply ran to its end (see `ClamAvService::applyJob()`); every job applied before is marked done, so none is taken back and applied again. No switch changes.
 *
 * @internal
 */
final class Migration0077ClamAvApplyAttempts implements MigrationInterface
{
    public function id(): string
    {
        return '0077_clamav_apply_attempts';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (['clamav_finding_detail' => ['verified' => 'tinyint(4) NOT NULL DEFAULT 0'], 'clamav_job' => ['apply_attempts' => 'smallint(6) NOT NULL DEFAULT 0', 'apply_done_at' => 'datetime DEFAULT NULL']] as $table => $columns) {
            foreach ($columns as $column => $ddl) {
                $has = $database->fetchOne('SELECT COUNT(*) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$table, $column]);
                if ((int) ($has['c'] ?? 0) === 0) {
                    $database->execute("ALTER TABLE `$table` ADD COLUMN `$column` $ddl");
                }
            }
        }
        $database->execute('UPDATE `clamav_job` SET `apply_done_at` = `applied_at` WHERE `applied_at` IS NOT NULL AND `apply_done_at` IS NULL');
    }
}
