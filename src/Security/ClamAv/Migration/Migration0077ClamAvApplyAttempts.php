<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * `clamav_finding_detail.verified`: 1 only when the agent proved the detection with a separate scan of exactly that file (the record that makes a finding "confirmed").
 * A finding stored before this column, or reported without the proof, has 0 and reads as unverified. Additive and idempotent: the column is added only when it is
 * missing; no row is rewritten and no title is changed. No switch changes.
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
        foreach (['clamav_finding_detail' => ['verified' => 'tinyint(4) NOT NULL DEFAULT 0']] as $table => $columns) {
            foreach ($columns as $column => $ddl) {
                $has = $database->fetchOne('SELECT COUNT(*) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$table, $column]);
                if ((int) ($has['c'] ?? 0) === 0) {
                    $database->execute("ALTER TABLE `$table` ADD COLUMN `$column` $ddl");
                }
            }
        }
    }
}
