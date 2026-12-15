<?php

declare(strict_types=1);

namespace RivetCore\Todo\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Board fields for the personal to-do table: `status` (todo|doing|done), `position` (manual order inside a column), `priority`
 * (0 none to 3 high), `list_name` and `parent_id` (subtasks, one level; NULL = a top-level task). Additive and idempotent: each column and the index are added only when missing. Existing rows
 * keep their meaning: a row with a completed_at becomes `done`, every other row `todo`, and position follows the row id so the
 * columns start in creation order. A re-run rewrites nothing.
 *
 * @internal
 */
final class Migration0065TodoBoard implements MigrationInterface
{
    public function id(): string
    {
        return '0065_todo_board';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (TodoSchema::boardColumns() as $name => $ddl) {
            if (!$this->hasColumn($database, $name)) {
                $database->execute('ALTER TABLE `todo_items` ADD COLUMN ' . $ddl);
                if ($name === 'status') {
                    $database->execute("UPDATE `todo_items` SET `status` = 'done' WHERE `completed_at` IS NOT NULL");
                }
                if ($name === 'position') {
                    $database->execute('UPDATE `todo_items` SET `position` = `id`');
                }
            }
        }
        $idx = $database->fetchOne("SELECT COUNT(*) AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'todo_items' AND INDEX_NAME = 'idx_todo_owner_board'");
        if ((int) ($idx['c'] ?? 0) === 0) {
            $database->execute('ALTER TABLE `todo_items` ADD KEY `idx_todo_owner_board` (`owner_user_id`,`deleted_at`,`parent_id`,`status`,`position`)');
        }
    }

    private function hasColumn(DatabaseInterface $database, string $column): bool
    {
        $r = $database->fetchOne(
            "SELECT COUNT(*) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'todo_items' AND COLUMN_NAME = ?",
            [$column]
        );

        return (int) ($r['c'] ?? 0) > 0;
    }
}
