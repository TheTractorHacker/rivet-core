<?php

declare(strict_types=1);

namespace RivetCore\Todo\Migration;

/**
 * The one table of the Todo module, created by migration 0063. CREATE TABLE IF NOT EXISTS with an explicit engine, charset and
 * collation; nothing existing is altered. Do not edit a released statement, add a new migration instead.
 *
 * No foreign keys, like every other Core table: `owner_user_id` is an edition user id and Core never reads the edition's user table.
 *
 * @internal
 */
final class TodoSchema
{
    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // One row per item. Private to `owner_user_id`. `due_date` is a calendar date in the owner's own time zone;
            // `completed_at`, `created_at`, `updated_at` and `deleted_at` are UTC. A deleted row is kept (soft delete) so a
            // later mobile sync can tell the device it went away.
            'todo_items' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `todo_items` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `owner_user_id` int(11) NOT NULL,
  `title` varchar(500) NOT NULL,
  `notes` text DEFAULT NULL,
  `due_date` date DEFAULT NULL,
  `starred` tinyint(1) NOT NULL DEFAULT 0,
  `completed_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  `deleted_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_todo_owner_state` (`owner_user_id`,`deleted_at`,`completed_at`),
  KEY `idx_todo_owner_updated` (`owner_user_id`,`updated_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }

    /**
     * The columns migration 0065 adds (name => column definition for ALTER TABLE ... ADD COLUMN). A fresh install gets the table from
     * 0063 and these from 0065, so there is one definition of the board fields.
     *
     * @return array<string,string>
     */
    public static function boardColumns(): array
    {
        return [
            'status' => "`status` varchar(8) NOT NULL DEFAULT 'todo'",
            'position' => '`position` int(11) NOT NULL DEFAULT 0',
            'priority' => '`priority` tinyint(4) NOT NULL DEFAULT 0',
            'list_name' => '`list_name` varchar(100) DEFAULT NULL',
            'parent_id' => '`parent_id` bigint(20) unsigned DEFAULT NULL',
        ];
    }
}
