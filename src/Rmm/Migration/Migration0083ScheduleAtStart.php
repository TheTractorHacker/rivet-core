<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Script schedules that also run when a computer starts, and a named time zone for cron schedules (docs/rmm/SCRIPT_SCHEDULES.md):
 *
 *  - `rmm_schedules.on_start` (default 0) and `timezone` (default `UTC`): every existing schedule keeps running exactly as before;
 *  - `rmm_schedule_runs.run_trigger` (default `time`, or `start`, `held`) `held_back` (computers whose start was not run), `hold_event` (why, and which event) and
 *    `clients_json` (the counts per client, for a viewer limited to some clients), and the unique key of a slot includes it, so a start run never takes the place of a timed
 *    slot of the same second;
 *  - `endpoint_agent_settings.start_schedules` (default 0): a copy of "is there an active start schedule", so a check-in learns it from the row it reads anyway;
 *  - `rmm_device_starts`: starts the scheduler has not worked yet, at most one row per device and kind;
 *  - `rmm_scheduler_watch`: one row, when the scheduler last ran and when the server was away.
 *
 * Additive and idempotent: columns only when missing, at the end of their table, the new key is added before the old one is dropped. No row is rewritten.
 *
 * @internal
 */
final class Migration0083ScheduleAtStart implements MigrationInterface
{
    private const COLUMNS = [
        ['rmm_schedules', 'on_start', 'tinyint(1) NOT NULL DEFAULT 0'],
        ['rmm_schedules', 'timezone', "varchar(64) NOT NULL DEFAULT 'UTC'"],
        ['rmm_schedule_runs', 'run_trigger', "varchar(8) NOT NULL DEFAULT 'time'"],
        ['rmm_schedule_runs', 'held_back', 'int(11) NOT NULL DEFAULT 0'],
        ['rmm_schedule_runs', 'hold_event', "varchar(32) NOT NULL DEFAULT ''"],
        ['rmm_schedule_runs', 'clients_json', 'mediumtext DEFAULT NULL'],
        ['endpoint_agent_settings', 'start_schedules', 'tinyint(1) NOT NULL DEFAULT 0'],
    ];

    public function id(): string
    {
        return '0083_rmm_schedule_at_start';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (self::COLUMNS as [$table, $column, $definition]) {
            if (!Migration0015EndpointAgentConverge::hasColumn($database, $table, $column)) {
                $database->execute("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
            }
        }
        if (!Migration0015EndpointAgentConverge::hasIndex($database, 'rmm_schedule_runs', 'uniq_slot_trigger')) {
            $database->execute('ALTER TABLE `rmm_schedule_runs` ADD UNIQUE KEY `uniq_slot_trigger` (`schedule_id`,`slot_at`,`run_trigger`,`hold_event`)');
        }
        if (Migration0015EndpointAgentConverge::hasIndex($database, 'rmm_schedule_runs', 'uniq_slot')) {
            $database->execute('ALTER TABLE `rmm_schedule_runs` DROP INDEX `uniq_slot`');
        }
        $database->execute('CREATE TABLE IF NOT EXISTS `rmm_device_starts` (
  `device_id` int(11) NOT NULL,
  `kind` varchar(8) NOT NULL,
  `detected_at` datetime NOT NULL,
  `since_at` datetime NOT NULL,
  `silent_from` datetime NOT NULL,
  `silent_until` datetime NOT NULL,
  `gap_min_s` int(11) NOT NULL,
  `cleared` tinyint(1) NOT NULL DEFAULT 0,
  `checked_at` datetime DEFAULT NULL,
  PRIMARY KEY (`device_id`,`kind`),
  KEY `idx_checked` (`checked_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci');
        $database->execute('CREATE TABLE IF NOT EXISTS `rmm_scheduler_watch` (
  `id` tinyint(4) NOT NULL,
  `last_pass_at` datetime DEFAULT NULL,
  `away_json` text DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci');
        $database->execute('INSERT IGNORE INTO `rmm_scheduler_watch` (id) VALUES (1)');
    }
}
