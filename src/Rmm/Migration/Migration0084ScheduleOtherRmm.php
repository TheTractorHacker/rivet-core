<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * `rmm_schedules.include_other_rmm`: whether a script schedule also runs on computers managed by another RMM (`device_automation_disabled`).
 *
 * The column default is 0, so every schedule that exists when this runs keeps reaching exactly the computers it reached before; the service writes 1 for a new
 * schedule. Additive and idempotent. 0079 to 0083 belong to a release that ships later: the runner records ids one by one, so they are applied then.
 *
 * @internal
 */
final class Migration0084ScheduleOtherRmm implements MigrationInterface
{
    public function id(): string
    {
        return '0084_rmm_schedule_other_rmm';
    }

    public function up(DatabaseInterface $database): void
    {
        if (!Migration0015EndpointAgentConverge::hasColumn($database, 'rmm_schedules', 'include_other_rmm')) {
            $database->execute('ALTER TABLE `rmm_schedules` ADD COLUMN `include_other_rmm` tinyint(1) NOT NULL DEFAULT 0');
        }
    }
}
