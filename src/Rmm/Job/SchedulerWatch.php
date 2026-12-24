<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Job;

use RivetCore\Rmm\Deploy\DeployProtocol;
use RivetCore\Rmm\Patch\PatchProtocol;
use RivetCore\Rmm\Scripts\ScheduleService;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * What a page shows about the schedulers (docs/rmm/SCRIPT_SCHEDULES.md, "State of the schedulers"): what is stopped and since when, and which schedules held starts back.
 * It only reads. The table behind it is internal: its rows can change, this answer does not.
 *
 * @api
 */
final class SchedulerWatch
{
    /** The switches a scheduler needs; while one is off it does not run, and an old note about it means nothing. */
    private const PARTS = [
        'scripts' => [ArchivedUnknown::SCRIPTS, ['jobs', 'scripts']],
        'patching' => [ArchivedUnknown::PATCHING, ['jobs', PatchProtocol::FEATURE]],
        'software' => [ArchivedUnknown::SOFTWARE, ['jobs', DeployProtocol::FEATURE]],
    ];

    /** @internal built by {@see \RivetCore\Rmm\RmmModule::schedulerWatch()} */
    public function __construct(private readonly Sql $sql, private readonly RmmSettings $settings, private readonly ScheduleService $schedules, private readonly string $clientLabel = 'client')
    {
    }

    /**
     * - `last_pass_at`: when the script scheduler last ran (null: never). It runs only while the module and the `jobs` and `scripts` switches are on.
     * - `archived_unknown`: the parts that queue nothing for anybody because it cannot be determined which clients are archived; `part` is scripts, patching or software,
     *   `since` when that began. Empty: all of them work. It concerns the whole installation and names no client, so every viewer gets it.
     * - `start_notices`: the latest held-back starts of each schedule in the last seven days, newest first ({@see ScheduleService::startNotice()}).
     *
     * @param list<int>|null $visibleClientIds only computers of these clients count in `start_notices` (null = all)
     * @return array{last_pass_at:?string,archived_unknown:list<array{part:string,since:string,text:string}>,start_notices:list<array{schedule_id:int,name:string,at:string,computers:int,text:string}>}
     */
    public function state(?array $visibleClientIds = null): array
    {
        $rows = array_column($this->sql->all('SELECT id, last_pass_at FROM rmm_scheduler_watch'), 'last_pass_at', 'id');
        $features = $this->settings->features();
        $unknown = [];
        foreach (self::PARTS as $part => [$row, $needs]) {
            if (isset($rows[$row]) && array_filter($needs, static fn (string $f): bool => empty($features[$f])) === []) {
                $unknown[] = ['part' => $part, 'since' => (string) Sql::iso((string) $rows[$row]),
                    'text' => ArchivedUnknown::what($row) . " stopped for every {$this->clientLabel}: it cannot be determined which {$this->clientLabel} is archived."];
            }
        }

        return ['last_pass_at' => isset($rows[1]) ? Sql::iso((string) $rows[1]) : null, 'archived_unknown' => $unknown, 'start_notices' => $this->schedules->startNotices($visibleClientIds)];
    }
}
