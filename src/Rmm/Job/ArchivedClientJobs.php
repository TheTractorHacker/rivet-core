<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Job;

use RivetCore\Rmm\Read\ActiveSelection;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Suspension\SuspensionStore;

/**
 * Cancels what automation has queued for computers of archived clients ({@see ActiveSelection}) and the agent has not started. Also a job the agent already fetched: it asks
 * before it starts one and is then refused. What is running finishes.
 *
 * @internal
 */
final class ArchivedClientJobs
{
    public const REASON = 'client_archived';

    /**
     * @param string $from tables and conditions that name automation's jobs by `src.job_id` and `src.device_id`: "rmm_patch_jobs src WHERE src.source = 'scheduler'"
     * @return list<string> the ids of the cancelled jobs
     */
    public static function cancel(Sql $sql, ActiveSelection $active, string $from, ?JobExtras $extras = null): array
    {
        $archived = $active->ofArchivedClients();
        if ($archived === null) {
            return [];
        }

        return self::cancelIds($sql, array_column($sql->all("SELECT j.job_id FROM endpoint_agent_devices d JOIN endpoint_agent_jobs j ON j.device_id = d.device_id AND j.state = 'queued'
            WHERE {$archived[0]} AND j.job_id IN (SELECT src.job_id FROM $from AND src.device_id = d.device_id) ORDER BY j.job_id LIMIT 5000", $archived[1]), 'job_id'), $extras);
    }

    /**
     * @param list<string> $ids
     * @return list<string> the ids of the cancelled jobs
     */
    public static function cancelIds(Sql $sql, array $ids, ?JobExtras $extras = null): array
    {
        $done = [];
        foreach ($ids as $id) {
            // one row by its primary key: the lock order of a report (see JobService::offer())
            if ($sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE job_id = ? AND state = 'queued' AND (reason IS NULL OR reason <> ?)",
                [self::REASON, $sql->utcNow(), $id, SuspensionStore::JOB_REASON_DELIVERED]) === 1) {
                $extras?->wipe($id);
                $done[] = $id;
            }
        }

        return $done;
    }
}
