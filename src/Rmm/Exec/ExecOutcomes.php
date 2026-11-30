<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Storage\StorageState;
use RivetCore\Rmm\Support\Sql;

/**
 * The OUTCOME of every script job (`powershell`, `shell`, `python`) in the execution audit trail: one self-contained structured row per job and final state, so the
 * trail still answers "who ran what, where, as whom, approved by whom, with which result" after the job row and its approval have been pruned
 * (`job_retention_days`, approvals `max(30, job_retention_days)`).
 *
 * WHAT A ROW HOLDS ({@see facts()}): the job (`job_id`, `job_type`, `attempt`, `destructive`, `timeout_s`), the device and its client and asset, who asked
 * (`requested_by`, the job's creator: the technician, the schedule's creator or the approved request's requester) and who approved (`approval_id`,
 * `approval_kind`, `approval_chain`, `approved_by`; from the run's approval, or the schedule's), what ran (`source` `library` or `text`, `script_id`,
 * `script_version`, `schedule_id`, `run_id`, and `script_sha256`, the FULL SHA-256 of the exact text the job carried; for a library job also `version_sha256`,
 * the version's recorded hash, and `version_match`), the execution context asked for and the one the agent says it ACTUALLY ran in
 * (`execution_context_requested`, `execution_context_actual`, `context_reason`, `user_session`), the result (`state`, `reason`, `exit_code`) and the times
 * (`queued_at`, `started_at`, `finished_at`, `duration_s`, UTC). Never the text, the parameters or the output.
 *
 * WHEN IT IS WRITTEN. At once when the agent reports the final state ({@see \RivetCore\Rmm\Job\JobService::report()}, which adds what only the report knows: the
 * agent's `actual_user` / `actual_user_id` / `actual_session`, the state the agent reported when the server overrode it, a late result). Every other way a
 * job ends (expired before it ran, a lost result, timed out without a result, cancelled by a technician, a suspension or a retired device, failed at delivery
 * for its context) and an outcome whose first write failed is written by {@see reconcile()}, which housekeeping runs: it walks the finished script jobs in `updated_at` order from a watermark
 * (`rmm_storage_state` row {@see WATERMARK}) and writes the outcome of each that has none yet for its state. A job's outcome is therefore in the trail within one
 * housekeeping run of the job ending, whatever path ended it.
 *
 * The trail is read from the module's database: an edition that passes its own `audit_service` must write it to the same database (both editions do).
 *
 * @api
 */
final class ExecOutcomes
{
    /** The `rmm_storage_state` row of {@see reconcile()}'s watermark. */
    public const WATERMARK = 'exec_audit_outcomes';
    /** A job that ended less than this long ago is left to the report path. */
    public const GRACE_S = 120;
    /** How far back the very first run looks. */
    public const FIRST_LOOKBACK_S = 86400;
    public const BATCH = 500;
    public const MAX_PER_RUN = 2000;

    public function __construct(
        private readonly Sql $sql,
        private readonly ExecAudit $audit,
        private readonly JobTypeRegistry $registry,
        private readonly StorageState $state,
    ) {
    }

    /** True for a job type whose outcome belongs in the trail: one that executes script text on the device. */
    public function audited(string $type): bool
    {
        return $this->registry->get($type)?->requiresScript === true;
    }

    /** The structured event of an outcome: an agent refusal, a context failure, or any other final state. */
    public static function eventFor(string $state, ?string $reason): string
    {
        return match (true) {
            $state === 'refused' => ExecAudit::EVENT_JOB_REFUSED,
            in_array($reason, ['context_mismatch', 'context_unsupported'], true) => ExecAudit::EVENT_CONTEXT_FAILURE,
            default => ExecAudit::EVENT_JOB_FINISHED,
        };
    }

    /**
     * Write the outcome of one job (an `endpoint_agent_jobs` row read after its final update). Does nothing for a job that is not a script job or not final.
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $reported what the agent's report adds (`actual_user`, `actual_user_id`, `actual_session`, `reported_state`, `reported_context`,
     *                                    `late`, `actual_context_reported`)
     * @param string|null $action a free-text line to write too (null: structured only)
     * @param bool $strict throw when the structured row cannot be written (the reconciliation must not move past an outcome it did not write)
     */
    public function record(array $job, array $reported = [], ?string $action = null, ?string $line = null, bool $strict = false): void
    {
        $state = (string) ($job['state'] ?? '');
        if (!$this->audited((string) ($job['type'] ?? '')) || !in_array($state, RmmProtocol::JOB_FINAL_STATES, true)) {
            return;
        }
        $reason = isset($job['reason']) ? (string) $job['reason'] : null;
        $event = self::eventFor($state, $reason);
        try {
            $facts = $this->facts($job) + $reported;
        } catch (\Throwable $e) {
            error_log('rmm exec outcome facts (' . get_class($e) . '): the outcome is written with the job row only');
            $facts = $this->jobFacts($job) + $reported;
        }
        $summary = $line ?? sprintf('%s job %s on device %d %s%s%s', (string) $job['type'], (string) $job['job_id'], (int) $job['device_id'], $state, $reason !== null && $reason !== '' ? ' (' . $reason . ')' : '',
            $job['exit_code'] !== null && $job['exit_code'] !== '' ? ', exit code ' . (int) $job['exit_code'] : '');
        $this->audit->event($event, $action, $summary, 0, (int) ($job['client_id'] ?? 0), (int) ($job['asset_id'] ?? 0), 'rmm_job', (string) $job['job_id'], $facts, $strict);
    }

    /**
     * Write the outcomes the report path did not: every finished script job since the watermark that has no outcome row for its state yet. Returns how many were
     * written. Never throws (a failure is logged and the watermark stays where it was).
     */
    public function reconcile(int $graceS = self::GRACE_S, int $max = self::MAX_PER_RUN): int
    {
        if (!$this->audit->structured()) {
            return 0;
        }
        $types = array_values(array_filter($this->registry->types(), fn (string $t): bool => $this->audited($t)));
        if ($types === []) {
            return 0;
        }
        $written = 0;
        try {
            $now = (string) $this->sql->val('SELECT NOW()');
            $upper = (new \DateTimeImmutable($now))->modify('-' . max(0, $graceS) . ' seconds')->format('Y-m-d H:i:s');
            $wm = $this->state->get(self::WATERMARK);
            $from = $wm['watermark'] ?? (new \DateTimeImmutable($now))->modify('-' . self::FIRST_LOOKBACK_S . ' seconds')->format('Y-m-d H:i:s');
            $lastId = (string) ($wm['detail']['job_id'] ?? '');
            $final = RmmProtocol::JOB_FINAL_STATES;
            $in = static fn (array $l): string => implode(', ', array_fill(0, count($l), '?'));
            $done = 0;
            while ($done < $max) {
                $rows = $this->sql->all('SELECT * FROM endpoint_agent_jobs WHERE state IN (' . $in($final) . ') AND type IN (' . $in($types) . ') AND updated_at <= ?
                    AND (updated_at > ? OR (updated_at = ? AND job_id > ?)) ORDER BY updated_at, job_id LIMIT ' . min(self::BATCH, $max - $done), [...$final, ...$types, $upper, $from, $from, $lastId]);
                if ($rows === []) {
                    break;
                }
                foreach ($rows as $j) {
                    try {
                        if (!$this->has((string) $j['job_id'], (string) $j['state'])) {
                            $this->record($j, [], null, null, true);
                            ++$written;
                        }
                    } catch (\Throwable $e) {
                        // never move past an outcome that is not in the trail: keep the watermark at the last one that is, and try again next run
                        $this->state->put(self::WATERMARK, $from, ['job_id' => $lastId]);
                        throw $e;
                    }
                    $from = (string) $j['updated_at'];
                    $lastId = (string) $j['job_id'];
                }
                $done += count($rows);
                $this->state->put(self::WATERMARK, $from, ['job_id' => $lastId]);
                if (count($rows) < self::BATCH) {
                    break;
                }
            }
            if ($wm === null && $done === 0) {
                $this->state->put(self::WATERMARK, $from, ['job_id' => '']);   // first run with nothing to do: start here next time
            }
        } catch (\Throwable $e) {
            error_log('rmm exec audit outcomes not reconciled (' . get_class($e) . '): retried at the next housekeeping run');
        }

        return $written;
    }

    /** Is there an outcome row for this job in this final state already? */
    public function has(string $jobId, string $state): bool
    {
        $events = array_map(static fn (string $e): string => ExecAudit::PREFIX . $e, ExecAudit::OUTCOME_EVENTS);

        return $this->sql->one("SELECT 1 AS x FROM audit_events WHERE entity_type = 'rmm_job' AND entity_id = ? AND event_type IN (?, ?, ?) AND JSON_VALUE(metadata_json, '$.state') = ? LIMIT 1",
            [$jobId, ...$events, $state]) !== null;
    }

    /**
     * Everything the trail records about a job's outcome (see the class comment). Reads the job's sidecar row, its script version and its approval (or its
     * schedule's approval) when they still exist.
     *
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    public function facts(array $job): array
    {
        $out = $this->jobFacts($job);
        $extra = $this->sql->one('SELECT script_id, script_version, schedule_id, run_id, approval_id FROM rmm_job_extra WHERE job_id = ?', [(string) $job['job_id']]);
        $approvalId = null;
        if ($extra !== null) {
            foreach (['script_id', 'script_version', 'schedule_id', 'run_id'] as $k) {
                if ($extra[$k] !== null) {
                    $out[$k] = (int) $extra[$k];
                }
            }
            $approvalId = $extra['approval_id'] === null ? null : (int) $extra['approval_id'];
            if ($approvalId === null && $extra['schedule_id'] !== null) {
                $a = $this->sql->val('SELECT approval_id FROM rmm_schedules WHERE schedule_id = ?', [(int) $extra['schedule_id']]);
                $approvalId = $a === null || (int) $a === 0 ? null : (int) $a;
            }
            if ($extra['script_id'] !== null && $extra['script_version'] !== null) {
                $out['source'] = 'library';
                $sha = $this->sql->val('SELECT body_sha256 FROM rmm_script_versions WHERE script_id = ? AND version = ?', [(int) $extra['script_id'], (int) $extra['script_version']]);
                if (is_string($sha) && $sha !== '') {
                    $out['version_sha256'] = $sha;
                    if (isset($out['script_sha256'])) {
                        $out['version_match'] = hash_equals($sha, (string) $out['script_sha256']);
                    }
                }
            }
        }
        if ($approvalId !== null) {
            $out['approval_id'] = $approvalId;
            $a = $this->sql->one('SELECT kind, state, chain, decided_by, steps_json FROM rmm_approvals WHERE approval_id = ?', [$approvalId]);
            if ($a !== null) {
                $out['approval_kind'] = (string) $a['kind'];
                $out['approval_chain'] = (string) ($a['chain'] ?? 'single');
                $by = [];
                $steps = is_string($a['steps_json'] ?? null) ? json_decode((string) $a['steps_json'], true) : null;
                foreach (is_array($steps) ? $steps : [] as $st) {
                    if (is_array($st) && ($st['decision'] ?? '') === 'approve' && is_numeric($st['by'] ?? null)) {
                        $by[] = (int) $st['by'];
                    }
                }
                if ($by === [] && $a['state'] === 'approved' && $a['decided_by'] !== null) {
                    $by[] = (int) $a['decided_by'];   // a request decided before the approval chain existed: its one approver
                }
                $out['approved_by'] = array_values(array_unique($by));
            } else {
                // The approval row was pruned (max(30, job_retention_days) after it was asked for) while what it approved still runs (a schedule approved long
                // ago): the trail's own record of the decision answers instead.
                $g = $this->sql->one("SELECT metadata_json FROM audit_events WHERE entity_type = 'rmm_approval' AND entity_id = ? AND event_type = ? ORDER BY audit_id DESC LIMIT 1",
                    [(string) $approvalId, ExecAudit::PREFIX . ExecAudit::EVENT_APPROVAL_GRANTED]);
                $gm = is_string($g['metadata_json'] ?? null) ? json_decode((string) $g['metadata_json'], true) : null;
                if (is_array($gm)) {
                    $out['approval_kind'] = isset($gm['kind']) && is_string($gm['kind']) ? $gm['kind'] : null;
                    $out['approved_by'] = array_values(array_filter(array_map('intval', is_array($gm['approver_ids'] ?? null) ? $gm['approver_ids'] : []), static fn (int $i): bool => $i > 0));
                    $out['approval_from_trail'] = true;
                }
            }
        }

        return $out;
    }

    /**
     * The facts of the job row alone.
     *
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    private function jobFacts(array $job): array
    {
        $iso = static fn (mixed $v): ?string => is_string($v) && $v !== '' ? Sql::iso($v) : null;
        $started = $iso($job['started_at'] ?? null);
        $finished = $iso($job['finished_at'] ?? null);
        $script = $job['script'] ?? null;
        $out = [
            'job_id' => (string) $job['job_id'], 'job_type' => (string) $job['type'], 'attempt' => (int) ($job['attempt'] ?? 1),
            'device_id' => (int) $job['device_id'], 'asset_id' => isset($job['asset_id']) ? (int) $job['asset_id'] : null, 'client_id' => (int) ($job['client_id'] ?? 0),
            'requested_by' => (int) ($job['created_by'] ?? 0), 'source' => 'text',
            'execution_context_requested' => ExecutionContext::ofRow($job, 'execution_context_requested'),
            'execution_context_actual' => isset($job['execution_context_actual']) && is_string($job['execution_context_actual']) ? $job['execution_context_actual'] : null,
            'context_reason' => isset($job['context_reason']) && is_string($job['context_reason']) ? $job['context_reason'] : null,
            'run_as' => (string) ($job['run_as'] ?? 'SYSTEM'),
            'state' => (string) $job['state'], 'reason' => isset($job['reason']) && $job['reason'] !== '' ? (string) $job['reason'] : null,
            'exit_code' => isset($job['exit_code']) && $job['exit_code'] !== '' ? (int) $job['exit_code'] : null,
            'destructive' => (int) ($job['destructive'] ?? 0) === 1, 'timeout_s' => (int) ($job['timeout_s'] ?? 0),
            'queued_at' => $iso($job['created_at'] ?? null), 'started_at' => $started, 'finished_at' => $finished,
            'duration_s' => $started !== null && $finished !== null ? max(0, Sql::ts((string) $job['finished_at']) - Sql::ts((string) $job['started_at'])) : null,
        ];
        if (is_string($job['user_session'] ?? null) && $job['user_session'] !== '') {
            $out['user_session'] = (string) $job['user_session'];
        }
        if (is_string($script) && $script !== '') {
            $out['script_sha256'] = hash('sha256', $script);
        }

        return $out;
    }
}
