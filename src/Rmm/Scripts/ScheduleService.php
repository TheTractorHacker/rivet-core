<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Exec\ExecutionContext;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * Scheduled scripts (table rmm_schedules): definitions, validation, and the per-device result history. The work itself is done by
 * {@see ScheduleRunner} from the housekeeping cron.
 *
 * A schedule pins one VERSION of a library script and the SHA-256 of its text at the moment it is saved, so a later edit of the script never
 * changes what an approved schedule runs. It recurs on an interval or a cron expression (in UTC, or in the IANA `timezone` it names), targets a device, tag, group, client, site, policy or the
 * whole fleet, spreads its devices over `jitter_s`, and either skips a device whose previous run is still unfinished (`skip`) or queues behind it
 * (`queue`). A script flagged `requires_approval`, or a target larger than the `approval_bulk_threshold` limit, leaves the schedule inactive until a
 * second person approves it.
 *
 * 1.0.0: a schedule runs in an execution context (`execution_context`, default: the pinned version's default context; `user_session` for `current_user`),
 * which is part of what is approved (a change is a material change). Whether it needs an approval is the caller's decision when it passes `$needsApproval`
 * ({@see \RivetCore\Rmm\Technician\ScriptActions} applies the context's approval chain). A schedule that is waiting for its approval is NEVER approved by an
 * edit that is not material (before 1.0.0 it was, when the script's `requires_approval` flag had been cleared in the meantime): the request it waits for must
 * be decided, or a material change must ask again.
 *
 * `on_start` runs it on a computer that has started as well, in addition to its times ({@see ScheduleRunner}). It and the time zone are part of what is approved.
 * COMPUTERS MANAGED BY ANOTHER RMM (`include_other_rmm`): on for a schedule created since this setting exists, off for the ones that existed before (an update
 * never widens a schedule). It is part of what the schedule reaches, so changing it is a material change like changing the target: same permission, a new
 * approval when one is needed. {@see withReach()} adds the counts to schedule rows.
 *
 * Throws \InvalidArgumentException with a message that is safe to show.
 *
 * @api
 */
final class ScheduleService
{
    public const MAX_SCHEDULES = 500;
    public const INTERVAL_MIN_S = 60;
    public const INTERVAL_MAX_S = 2592000;
    public const JITTER_MAX_S = 3600;
    public const EXPIRES_MIN_S = 60;
    public const EXPIRES_MAX_S = 604800;

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly ScriptService $scripts,
        private readonly ScriptRunner $runner,
        private readonly TargetResolver $targets,
    ) {
    }

    /**
     * Create (`$id` null) or change a schedule.
     *
     * @param array<string,mixed> $in {name, library_script_id, script_version?, params?, target:{type,id}, kind, interval_s | cron, start_in_s?, jitter_s?, overlap?, expires_s?, timeout_s?, enabled?, confirm?,
     *        execution_context?, user_session?, on_start?: bool, timezone?: string (cron only, default UTC), include_other_rmm? (boolean; default true for a new schedule, unchanged for an existing one)}
     * @param (\Closure(array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>},array{type:string,id:int},string,int,bool):bool)|null $needsApproval
     *        1.0.0: given the loaded script, the target, the context, the device count and `include_other_rmm`, does the schedule need an approval? Null: the rule of before (the
     *        script's `requires_approval` flag or the bulk threshold)
     * @return array{schedule:array<string,mixed>,device_count:int,other_rmm_count:int,skipped_other_rmm:int,needs_approval:bool,material_change:bool}
     */
    public function save(?int $id, array $in, int $userId, ?\Closure $needsApproval = null): array
    {
        $cur = null;
        if ($id !== null) {
            $cur = $this->sql->one('SELECT * FROM rmm_schedules WHERE schedule_id = ?', [$id]);
            if ($cur === null) {
                throw new \InvalidArgumentException('Schedule not found.');
            }
        } elseif ((int) $this->sql->val('SELECT COUNT(*) FROM rmm_schedules') >= self::MAX_SCHEDULES) {
            throw new \InvalidArgumentException('At most ' . self::MAX_SCHEDULES . ' schedules.');
        }
        $cfg = $this->settings->get();

        $name = array_key_exists('name', $in) || $cur === null ? $in['name'] ?? null : $cur['name'];
        if (!is_string($name) || trim($name) === '' || mb_strlen(trim($name)) > 100 || preg_match('/[\x00-\x1f]/', $name) === 1) {
            throw new \InvalidArgumentException('A schedule needs a name of 1 to 100 characters.');
        }
        $name = trim($name);
        if ($this->sql->one('SELECT schedule_id FROM rmm_schedules WHERE name = ? AND schedule_id <> ?', [$name, $id ?? 0]) !== null) {
            throw new \InvalidArgumentException('A schedule with that name exists.');
        }

        // The script and the version it is pinned to.
        $scriptId = array_key_exists('library_script_id', $in) ? (is_numeric($in['library_script_id']) ? (int) $in['library_script_id'] : 0) : (int) ($cur['script_id'] ?? 0);
        $versionIn = array_key_exists('script_version', $in) ? (is_numeric($in['script_version']) ? (int) $in['script_version'] : 0) : null;
        if ($cur !== null && $scriptId === (int) $cur['script_id'] && $versionIn === null) {
            $versionIn = (int) $cur['script_version'];
        }
        [$loaded, $err] = $this->scripts->load($scriptId, $versionIn);
        if ($loaded === null) {
            throw new \InvalidArgumentException($err ?? 'Script not found.');
        }
        $script = $loaded['script'];
        $bodyHash = (string) $loaded['version']['body_sha256'];

        $paramsIn = array_key_exists('params', $in) ? $in['params'] : ($cur === null ? [] : json_decode((string) ($cur['params_json'] ?? '{}'), true));
        if ($paramsIn === null) {
            $paramsIn = [];
        }
        if (!is_array($paramsIn) || ($paramsIn !== [] && array_is_list($paramsIn))) {
            throw new \InvalidArgumentException('params is an object of parameter name to value.');
        }
        $perr = $this->runner->checkStatic($loaded['schema'], $paramsIn, true);
        if ($perr !== null) {
            throw new \InvalidArgumentException($perr);
        }

        [$target, $terr] = $this->targets->validate($in['target'] ?? ($cur === null ? null : ['type' => $cur['target_type'], 'id' => $cur['target_id']]));
        if ($target === null) {
            throw new \InvalidArgumentException($terr ?? 'Invalid target.');
        }

        // The execution context: asked for, else the schedule's own, else the pinned version's default.
        $contextIn = array_key_exists('execution_context', $in) ? $in['execution_context'] : ($cur === null ? null : ExecutionContext::ofRow($cur));
        [$context, $cerr] = ExecutionContext::fromInput($contextIn, ExecutionContext::ofRow($loaded['version']));
        if ($context === null) {
            throw new \InvalidArgumentException((string) $cerr);
        }
        $sessionIn = array_key_exists('user_session', $in) ? $in['user_session'] : ($cur === null || $context !== ExecutionContext::CURRENT_USER ? null : ($cur['user_session'] ?? null));
        [$session, $serr] = ExecutionContext::sessionFromInput($sessionIn, $context);
        if ($serr !== null) {
            throw new \InvalidArgumentException($serr);
        }

        // Timing.
        $kind = $in['kind'] ?? ($cur['kind'] ?? null);
        $interval = null;
        $cron = '';
        $nextCron = null;
        if ($kind === 'interval') {
            $interval = $in['interval_s'] ?? ($cur['interval_s'] ?? null);
            if (!is_int($interval) && !(is_string($interval) && ctype_digit($interval))) {
                throw new \InvalidArgumentException('interval_s is a whole number of seconds.');
            }
            $interval = (int) $interval;
            if ($interval < self::INTERVAL_MIN_S || $interval > self::INTERVAL_MAX_S) {
                throw new \InvalidArgumentException('interval_s is ' . self::INTERVAL_MIN_S . ' to ' . self::INTERVAL_MAX_S . '.');
            }
        } elseif ($kind === 'cron') {
            $cronIn = $in['cron'] ?? ($cur['cron_expr'] ?? null);
            if (!is_string($cronIn)) {
                throw new \InvalidArgumentException('cron is a five-field expression.');
            }
            $parsed = CronSchedule::parse($cronIn);
            $cron = $parsed->expression;
            $nextCron = $parsed;
        } else {
            throw new \InvalidArgumentException('kind must be "interval" or "cron".');
        }
        $zoneIn = $in['timezone'] ?? ($cur['timezone'] ?? 'UTC');
        $zone = is_string($zoneIn) ? CronSchedule::zone($zoneIn) : null;
        if ($zone === null) {
            throw new \InvalidArgumentException('timezone is an IANA name, for example America/New_York.');
        }
        $timezone = $kind === 'cron' ? $zone->getName() : 'UTC';   // an interval has no time of day
        $onStart = array_key_exists('on_start', $in) ? $in['on_start'] : (int) ($cur['on_start'] ?? 0) === 1;
        if (!is_bool($onStart) && !in_array($onStart, [0, 1, '0', '1', null], true)) {
            throw new \InvalidArgumentException('on_start is true or false.');
        }
        $onStart = (bool) $onStart;
        $jitter = $in['jitter_s'] ?? ($cur['jitter_s'] ?? 0);
        $overlap = $in['overlap'] ?? ($cur['overlap'] ?? 'skip');
        $expiresDefault = $kind === 'interval' ? max(3600, min((int) $interval, 86400)) : 21600;
        $expires = $in['expires_s'] ?? ($cur['expires_s'] ?? $expiresDefault);
        $timeout = $in['timeout_s'] ?? ($cur['timeout_s'] ?? $script['timeout_s']);
        foreach (['jitter_s' => $jitter, 'expires_s' => $expires, 'timeout_s' => $timeout] as $label => $v) {
            if (!is_int($v) && !(is_string($v) && ctype_digit($v))) {
                throw new \InvalidArgumentException("$label is a whole number of seconds.");
            }
        }
        $jitter = (int) $jitter;
        $expires = (int) $expires;
        $timeout = (int) $timeout;
        if ($jitter < 0 || $jitter > self::JITTER_MAX_S) {
            throw new \InvalidArgumentException('jitter_s is 0 to ' . self::JITTER_MAX_S . '.');
        }
        if ($expires < self::EXPIRES_MIN_S || $expires > self::EXPIRES_MAX_S) {
            throw new \InvalidArgumentException('expires_s is ' . self::EXPIRES_MIN_S . ' to ' . self::EXPIRES_MAX_S . '.');
        }
        if ($timeout < 1 || $timeout > (int) $cfg['job_max_timeout_s']) {
            throw new \InvalidArgumentException('timeout_s is 1 to ' . (int) $cfg['job_max_timeout_s'] . '.');
        }
        if (!is_string($overlap) || !in_array($overlap, ['skip', 'queue'], true)) {
            throw new \InvalidArgumentException('overlap must be "skip" or "queue".');
        }
        if ((int) $script['destructive'] === 1 && empty($in['confirm']) && ($cur === null || (int) $cur['script_id'] !== $scriptId || (int) $cur['script_version'] !== (int) $loaded['version']['version'])) {
            throw new \InvalidArgumentException('This script is destructive: confirm the schedule explicitly (confirm: true).');
        }
        $otherRmm = array_key_exists('include_other_rmm', $in) ? $in['include_other_rmm'] : ($cur === null || (int) ($cur['include_other_rmm'] ?? 0) === 1);
        if (!is_bool($otherRmm)) {
            throw new \InvalidArgumentException('include_other_rmm must be true or false.');
        }
        $enabled = array_key_exists('enabled', $in) ? (bool) $in['enabled'] : ($cur === null ? true : (int) $cur['enabled'] === 1);

        $now = $this->sql->time();
        $params = $paramsIn === [] ? '{}' : (string) json_encode($paramsIn);
        $material = $cur === null || (int) $cur['script_id'] !== $scriptId || (int) $cur['script_version'] !== (int) $loaded['version']['version']
            || (string) $cur['body_sha256'] !== $bodyHash || (string) ($cur['params_json'] ?? '{}') !== $params
            || $cur['target_type'] !== $target['type'] || (int) $cur['target_id'] !== $target['id']
            || ((int) ($cur['include_other_rmm'] ?? 0) === 1) !== $otherRmm   // it decides which computers the target reaches
            // CORE-DS-42 (CORE-30): how often and how long it runs is part of what was approved
            || (string) $cur['kind'] !== (string) $kind || (int) $cur['interval_s'] !== (int) $interval || (string) ($cur['cron_expr'] ?? '') !== (string) $cron
            || (int) $cur['jitter_s'] !== (int) $jitter || (string) $cur['overlap'] !== (string) $overlap || (int) $cur['expires_s'] !== (int) $expires || (int) $cur['timeout_s'] !== (int) $timeout
            || ((int) ($cur['on_start'] ?? 0) === 1) !== $onStart || (string) ($cur['timezone'] ?? 'UTC') !== $timezone
            // 1.0.0: who the script runs as is part of what was approved
            || ExecutionContext::ofRow($cur) !== $context || ($cur['user_session'] ?? null) !== $session;
        $retime = $cur === null || array_key_exists('kind', $in) || array_key_exists('interval_s', $in) || array_key_exists('cron', $in) || array_key_exists('start_in_s', $in)
            || ($cur['timezone'] ?? 'UTC') !== $timezone || (!(int) $cur['enabled'] && $enabled);
        $next = $cur === null ? null : $cur['next_run_at'];
        if ($retime || $next === null) {
            if ($kind === 'interval') {
                $startIn = $in['start_in_s'] ?? $interval;
                $startIn = is_int($startIn) ? max(0, min(self::INTERVAL_MAX_S, $startIn)) : (int) $interval;
                $next = gmdate('Y-m-d H:i:s', $now + $startIn);
            } else {
                $n = $nextCron->nextIn(new \DateTimeImmutable('@' . $now), $zone);
                $next = $n === null ? null : $n->format('Y-m-d H:i:s');
            }
        }

        $reach = $this->targets->reach($target['type'], $target['id'], null, ScriptLanguage::platforms((string) $script['language']), $otherRmm, true);
        $count = $reach['device_count'];
        $threshold = $this->settings->limits()['approval_bulk_threshold'];
        $needs = $needsApproval !== null ? (bool) $needsApproval($loaded, $target, $context, $count, $otherRmm)
            : (int) $script['requires_approval'] === 1 || ($threshold > 0 && $count > $threshold);
        if ($cur === null || $material) {
            $approvedAt = $needs ? null : gmdate('Y-m-d H:i:s', $now);
            $approvalId = null;
        } else {
            // Not a material change: the approval state stays exactly as it was. A schedule waiting for its approval is never approved by an edit (the
            // requirement may only have gone away because someone cleared the script's flag): the request must be decided, or a material change asks again.
            $approvedAt = $cur['approved_at'];
            $approvalId = $cur['approval_id'];
        }

        $t = gmdate('Y-m-d H:i:s', $now);
        if ($cur === null) {
            $id = $this->sql->insert('INSERT INTO rmm_schedules (name, script_id, script_version, body_sha256, params_json, target_type, target_id, kind, interval_s, cron_expr, jitter_s, overlap, expires_s, timeout_s, enabled, approval_id, approved_at, next_run_at, created_by, created_at, updated_at, execution_context, user_session, on_start, timezone, include_other_rmm)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [$name, $scriptId, $loaded['version']['version'], $bodyHash, $params, $target['type'], $target['id'], $kind, $interval, $cron,
                $jitter, $overlap, $expires, $timeout, $enabled ? 1 : 0, $approvalId, $approvedAt, $next, $userId, $t, $t, $context, $session, $onStart ? 1 : 0, $timezone, $otherRmm ? 1 : 0]);
        } else {
            $this->sql->run('UPDATE rmm_schedules SET name = ?, script_id = ?, script_version = ?, body_sha256 = ?, params_json = ?, target_type = ?, target_id = ?, kind = ?, interval_s = ?, cron_expr = ?, jitter_s = ?,
                overlap = ?, expires_s = ?, timeout_s = ?, enabled = ?, approval_id = ?, approved_at = ?, next_run_at = ?, updated_at = ?, execution_context = ?, user_session = ?, on_start = ?, timezone = ?, include_other_rmm = ? WHERE schedule_id = ?', [$name, $scriptId, $loaded['version']['version'], $bodyHash, $params,
                $target['type'], $target['id'], $kind, $interval, $cron, $jitter, $overlap, $expires, $timeout, $enabled ? 1 : 0, $approvalId, $approvedAt, $next, $t, $context, $session, $onStart ? 1 : 0, $timezone, $otherRmm ? 1 : 0, $id]);
        }

        return ['schedule' => $this->get((int) $id) ?? [], 'device_count' => $count, 'other_rmm_count' => $reach['other_rmm_count'], 'skipped_other_rmm' => $reach['skipped_other_rmm'], 'needs_approval' => $needs && $approvedAt === null, 'material_change' => $material];
    }

    public function attachApproval(int $scheduleId, int $approvalId): void
    {
        $this->sql->run('UPDATE rmm_schedules SET approval_id = ? WHERE schedule_id = ?', [$approvalId, $scheduleId]);
    }

    /** The approval was granted: the schedule may run. Only if it is still the version that was approved. */
    public function approve(int $scheduleId, int $approvalId): bool
    {
        return $this->sql->run('UPDATE rmm_schedules SET approved_at = ? WHERE schedule_id = ? AND approval_id = ? AND approved_at IS NULL', [$this->sql->utcNow(), $scheduleId, $approvalId]) === 1;
    }

    public function setEnabled(int $scheduleId, bool $enabled): bool
    {
        return $this->sql->run('UPDATE rmm_schedules SET enabled = ?, updated_at = ? WHERE schedule_id = ? AND enabled <> ?', [$enabled ? 1 : 0, $this->sql->utcNow(), $scheduleId, $enabled ? 1 : 0]) === 1;
    }

    public function delete(int $scheduleId): bool
    {
        return $this->sql->transaction(function () use ($scheduleId): bool {
            $this->sql->run('DELETE FROM rmm_schedule_runs WHERE schedule_id = ?', [$scheduleId]);

            return $this->sql->run('DELETE FROM rmm_schedules WHERE schedule_id = ?', [$scheduleId]) === 1;
        });
    }

    /** @return array<string,mixed>|null */
    public function get(int $scheduleId): ?array
    {
        $r = $this->sql->one('SELECT s.*, x.name AS script_name FROM rmm_schedules s LEFT JOIN rmm_scripts_v2 x ON x.script_id = s.script_id WHERE s.schedule_id = ?', [$scheduleId]);

        return $r === null ? null : self::row($r);
    }

    /** @return list<array<string,mixed>> */
    public function all(): array
    {
        $out = [];
        foreach ($this->sql->all('SELECT s.*, x.name AS script_name FROM rmm_schedules s LEFT JOIN rmm_scripts_v2 x ON x.script_id = s.script_id ORDER BY s.name') as $r) {
            $out[] = self::row($r);
        }

        return $out;
    }

    /**
     * Schedule rows ({@see get()}, {@see all()}) with what each reaches now: `device_count`, `other_rmm_count` (how many of those another RMM manages) and
     * `skipped_other_rmm` (computers left out because `include_other_rmm` is off). Only devices of `$visibleClientIds` are counted. A list costs one query for the
     * script languages and one per target type in it, not one per schedule.
     *
     * @param list<array<string,mixed>> $schedules
     * @param list<int>|null $visibleClientIds the caller's clients (null = the caller sees every client)
     * @return list<array<string,mixed>>
     */
    public function withReach(array $schedules, ?array $visibleClientIds): array
    {
        if ($schedules === []) {
            return [];
        }
        $ids = array_values(array_unique(array_map(static fn (array $s): int => (int) $s['script_id'], $schedules)));
        $language = [];
        foreach ($this->sql->all('SELECT script_id, language FROM rmm_scripts_v2 WHERE script_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', $ids) as $r) {
            $language[(int) $r['script_id']] = (string) $r['language'];
        }
        $targets = [];
        foreach ($schedules as $k => $s) {
            $targets[$k] = ['type' => (string) $s['target']['type'], 'id' => (int) $s['target']['id'], 'platforms' => ScriptLanguage::platforms($language[(int) $s['script_id']] ?? ''),
                'include_other_rmm' => (bool) $s['include_other_rmm'], 'schedule' => true];
        }
        $reach = $this->targets->reachMany($targets, $visibleClientIds);
        foreach ($schedules as $k => $s) {
            $schedules[$k] = $s + $reach[$k];
        }

        return $schedules;
    }

    /** @return list<array<string,mixed>> newest first */
    public function runs(int $scheduleId, int $limit = 50): array
    {
        return $this->runsFor($scheduleId, null, $limit);
    }

    /**
     * {@see runs()} for a viewer limited to some clients: the records of computer starts (`start` and `held`) count only the computers of those clients, and a record
     * without one of them is left out. The counts of timed runs are for the whole target, as always.
     *
     * @param list<int>|null $visibleClientIds null = every client
     * @return list<array<string,mixed>> newest first
     */
    public function runsFor(int $scheduleId, ?array $visibleClientIds, int $limit = 50): array
    {
        $out = [];
        $limit = max(1, min(200, $limit));
        $read = $visibleClientIds === null ? $limit : 200;
        foreach ($this->sql->all("SELECT * FROM rmm_schedule_runs WHERE schedule_id = ? ORDER BY run_id DESC LIMIT $read", [$scheduleId]) as $r) {
            $r = self::limited($r, $visibleClientIds);
            if ($r === null) {
                continue;
            }
            $held = (int) ($r['held_back'] ?? 0);
            $out[] = ['run_id' => (int) $r['run_id'], 'slot_at' => Sql::iso((string) $r['slot_at']), 'trigger' => (string) ($r['run_trigger'] ?? 'time'), 'state' => (string) $r['state'], 'jobs_created' => (int) $r['jobs_created'],
                'skipped_overlap' => (int) $r['skipped_overlap'], 'skipped_gate' => (int) $r['skipped_gate'], 'skipped_other' => (int) $r['skipped_other'],
                'started_at' => Sql::iso((string) $r['started_at']), 'finished_at' => Sql::iso($r['finished_at'] === null ? null : (string) $r['finished_at']),
                'held_back' => $held, 'note' => $held > 0 ? self::heldText($held, (string) $r['hold_event']) : ''];
            if (count($out) >= $limit) {
                break;
            }
        }

        return $out;
    }

    /**
     * The latest run of a schedule and how many computers of its target can run the script now, with the reasons for the others ({@see TargetResolver::explain()}): what a page
     * shows when nobody ran. Null when it never ran.
     *
     * @param list<int>|null $visibleClientIds only computers of these clients are counted in `can_run` and `reasons` (null = all)
     * @return array{run_id:int,slot_at:string,trigger:string,state:string,jobs_created:int,can_run:int,reasons:list<array{reason:string,count:int,text:string}>,text:string}|null
     */
    public function lastResult(int $scheduleId, ?array $visibleClientIds = null): ?array
    {
        $run = null;
        foreach ($this->runsFor($scheduleId, $visibleClientIds, 20) as $r) {
            if ($r['trigger'] !== 'held') {
                $run = $r;
                break;
            }
        }
        $s = $run === null ? null : $this->sql->one('SELECT s.*, x.language FROM rmm_schedules s JOIN rmm_scripts_v2 x ON x.script_id = s.script_id WHERE s.schedule_id = ?', [$scheduleId]);
        if ($run === null || $s === null) {
            return null;
        }
        $why = $this->targets->explain((string) $s['target_type'], (int) $s['target_id'], $visibleClientIds, ScriptLanguage::platforms((string) $s['language']), ScriptLanguage::jobType((string) $s['language']), ExecutionContext::ofRow($s), true, (int) ($s['include_other_rmm'] ?? 0) === 1);

        return ['run_id' => $run['run_id'], 'slot_at' => (string) $run['slot_at'], 'trigger' => $run['trigger'], 'state' => $run['state'], 'jobs_created' => $run['jobs_created']] + $why;
    }

    /**
     * What a schedule page shows about starts that got no job in the last seven days (an outage, see {@see FleetSilence}, the server's absence, or a wait that was too
     * long): the latest time it happened, or null.
     *
     * @param list<int>|null $visibleClientIds only computers of these clients count (null = all)
     * @return array{at:string,computers:int,text:string}|null
     */
    public function startNotice(int $scheduleId, ?array $visibleClientIds = null): ?array
    {
        foreach ($this->sql->all("SELECT * FROM rmm_schedule_runs WHERE schedule_id = ? AND run_trigger = 'held' AND started_at >= ? ORDER BY run_id DESC LIMIT 200", [$scheduleId, $this->sql->utcAt(-7 * 86400)]) as $r) {
            $r = self::limited($r, $visibleClientIds);
            if ($r !== null) {
                return ['at' => (string) Sql::iso((string) $r['started_at']), 'computers' => (int) $r['held_back'], 'text' => self::heldText((int) $r['held_back'], (string) $r['hold_event'])];
            }
        }

        return null;
    }

    /**
     * {@see startNotice()} for every schedule that has one, newest first.
     *
     * @param list<int>|null $visibleClientIds only computers of these clients count (null = all)
     * @return list<array{schedule_id:int,name:string,at:string,computers:int,text:string}>
     */
    public function startNotices(?array $visibleClientIds = null): array
    {
        $out = [];
        foreach ($this->sql->all("SELECT s.schedule_id, s.name FROM rmm_schedules s WHERE EXISTS (SELECT 1 FROM rmm_schedule_runs r WHERE r.schedule_id = s.schedule_id AND r.run_trigger = 'held' AND r.started_at >= ?)", [$this->sql->utcAt(-7 * 86400)]) as $s) {
            $n = $this->startNotice((int) $s['schedule_id'], $visibleClientIds);
            if ($n !== null) {
                $out[] = ['schedule_id' => (int) $s['schedule_id'], 'name' => (string) $s['name']] + $n;
            }
        }
        usort($out, static fn (array $a, array $b): int => [$b['at'], $b['schedule_id']] <=> [$a['at'], $a['schedule_id']]);

        return $out;
    }

    /**
     * A run record as a viewer limited to some clients may see it, or null when none of their computers is in it.
     *
     * @param array<string,mixed> $r
     * @param list<int>|null $visible
     * @return array<string,mixed>|null
     */
    private static function limited(array $r, ?array $visible): ?array
    {
        if ($visible === null || !in_array($r['run_trigger'] ?? 'time', ['start', 'held'], true)) {
            return $r;
        }
        $by = json_decode((string) ($r['clients_json'] ?? ''), true);
        $any = false;
        foreach (['jobs_created', 'skipped_overlap', 'skipped_gate', 'skipped_other', 'held_back'] as $k) {
            $r[$k] = 0;
            foreach ($visible as $client) {
                $r[$k] += is_array($by) ? (int) ($by[$client][$k] ?? 0) : 0;
            }
            $any = $any || $r[$k] > 0;
        }

        return $any ? $r : null;
    }

    private static function heldText(int $n, string $event): string
    {
        $who = $n === 1 ? '1 computer' : "$n computers";

        return 'Not started: ' . match (explode(':', $event)[0]) {
            ScheduleRunner::HOLD_AWAY => "$who came back after a silence in which the server was away.",
            ScheduleRunner::HOLD_EXPIRED => "$who waited too long, for example for a maintenance window.",
            default => $n === 1 ? '1 computer came back after a silence, which looks like an outage.' : "$n computers came back together after a silence, which looks like an outage.",
        } . ' The scheduled times are not affected.';
    }

    /**
     * The per-device result history of a schedule: one row per job it created, newest first, with the job's state and exit code.
     *
     * @param list<int>|null $visibleClientIds only devices of these clients (null = all), applied in SQL
     * @return list<array<string,mixed>>
     */
    public function history(int $scheduleId, ?int $deviceId = null, int $limit = 100, int $offset = 0, ?array $visibleClientIds = null): array
    {
        [$scope, $sp] = \RivetCore\Rmm\Tags\TagService::scope($visibleClientIds, 'd');
        $limit = max(1, min(500, $limit));
        $offset = max(0, $offset);
        $out = [];
        $rows = $this->sql->all("SELECT e.device_id, e.run_id, e.created_at, j.job_id, j.state, j.reason, j.exit_code, j.started_at, j.finished_at, d.hostname, r.run_trigger
            FROM rmm_job_extra e JOIN endpoint_agent_jobs j ON j.job_id = e.job_id LEFT JOIN rmm_schedule_runs r ON r.run_id = e.run_id LEFT JOIN endpoint_agent_devices d ON d.device_id = e.device_id
            WHERE e.schedule_id = ?" . ($deviceId === null ? '' : ' AND e.device_id = ?') . "$scope ORDER BY e.created_at DESC, e.job_id LIMIT $limit OFFSET $offset", [$scheduleId, ...($deviceId === null ? [] : [$deviceId]), ...$sp]);
        foreach ($rows as $r) {
            $out[] = ['device_id' => (int) $r['device_id'], 'hostname' => (string) ($r['hostname'] ?? ''), 'run_id' => $r['run_id'] === null ? null : (int) $r['run_id'], 'job_id' => (string) $r['job_id'],
                'trigger' => (string) ($r['run_trigger'] ?? 'time'), 'state' => (string) $r['state'], 'reason' => $r['reason'], 'exit_code' => $r['exit_code'] === null ? null : (int) $r['exit_code'],
                'queued_at' => Sql::iso((string) $r['created_at']), 'started_at' => Sql::iso($r['started_at'] === null ? null : (string) $r['started_at']), 'finished_at' => Sql::iso($r['finished_at'] === null ? null : (string) $r['finished_at'])];
        }

        return $out;
    }

    /**
     * A schedule row as the API shows it.
     *
     * @param array<string,mixed> $r
     * @return array<string,mixed>
     */
    public static function row(array $r): array
    {
        $p = json_decode((string) ($r['params_json'] ?? '{}'), true);

        return ['schedule_id' => (int) $r['schedule_id'], 'name' => (string) $r['name'], 'script_id' => (int) $r['script_id'], 'script_name' => (string) ($r['script_name'] ?? ''),
            'script_version' => (int) $r['script_version'], 'body_sha256' => (string) $r['body_sha256'], 'params' => is_array($p) && $p !== [] ? $p : new \stdClass(),
            'target' => ['type' => (string) $r['target_type'], 'id' => (int) $r['target_id']], 'kind' => (string) $r['kind'], 'interval_s' => $r['interval_s'] === null ? null : (int) $r['interval_s'],
            'cron' => (string) $r['cron_expr'], 'jitter_s' => (int) $r['jitter_s'], 'overlap' => (string) $r['overlap'], 'expires_s' => (int) $r['expires_s'], 'timeout_s' => (int) $r['timeout_s'],
            'enabled' => (int) $r['enabled'] === 1, 'approval_id' => $r['approval_id'] === null ? null : (int) $r['approval_id'], 'approved' => $r['approved_at'] !== null,
            'next_run_at' => Sql::iso($r['next_run_at'] === null ? null : (string) $r['next_run_at']), 'last_run_at' => Sql::iso($r['last_run_at'] === null ? null : (string) $r['last_run_at']),
            'execution_context' => ExecutionContext::ofRow($r), 'user_session' => $r['user_session'] ?? null,
            'on_start' => (int) ($r['on_start'] ?? 0) === 1, 'timezone' => (string) ($r['timezone'] ?? 'UTC'),
            'include_other_rmm' => (int) ($r['include_other_rmm'] ?? 0) === 1];
    }
}
