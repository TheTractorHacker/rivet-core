<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Contracts\ScheduleGateInterface;
use RivetCore\Rmm\Job\ArchivedClientJobs;
use RivetCore\Rmm\Job\ArchivedUnknown;
use RivetCore\Rmm\Job\JobExtras;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * Turns due schedules into jobs. Run from {@see \RivetCore\Rmm\Maintenance\Housekeeping}, so it only works while the module, the `jobs` and the
 * `scripts` switches are on.
 *
 * ONE RUN PER SLOT. A schedule that is due opens a run for its nominal time (`rmm_schedule_runs`, unique per schedule and slot) and moves on to the
 * next slot after now, so downtime never produces a burst of catch-up runs: a slot older than the schedule's window (`expires_s`) is recorded as
 * `missed` and nothing is queued. A run then creates one job per device of the target, each guarded by an idempotency key (schedule, slot, device) in
 * `rmm_job_extra`: crashes, overlapping cron processes and retries cannot queue a device twice, and an agent that was offline picks the job up when it
 * returns (the job waits `expires_s`).
 *
 * SUSPENSION. A device an execution suspension reaches ({@see \RivetCore\Rmm\Suspension\ExecutionGate}) gets no job: it is counted in `skipped_gate`, like a
 * maintenance-window skip, and that slot is not run later.
 *
 * COMPUTERS MANAGED BY ANOTHER RMM are reached only by a schedule whose `include_other_rmm` is on ({@see ScheduleService::save()}).
 *
 * CAPACITY. A pass creates at most `schedule_batch` jobs per run, divided by 2 at load-shedding level 1 and by 4 at level 2, and nothing at level 3
 * (the runs wait; the window decides whether they still matter when the load drops). Devices are spread over `jitter_s` by a stable hash of the device.
 *
 * GRANTS (1.0.0). With a grant check ({@see setGrantCheck()}, wired by the module whenever it has an access policy) every device's job is queued only while the
 * schedule's CREATOR may still run scripts in the schedule's execution context on that device's client: a demoted or switched-off account's schedules stop
 * queueing (each skipped device counts as `skipped_other`, and the run writes one audit line). The context goes to every job unchanged.
 *
 * STARTS. A schedule with `on_start` also runs on a computer that has started. The check-in notes the start ({@see DeviceStart}); a pass turns it into a job of the
 * pinned version for that device only, through the same steps as a timed run (approval, target, body hash, gate, overlap, grants, suspension, load shedding).
 * On top of these: a silence that the SERVER's own absence or an outage of the fleet ({@see FleetSilence}) explains is not a start; a job of the schedule that still waits, or that the device has begun since it
 * started, covers the start; and two start runs of one schedule on one device are at least {@see START_DISTANCE_S} apart (a later start waits, it is not lost).
 * `jitter_s` is not used: the start itself decides when. docs/rmm/SCRIPT_SCHEDULES.md.
 *
 * @api
 */
final class ScheduleRunner
{
    /** Schedules turned into runs, and runs advanced, per pass. */
    private const PASS_LIMIT = 50;
    /** Why a start got no job (the first part of `rmm_schedule_runs.hold_event`): @internal, the texts are in {@see ScheduleService} */
    public const HOLD_OUTAGE = 'outage';
    public const HOLD_AWAY = 'away';
    public const HOLD_EXPIRED = 'expired';
    /** Device starts worked per pass. */
    private const STARTS_LIMIT = 500;
    /** The shortest time between two start runs of one schedule on one device, whatever the device reports. */
    public const START_DISTANCE_S = 900;
    /** A start is dropped after the schedule's `expires_s`, but never before this: the wait for the fleet (20 minutes) or the distance, and several passes of a slow cron. */
    private const START_WINDOW_S = 3600;
    /** The scheduler runs every few minutes at most: a longer pause between two passes means that the server was away. */
    private const AWAY_AFTER_S = 600;
    /** Absences of the server that are remembered. */
    private const AWAY_KEEP = 50;

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly ScriptService $scripts,
        private readonly ScriptRunner $runner,
        private readonly TargetResolver $targets,
        private readonly JobExtras $extras,
        private readonly ?ScheduleGateInterface $gate = null,
        private readonly ?RmmAuditInterface $audit = null,
    ) {
    }

    /** The previous passes could not determine the archived clients ({@see ArchivedUnknown}); read together with the scheduler's own row. */
    private bool $archivedWasUnknown = false;

    /** @var (\Closure(int,int,string):bool)|null */
    private ?\Closure $grantCheck = null;

    /**
     * 1.0.0: re-check the schedule creator's grants at run time: `fn (int $userId, int $clientId, string $context): bool`, true when the user may still run a
     * library script in that context on that client. Null (the default) queues as before.
     *
     * @param (\Closure(int,int,string):bool)|null $check
     */
    public function setGrantCheck(?\Closure $check): void
    {
        $this->grantCheck = $check;
    }

    /**
     * @return array<string,int> `archived_unknown` 1: nothing was done in this pass, because it cannot be determined which clients are archived
     */
    public function run(): array
    {
        $out = ['due' => 0, 'runs_opened' => 0, 'runs_missed' => 0, 'runs_open' => 0, 'jobs_created' => 0, 'skipped' => 0, 'deferred_by_load' => 0, 'runs_closed' => 0, 'starts' => 0, 'start_jobs' => 0, 'archived_unknown' => 0];
        $features = $this->settings->features();
        if (!$features['jobs'] || !$features['scripts']) {
            return $out;
        }
        $now = $this->sql->time();
        [$startable, $away] = $this->guarded(fn (): array => $this->watch($now), [[], []]);
        try {
            $this->targets->active()?->forget();   // a long-running process asks the edition again in every pass
            $this->endForArchived($now);
        } catch (\Throwable $e) {
            // Without knowing which clients are archived nothing is queued: what is due stays due for the next pass.
            ArchivedUnknown::begin($this->sql, $this->audit, ArchivedUnknown::SCRIPTS, $e, $this->targets->clientLabel());
            $out['archived_unknown'] = 1;

            return $out;
        }
        if ($this->archivedWasUnknown) {
            ArchivedUnknown::end($this->sql, ArchivedUnknown::SCRIPTS);
        }
        $due = $this->sql->all('SELECT * FROM rmm_schedules WHERE enabled = 1 AND approved_at IS NOT NULL AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at, schedule_id LIMIT ' . self::PASS_LIMIT,
            [gmdate('Y-m-d H:i:s', $now)]);
        $out['due'] = count($due);
        foreach ($due as $s) {
            $r = $this->openRun($s, $now);
            $out[$r] = ($out[$r] ?? 0) + 1;
        }

        $shed = max(0, min(3, (int) ($this->settings->get()['shed_level'] ?? 0)));
        $runs = $this->sql->all("SELECT * FROM rmm_schedule_runs WHERE state = 'running' ORDER BY run_id LIMIT " . self::PASS_LIMIT);
        $out['runs_open'] = count($runs);
        if ($shed >= 3) {
            $out['deferred_by_load'] = count($runs);

            return $out;
        }
        $batch = max(10, intdiv($this->settings->limits()['schedule_batch'], [1, 2, 4][$shed]));
        foreach ($runs as $run) {
            $r = $this->advance($run, $batch, $now);
            $out['jobs_created'] += $r['created'];
            $out['skipped'] += $r['skipped'];
            $out['runs_closed'] += $r['closed'] ? 1 : 0;
        }
        if ($startable !== []) {
            // After the timed runs, so a start finds the job of a slot that was due in this pass.
            $r = $this->guarded(fn (): array => $this->starts($startable, $away, $batch, $now), ['starts' => 0, 'created' => 0, 'skipped' => 0]);
            $out['starts'] = $r['starts'];
            $out['start_jobs'] = $r['created'];
            $out['jobs_created'] += $r['created'];
            $out['skipped'] += $r['skipped'];
        }

        return $out;
    }

    /**
     * What a schedule has queued or noted for a computer of an archived client ends here, so it does not run when the computer comes back or the client is active again. A job
     * that is running is left to finish.
     */
    private function endForArchived(int $now): void
    {
        $archived = $this->targets->archived();
        if ($archived === null) {
            return;
        }
        [$where, $p] = $archived;
        $this->guarded(fn (): int => $this->sql->run("DELETE FROM rmm_device_starts WHERE device_id IN (SELECT d.device_id FROM endpoint_agent_devices d WHERE $where)", $p), 0);
        $active = $this->targets->active();
        $n = $active === null ? 0 : count(ArchivedClientJobs::cancel($this->sql, $active, 'rmm_job_extra src WHERE src.schedule_id > 0', $this->extras));
        if ($n > 0) {
            $this->audit?->record('Scheduled Jobs Cancelled', "$n waiting job(s) of script schedules were cancelled: the {$this->targets->clientLabel()} of the computer is archived.", 0, 0);
        }
    }

    /**
     * Computers of archived clients are done with this slot. Needed only while the run stays open: the slot would otherwise be made up for if the client became active again
     * before it closes.
     *
     * @param array<string,mixed> $s
     * @param list<string> $platforms
     */
    private function passOverArchived(array $s, string $slot, int $runId, array $platforms): void
    {
        $archived = $this->targets->archived();
        if ($archived === null) {
            return;
        }
        $sid = (int) $s['schedule_id'];
        $cursor = 0;
        do {
            $page = $this->targets->ofArchived((string) $s['target_type'], (int) $s['target_id'], $platforms, $cursor, 500, [self::NOT_HANDLED, [$sid, $slot]], self::otherRmm($s));
            foreach ($page as $id) {
                $this->extras->markHandled(JobExtras::idemKey($sid, $slot, $id), $id, $sid, $runId);
                $cursor = $id;
            }
        } while (count($page) === 500);
    }

    /**
     * Whether the schedule, at its times and at a start, also runs on computers managed by another RMM.
     *
     * @param array<string,mixed> $s
     */
    private static function otherRmm(array $s): bool
    {
        return (int) ($s['include_other_rmm'] ?? 0) === 1;
    }

    /** No job and no mark yet for (schedule id, slot) on the device under alias d. */
    private const NOT_HANDLED = "NOT EXISTS (SELECT 1 FROM rmm_job_extra e WHERE e.idem_key = SHA2(CONCAT('schedule:', ?, ':', ?, ':device:', d.device_id), 256))";

    /**
     * The start part never stops the timed runs (for example while migration 0083 has not run). Only the class of an error is logged: a database message may quote values.
     *
     * @template T
     * @param \Closure():T $work
     * @param T $otherwise
     * @return T
     */
    private function guarded(\Closure $work, mixed $otherwise): mixed
    {
        try {
            return $work();
        } catch (\Throwable $e) {
            error_log('rmm schedules (computer start): ' . get_class($e));

            return $otherwise;
        }
    }

    /**
     * Note that the scheduler is running (a pause means the server was away) and which schedules run at a start; keeps the check-in's copy of "is there one" right.
     *
     * @return array{0:list<array<string,mixed>>,1:list<array{0:int,1:int}>} [active start schedules, the times the server was away]
     */
    private function watch(int $now): array
    {
        $rows = array_column($this->sql->all('SELECT * FROM rmm_scheduler_watch WHERE id IN (1, ?)', [ArchivedUnknown::SCRIPTS]), null, 'id');
        $w = $rows[1] ?? null;
        $this->archivedWasUnknown = isset($rows[ArchivedUnknown::SCRIPTS]);
        $last = Sql::ts($w['last_pass_at'] ?? null);
        $away = [];
        $stored = json_decode((string) ($w['away_json'] ?? '[]'), true);
        foreach (is_array($stored) ? $stored : [] as $a) {
            if (is_array($a) && is_int($a[0] ?? null) && is_int($a[1] ?? null)) {
                $away[] = [$a[0], $a[1]];
            }
        }
        if ($now - $last > self::AWAY_AFTER_S) {
            $away = array_slice([...$away, [$last, $now]], -self::AWAY_KEEP);
        }
        $this->sql->run('INSERT INTO rmm_scheduler_watch (id, last_pass_at, away_json) VALUES (1, ?, ?) ON DUPLICATE KEY UPDATE last_pass_at = VALUES(last_pass_at), away_json = VALUES(away_json)',
            [gmdate('Y-m-d H:i:s', $now), json_encode($away)]);

        $startable = $this->sql->all('SELECT * FROM rmm_schedules WHERE on_start = 1 AND enabled = 1 AND approved_at IS NOT NULL ORDER BY schedule_id');
        if (($startable !== []) !== $this->settings->startSchedules()) {
            $this->settings->setStartSchedules($startable !== []);
            $this->sql->run('DELETE FROM rmm_device_starts');   // nothing from before the first, or after the last, start schedule is run later
        }

        return [$startable, $away];
    }

    /**
     * Turn the noted starts into jobs.
     *
     * @param list<array<string,mixed>> $schedules active schedules with on_start
     * @param list<array{0:int,1:int}> $away the times the server was away
     * @return array{starts:int,created:int,skipped:int}
     */
    private function starts(array $schedules, array $away, int $batch, int $now): array
    {
        $out = ['starts' => 0, 'created' => 0, 'skipped' => 0];
        $fleet = new FleetSilence($this->sql);
        $rows = $this->sql->all('SELECT st.*, d.client_id FROM rmm_device_starts st LEFT JOIN endpoint_agent_devices d ON d.device_id = st.device_id WHERE st.kind <> \'up\' ORDER BY st.checked_at IS NOT NULL, st.checked_at, st.device_id, st.kind LIMIT ' . self::STARTS_LIMIT);
        $real = [DeviceStart::BOOT => [], DeviceStart::GAP => []];
        $waiting = [DeviceStart::BOOT => [], DeviceStart::GAP => []];
        $held = $later = [];
        foreach ($rows as $row) {
            $id = (int) $row['device_id'];
            // A start that is cleared once (it now waits for a maintenance window, say) is not judged again and asks no question in place of another.
            $verdict = $row['kind'] === DeviceStart::BOOT || (int) $row['cleared'] === 1 ? FleetSilence::OK : $this->silence($row, $away, $fleet, $now);
            if ($verdict === FleetSilence::LATER) {
                $later[$row['kind'] . $id] = true;
            } elseif ($verdict === FleetSilence::OK) {
                $real[$row['kind']][$id] = $row;
            } elseif ($verdict === FleetSilence::WAIT) {
                $waiting[$row['kind']][$id] = true;
            } else {
                $held[$id] = ['row' => $row, 'reason' => $verdict === FleetSilence::OUTAGE ? self::HOLD_OUTAGE : self::HOLD_AWAY,
                    'time' => $verdict === FleetSilence::OUTAGE ? Sql::ts((string) $row['silent_from']) : self::awaySince($row, $away)];
            }
        }
        if ($held !== []) {
            $this->sql->transaction(fn (): bool => $this->holdBack($schedules, $held, $now));
        }
        // Proven restarts first: their job then covers a silence of the same computer.
        foreach ($real as $kind => $starts) {
            $out['starts'] += count($starts);
            foreach ($starts === [] ? [] : $schedules as $s) {
                // A schedule that fails does not hold up the others; its starts are tried again until its window closes.
                $r = $this->guarded(fn (): array => $this->startRun($s, $starts, $batch, $now), ['created' => 0, 'skipped' => 0, 'waiting' => array_fill_keys(array_keys($starts), true), 'expired' => []]);
                $this->guarded(fn (): bool => $this->sql->transaction(fn (): bool => $this->holdBack([$s], $r['expired'], $now)), false);
                $out['created'] += $r['created'];
                $out['skipped'] += $r['skipped'];
                $waiting[$kind] += $r['waiting'];
            }
        }
        // A start is done with when no schedule still wants it. The time in the condition keeps a newer start that arrived meanwhile.
        foreach ($rows as $row) {
            $key = [(int) $row['device_id'], $row['kind'], $row['detected_at']];
            if (isset($later[$row['kind'] . $key[0]])) {
                continue;
            }
            if (isset($waiting[$row['kind']][$key[0]])) {
                $this->sql->run('UPDATE rmm_device_starts SET checked_at = ?, cleared = ? WHERE device_id = ? AND kind = ? AND detected_at = ?', [gmdate('Y-m-d H:i:s', $now), isset($real[$row['kind']][$key[0]]) ? 1 : 0, ...$key]);
            } else {
                $this->sql->run('DELETE FROM rmm_device_starts WHERE device_id = ? AND kind = ? AND detected_at = ?', $key);
            }
        }

        return $out;
    }

    /**
     * Is the silence of a computer explained by something else than being off? The time the server was away does not count, and the whole fleet may have been cut off.
     *
     * @param array<string,mixed> $row
     * @param list<array{0:int,1:int}> $away
     * @return string a verdict of {@see FleetSilence}, or `away`
     */
    private function silence(array $row, array $away, FleetSilence $fleet, int $now): string
    {
        [$from, $until, $gapMin] = [Sql::ts((string) $row['silent_from']), Sql::ts((string) $row['silent_until']), (int) $row['gap_min_s']];
        $silent = $until - $from;
        foreach ($away as [$a, $b]) {
            $silent -= max(0, min($until, $b) - max($from, $a));   // absences never overlap each other
        }

        return $silent < $gapMin ? 'away' : $fleet->verdict((int) $row['client_id'], $from, Sql::ts((string) $row['detected_at']), $gapMin, $now);
    }

    /**
     * When the server's absence that explains a silence began (the latest one in it).
     *
     * @param array<string,mixed> $row
     * @param list<array{0:int,1:int}> $away
     */
    private static function awaySince(array $row, array $away): int
    {
        $since = 0;
        foreach ($away as [$a, $b]) {
            if ($b > Sql::ts((string) $row['silent_from']) && $a < Sql::ts((string) $row['silent_until'])) {
                $since = $a;
            }
        }

        return $since;
    }

    /**
     * Make starts that end without a job visible: one run record with the trigger `held` per schedule and event, and one audit line per event. An event is a reason and
     * a time (when the silence, or the server's absence, began); its computers arrive over several passes, so a record of the last while is counted up.
     *
     * @param list<array<string,mixed>> $schedules
     * @param array<int,array{row:array<string,mixed>,reason:string,time:int}> $held device id => why it gets no job
     */
    private function holdBack(array $schedules, array $held, int $now): bool
    {
        if ($held === []) {
            return false;
        }
        $at = gmdate('Y-m-d H:i:s', $now);
        $runs = $this->sql->all("SELECT run_id, schedule_id, hold_event, held_back, clients_json FROM rmm_schedule_runs WHERE run_trigger = 'held' AND started_at >= ? ORDER BY run_id",
            [gmdate('Y-m-d H:i:s', $now - 2 * FleetSilence::RETURN_S)]);
        $known = array_fill_keys(array_column($runs, 'hold_event'), true);
        $events = [];
        uasort($held, static fn (array $a, array $b): int => $a['time'] <=> $b['time']);
        foreach ($held as $id => $h) {
            $key = $h['reason'] . ':' . $h['time'];
            foreach ([...array_keys($known), ...array_keys($events)] as $k) {
                [$reason, $time] = explode(':', (string) $k) + [1 => '0'];
                if ($reason === $h['reason'] && abs((int) $time - $h['time']) <= intdiv((int) $h['row']['gap_min_s'] * 2, 3)) {
                    $key = (string) $k;
                    break;
                }
            }
            $events[$key][$id] = $h['row'];
        }
        foreach ($events as $event => $rows) {
            $seen = [];
            foreach ($schedules as $s) {
                $ids = array_keys(array_filter($rows, static fn (array $row): bool => (string) $row['detected_at'] >= (string) $s['approved_at']));
                $language = $this->sql->val('SELECT language FROM rmm_scripts_v2 WHERE script_id = ?', [$s['script_id']]);
                $devices = $ids === [] || !is_string($language) ? [] : $this->targets->devices((string) $s['target_type'], (int) $s['target_id'], null, ScriptLanguage::platforms($language), 0, self::STARTS_LIMIT,
                    ['d.device_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', $ids], self::otherRmm($s));
                if ($devices === []) {
                    continue;
                }
                $run = array_values(array_filter($runs, static fn (array $r): bool => (int) $r['schedule_id'] === (int) $s['schedule_id'] && $r['hold_event'] === $event))[0] ?? null;
                $clients = $run === null ? [] : (array) json_decode((string) $run['clients_json'], true);
                foreach ($devices as $d) {
                    $seen[(int) $d['device_id']] = true;
                    $clients[(int) $d['client_id']]['held_back'] = (int) ($clients[(int) $d['client_id']]['held_back'] ?? 0) + 1;
                }
                if ($run === null) {
                    $this->sql->run("INSERT IGNORE INTO rmm_schedule_runs (schedule_id, slot_at, run_trigger, hold_event, state, held_back, clients_json, started_at, finished_at) VALUES (?, ?, 'held', ?, 'done', ?, ?, ?, ?)",
                        [$s['schedule_id'], $at, $event, count($devices), json_encode($clients), $at, $at]);
                    $runId = (int) $this->sql->val("SELECT run_id FROM rmm_schedule_runs WHERE schedule_id = ? AND slot_at = ? AND run_trigger = 'held' AND hold_event = ?", [$s['schedule_id'], $at, $event]);
                } else {
                    $runId = (int) $run['run_id'];
                    $this->sql->run('UPDATE rmm_schedule_runs SET held_back = held_back + ?, clients_json = ?, finished_at = ? WHERE run_id = ?', [count($devices), json_encode($clients), $at, $runId]);
                }
                if (str_starts_with((string) $event, self::HOLD_EXPIRED)) {
                    foreach ($devices as $d) {   // another schedule may still wait for the same start: this one is done with it
                        $this->extras->markHandled(JobExtras::idemKey((int) $s['schedule_id'], self::startSlot($rows[(int) $d['device_id']]), (int) $d['device_id']), (int) $d['device_id'], (int) $s['schedule_id'], $runId);
                    }
                }
            }
            if ($seen !== [] && !isset($known[$event])) {
                $this->audit?->record('Starts Held Back', count($seen) . ' computer(s) so far: script schedules that run at a start were not started, because ' . match (explode(':', (string) $event)[0]) {
                    self::HOLD_AWAY => 'the server was away during the silence',
                    self::HOLD_EXPIRED => 'the start waited too long (maintenance window, load)',
                    default => 'the computers came back together after a silence, which looks like an outage',
                } . '. The run records of the schedules count them.', 0, 0);
            }
        }

        return true;
    }

    /**
     * One schedule and the devices that have started: a run record with the trigger `start` and a job for each device of the target.
     *
     * @param array<string,mixed> $s
     * @param array<int,array<string,mixed>> $starts device id => row of rmm_device_starts
     * @return array{created:int,skipped:int,waiting:array<int,true>,expired:array<int,array{row:array<string,mixed>,reason:string,time:int}>} waiting: asked again in the next pass
     */
    private function startRun(array $s, array $starts, int $batch, int $now): array
    {
        $out = ['created' => 0, 'skipped' => 0, 'waiting' => [], 'expired' => []];
        $sid = (int) $s['schedule_id'];
        $window = max((int) $s['expires_s'], self::START_WINDOW_S);
        // Nothing older than the approval; what is past the schedule's window ends here, with a record.
        $keys = [];
        foreach ($starts as $id => $row) {
            if ((string) $row['detected_at'] >= (string) $s['approved_at']) {
                $keys[$id] = JobExtras::idemKey($sid, self::startSlot($row), $id);
            }
        }
        if ($keys === []) {
            return $out;
        }
        $in = static fn (array $v): string => implode(',', array_fill(0, count($v), '?'));
        foreach ($this->sql->all('SELECT device_id FROM rmm_job_extra WHERE idem_key IN (' . $in($keys) . ')', array_values($keys)) as $r) {
            unset($keys[(int) $r['device_id']]);   // an earlier pass did it
        }
        foreach (array_keys($keys) as $id) {
            if ($now - Sql::ts((string) $starts[$id]['detected_at']) > $window) {
                $out['expired'][$id] = ['row' => $starts[$id], 'reason' => self::HOLD_EXPIRED, 'time' => 0];   // one event, however long each of them waited
                unset($keys[$id]);
            }
        }
        $loaded = $keys === [] ? null : $this->pinned($s);
        if ($loaded === null) {
            return $out;
        }
        $platforms = ScriptLanguage::platforms((string) $loaded['script']['language']);
        $active = $this->targets->scheduled();
        $devices = $this->targets->devices((string) $s['target_type'], (int) $s['target_id'], null, $platforms, 0, self::STARTS_LIMIT, ['d.device_id IN (' . $in($keys) . ') AND ' . $active[0], [...array_keys($keys), ...$active[1]]], self::otherRmm($s));
        $work = [];
        foreach ($devices as $d) {
            $id = (int) $d['device_id'];
            $state = $this->startState($s, $id, (string) $starts[$id]['since_at'], $now);
            if ($state === 'wait' || count($work) >= $batch) {
                $out['waiting'][$id] = true;
            } else {
                $work[] = [$d, $state === 'covered'];
            }
        }
        if ($work === []) {
            return $out;
        }
        $params = json_decode((string) ($s['params_json'] ?? '{}'), true);
        $schedule = ScheduleService::row($s);
        [$st, $deferred] = $this->runner->batch(fn (): array => $this->sql->transaction(function () use ($s, $sid, $work, $starts, $loaded, $params, $schedule, $now): array {
            $deferred = $clients = [];
            $st = ['cursor' => 0, 'remaining' => count($work), 'deferred' => false, 'targeted' => 0, 'created' => 0, 'overlap' => 0, 'gate' => 0, 'other' => 0, 'denied' => 0];
            $slot = gmdate('Y-m-d H:i:s', $now);
            $this->sql->run("INSERT IGNORE INTO rmm_schedule_runs (schedule_id, slot_at, run_trigger, state, started_at, finished_at) VALUES (?, ?, 'start', 'done', ?, ?)", [$sid, $slot, $slot, $slot]);
            $runId = (int) $this->sql->val("SELECT run_id FROM rmm_schedule_runs WHERE schedule_id = ? AND slot_at = ? AND run_trigger = 'start'", [$sid, $slot]);
            foreach ($work as [$d, $covered]) {
                $id = (int) $d['device_id'];
                $st['deferred'] = false;
                $before = $st;
                $this->processPage([$d], $s, $loaded, is_array($params) ? $params : [], self::startSlot($starts[$id]), Sql::ts((string) $starts[$id]['detected_at']), $runId, $schedule, $st, $covered);
                foreach (['created' => 'jobs_created', 'overlap' => 'skipped_overlap', 'gate' => 'skipped_gate', 'other' => 'skipped_other'] as $k => $name) {
                    if ($st[$k] > $before[$k]) {
                        $clients[(int) $d['client_id']][$name] = ($clients[(int) $d['client_id']][$name] ?? 0) + 1;
                    }
                }
                if ($st['deferred']) {
                    $deferred[$id] = true;   // a maintenance window: asked again until the schedule's window closes
                }
            }
            $this->sql->run('UPDATE rmm_schedule_runs SET targeted = targeted + ?, jobs_created = jobs_created + ?, skipped_overlap = skipped_overlap + ?, skipped_gate = skipped_gate + ?, skipped_other = skipped_other + ?, clients_json = ? WHERE run_id = ?',
                [$st['targeted'], $st['created'], $st['overlap'], $st['gate'], $st['other'], json_encode($clients), $runId]);
            if ($st['targeted'] === 0) {
                $this->sql->run('DELETE FROM rmm_schedule_runs WHERE run_id = ? AND targeted = 0', [$runId]);   // only deferred devices: no empty run record every minute
            } elseif ($st['created'] > 0) {
                $this->sql->run('UPDATE rmm_schedules SET last_run_at = ? WHERE schedule_id = ?', [$slot, $sid]);
            }

            return [$st, $deferred];
        }));
        $this->auditDenied($s, $st['denied']);
        $out['created'] = $st['created'];
        $out['skipped'] = $st['overlap'] + $st['gate'] + $st['other'];
        $out['waiting'] += $deferred;

        return $out;
    }

    /** @param array<string,mixed> $row a row of rmm_device_starts */
    private static function startSlot(array $row): string
    {
        return 'start:' . $row['kind'] . ':' . $row['detected_at'];   // never equal to a timed slot
    }

    /**
     * What the schedule's earlier jobs on the device say about a start: `covered` (one still waits for the device, or the device has begun one since it started, for
     * example the run it missed while it was off), `wait` (the last start run is too recent, or a job from before the start has not ended yet) or `run`.
     *
     * @param array<string,mixed> $s
     */
    private function startState(array $s, int $deviceId, string $since, int $now): string
    {
        $wait = false;
        // A start that was looked at and got no job (creator without rights, suspension ...) has no job row; it counts for the distance, so such starts write no more records than others.
        $rows = $this->sql->all("SELECT j.state, j.started_at, e.created_at, r.run_trigger FROM rmm_job_extra e LEFT JOIN endpoint_agent_jobs j ON j.job_id = e.job_id LEFT JOIN rmm_schedule_runs r ON r.run_id = e.run_id
            WHERE e.schedule_id = ? AND e.device_id = ? AND e.created_at >= ?", [(int) $s['schedule_id'], $deviceId, gmdate('Y-m-d H:i:s', $now - ScheduleService::EXPIRES_MAX_S - 86400)]);
        foreach ($rows as $j) {
            if ($j['state'] === 'queued' || ($j['started_at'] !== null && (string) $j['started_at'] >= $since)) {
                return 'covered';
            }
            $wait = $wait || ($j['state'] === 'running' && $s['overlap'] === 'skip')
                || ($j['run_trigger'] === 'start' && $now - Sql::ts((string) $j['created_at']) < self::START_DISTANCE_S);
        }

        return $wait ? 'wait' : 'run';
    }

    /** @param array<string,mixed> $s */
    private function auditDenied(array $s, int $denied): void
    {
        if ($denied > 0) {
            $this->audit?->record('Schedule Skipped', 'Schedule #' . $s['schedule_id'] . ' did not queue ' . $denied . ' device(s): its creator (user ' . (int) $s['created_by'] . ') may no longer run scripts in the '
                . \RivetCore\Rmm\Exec\ExecutionContext::label(\RivetCore\Rmm\Exec\ExecutionContext::ofRow($s)) . ' context on their client.', 0, 0);
        }
    }

    /**
     * The pinned version of a schedule, or null: the script changed under an approved schedule, was retired or failed its integrity check. The schedule is then
     * switched off rather than run something nobody approved.
     *
     * @param array<string,mixed> $s
     * @return array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>}|null
     */
    private function pinned(array $s): ?array
    {
        [$loaded, $err] = $this->scripts->load((int) $s['script_id'], (int) $s['script_version']);
        if ($loaded !== null && hash_equals((string) $s['body_sha256'], (string) $loaded['version']['body_sha256'])) {
            return $loaded;
        }
        $this->sql->run('UPDATE rmm_schedules SET enabled = 0, updated_at = ? WHERE schedule_id = ?', [$this->sql->utcNow(), $s['schedule_id']]);
        $this->audit?->record('Schedule Stopped', 'Schedule #' . $s['schedule_id'] . ' was switched off: ' . ($err ?? 'the pinned script text no longer matches what was approved.'), 0, 0);

        return null;
    }

    /**
     * @param array<string,mixed> $s a due schedule row
     * @return string the counter to bump: runs_opened or runs_missed
     */
    private function openRun(array $s, int $now): string
    {
        $slot = (string) $s['next_run_at'];
        $slotTs = Sql::ts($slot);
        $missed = $now - $slotTs > max((int) $s['expires_s'], 3600) + (int) $s['jitter_s'];
        $next = $this->nextSlot($s, $slotTs, $now);

        return $this->sql->transaction(function () use ($s, $slot, $missed, $next, $now): string {
            $this->sql->run('UPDATE rmm_schedules SET next_run_at = ?, last_run_at = ? WHERE schedule_id = ?', [$next, gmdate('Y-m-d H:i:s', $now), $s['schedule_id']]);
            $n = $this->sql->run('INSERT IGNORE INTO rmm_schedule_runs (schedule_id, slot_at, state, started_at, finished_at) VALUES (?, ?, ?, ?, ?)',
                [$s['schedule_id'], $slot, $missed ? 'missed' : 'running', gmdate('Y-m-d H:i:s', $now), $missed ? gmdate('Y-m-d H:i:s', $now) : null]);
            if ($n === 0) {
                return 'runs_opened';   // the slot already has a run (a crashed pass left the schedule behind): nothing more to do
            }

            return $missed ? 'runs_missed' : 'runs_opened';
        });
    }

    /**
     * The first slot strictly after now.
     *
     * @param array<string,mixed> $s
     */
    private function nextSlot(array $s, int $slotTs, int $now): ?string
    {
        if ($s['kind'] === 'interval') {
            $iv = max(ScheduleService::INTERVAL_MIN_S, (int) $s['interval_s']);
            $n = $slotTs + $iv;
            if ($n <= $now) {
                $n = $slotTs + ((intdiv($now - $slotTs, $iv) + 1) * $iv);
            }

            return gmdate('Y-m-d H:i:s', $n);
        }
        try {
            $zone = CronSchedule::zone((string) ($s['timezone'] ?? 'UTC')) ?? throw new \InvalidArgumentException('unknown time zone');
            $next = CronSchedule::parse((string) $s['cron_expr'])->nextIn(new \DateTimeImmutable('@' . max($now, $slotTs)), $zone);
        } catch (\InvalidArgumentException) {
            return null;
        }

        return $next?->format('Y-m-d H:i:s');
    }

    /**
     * @param array<string,mixed> $run
     * @return array{created:int,skipped:int,closed:bool}
     */
    private function advance(array $run, int $batch, int $now): array
    {
        $runId = (int) $run['run_id'];
        $s = $this->sql->one('SELECT * FROM rmm_schedules WHERE schedule_id = ?', [$run['schedule_id']]);
        if ($s === null || (int) $s['enabled'] !== 1 || $s['approved_at'] === null) {
            $this->close($runId, 'cancelled');

            return ['created' => 0, 'skipped' => 0, 'closed' => true];
        }
        $loaded = $this->pinned($s);
        if ($loaded === null) {
            $this->close($runId, 'failed');

            return ['created' => 0, 'skipped' => 0, 'closed' => true];
        }
        $slot = (string) $run['slot_at'];
        $slotTs = Sql::ts($slot);
        $elapsed = $now - $slotTs;
        $jitter = (int) $s['jitter_s'];
        $window = $slotTs + $jitter + (int) $s['expires_s'];
        $platforms = ScriptLanguage::platforms((string) $loaded['script']['language']);
        $schedule = ScheduleService::row($s);

        $active = $this->targets->scheduled();
        $extra = [self::NOT_HANDLED . ' AND ' . $active[0], [(int) $s['schedule_id'], $slot, ...$active[1]]];
        if ($jitter > 0) {
            $extra[0] .= ' AND (CRC32(CONCAT(?, \':\', d.device_id)) % (? + 1)) <= ?';
            array_push($extra[1], (int) $s['schedule_id'], $jitter, max(0, $elapsed));
        }
        // A persistent cursor only works when no device can be left behind: no jitter (every device is eligible at once) and no gate (nothing is deferred).
        $useCursor = $jitter === 0 && $this->gate === null;
        $pageCursor = $useCursor ? (int) $run['cursor_device_id'] : 0;

        $params = json_decode((string) ($s['params_json'] ?? '{}'), true);
        /** @var array{cursor:int,remaining:int,deferred:bool,targeted:int,created:int,overlap:int,gate:int,other:int,denied:int} $st */
        $st = ['cursor' => $pageCursor, 'remaining' => $batch, 'deferred' => false, 'targeted' => 0, 'created' => 0, 'overlap' => 0, 'gate' => 0, 'other' => 0, 'denied' => 0];
        $exhausted = false;
        while ($st['remaining'] > 0) {
            $pageSize = min(500, max(50, $st['remaining']));
            $devices = $this->targets->devices((string) $s['target_type'], (int) $s['target_id'], null, $platforms, $st['cursor'], $pageSize, $extra, self::otherRmm($s));
            // One transaction per page: a commit per job would cost a log flush each. A failure rolls the whole page back, markers included, and the next pass redoes it.
            $work = function () use ($devices, $s, $loaded, $params, $slot, $slotTs, $runId, $schedule, &$st): bool {
                $this->processPage($devices, $s, $loaded, is_array($params) ? $params : [], $slot, $slotTs, $runId, $schedule, $st);

                return true;
            };
            $this->runner->batch(fn (): mixed => $this->sql->transaction($work));
            if (count($devices) < $pageSize) {
                $exhausted = true;
                break;
            }
        }
        $this->auditDenied($s, $st['denied']);
        $pageCursor = $st['cursor'];
        $created = $st['created'];
        $targeted = $st['targeted'];
        $deferred = $st['deferred'];
        $skipped = ['overlap' => $st['overlap'], 'gate' => $st['gate'], 'other' => $st['other']];

        $state = null;
        if ($exhausted && $elapsed >= $jitter && !$deferred) {
            $state = 'done';
        } elseif ($now > $window) {
            $state = 'expired';   // the window closed with devices still deferred or not yet reached
        } else {
            $this->passOverArchived($s, $slot, $runId, $platforms);
        }
        $this->sql->run('UPDATE rmm_schedule_runs SET cursor_device_id = ?, targeted = targeted + ?, jobs_created = jobs_created + ?, skipped_overlap = skipped_overlap + ?, skipped_gate = skipped_gate + ?, skipped_other = skipped_other + ?'
            . ($state === null ? '' : ', state = ?, finished_at = ?') . ' WHERE run_id = ?',
            [$useCursor ? $pageCursor : 0, $targeted, $created, $skipped['overlap'], $skipped['gate'], $skipped['other'], ...($state === null ? [] : [$state, gmdate('Y-m-d H:i:s', $now)]), $runId]);

        return ['created' => $created, 'skipped' => array_sum($skipped), 'closed' => $state !== null];
    }

    /**
     * @param list<array<string,mixed>> $devices
     * @param array<string,mixed> $s the schedule row
     * @param array{script:array<string,mixed>,version:array<string,mixed>,schema:list<array<string,mixed>>} $loaded
     * @param array<array-key,mixed> $params
     * @param array<string,mixed> $schedule the schedule as the API shows it
     * @param array{cursor:int,remaining:int,deferred:bool,targeted:int,created:int,overlap:int,gate:int,other:int,denied:int} $st
     * @param bool $covered a start run only: another job of this schedule already serves the start
     */
    private function processPage(array $devices, array $s, array $loaded, array $params, string $slot, int $slotTs, int $runId, array $schedule, array &$st, bool $covered = false): void
    {
        $context = \RivetCore\Rmm\Exec\ExecutionContext::ofRow($s);
        $session = isset($s['user_session']) && is_string($s['user_session']) && $s['user_session'] !== '' ? $s['user_session'] : null;
        /** @var array<int,bool> $grant */
        $grant = [];
        foreach ($devices as $d) {
            $id = (int) $d['device_id'];
            $st['cursor'] = $id;
            $key = JobExtras::idemKey((int) $s['schedule_id'], $slot, $id);
            $decision = $this->gate === null ? ScheduleGateInterface::RUN : $this->gate->decide($d, $schedule, $slotTs);
            if ($decision === ScheduleGateInterface::DEFER) {
                $st['deferred'] = true;   // not marked: asked again next pass, until the window closes
                continue;
            }
            ++$st['targeted'];
            --$st['remaining'];
            if ($decision === ScheduleGateInterface::SKIP) {
                $this->extras->markHandled($key, $id, (int) $s['schedule_id'], $runId);
                ++$st['gate'];
            } elseif ($covered || ($s['overlap'] === 'skip' && $this->unfinished((int) $s['schedule_id'], $id))) {
                $this->extras->markHandled($key, $id, (int) $s['schedule_id'], $runId);
                ++$st['overlap'];
            } elseif ($this->grantCheck !== null && !($grant[(int) $d['client_id']] ??= (bool) ($this->grantCheck)((int) $s['created_by'], (int) $d['client_id'], $context))) {
                $this->extras->markHandled($key, $id, (int) $s['schedule_id'], $runId);
                ++$st['other'];
                ++$st['denied'];
            } else {
                $prep = $this->runner->prepare($loaded, $d, $params, (int) $s['timeout_s']);
                $r = $prep['ok'] ? $this->runner->dispatch($loaded, $d, $prep, (int) $s['created_by'], 'schedule',
                    ['schedule_id' => (int) $s['schedule_id'], 'run_id' => $runId, 'idem_key' => $key, 'expires_in_s' => (int) $s['expires_s'], 'execution_context' => $context, 'user_session' => $session]) : ['ok' => false];
                if (!$r['ok']) {
                    $this->extras->markHandled($key, $id, (int) $s['schedule_id'], $runId);
                    // an execution suspension reaching the device is a gate decision (the slot is not caught up after the suspension is lifted)
                    if (($r['code'] ?? '') === 'suspended') {
                        ++$st['gate'];
                    } else {
                        ++$st['other'];
                    }
                } elseif (empty($r['duplicate'])) {
                    ++$st['created'];
                }
            }
            if ($st['remaining'] <= 0) {
                break;
            }
        }
    }

    private function unfinished(int $scheduleId, int $deviceId): bool
    {
        return $this->sql->one("SELECT e.job_id FROM rmm_job_extra e JOIN endpoint_agent_jobs j ON j.job_id = e.job_id
            WHERE e.schedule_id = ? AND e.device_id = ? AND j.state IN ('queued','running') LIMIT 1", [$scheduleId, $deviceId]) !== null;
    }

    private function close(int $runId, string $state): void
    {
        $this->sql->run('UPDATE rmm_schedule_runs SET state = ?, finished_at = ? WHERE run_id = ?', [$state, $this->sql->utcNow(), $runId]);
    }

    /** Remove run records and job sidecars older than the job retention (the jobs themselves are pruned by the job retention too). */
    public function prune(int $days): int
    {
        $before = $this->sql->utcAt(-$days * 86400);
        $n = $this->sql->run("DELETE FROM rmm_schedule_runs WHERE state <> 'running' AND started_at < ? LIMIT 5000", [$before]);
        $n += $this->sql->run('DELETE FROM rmm_job_extra WHERE created_at < ? LIMIT 5000', [$before]);

        return $n;
    }
}
