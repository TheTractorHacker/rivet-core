<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Job;

use RivetCore\Rmm\Crypto\Redactor;
use RivetCore\Rmm\Device\DeviceState;
use RivetCore\Rmm\Exec\ExecutionContext;
use RivetCore\Rmm\Crypto\Signer;
use RivetCore\Rmm\Http\ApiError;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * The durable job queue.
 *
 * STATES: queued -> running -> succeeded | failed | timed_out | cancelled, plus expired (never started before expires_at) and refused (the agent
 * refused the job and executed nothing; the reason is one of {@see RmmProtocol::JOB_REFUSAL_REASONS}).
 *
 * LOST ACKNOWLEDGEMENT RULES
 *  - Destructive jobs (every reboot, and any job flagged destructive) are offered AT MOST ONCE. If the result never arrives
 *    (offered but never reported running past the ack timeout, or running past its deadline) they become failed / result_lost.
 *    A late real result from the agent still replaces result_lost (the agent knows the truth), but nothing is ever re-sent.
 *  - Non-destructive jobs that were offered but never reported running may be re-offered with attempt + 1 after the ack timeout,
 *    up to job_max_attempts. A job that reported running is never re-offered: past its deadline it becomes timed_out.
 *  - Every offer is signed (Ed25519 over the canonical JSON of the job fields), and the signature covers the attempt.
 *
 * EXECUTION CONTEXT (1.0.0, {@see ExecutionContext}). A job runs as `system` unless its creator asked for `restricted` or `current_user` (`$opts['execution_context']`,
 * script types only). A non-system job is created only for a device whose agent ANNOUNCED the strict capability of that context, is offered only while it still
 * does (otherwise it fails with reason `context_unsupported`; it is never sent as a system job), and carries `execution_context` (and, for a chosen session,
 * `user_session`) inside the signed job object. A system job's object has neither member, so it is byte for byte (and signature for signature) what it was.
 *
 * @api
 */
final class JobService
{
    public const MAX_SCRIPT_BYTES = RmmProtocol::JOB_MAX_SCRIPT_BYTES;

    private const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
    private const TIME_RE = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/D';

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly JobTypeRegistry $registry,
        private readonly ?\RivetCore\Rmm\Support\RmmEventPublisher $events = null,
        private readonly ?JobExtras $extras = null,
        private readonly ?DeviceState $deviceState = null,
    ) {
    }

    private ?\RivetCore\Rmm\Contracts\RmmAuditInterface $audit = null;

    /**
     * Where a refused job is audited ("Job Refused", EXEC-A1-1). RmmModule passes the edition's audit writer; without one a refusal is only stored
     * on the job row.
     */
    public function setAudit(?\RivetCore\Rmm\Contracts\RmmAuditInterface $audit): void
    {
        $this->audit = $audit;
    }

    public static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);

        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
    }

    public function registry(): JobTypeRegistry
    {
        return $this->registry;
    }

    private ?\RivetCore\Rmm\Exec\ExecOutcomes $outcomes = null;

    /**
     * 1.0.0: where the outcome of a script job goes when its agent reports the final state (the execution audit trail, {@see \RivetCore\Rmm\Exec\ExecOutcomes}).
     * RmmModule sets it; housekeeping writes the outcomes of the jobs that end any other way.
     */
    public function setExecOutcomes(?\RivetCore\Rmm\Exec\ExecOutcomes $outcomes): void
    {
        $this->outcomes = $outcomes;
    }

    /** @var (\Closure(array<string,mixed>,string,string,string):void)|null */
    private ?\Closure $finishedListener = null;

    /**
     * Phase 4: be told when a job reached a final state through an agent's report. The closure gets the device row, the job id, its type and its final state; it runs
     * after the report was committed, and whatever it throws is logged and never fails the report (the work it did not do is picked up by the housekeeping pass).
     *
     * @param (\Closure(array<string,mixed>,string,string,string):void)|null $listener
     */
    public function onJobFinished(?\Closure $listener): void
    {
        $this->finishedListener = $listener;
    }

    /** @var (\Closure(int):void)|null */
    private ?\Closure $queuedListener = null;

    /**
     * Be told the device id when a PERSON queued a job (a user id, and not a recurring schedule): instant delivery ({@see \RivetCore\Rmm\Instant\InstantDelivery}). It is called
     * after the row was written; the listener itself waits for an open transaction. Whatever it throws is logged and never fails the call.
     *
     * @internal
     * @param (\Closure(int):void)|null $listener
     */
    public function onJobQueued(?\Closure $listener): void
    {
        $this->queuedListener = $listener;
    }

    private ?\RivetCore\Rmm\Suspension\ExecutionGate $executionGate = null;

    /**
     * The emergency suspension of remote script execution ({@see \RivetCore\Rmm\Suspension\ExecutionGate}): with a gate, {@see create()} refuses a script job
     * (code `suspended`) for a suspended device and {@see offer()} cancels a queued one instead of sending it. {@see \RivetCore\Rmm\RmmModule::jobs()} sets it; without
     * one (a JobService built by hand) nothing is suspended.
     */
    public function setExecutionGate(?\RivetCore\Rmm\Suspension\ExecutionGate $gate): void
    {
        $this->executionGate = $gate;
    }

    // ------------------------------------------------------------------ creation (a technician, after the caller's authorization)

    /** The refusal of {@see create()} while the `jobs` sub-switch is off. */
    public const JOBS_OFF = 'Jobs are switched off on this server, so nothing can be queued. An administrator can turn them on in the RMM settings.';
    /** The refusal of {@see create()} for a library script job while the `scripts` sub-switch is off. */
    public const SCRIPTS_OFF = 'The script library is switched off on this server, so library scripts cannot run. An administrator can turn it on in the RMM settings.';

    /**
     * SWITCHES (refused before anything else is checked, code `feature_disabled`): with the `jobs` sub-switch off no job of any type is queued (devices cannot fetch or
     * report one either, see {@see \RivetCore\Rmm\Http\DeviceApi::jobs()}), and with the `scripts` sub-switch off no LIBRARY script job is queued (a job with
     * `extra.script_id`: manual, bulk, approved and scheduled runs of the script library). Free-form script text and the edition's saved scripts are governed by
     * `jobs` alone, as before the library existed.
     *
     * SUSPENSION: a script job (powershell, shell, python) for a device an active execution suspension reaches is refused with code `suspended` and its
     * `suspension_id` ({@see setExecutionGate()}); every other job type is created as usual.
     *
     * @param array<string,mixed> $dev the device row
     * @param array<array-key,mixed> $params
     * @param array{job_id?:string,expires_in_s?:int,extra?:array{script_id?:?int,script_version?:?int,schedule_id?:?int,run_id?:?int,approval_id?:?int,idem_key?:?string,secret?:array<string,string>},execution_context?:string,user_session?:?string} $opts
     *        Phase 2: `job_id` (chosen by the caller), `expires_in_s` (how long the job may wait for the device, default job_expiry_s) and `extra`, the
     *        sidecar rows ({@see JobExtras}); with an `idem_key` already present nothing is created and `duplicate` is true. Secret parameters are listed in
     *        `extra.secret` and carry {@see JobExtras::SECRET_MARK} in `$params`. 1.0.0: `execution_context` (default `system`) and, for `current_user`,
     *        `user_session` (null = the single active console user). This method checks the context against the type and the device's announced capabilities
     *        (code `context_unsupported`); WHO may ask for a context, and whether it needs an approval, is the caller's decision
     * @return array{ok:bool,error?:string,code?:string,job_id?:string,duplicate?:bool,suspension_id?:int}
     */
    public function create(array $dev, string $type, ?string $script, array $params, ?int $timeout, bool $destructive, int $userId, array $opts = []): array
    {
        $cfg = $this->settings->get();
        $v = $this->validate($dev, $type, $script, $params, $timeout, $destructive, $opts);
        if (!$v['ok']) {
            return ['ok' => false, 'error' => $v['error']] + ($v['code'] !== null ? ['code' => $v['code']] : []) + (isset($v['suspension_id']) ? ['suspension_id' => $v['suspension_id']] : []);
        }
        ['script' => $script, 'params' => $params, 'timeout' => $timeout, 'destructive' => $destructive, 'context' => $context, 'session' => $session] = $v;
        $id = isset($opts['job_id']) && preg_match(self::UUID_RE, $opts['job_id']) === 1 ? $opts['job_id'] : self::uuid();
        $now = $this->sql->time();
        $expiresIn = max(60, min(7 * 86400, (int) ($opts['expires_in_s'] ?? $cfg['job_expiry_s'])));
        $extra = $opts['extra'] ?? null;
        if ($extra !== null && $this->extras === null) {
            return ['ok' => false, 'error' => 'Library jobs are not available on this module.'];
        }
        $insert = function () use ($id, $dev, $type, $script, $params, $timeout, $cfg, $destructive, $now, $userId, $expiresIn, $extra, $context, $session): bool {
            if ($extra !== null && $this->extras !== null && !$this->extras->record($id, (int) $dev['device_id'], $extra)) {
                return false;
            }
            $values = [$id, $dev['device_id'], empty($dev['asset_id']) ? null : $dev['asset_id'], (int) $dev['client_id'], $type, $script, $params !== [] ? json_encode($params) : '{}', $timeout,
                (int) $cfg['job_output_max_bytes'], $destructive ? 1 : 0, ExecutionContext::RUN_AS[$context], gmdate('Y-m-d H:i:s', $now), gmdate('Y-m-d H:i:s', $now + $expiresIn), $userId, gmdate('Y-m-d H:i:s', $now)];
            if ($context === ExecutionContext::SYSTEM) {
                // The statement of before: a System job's row is what it always was (the new columns keep their defaults).
                $this->sql->run("INSERT INTO endpoint_agent_jobs (job_id, device_id, asset_id, client_id, type, script, params_json, timeout_s, max_output_bytes, destructive, run_as, state,
                    attempt, issued_at, expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 1, ?, ?, ?, ?)", $values);
            } else {
                $this->sql->run("INSERT INTO endpoint_agent_jobs (job_id, device_id, asset_id, client_id, type, script, params_json, timeout_s, max_output_bytes, destructive, run_as, state,
                    attempt, issued_at, expires_at, created_by, created_at, execution_context_requested, user_session) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 1, ?, ?, ?, ?, ?, ?)", [...$values, $context, $session]);
            }

            return true;
        };
        $created = $extra === null ? $insert() : (bool) $this->sql->transaction($insert);
        if (!$created) {
            return ['ok' => true, 'duplicate' => true];
        }
        if ($this->queuedListener !== null && $userId > 0 && ($extra['schedule_id'] ?? null) === null) {
            try {
                ($this->queuedListener)((int) $dev['device_id']);
            } catch (\Throwable $e) {
                error_log('rmm job queued listener: ' . get_class($e) . ': ' . $e->getMessage());
            }
        }

        return ['ok' => true, 'job_id' => $id];
    }

    /**
     * 1.0.0: check a job exactly as {@see create()} would, without creating it: a free-form run that needs an approval is checked BEFORE the request is made, so an
     * approver is never asked about a job that could not be queued. Null when it would be accepted (the device's state may still change before it is queued).
     *
     * @param array<string,mixed> $dev
     * @param array<array-key,mixed> $params
     * @param array{execution_context?:string,user_session?:?string,extra?:array{secret?:array<string,string>}} $opts
     * @return array{error:string,code:?string,suspension_id?:int}|null
     */
    public function check(array $dev, string $type, ?string $script, array $params, ?int $timeout, bool $destructive, array $opts = []): ?array
    {
        $v = $this->validate($dev, $type, $script, $params, $timeout, $destructive, $opts);

        return $v['ok'] ? null : ['error' => $v['error'], 'code' => $v['code']] + (isset($v['suspension_id']) ? ['suspension_id' => $v['suspension_id']] : []);
    }

    /** @return array{ok:false,error:string,code:?string} */
    private static function bad(string $error, ?string $code = null): array
    {
        return ['ok' => false, 'error' => $error, 'code' => $code];
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<array-key,mixed> $params
     * @param array<string,mixed> $opts
     * @return array{ok:false,error:string,code:?string,suspension_id?:int}|array{ok:true,script:?string,params:array<array-key,mixed>,timeout:int,destructive:bool,context:string,session:?string}
     */
    private function validate(array $dev, string $type, ?string $script, array $params, ?int $timeout, bool $destructive, array $opts): array
    {
        $cfg = $this->settings->get();
        if ($dev['revoked_at'] !== null || $dev['retired_at'] !== null || $dev['link_state'] === 'rejected') {
            return self::bad('This device is revoked or retired and cannot receive jobs.');
        }
        if (!$this->settings->featureOn('jobs')) {
            return ['ok' => false, 'error' => self::JOBS_OFF, 'code' => 'feature_disabled'];   // a job queued now would wait unseen and run whenever the switch came back
        }
        if (($opts['extra']['script_id'] ?? null) !== null && !$this->settings->featureOn('scripts')) {
            return ['ok' => false, 'error' => self::SCRIPTS_OFF, 'code' => 'feature_disabled'];
        }
        $def = $this->registry->get($type);
        if ($def === null) {
            return self::bad('Unknown job type.');
        }
        if ($this->executionGate !== null && $this->executionGate->isExecutionType($type) && ($s = $this->executionGate->check($dev)) !== null) {
            return ['ok' => false, 'error' => \RivetCore\Rmm\Suspension\ExecutionGate::message($s), 'code' => 'suspended', 'suspension_id' => (int) $s['suspension_id']];
        }
        $os = (string) ($dev['os'] ?? '');
        if ($def->platforms !== [] && $os !== '' && !in_array($os, $def->platforms, true)) {
            return self::bad('That job type cannot run on a ' . $os . ' device.');
        }
        if ($def->capability !== null && $this->deviceState !== null && !in_array($def->capability, DeviceState::capabilitiesOf($this->deviceState->get((int) $dev['device_id'])), true)) {
            return self::bad('This device\'s agent does not support that yet. Update the agent first.', 'unsupported');
        }
        [$context, $cerr] = ExecutionContext::fromInput($opts['execution_context'] ?? null);
        if ($context === null) {
            return self::bad((string) $cerr, 'invalid');
        }
        if (!in_array($context, $def->contexts, true)) {
            return self::bad('That job type runs only in the System context.', 'invalid');
        }
        [$session, $serr] = ExecutionContext::sessionFromInput($opts['user_session'] ?? null, $context);
        if ($serr !== null) {
            return self::bad($serr, 'invalid');
        }
        if ($context !== ExecutionContext::SYSTEM) {
            // Strict: an agent that did not announce the context (every agent before it existed) is never assumed to support it, and the request is never
            // turned into a System job. Without the device state there is no way to know: refused.
            $caps = $this->deviceState === null ? [] : DeviceState::capabilitiesOf($this->deviceState->get((int) $dev['device_id']));
            if (!ExecutionContext::deviceSupports($caps, $context)) {
                return self::bad('This device\'s agent cannot run a job in the ' . ExecutionContext::label($context) . ' context (it did not announce ' . ExecutionContext::capability($context) . '). Update the agent, or choose another context.', 'context_unsupported');
            }
            if ($context === ExecutionContext::CURRENT_USER && ($opts['extra']['secret'] ?? []) !== []) {
                return self::bad('A Current User job cannot carry secret parameters: the logged-on user could read them.', 'invalid');
            }
        }
        if ($def->requiresScript) {
            if ($script === null || trim($script) === '' || strlen($script) > self::MAX_SCRIPT_BYTES || str_contains($script, "\0") || !mb_check_encoding($script, 'UTF-8')) {
                return self::bad('A PowerShell job needs a script of at most ' . self::MAX_SCRIPT_BYTES . ' bytes.');
            }
        } else {
            $script = null;
        }
        if ($def->destructive) {
            $destructive = true;
        }
        if ($def->paramValidator !== null) {
            [$params, $err] = ($def->paramValidator)($params);
            if ($err !== null) {
                return self::bad($err);
            }
        }
        if (count($params) > 20) {
            return self::bad('At most 20 parameters.');
        }
        foreach ($params as $k => $v) {
            if (!is_string($k) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $k) !== 1 || !(is_null($v) || is_bool($v) || is_int($v) || (is_string($v) && strlen($v) <= 1024 && !str_contains($v, "\0")))) {
                return self::bad('Parameter names must be identifiers and values short strings, whole numbers or booleans.');
            }
        }
        $timeout ??= $def->defaultTimeoutS ?? (int) $cfg['job_default_timeout_s'];
        if ($timeout < 1 || $timeout > (int) $cfg['job_max_timeout_s']) {
            return self::bad('Timeout must be 1 to ' . (int) $cfg['job_max_timeout_s'] . ' seconds.');
        }

        return ['ok' => true, 'script' => $script, 'params' => $params, 'timeout' => $timeout, 'destructive' => $destructive, 'context' => $context, 'session' => $session];
    }

    /**
     * Can a job the sweep only guessed lost still be started by its agent: never started, not expired and, if destructive, guessed within the last 600 s.
     *
     * @param array<string,mixed> $j the job row
     */
    private static function reopenable(array $j, int $now): bool
    {
        return $j['started_at'] === null && Sql::ts((string) $j['expires_at']) > $now
            && ((int) $j['destructive'] !== 1 || ((string) $j['finished_at'] !== '' && Sql::ts((string) $j['finished_at']) >= $now - 600));
    }

    /** Scoped to the device the caller was authorized for: a job id from another client's device cannot be cancelled through this one. */
    public function cancel(string $jobId, int $deviceId, int $userId): bool
    {
        // a queued job, or one the sweep only guessed was lost or never started (it never reported running)
        $n = $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = 'cancelled_by_user', finished_at = ? WHERE job_id = ? AND device_id = ?
            AND (state = 'queued' OR (state = 'failed' AND reason IN ('never_started','result_lost') AND started_at IS NULL AND expires_at > ? AND (destructive = 0 OR finished_at >= ?)))",
            [$this->sql->utcNow(), $jobId, $deviceId, $this->sql->utcNow(), $this->sql->utcAt(-600)]);

        return $n > 0;
    }

    public function cancelAllQueued(int $deviceId, string $reason): void
    {
        $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE device_id = ? AND state = 'queued'", [$reason, $this->sql->utcNow(), $deviceId]);
    }

    // ------------------------------------------------------------------ device side

    public function pendingCount(int $deviceId): int
    {
        // Almost every device has no queued or running job at all: one indexed probe replaces the sweep (three UPDATEs and a SELECT) and the count.
        if ($this->sql->one("SELECT 1 AS x FROM endpoint_agent_jobs WHERE device_id = ? AND state IN ('queued','running') LIMIT 1", [$deviceId]) === null) {
            return 0;
        }
        $this->sweep($deviceId);
        $cfg = $this->settings->get();
        $ackBefore = gmdate('Y-m-d H:i:s', $this->sql->time() - (int) $cfg['job_ack_timeout_s']);

        $where = "device_id = ? AND state = 'queued' AND expires_at > ? AND (reason IS NULL OR reason <> ?) AND
            (offered_count = 0 OR (destructive = 0 AND offered_count < ? AND last_offered_at <= ?))";
        $params = [$deviceId, $this->sql->utcNow(), \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED, (int) $cfg['job_max_attempts'], $ackBefore];
        $n = (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_jobs WHERE $where", $params);
        if ($n === 0 || $this->deviceState === null) {
            return $n;
        }
        // A job the device did not announce its type for is never offered ({@see offer()}), so it must not be counted either: an agent told that jobs are
        // pending polls and drains at its shortest interval until the job expires.
        $caps = DeviceState::capabilitiesOf($this->deviceState->get($deviceId));
        $offerable = 0;
        try {
            $rows = $this->sql->all("SELECT type, execution_context_requested AS ctx, COUNT(*) AS c FROM endpoint_agent_jobs WHERE $where GROUP BY type, execution_context_requested", $params);
        } catch (\Throwable) {
            // migration 0056 not applied yet: every job is a System job
            $rows = $this->sql->all("SELECT type, COUNT(*) AS c FROM endpoint_agent_jobs WHERE $where GROUP BY type", $params);
        }
        foreach ($rows as $r) {
            // A non-system job for a device that does not announce its context is never offered (offer() fails it), so it is not pending either.
            if (self::deviceCanRun($caps, (string) $r['type']) && ExecutionContext::deviceSupports($caps, ExecutionContext::ofRow($r, 'ctx'))) {
                $offerable += (int) $r['c'];
            }
        }

        return $offerable;
    }

    /**
     * @param array<string,mixed> $dev
     * @return list<array<string,mixed>> signed job objects for this device only
     */
    public function offer(array $dev): array
    {
        if (($dev['link_state'] ?? 'linked') !== 'linked') {
            return [];   // CORE-17: a device that is not linked (pending approval, rejected) is never handed work; queued jobs wait for the approval
        }
        $cfg = $this->settings->get();
        $this->sweep((int) $dev['device_id']);
        [$sec] = $this->settings->signingKey();
        $suspension = null;
        $cancelled = [];

        // LOCK ORDER: the candidates are found without a lock, then locked by primary key. A report locks the row and then changes its (device_id, state) index entry; locking
        // through that index here would take the same two locks the other way round, and a poll and a report of one device would deadlock (seen as soon as instant delivery made
        // them overlap). The state is read again under the lock, so a job another poll took meanwhile is judged by its new row.
        $ids = array_column($this->sql->all("SELECT job_id FROM endpoint_agent_jobs WHERE device_id = ? AND state = 'queued' AND expires_at > ? AND (reason IS NULL OR reason <> ?) ORDER BY created_at, job_id LIMIT " . RmmProtocol::JOBS_OFFER_LIMIT,
            [$dev['device_id'], $this->sql->utcNow(), \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED]), 'job_id');
        if ($ids === []) {
            return [];
        }

        $offered = $this->sql->transaction(function () use ($dev, $cfg, $sec, $ids, &$suspension, &$cancelled): array {
            $out = [];
            $ackBefore = gmdate('Y-m-d H:i:s', $this->sql->time() - (int) $cfg['job_ack_timeout_s']);
            $rows = $this->sql->all('SELECT * FROM endpoint_agent_jobs FORCE INDEX (PRIMARY) WHERE job_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ") AND device_id = ? AND state = 'queued' AND expires_at > ? AND (reason IS NULL OR reason <> ?) ORDER BY created_at, job_id FOR UPDATE",
                [...$ids, $dev['device_id'], $this->sql->utcNow(), \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED]);
            $caps = null;
            $checked = false;
            foreach ($rows as $j) {
                if ($this->deviceState !== null) {
                    $caps ??= DeviceState::capabilitiesOf($this->deviceState->get((int) $dev['device_id']));
                    if (!self::deviceCanRun($caps, (string) $j['type'])) {
                        continue;   // the device announced what it can run and this is not in it: leave the job queued (it expires), never send it
                    }
                }
                $context = ExecutionContext::ofRow($j, 'execution_context_requested');
                if ($context !== ExecutionContext::SYSTEM) {
                    $def = $this->registry->get((string) $j['type']);
                    $announced = $this->deviceState === null ? null : $caps;   // read above, whenever there is a device state
                    $why = !ExecutionContext::valid($context) || $def === null || !in_array($context, $def->contexts, true) ? 'context_invalid'
                        : ($announced === null || !ExecutionContext::deviceSupports($announced, $context) ? 'capability_missing' : null);
                    if ($why !== null) {
                        // Never sent without its context, and never as a System job: it fails, with the reason on the row.
                        $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'failed', reason = 'context_unsupported', context_reason = ?, finished_at = ? WHERE job_id = ? AND state = 'queued'",
                            [$why, $this->sql->utcNow(), $j['job_id']]);
                        continue;
                    }
                }
                if ($this->executionGate !== null && $this->executionGate->isExecutionType((string) $j['type'])) {
                    if (!$checked) {
                        $suspension = $this->executionGate->check($dev);   // asked once per poll, and only when a script job is waiting
                        $checked = true;
                    }
                    if ($suspension !== null) {
                        // A script job that slipped in while the suspension was being written is cancelled, never sent. When the state cannot be read it is
                        // held instead (fail closed, nothing lost).
                        // A job the agent already holds (offered_count > 0) is neither cancelled nor sent again: the agent may run it and its result must be
                        // accepted, not refused 409 against a state that never happened. It ends by its report or by the never_started / result_lost sweeps.
                        if (empty($suspension['unreadable']) && (int) $j['offered_count'] > 0) {
                            // already delivered: fenced (never offered again, not even after a lift), still reportable
                            $this->sql->run("UPDATE endpoint_agent_jobs SET reason = ? WHERE job_id = ? AND state = 'queued' AND offered_count > 0", [\RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED, $j['job_id']]);
                            $this->extras?->wipe((string) $j['job_id']);
                        }
                        if (empty($suspension['unreadable']) && (int) $j['offered_count'] === 0) {
                            $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE job_id = ? AND state = 'queued' AND offered_count = 0",
                                [\RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON, $this->sql->utcNow(), $j['job_id']]);
                            $this->extras?->wipe((string) $j['job_id']);
                            $cancelled[] = (string) $j['job_id'];
                        }
                        continue;
                    }
                }
                $attempt = (int) $j['attempt'];
                if ((int) $j['offered_count'] > 0) {
                    if ((int) $j['destructive'] === 1 || (string) $j['last_offered_at'] > $ackBefore || (int) $j['offered_count'] >= (int) $cfg['job_max_attempts']) {
                        continue;   // never re-send a destructive job; give the agent time to acknowledge before re-sending a harmless one
                    }
                    ++$attempt;
                }
                if (JobExtras::hasSecrets($j)) {
                    $withSecrets = $this->extras?->withSecrets($j);
                    if ($withSecrets === null) {
                        continue;   // the sealed values cannot be read: the job stays queued rather than running without them
                    }
                    $j = $withSecrets;
                }
                $this->sql->run('UPDATE endpoint_agent_jobs SET attempt = ?, offered_count = offered_count + 1, last_offered_at = ? WHERE job_id = ?', [$attempt, $this->sql->utcNow(), $j['job_id']]);
                $out[] = self::jobObject($j, $attempt, $sec);
            }

            return $out;
        });
        if ($cancelled !== [] && $suspension !== null && $this->executionGate !== null) {
            $this->executionGate->recordCancelledAtDelivery($dev, $cancelled, $suspension);
        }

        return $offered;
    }

    /**
     * Whether a device that announced `$caps` can run a job type. A device that announced no `job:` capability (an agent from before capability
     * negotiation) is assumed to run everything and refuses by itself what it cannot.
     *
     * @param list<string> $caps
     */
    public static function deviceCanRun(array $caps, string $type): bool
    {
        $needs = \RivetCore\Rmm\Remote\RemoteProtocol::capabilityFor($type) ?? \RivetCore\Rmm\Patch\PatchProtocol::capabilityFor($type) ?? \RivetCore\Rmm\Deploy\DeployProtocol::capabilityFor($type);
        if ($needs !== null && !in_array($needs, $caps, true)) {
            return false;   // a remote tool or a patch job is never assumed: only an agent that announced the flag is offered it
        }
        $any = false;
        foreach ($caps as $c) {
            if (str_starts_with($c, 'job:')) {
                $any = true;
                if (substr($c, 4) === $type) {
                    return true;
                }
            }
        }

        return !$any;
    }

    /**
     * @param array<string,mixed> $j an endpoint_agent_jobs row
     * @return array<string,mixed>
     */
    public static function jobObject(array $j, int $attempt, string $secretKey): array
    {
        $params = json_decode((string) ($j['params_json'] ?: '{}'));
        if (!($params instanceof \stdClass)) {
            $params = new \stdClass();
        }
        $obj = [
            'job_id' => $j['job_id'],
            'device_id' => (int) $j['device_id'],
            'attempt' => $attempt,
            'type' => $j['type'],
            'script' => $j['script'],
            'params' => $params,
            'timeout_s' => (int) $j['timeout_s'],
            'max_output_bytes' => (int) $j['max_output_bytes'],
            'issued_at' => Sql::iso((string) $j['issued_at']),
            'expires_at' => Sql::iso((string) $j['expires_at']),
        ];
        // 1.0.0: the context is signed only when it is not `system`, so a System job's object and signature are exactly what they were (the golden transcripts
        // and the shared vectors pin that). The session selector is signed only for a current_user job that names one.
        $context = ExecutionContext::ofRow($j, 'execution_context_requested');
        if ($context !== ExecutionContext::SYSTEM) {
            $obj['execution_context'] = $context;
            $session = $j['user_session'] ?? null;
            if ($context === ExecutionContext::CURRENT_USER && is_string($session) && $session !== '') {
                $obj['user_session'] = $session;
            }
        }
        $obj['signature'] = Signer::sign(Signer::jobMessage($obj), $secretKey);

        return $obj;
    }

    /**
     * Record an agent's report.
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $b the decoded request body
     * @throws ApiError 404 unknown job (for this device), 409 conflict, 422 invalid
     */
    public function report(array $dev, array $b): void
    {
        $cfg = $this->settings->get();
        $jobId = $b['job_id'] ?? null;
        $attempt = $b['attempt'] ?? null;
        $state = $b['state'] ?? null;
        if (!is_string($jobId) || preg_match(self::UUID_RE, $jobId) !== 1 || !is_int($attempt) || $attempt < 1
            || !is_string($state) || !in_array($state, RmmProtocol::JOB_REPORTABLE_STATES, true)) {
            throw new ApiError(422, 'invalid', 'job_id, attempt and state are required');
        }
        $exit = $b['exit_code'] ?? null;
        if ($exit !== null && (!is_int($exit) || $exit < -2147483648 || $exit > 2147483647)) {
            throw new ApiError(422, 'invalid', 'exit_code must be an integer or null');
        }
        $output = $b['output'] ?? '';
        if (!is_string($output)) {
            throw new ApiError(422, 'invalid', 'output must be a string');
        }
        $started = $this->optTime($b['started_at'] ?? null, 'started_at');
        $finished = $this->optTime($b['finished_at'] ?? null, 'finished_at');
        // 1.0.0: what the agent says it actually ran (PROTOCOL.md 3.3). Checked against the requested context below; a wrong TYPE is refused like any other field.
        $actualIn = $b['actual_context'] ?? null;
        if ($actualIn !== null && !is_string($actualIn)) {
            throw new ApiError(422, 'invalid', 'actual_context must be a string');
        }
        foreach (['actual_user', 'actual_user_id', 'actual_session'] as $member) {
            if (isset($b[$member]) && !is_string($b[$member])) {
                throw new ApiError(422, 'invalid', "$member must be a string");
            }
        }
        // the account (name, uid / SID) and user session the job ran as: kept in the execution audit trail only, bounded and without control characters
        $actualAs = array_filter([
            'actual_user' => ExecutionContext::actualUser($b['actual_user'] ?? null),
            'actual_user_id' => ExecutionContext::actualUser($b['actual_user_id'] ?? null),
            'actual_session' => ExecutionContext::actualUser($b['actual_session'] ?? null),
        ], static fn (?string $v): bool => $v !== null);
        $refusal = null;
        if ($state === 'refused') {
            // nothing ran: no exit code and no start time; the reason is a closed code, never free text
            $refusal = is_string($b['reason'] ?? null) && in_array($b['reason'], RmmProtocol::JOB_REFUSAL_REASONS, true) ? $b['reason'] : 'policy';
            $exit = null;
            $started = null;
        }

        // Failures throw ApiError out of the transaction (rolled back, nothing to keep); the one outcome that must be KEPT and still
        // answer 409 (a queued job found past its expiry) is committed first and thrown afterwards.
        $emit = null;
        $finalType = null;
        $finalState = $state;
        $refusedRow = null;
        $wasLate = false;
        $fenced = false;
        $ranAfterSuspension = false;
        $mismatch = null;
        $expired = $this->sql->transaction(function () use ($dev, $jobId, $attempt, $state, $exit, $output, $started, $finished, $cfg, $refusal, $actualIn, &$emit, &$finalType, &$finalState, &$refusedRow, &$wasLate, &$mismatch, &$fenced, &$ranAfterSuspension): bool {
            $j = $this->sql->one('SELECT * FROM endpoint_agent_jobs WHERE job_id = ? AND device_id = ? FOR UPDATE', [$jobId, $dev['device_id']]);
            if ($j === null) {
                throw new ApiError(404, 'not_found', 'Unknown job.');
            }
            if ($attempt > (int) $j['attempt']) {
                throw new ApiError(409, 'conflict', 'That attempt was never issued.');
            }
            $cur = (string) $j['state'];
            $isFinal = $state !== 'running';
            $now = $this->sql->utcNow();
            $late = false;

            // An execution suspension holds whatever the sweep guessed: a queued job, or one the sweep only GUESSED lost, never starts while its device is suspended
            // (or the state cannot be read): it is closed as cancelled by the suspension and the agent gets a definitive 409.
            $guessed = $cur === 'failed' && in_array((string) $j['reason'], ['never_started', 'result_lost'], true);
            if (!$isFinal && $this->executionGate !== null && $this->executionGate->isExecutionType((string) $j['type'])
                && (($cur === 'queued' && Sql::ts((string) $j['expires_at']) > $this->sql->time()) || ($guessed && self::reopenable($j, $this->sql->time())) || $cur === 'running')
                && ($gate = $this->executionGate->check($dev)) !== null) {
                if (!empty($gate['unreadable'])) {
                    // refusing is right, closing is not: no suspension is known to exist, so the row is left as it is; 503 + Retry-After, so the agent retries within its budget
                    throw new ApiError(503, 'unavailable', 'The execution suspension state could not be read; the job was not started.', ['Retry-After' => '10']);
                }
                // also a job that is already `running` (a REPEATED running report: a current agent repeats it only when it got no 2xx, so nothing was launched)
                $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE job_id = ? AND state = ?", [\RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON, $now, $jobId, $cur]);
                $this->extras?->wipe($jobId);
                $fenced = true;

                return true;
            }
            $fenceReason = \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED;
            $suspendReason = \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON;
            // A final result of a job an execution suspension fenced or cancelled although the agent ran it (an agent that did not wait for, or lost, the 409 to its
            // `running` report): it is recorded as evidence with the reason `ran_after_suspension` and audited, never dropped and never silently accepted.
            $ranAfterSuspension = $isFinal && !in_array($state, ['cancelled', 'refused'], true) && (($cur === 'queued' && (string) $j['reason'] === $fenceReason) || (($cur === 'cancelled' && (string) $j['reason'] === $suspendReason) && (int) $j['offered_count'] > 0)
                || ($cur === 'expired' && (string) $j['reason'] === 'expired_while_fenced' && (int) $j['offered_count'] > 0));
            if (in_array($cur, RmmProtocol::JOB_FINAL_STATES, true)) {
                if ($isFinal && in_array($state, ['refused', 'cancelled'], true)) {
                    return false;   // the agent's follow-up to a 409 (or a replay): the server's decision stands, nothing is overwritten or recorded
                }
                $late = ($cur === 'failed' && $j['reason'] === 'result_lost') || ($cur === 'timed_out' && $j['reason'] === 'no_result_by_deadline')
                    // a job the sweep gave up on (expired, or offered max times without a running report) that the agent nevertheless ran: its result is kept, marked late
                    || ($cur === 'expired' && $j['reason'] === 'expired_before_run') || ($cur === 'failed' && $j['reason'] === 'never_started')
                    || ($cur === 'expired' && $j['reason'] === 'expired_while_fenced')
                    || $ranAfterSuspension;
                if (!$isFinal && $late && !$ranAfterSuspension && $cur !== 'expired') {
                    if ($j['started_at'] !== null) {
                        // it did start: a repeated `running` means the agent got no 2xx, so nothing was launched; a destructive job that was declared lost must not start now
                        throw new ApiError(409, 'start_refused', 'Job was already started and is closed.');
                    }
                    // The sweep only GUESSED this job was lost or never started: the agent may still run it. A job that waits for a reboot or another destructive step
                    // may only start soon after the guess (a result declared lost that fires hours later would run it twice). The job is REOPENED as running, so the
                    // deadline sweep, cancel and suspension apply to it again; its result is then kept as late.
                    if (Sql::ts((string) $j['expires_at']) <= $this->sql->time()) {
                        throw new ApiError(409, 'start_refused', 'Job has expired.');   // expiry is a decision: nothing is reopened past it
                    }
                    if ((int) $j['destructive'] === 1 && (string) $j['finished_at'] !== '' && Sql::ts((string) $j['finished_at']) < $this->sql->time() - 600) {
                        throw new ApiError(409, 'start_refused', 'Job was declared lost and is too old to start.');
                    }
                    $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'running', reason = 'late_start', started_at = ?, finished_at = NULL, attempt = GREATEST(attempt, ?) WHERE job_id = ? AND state = ?", [$now, $attempt, $jobId, $cur]);

                    return false;
                }
                if ($isFinal && !$late && ($cur === $state || ($cur === 'failed' && $j['reason'] === 'context_mismatch'))) {
                    return false;   // an idempotent replay of the result we already hold (a context mismatch is held as failed, whatever the agent reported)
                }
                if (!($isFinal && $late)) {
                    // distinct code: the agent must NOT launch a job it is told this about (cancelled, expired by a decision, refused, already finished)
                    throw new ApiError(409, $isFinal ? 'conflict' : 'start_refused', "Job is already $cur.");
                }
                $wasLate = true;
                // The agent finally reports what happened to a job whose result was lost: the real outcome wins.
            } elseif ($cur === 'queued' && $state === 'running' && (string) $j['reason'] === $fenceReason && Sql::ts((string) $j['expires_at']) > $this->sql->time()) {
                // A job an execution suspension fenced while the agent held it: the agent must not start it. The answer is a definitive 409 and the job ends as
                // cancelled by the suspension, as if it had never been delivered.
                $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE job_id = ? AND state = 'queued'", [$suspendReason, $now, $jobId]);
                $fenced = true;

                return true;
            } elseif ($cur === 'queued' && Sql::ts((string) $j['expires_at']) <= $this->sql->time()) {
                $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'expired', reason = IF(reason = ?, 'expired_while_fenced', 'expired_before_run'), finished_at = ? WHERE job_id = ?", [$fenceReason, $now, $jobId]);
                if (!$isFinal) {
                    return true;
                }
                $late = true;   // a job that ran although it expired in the queue: its result is kept as a late result, not lost to a 409
                $wasLate = true;
            }

            if ($state === 'running') {
                $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'running', started_at = COALESCE(started_at, ?), attempt = GREATEST(attempt, ?) WHERE job_id = ?",
                    [$now, $attempt, $jobId]);   // the SERVER's clock: the deadline never depends on a time the agent reports
            } else {
                if ($this->extras !== null && JobExtras::hasSecrets($j)) {
                    $output = $this->extras->scrub($j, $output);
                    $this->extras->wipe($jobId);
                }
                $outCap = min((int) $j['max_output_bytes'], (int) $cfg['job_output_max_bytes']);
                if (\RivetCore\Security\ClamAv\ClamAvProtocol::isClamAvJob((string) $j['type'])) {
                    // A ClamAV report is a JSON document whose strings are file names: each string is redacted on its own (a name like `password=a` must not swallow the
                    // rest of the line, and with it every detection in the report). The three fields that NAME a file or HASH it (`path`, `original_path`, `sha256`) pass
                    // unchanged: a redacted path is a different file and could never be quarantined. They stay untrusted text for display and logs.
                    [$text, $truncated] = self::sanitizeJsonOutput($output, $outCap, true, ['path', 'original_path', 'sha256']);
                } elseif (\RivetCore\Security\Config\ConfigAgentJobs::isConfigJob((string) $j['type'])) {
                    [$text, $truncated] = self::sanitizeJsonOutput($output, $outCap, false, []);
                } else {
                    [$text, $truncated] = self::sanitizeOutput($output, $outCap, true);
                }
                $def = $this->registry->get((string) $j['type']);
                if ($def !== null && !$def->keepOutput) {
                    $text = '';
                }
                if ($refusal !== null) {
                    // 1.0.0: the refusal code is also the job's context_reason (the agent could not establish, or does not support, its context)
                    $this->runWithContext('state = ?, reason = ?, exit_code = NULL, output = ?, output_truncated = ?, finished_at = ?', [$state, $refusal, $text, $truncated ? 1 : 0, $finished ?? $now],
                        ['context_reason' => $refusal], $jobId);
                    $refusedRow = $j;
                } else {
                    // 1.0.0: a job the agent reports to have started must have run in the context it was queued for. A report that says another context, says none
                    // for a non-system job, or says something that is not a context is NEVER accepted as reported: the job is failed with reason
                    // context_mismatch (output and exit code kept as evidence) and audited. A system job's report without the member (an agent before 1.0.0) is
                    // accepted as before, its actual context unknown.
                    // (Here the state is one of ExecutionContext::ACTUAL_REPORT_STATES: not running, not refused.)
                    $ctx = [];
                    $storeReason = $ranAfterSuspension ? 'ran_after_suspension' : (($late || (string) $j['reason'] === 'late_start') ? 'late_result' : null);
                    $wasLate = $wasLate || (string) $j['reason'] === 'late_start';
                    $requested = ExecutionContext::ofRow($j, 'execution_context_requested');
                    $v = ExecutionContext::verifyActual($requested, $actualIn);
                    if ($v['actual'] !== null) {
                        $ctx['execution_context_actual'] = $v['actual'];
                    }
                    if (!$v['ok']) {
                        $finalState = 'failed';
                        $storeReason = 'context_mismatch';
                        $ctx['context_reason'] = $v['why'];
                        $mismatch = ['requested' => $requested, 'actual' => $v['actual'], 'why' => $v['why']];
                    }
                    $this->runWithContext('state = ?, reason = ?, exit_code = ?, output = ?, output_truncated = ?, started_at = COALESCE(?, started_at, ?), finished_at = ?',
                        [$finalState, $storeReason, $exit, $text, $truncated ? 1 : 0, $started, $now, $finished ?? $now], $ctx, $jobId);   // the agent's own start time is kept for display once the job is over
                }
                $finalType = (string) $j['type'];
                if ($finalState === 'succeeded' || $finalState === 'failed' || $finalState === 'timed_out') {
                    $emit = [$finalState === 'succeeded' ? \RivetCore\Rmm\RmmEvent::JOB_COMPLETED : \RivetCore\Rmm\RmmEvent::JOB_FAILED, ['job_id' => $jobId, 'job_type' => (string) $j['type'], 'state' => $finalState, 'exit_code' => $exit]];
                }
            }

            return false;
        });
        if ($expired) {
            throw new ApiError(409, 'start_refused', $fenced ? 'Job was cancelled by an execution suspension.' : 'Job has expired.');
        }
        if ($refusedRow !== null && $this->audit !== null) {
            // after the commit, once per refusal (an idempotent replay returns before $refusedRow is set); no output, no parameters
            $this->audit->record('Job Refused', sprintf('Device %d refused %s job %s (attempt %d, reason %s); nothing was executed',
                (int) $dev['device_id'], (string) $refusedRow['type'], $jobId, $attempt, (string) $refusal), (int) ($dev['client_id'] ?? 0), (int) ($dev['asset_id'] ?? 0));
        }
        if ($ranAfterSuspension && $this->audit !== null) {
            $this->audit->record('Job Ran After Suspension', sprintf('Device %d reported a result (%s) for job %s that an execution suspension had fenced or cancelled: the agent ran it anyway; recorded as ran_after_suspension',
                (int) $dev['device_id'], $state, $jobId), (int) ($dev['client_id'] ?? 0), (int) ($dev['asset_id'] ?? 0));
        }
        if ($finalType !== null && $this->outcomes !== null && $this->outcomes->audited($finalType)) {
            // After the commit, once per final report (an idempotent replay returns before $finalType is set): the outcome of a script job, with what only the
            // report knows. Housekeeping writes it later if this fails (ExecOutcomes::reconcile()).
            try {
                $row = $this->sql->one('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
                if ($row !== null) {
                    $reported = ($wasLate ? ['late' => true] : []) + ($refusal === null ? $actualAs : []);
                    if ($mismatch !== null) {
                        // the agent's own words are kept (bounded, never free text) next to the state the server recorded
                        $said = is_string($actualIn) && preg_match('/^[A-Za-z_]{1,32}$/D', $actualIn) === 1 ? $actualIn : ($actualIn === null || $actualIn === '' ? null : '[invalid]');
                        $this->outcomes->record($row, $reported + ['reported_state' => $state, 'reported_context' => $said], 'Job Context Mismatch',
                            sprintf('Device %d reported %s job %s (attempt %d) as %s in the %s context although it was queued for %s (%s); recorded as failed, reason context_mismatch',
                                (int) $dev['device_id'], $finalType, $jobId, $attempt, $state, $said ?? 'unstated', $mismatch['requested'], (string) $mismatch['why']));
                    } else {
                        $this->outcomes->record($row, $reported);
                    }
                }
            } catch (\Throwable $e) {
                error_log('rmm job outcome audit: ' . get_class($e));
            }
        } elseif ($mismatch !== null && $this->audit !== null) {
            // no execution trail wired (a JobService built by hand): the mismatch is still never silent
            $this->audit->record('Job Context Mismatch', sprintf('Device %d reported %s job %s as %s in another context than %s (%s); recorded as failed',
                (int) $dev['device_id'], (string) $finalType, $jobId, $state, $mismatch['requested'], (string) $mismatch['why']), (int) ($dev['client_id'] ?? 0), (int) ($dev['asset_id'] ?? 0));
        }
        if ($finalType !== null && $this->finishedListener !== null) {
            try {
                ($this->finishedListener)($dev, $jobId, $finalType, $finalState);
            } catch (\Throwable $e) {
                error_log('rmm job finished listener: ' . get_class($e) . ': ' . $e->getMessage());
            }
        }
        if ($emit !== null && $this->events !== null) {
            $fields = $emit[1];
            if ($emit[0] === \RivetCore\Rmm\RmmEvent::JOB_COMPLETED) {
                unset($fields['state']);
            }
            $this->events->emit($emit[0], $dev, $fields);
        }
    }

    /**
     * An UPDATE of one job that also sets 1.0.0 context columns (`execution_context_actual`, `context_reason`, fixed names). Before migration 0056 those columns
     * do not exist: the same UPDATE runs without them, so a report is never lost to a database that was not migrated yet.
     *
     * @param list<mixed> $params
     * @param array<'execution_context_actual'|'context_reason',?string> $ctx
     */
    private function runWithContext(string $set, array $params, array $ctx, string $jobId): void
    {
        if ($ctx !== []) {
            try {
                $this->sql->run('UPDATE endpoint_agent_jobs SET ' . $set . implode('', array_map(static fn (string $c): string => ", $c = ?", array_keys($ctx))) . ' WHERE job_id = ?',
                    [...$params, ...array_values($ctx), $jobId]);

                return;
            } catch (\Throwable $e) {
                if (!str_contains($e->getMessage(), 'Unknown column')) {
                    throw $e;
                }
            }
        }
        $this->sql->run('UPDATE endpoint_agent_jobs SET ' . $set . ' WHERE job_id = ?', [...$params, $jobId]);
    }

    private function optTime(mixed $v, string $field): ?string
    {
        if ($v === null || $v === '') {
            return null;
        }
        if (!is_string($v) || preg_match(self::TIME_RE, $v) !== 1) {
            throw new ApiError(422, 'invalid', "$field must be an RFC 3339 timestamp");
        }
        $ts = strtotime($v);
        $now = $this->sql->time();
        if ($ts === false || $ts > $now + RmmProtocol::CHECKIN_FUTURE_SKEW_S || $ts < $now - 86400 * 30) {
            throw ApiError::badTime("$field is out of range", (int) $ts, $now);
        }

        return gmdate('Y-m-d H:i:s', $ts);
    }

    // ------------------------------------------------------------------ housekeeping

    /**
     * Expire, fail or time out jobs whose result can no longer arrive in time. One device, or all of them.
     *
     * @return int jobs changed
     */
    public function sweep(?int $deviceId = null): int
    {
        $changed = 0;
        $cfg = $this->settings->get();
        $now = $this->sql->utcNow();
        $ackBefore = gmdate('Y-m-d H:i:s', $this->sql->time() - (int) $cfg['job_ack_timeout_s']);
        $scope = $deviceId === null ? '' : ' AND device_id = ?';
        $extra = $deviceId === null ? [] : [$deviceId];
        if ($deviceId === null) {
            $changed += $this->sweepQueued('', '', [], $now, $ackBefore, $cfg);
        } else {
            $changed += $this->sweepQueuedOf($deviceId, $now, $ackBefore, $cfg);
        }
        // Running past its deadline plus grace with no result.
        $rows = $this->sql->all("SELECT job_id, destructive, timeout_s, started_at FROM endpoint_agent_jobs WHERE state = 'running'$scope", $extra);
        foreach ($rows as $r) {
            if (Sql::ts((string) $r['started_at']) + (int) $r['timeout_s'] + RmmProtocol::JOB_DEADLINE_GRACE_S > $this->sql->time()) {
                continue;
            }
            if ((int) $r['destructive'] === 1) {
                $changed += $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'failed', reason = 'result_lost', finished_at = ? WHERE job_id = ? AND state = 'running'", [$now, $r['job_id']]);
            } else {
                $changed += $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'timed_out', reason = 'no_result_by_deadline', finished_at = ? WHERE job_id = ? AND state = 'running'", [$now, $r['job_id']]);
            }
        }

        return $changed;
    }

    /**
     * {@see sweepQueued()} for one device, which runs with every poll. LOCK ORDER as in {@see offer()}: what is due is read without a lock (usually nothing) and changed by primary
     * key, so a report of the same job, which locks the row first and its index entry second, cannot deadlock with it. The conditions are checked again under the lock.
     *
     * @param array<string,mixed> $cfg
     */
    private function sweepQueuedOf(int $deviceId, string $now, string $ackBefore, array $cfg): int
    {
        $ids = array_column($this->sql->all("SELECT job_id FROM endpoint_agent_jobs WHERE device_id = ? AND state = 'queued' AND (expires_at <= ? OR (offered_count >= 1 AND last_offered_at <= ?)) ORDER BY job_id",
            [$deviceId, $now, $ackBefore]), 'job_id');
        if ($ids === []) {
            return 0;
        }
        $busy = $this->sql->one("SELECT 1 AS x FROM endpoint_agent_jobs WHERE device_id = ? AND (state = 'running' OR started_at > ?) LIMIT 1", [$deviceId, $this->sql->utcAt(-180)]) !== null;
        $changed = 0;
        foreach (array_chunk($ids, 500) as $chunk) {
            $changed += $this->sweepQueued(' AND job_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', ' FORCE INDEX (PRIMARY)', $chunk, $now, $ackBefore, $cfg, $busy);
        }

        return $changed;
    }

    /**
     * The queued jobs of {@see sweep()} that ended without running.
     *
     * @param list<string> $extra the parameters of $scope
     * @param bool|null $busy whether the one device of the scope is working on another job (null: every device, looked up in the statement)
     * @param array<string,mixed> $cfg
     */
    private function sweepQueued(string $scope, string $index, array $extra, string $now, string $ackBefore, array $cfg, ?bool $busy = null): int
    {
        $changed = 0;
        // a fenced job keeps its own reason, so a later result is still recognised as one that ran during a suspension
        $changed += $this->sql->run("UPDATE endpoint_agent_jobs$index SET state = 'expired', reason = IF(reason = ?, 'expired_while_fenced', 'expired_before_run'), finished_at = ? WHERE state = 'queued' AND expires_at <= ?$scope",
            [\RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED, $now, $now, ...$extra]);
        // Destructive, offered, no running report: it may or may not have executed. Never retried. A device that works on another job has not got to it yet.
        if ($busy !== true) {
            $changed += $this->sql->run("UPDATE endpoint_agent_jobs$index SET state = 'failed', reason = 'result_lost', finished_at = ? WHERE state = 'queued' AND destructive = 1 AND offered_count >= 1 AND last_offered_at <= ? AND (reason IS NULL OR reason <> ?)"
                . ($busy === null ? ' AND device_id NOT IN (SELECT device_id FROM (SELECT DISTINCT device_id FROM endpoint_agent_jobs WHERE (state = \'running\' OR started_at > ?)) busy_now)' : '') . $scope,
                [$now, $ackBefore, \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED, ...($busy === null ? [$this->sql->utcAt(-180)] : []), ...$extra]);
        }
        $changed += $this->sql->run("UPDATE endpoint_agent_jobs$index SET state = 'failed', reason = 'never_started', finished_at = ? WHERE state = 'queued' AND destructive = 0 AND offered_count >= ? AND last_offered_at <= ? AND (reason IS NULL OR reason <> ?)$scope",
            [$now, (int) $cfg['job_max_attempts'], $ackBefore, \RivetCore\Rmm\Suspension\SuspensionStore::JOB_REASON_DELIVERED, ...$extra]);

        return $changed;
    }

    // ------------------------------------------------------------------ output handling

    /** Work bounds of {@see sanitizeJsonOutput()}: strings and keys redacted per report, keys that mask to the same text kept, longest string value redacted (a longer one is masked whole). */
    private const MAX_REDACTIONS = 6000;
    private const MAX_MASKED_KEYS = 20;
    private const MAX_REDACTED_VALUE = 65536;

    /**
     * {@see sanitizeOutput()} for a report that is one JSON document: the document is decoded first and every string VALUE is redacted on its own, so a rule can
     * never reach across a field border. Keys are kept. A string value under a key of `$exemptKeys` is kept exactly as it came (the caller names the fields whose
     * value IS the data, such as a file path or a file hash); `$maskBareHex` false keeps bare 64-digit hex everywhere. Output that is not a JSON object or array (cut,
     * or not JSON at all) is sanitized as text, as before.
     *
     * @param list<string> $exemptKeys
     * @return array{0:string,1:bool} [redacted, size-capped text, truncated?]
     */
    public static function sanitizeJsonOutput(string $out, int $cap, bool $maskBareHex, array $exemptKeys): array
    {
        $cap = max(1024, $cap);
        $text = str_replace("\0", '', self::dropInvalidUtf8(substr($out, 0, $cap * 4)));
        $doc = json_decode($text, true, 32);
        if (!is_array($doc) || $doc === []) {
            return self::sanitizeOutput($out, $cap, $maskBareHex);
        }
        // A value under a secret-looking key name is masked whatever its type (string, number, list, object); a key that is itself a secret is masked too. The exempt
        // fields are the one exception and only for a string value: they are checked first. The work is bounded: at most MAX_REDACTIONS strings and keys are run through
        // the redactor, entries after that are dropped (never passed on unredacted), keys that all mask to the same text keep their first MAX_MASKED_KEYS, and the depth
        // is the decoder's 32.
        $mask = Redactor::MASK;
        $budget = self::MAX_REDACTIONS;
        $named = [];
        $dropped = 0;
        $walk = function (mixed $v, bool $exempt) use (&$walk, $maskBareHex, $exemptKeys, $mask, &$named, &$budget, &$dropped): mixed {
            if (is_string($v)) {
                if ($exempt) {
                    return $v;
                }
                if (--$budget < 0) {
                    return $mask;
                }

                return strlen($v) > self::MAX_REDACTED_VALUE ? $mask : Redactor::redact($v, true, $maskBareHex);
            }
            if (!is_array($v)) {
                return $v;
            }
            $o = [];
            $maskedKeys = [];
            foreach ($v as $k => $x) {
                if ($budget <= 0) {
                    $dropped++;

                    continue;
                }
                $isExempt = is_string($x) && is_string($k) && in_array($k, $exemptKeys, true);
                $nk = $k;
                $secretNamed = false;
                if (is_string($k) && !$isExempt) {
                    $budget -= 2;
                    if (strlen($k) > 200) {
                        $nk = $mask;
                        $secretNamed = true;
                    } else {
                        $nk = Redactor::redact($k, true, $maskBareHex);
                        if ($nk !== $k) {
                            $nk = $mask;
                        }
                        $named[$k] ??= $k !== '' && Redactor::redact($k . '=x', true, false) !== $k . '=x';
                        $secretNamed = $named[$k];
                    }
                    if ($nk === $mask) {
                        $maskedKeys[$mask] = ($maskedKeys[$mask] ?? 0) + 1;
                        $n = $maskedKeys[$mask];
                        if ($n > self::MAX_MASKED_KEYS) {
                            $dropped++;

                            continue;
                        }
                        $nk = $n === 1 ? $mask : $mask . '_' . $n;
                    }
                }
                $o[$nk] = $secretNamed ? $mask : $walk($x, $isExempt);
            }

            return $o;
        };
        $result = $walk($doc, false);
        if ($dropped > 0 && is_array($result)) {
            $result['_redaction_dropped'] = $dropped;   // marker: entries left out because the output was too large to redact in bounded time
        }
        $enc = json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        $out = is_string($enc) ? $enc : '';
        $truncated = false;
        if (strlen($out) > $cap) {
            $out = substr($out, 0, $cap);
            while ($out !== '' && !mb_check_encoding($out, 'UTF-8')) {
                $out = substr($out, 0, -1);
            }
            $truncated = true;
        }

        return [$out, $truncated];
    }

    /**
     * Bound the work, then redact, then cut: redacting after cutting could leave half a secret behind.
     *
     * @return array{0:string,1:bool} [redacted, size-capped text, truncated?]
     */
    public static function sanitizeOutput(string $out, int $cap, bool $maskBareHex = true): array
    {
        $cap = max(1024, $cap);
        $out = self::dropInvalidUtf8(substr($out, 0, $cap * 4));
        $out = str_replace("\0", '', $out);
        $out = Redactor::redact($out, true, $maskBareHex);
        $truncated = false;
        if (strlen($out) > $cap) {
            $out = substr($out, 0, $cap);
            while ($out !== '' && !mb_check_encoding($out, 'UTF-8')) {
                $out = substr($out, 0, -1);
            }
            $truncated = true;
        }

        return [$out, $truncated];
    }

    /**
     * Remove bytes that are not valid UTF-8. A bare iconv //IGNORE returns false (and the caller would keep an EMPTY string) when the
     * input ends inside a multi-byte character, which a byte-bounded cut of long output does all the time; that tail is dropped first.
     */
    private static function dropInvalidUtf8(string $s): string
    {
        for ($i = 0; $i < 4; ++$i) {
            $c = @iconv('UTF-8', 'UTF-8//IGNORE', $s);
            if ($c !== false) {
                return $c;
            }
            $s = substr($s, 0, -1);
        }

        return (string) preg_replace('/[\x80-\xff]+/', '', $s);
    }
}
