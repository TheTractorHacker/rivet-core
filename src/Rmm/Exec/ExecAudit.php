<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Audit\AuditService;
use RivetCore\Rmm\Contracts\RmmAuditInterface;

/**
 * THE execution audit trail of the RMM module: every event about running a script on a device goes through this one class (docs/rmm/EXECUTION_CONTEXTS.md
 * section 9, docs/reporting/DATA_DICTIONARY.md "RMM execution audit"). That covers the permission denials, the approval requests and every approval step, a
 * self-approval and a policy change (lane A2), the queued runs and the refused ones, the final state of every script job with its result, its exit code and the
 * execution context it ACTUALLY ran in, the refusals of the agent and the execution-context failures (lane B3), and the emergency suspension of script
 * execution (lane A3). Each event is written twice when it can be:
 *
 *  - as the module's usual free-text line ({@see RmmAuditInterface}, the edition's activity log), with the action names of before ("Job Denied",
 *    "Approval Granted", "Script Run", ...); events that never had a line (a job's final state) pass `$action` null and are structured only;
 *  - as a structured `audit_events` row through Core's {@see AuditService}: event type `rmm.exec.<event>` ({@see EVENTS}), the acting user, the entity and a
 *    metadata object whose shared keys are normalised here ({@see normalise()}) so that {@see ExecAuditReader} can filter every event the same way.
 *    {@see \RivetCore\Rmm\RmmModule::execAudit()} builds it with the edition's AuditService (module option `audit_service`, hash chain included when the edition
 *    uses one) or, without that option, with an unchained AuditService over the module's own database: the structured trail always exists.
 *
 * NEVER IN THE TRAIL: a script body, a parameter value (secret or not), script output, a token or a password. Metadata carries ids, versions, the FULL
 * SHA-256 of the script text, contexts, states, exit codes, timestamps and reason codes; {@see normalise()} drops content keys ({@see CONTENT_KEYS}) at any depth
 * as a second line of defence, and AuditService redacts secret-named keys on top.
 *
 * A structured write that fails is logged and never fails the action, unless the caller asks for `$strict` (resuming a suspended execution is not allowed
 * without its audit); the free-text line is the module's existing contract and still throws.
 *
 * @api
 */
final class ExecAudit
{
    /** Prefix of every structured event type. */
    public const PREFIX = 'rmm.exec.';
    /** Version of the shared metadata keys ({@see normalise()}), stored as `v` on every row written since lane B3. */
    public const SCHEMA = 1;

    /** A permission (or approver scope) denial; metadata `reason` says which (`run_permission`, `context_permission`, `approve_permission`, ...). */
    public const EVENT_DENIED = 'denied';
    public const EVENT_APPROVAL_REQUESTED = 'approval_requested';
    public const EVENT_APPROVAL_STEP = 'approval_step';
    public const EVENT_APPROVAL_GRANTED = 'approval_granted';
    public const EVENT_APPROVAL_REJECTED = 'approval_rejected';
    public const EVENT_APPROVAL_TAMPERED = 'approval_tampered';
    public const EVENT_SELF_APPROVED = 'self_approved';
    public const EVENT_FLAG_LOWERED = 'flag_lowered';
    public const EVENT_POLICY_CHANGED = 'policy_changed';
    public const EVENT_POLICY_DENIED = 'policy_denied';
    /** A run queued script jobs (one device, a target, or an approved request). */
    public const EVENT_RUN_QUEUED = 'run_queued';
    /** A run the server refused to queue although it was asked for or approved (suspended, the target changed, the requester lost the grant, ...). */
    public const EVENT_RUN_REFUSED = 'run_refused';
    /** A script job reached a final state (succeeded, failed, timed_out, cancelled, expired, a lost result): one row per job outcome. */
    public const EVENT_JOB_FINISHED = 'job_finished';
    /** The agent refused a script job and executed nothing (state `refused`; `reason` and `context_reason` carry its code). */
    public const EVENT_JOB_REFUSED = 'job_refused';
    /** The server failed a script job for its execution context: the agent reported another (or no) actual context, or no longer announces the capability. */
    public const EVENT_CONTEXT_FAILURE = 'context_failure';
    public const EVENT_SUSPENDED = 'suspended';
    public const EVENT_RESUMED = 'resumed';
    public const EVENT_SUSPENSION_DENIED = 'suspension_denied';

    /** Every structured event of the trail (without the {@see PREFIX}). */
    public const EVENTS = [self::EVENT_DENIED, self::EVENT_APPROVAL_REQUESTED, self::EVENT_APPROVAL_STEP, self::EVENT_APPROVAL_GRANTED, self::EVENT_APPROVAL_REJECTED,
        self::EVENT_APPROVAL_TAMPERED, self::EVENT_SELF_APPROVED, self::EVENT_FLAG_LOWERED, self::EVENT_POLICY_CHANGED, self::EVENT_POLICY_DENIED, self::EVENT_RUN_QUEUED,
        self::EVENT_RUN_REFUSED, self::EVENT_JOB_FINISHED, self::EVENT_JOB_REFUSED, self::EVENT_CONTEXT_FAILURE, self::EVENT_SUSPENDED, self::EVENT_RESUMED,
        self::EVENT_SUSPENSION_DENIED];

    /** The events that record one script job's outcome (one row per job and final state). */
    public const OUTCOME_EVENTS = [self::EVENT_JOB_FINISHED, self::EVENT_JOB_REFUSED, self::EVENT_CONTEXT_FAILURE];

    /** Metadata keys that could only ever hold content (script text, parameters, output, environment): dropped at any depth, whoever passes them. */
    public const CONTENT_KEYS = ['script', 'body', 'text', 'params', 'parameters', 'param', 'output', 'stdout', 'stderr', 'env', 'environment', 'request', 'request_json', 'secret',
        'secrets', 'password', 'token', 'command', 'command_line', 'args'];

    /** At most this many device ids are kept in `device_ids` (a large target keeps its count and target, and `device_ids_truncated`). */
    public const MAX_IDS = 200;

    public function __construct(private readonly RmmAuditInterface $audit, private readonly ?AuditService $structured = null)
    {
    }

    /** True when the structured trail is written (always, when the module built this object). */
    public function structured(): bool
    {
        return $this->structured !== null;
    }

    /**
     * @param string $event the structured event, one of {@see EVENTS}
     * @param string|null $action the free-text action ("Job Denied"); null writes the structured row only
     * @param int $clientId the client of the event (0: none, or several: pass them as `client_ids` in `$meta`)
     * @param int $entityId the asset id for the free-text line (0 = none)
     * @param array<string,mixed> $meta
     * @param bool $strict rethrow when the structured row cannot be written (the caller must not go on without it); an error that ended the caller's transaction always goes up
     */
    public function event(string $event, ?string $action, string $description, int $actorUserId, int $clientId, int $entityId, string $entityType, mixed $entityRef, array $meta = [], bool $strict = false): void
    {
        if ($action !== null) {
            $this->audit->record($action, $description, $clientId, $entityId);
        }
        $this->log($event, $actorUserId, $clientId, $entityType, $entityRef, $description, $meta, $strict);
    }

    /**
     * The structured row only (no free-text line): for a caller that writes its own line, or an event that never had one.
     *
     * @param array<string,mixed> $meta
     * @param string|null $action the row's `action` column (default: the event name)
     */
    public function log(string $event, int $actorUserId, int $clientId, string $entityType, mixed $entityRef, string $summary, array $meta = [], bool $strict = false, ?string $action = null): void
    {
        if ($this->structured === null) {
            return;
        }
        try {
            $this->structured->log(self::PREFIX . $event, $actorUserId > 0 ? $actorUserId : null, $entityType, $entityRef, $action ?? $event, $summary, self::normalise($event, $meta, $clientId));
        } catch (\Throwable $e) {
            if ($strict || $e instanceof \RivetCore\Database\TransactionLostException) {
                throw $e;
            }
            error_log('rmm exec audit (structured ' . $event . '): ' . get_class($e));
        }
    }

    /**
     * The metadata as stored. Shared keys, so one query can filter every event:
     *
     *  - `v`: {@see SCHEMA};
     *  - `client_ids`: the sorted clients the event concerns (from `client_ids`, `client_id` and `$clientId`), `client_id`: the one client when there is exactly
     *    one, else 0 (no client, or several): the tenant key of {@see ExecAuditReader};
     *  - `device_ids`: the sorted devices (from `device_ids`, `device_id`, a `device` target), at most {@see MAX_IDS}, present only when there is one;
     *  - `approver_ids`: who approved (from `approved_by`, `approvers`, and the `approver` of an `approval_step`), present only when somebody did.
     *
     * Every other key is kept as given, except the {@see CONTENT_KEYS}, which are dropped at any depth.
     *
     * @param array<string,mixed> $meta
     * @return array<string,mixed>
     */
    public static function normalise(string $event, array $meta, int $clientId = 0): array
    {
        /** @var array<string,mixed> $meta */
        $meta = self::dropContent($meta);
        $clients = self::ids($meta['client_ids'] ?? null);
        foreach ([$clientId, $meta['client_id'] ?? null] as $c) {
            if (is_int($c) && $c > 0) {
                $clients[] = $c;
            }
        }
        $clients = self::sorted($clients);
        $meta['client_ids'] = $clients;
        $meta['client_id'] = count($clients) === 1 ? $clients[0] : 0;

        $devices = self::ids($meta['device_ids'] ?? null);
        if (is_int($meta['device_id'] ?? null) && $meta['device_id'] > 0) {
            $devices[] = $meta['device_id'];
        }
        $target = $meta['target'] ?? null;
        if (is_array($target) && ($target['type'] ?? null) === 'device' && is_int($target['id'] ?? null) && $target['id'] > 0) {
            $devices[] = $target['id'];
        }
        $devices = self::sorted($devices);
        if ($devices !== []) {
            if (count($devices) > self::MAX_IDS) {
                $devices = array_slice($devices, 0, self::MAX_IDS);
                $meta['device_ids_truncated'] = true;
            }
            $meta['device_ids'] = $devices;
        }

        $approvers = [...self::ids($meta['approved_by'] ?? null), ...self::ids($meta['approvers'] ?? null)];
        if (is_int($meta['approved_by'] ?? null) && $meta['approved_by'] > 0) {
            $approvers[] = $meta['approved_by'];
        }
        if ($event === self::EVENT_APPROVAL_STEP && is_int($meta['approver'] ?? null) && $meta['approver'] > 0) {
            $approvers[] = $meta['approver'];
        }
        $approvers = self::sorted($approvers);
        if ($approvers !== []) {
            $meta['approver_ids'] = $approvers;
        }
        $meta['v'] = self::SCHEMA;

        return $meta;
    }

    /** @return list<int> the positive integers of a list (anything else gives none) */
    private static function ids(mixed $v): array
    {
        if (!is_array($v) || !array_is_list($v)) {
            return [];
        }
        $out = [];
        foreach ($v as $x) {
            if (is_int($x) && $x > 0) {
                $out[] = $x;
            } elseif (is_string($x) && ctype_digit($x) && $x !== '0' && strlen($x) < 10) {
                $out[] = (int) $x;
            }
        }

        return $out;
    }

    /**
     * @param list<int> $ids
     * @return list<int>
     */
    private static function sorted(array $ids): array
    {
        $ids = array_values(array_unique($ids));
        sort($ids);

        return $ids;
    }

    /**
     * @param array<array-key,mixed> $v
     * @return array<array-key,mixed>
     */
    private static function dropContent(array $v, int $depth = 0): array
    {
        $out = [];
        foreach ($v as $k => $x) {
            if (is_string($k) && in_array(strtolower($k), self::CONTENT_KEYS, true)) {
                continue;
            }
            $out[$k] = is_array($x) && $depth < 6 ? self::dropContent($x, $depth + 1) : (is_array($x) ? '[truncated]' : $x);
        }

        return $out;
    }
}
