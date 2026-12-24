<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Suspension;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Tags\GroupService;

/**
 * The emergency suspensions of remote script execution in the Core table of migration 0057 (`rmm_exec_suspensions`). Raw storage only: it neither checks who asks nor
 * writes an audit row. Suspend and resume through {@see SuspensionActions} (permission, tenant scope, audit); the enforcement reads go through {@see ExecutionGate}.
 *
 * SCOPES, from widest to narrowest: `instance` (every device), `client`, `site` (an edition location, always together with its client), `group` (a device group: its
 * listed devices and the devices carrying one of its tags) and `device`. A device is suspended when ANY active suspension reaches it (the union of the five scopes);
 * there is no "allow" at a narrower scope that could undo a wider suspension.
 *
 * @api
 */
final class SuspensionStore
{
    public const SCOPE_INSTANCE = 'instance';
    public const SCOPE_CLIENT = 'client';
    public const SCOPE_SITE = 'site';
    public const SCOPE_GROUP = 'group';
    public const SCOPE_DEVICE = 'device';
    /** Every scope type, widest first. */
    public const SCOPES = [self::SCOPE_INSTANCE, self::SCOPE_CLIENT, self::SCOPE_SITE, self::SCOPE_GROUP, self::SCOPE_DEVICE];
    /** The scopes that reach more than one client (stored with client 0): only a caller whose access is not limited to some clients may suspend or resume them. */
    public const FLEET_WIDE = [self::SCOPE_INSTANCE, self::SCOPE_GROUP];
    /** `endpoint_agent_jobs.reason` of a queued script job a suspension cancelled. */
    public const JOB_REASON = 'execution_suspended';
    /** A job already delivered to its agent when a suspension reached it: still `queued` (the agent may run it, its result is accepted) but never sent again, also after the suspension is lifted. */
    public const JOB_REASON_DELIVERED = 'suspended_after_delivery';
    /** Longest reason (suspend or resume), in characters. */
    public const REASON_MAX = 500;

    private const COLUMNS = 'suspension_id, scope_type, scope_id, client_id, reason, created_by, created_at, cancelled_jobs, lifted_by, lifted_at, lift_reason';

    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * The active suspensions that reach this device, oldest first (one query). Throws when the table cannot be read: the caller decides how to fail ({@see ExecutionGate}
     * fails closed).
     *
     * @param array<string,mixed> $dev an endpoint_agent_devices row (device_id, client_id, location_id)
     * @return list<array<string,mixed>>
     */
    public function forDevice(array $dev): array
    {
        $id = (int) $dev['device_id'];
        $client = (int) ($dev['client_id'] ?? 0);
        $location = (int) ($dev['location_id'] ?? 0);
        // group membership is the one of GroupService::membershipPredicate() (listed devices, or a tag of the group), as PolicyStore::layersFor() spells it
        $rows = $this->sql->all('SELECT ' . self::COLUMNS . " FROM rmm_exec_suspensions s
            WHERE s.active_scope IS NOT NULL AND (
                s.scope_type = 'instance'
                OR (s.scope_type = 'client' AND s.scope_id = ?)
                OR (s.scope_type = 'site' AND s.scope_id = ? AND ? > 0 AND s.client_id = ?)
                OR (s.scope_type = 'device' AND s.scope_id = ?)
                OR (s.scope_type = 'group' AND (EXISTS (SELECT 1 FROM rmm_group_devices gd WHERE gd.group_id = s.scope_id AND gd.device_id = ?)
                    OR EXISTS (SELECT 1 FROM rmm_group_tags gt JOIN rmm_device_tags dt ON dt.tag_id = gt.tag_id WHERE gt.group_id = s.scope_id AND dt.device_id = ?))))
            ORDER BY s.suspension_id", [$client, $location, $location, $client, $id, $id, $id]);

        return array_map(self::row(...), $rows);
    }

    /** {@see forDevice()} as a condition on the device table under `$alias`: an active suspension reaches the device. No parameters. */
    public static function reaches(string $alias): string
    {
        return "EXISTS (SELECT 1 FROM rmm_exec_suspensions s WHERE s.active_scope IS NOT NULL AND (
            s.scope_type = 'instance'
            OR (s.scope_type = 'client' AND s.scope_id = $alias.client_id)
            OR (s.scope_type = 'site' AND s.scope_id = $alias.location_id AND s.scope_id > 0 AND s.client_id = $alias.client_id)
            OR (s.scope_type = 'device' AND s.scope_id = $alias.device_id)
            OR (s.scope_type = 'group' AND (EXISTS (SELECT 1 FROM rmm_group_devices sgd WHERE sgd.group_id = s.scope_id AND sgd.device_id = $alias.device_id)
                OR EXISTS (SELECT 1 FROM rmm_group_tags sgt JOIN rmm_device_tags sdt ON sdt.tag_id = sgt.tag_id WHERE sgt.group_id = s.scope_id AND sdt.device_id = $alias.device_id)))))";
    }

    /** @return array<string,mixed>|null */
    public function find(int $suspensionId): ?array
    {
        $r = $this->sql->one('SELECT ' . self::COLUMNS . ' FROM rmm_exec_suspensions WHERE suspension_id = ?', [$suspensionId]);

        return $r === null ? null : self::row($r);
    }

    /**
     * The active suspension of exactly this scope, or null.
     *
     * @return array<string,mixed>|null
     */
    public function activeFor(string $scopeType, int $scopeId): ?array
    {
        $r = $this->sql->one('SELECT ' . self::COLUMNS . ' FROM rmm_exec_suspensions WHERE active_scope = ?', [self::key($scopeType, $scopeId)]);

        return $r === null ? null : self::row($r);
    }

    /**
     * A page of suspensions, newest first. `$visibleClientIds` (null = every client) limits the list to the instance-wide suspensions and those of the listed clients; a
     * group suspension spans clients and is listed only without a limit.
     *
     * @param list<int>|null $visibleClientIds
     * @return array{items:list<array<string,mixed>>,total:int}
     */
    public function page(?array $visibleClientIds, bool $includeLifted, ?string $scopeType, int $limit, int $offset): array
    {
        $w = [];
        $p = [];
        if (!$includeLifted) {
            $w[] = 'active_scope IS NOT NULL';
        }
        if ($scopeType !== null) {
            $w[] = 'scope_type = ?';
            $p[] = $scopeType;
        }
        if ($visibleClientIds !== null) {
            $in = $visibleClientIds === [] ? '' : " OR (scope_type IN ('client','site','device') AND client_id IN (" . implode(',', array_fill(0, count($visibleClientIds), '?')) . '))';
            $w[] = "(scope_type = 'instance'$in)";
            array_push($p, ...$visibleClientIds);
        }
        $where = $w === [] ? '' : ' WHERE ' . implode(' AND ', $w);
        $limit = max(1, min(500, $limit));
        $offset = max(0, $offset);
        $total = (int) $this->sql->val("SELECT COUNT(*) FROM rmm_exec_suspensions$where", $p);
        $rows = $this->sql->all('SELECT ' . self::COLUMNS . " FROM rmm_exec_suspensions$where ORDER BY suspension_id DESC LIMIT $limit OFFSET $offset", $p);

        return ['items' => array_map(self::row(...), $rows), 'total' => $total];
    }

    /**
     * Record a suspension. Returns its id, or null when the scope already has an active one (nothing is written).
     */
    public function insert(string $scopeType, int $scopeId, int $clientId, string $reason, int $userId): ?int
    {
        if (!in_array($scopeType, self::SCOPES, true)) {
            throw new \InvalidArgumentException('Unknown scope type.');
        }
        $key = self::key($scopeType, $scopeId);
        $n = $this->sql->run('INSERT IGNORE INTO rmm_exec_suspensions (scope_type, scope_id, client_id, active_scope, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [$scopeType, $scopeType === self::SCOPE_INSTANCE ? 0 : $scopeId, $clientId, $key, mb_substr($reason, 0, self::REASON_MAX), $userId, $this->sql->utcNow()]);
        if ($n !== 1) {
            return null;
        }
        $id = $this->sql->val('SELECT suspension_id FROM rmm_exec_suspensions WHERE active_scope = ?', [$key]);

        return $id === null ? null : (int) $id;
    }

    /** Lift an active suspension. False when it does not exist or was already lifted. */
    public function lift(int $suspensionId, int $userId, string $reason): bool
    {
        return $this->sql->run('UPDATE rmm_exec_suspensions SET active_scope = NULL, lifted_by = ?, lifted_at = ?, lift_reason = ? WHERE suspension_id = ? AND active_scope IS NOT NULL',
            [$userId, $this->sql->utcNow(), mb_substr($reason, 0, self::REASON_MAX), $suspensionId]) === 1;
    }

    public function setCancelledJobs(int $suspensionId, int $count): void
    {
        $this->sql->run('UPDATE rmm_exec_suspensions SET cancelled_jobs = ? WHERE suspension_id = ?', [$count, $suspensionId]);
    }

    /**
     * Cancel the QUEUED jobs of the given types on every device the scope reaches (state `cancelled`, reason {@see JOB_REASON}) and wipe their sealed secret
     * parameters. Only a job that was never handed to an agent (`offered_count = 0`) is cancelled: a job already delivered stays `queued` because the agent holds
     * it and may start it (there is no recall channel), and its result must still be accepted; see {@see deliveredQueued()}. A job already running is not touched
     * either (its result is still accepted). Returns how many jobs were cancelled.
     *
     * @param list<string> $types the script-execution job types
     */
    public function cancelQueued(string $scopeType, int $scopeId, int $clientId, array $types): int
    {
        if ($types === []) {
            return 0;
        }
        [$scope, $sp] = $this->scopeSql($scopeType, $scopeId, $clientId);
        $in = implode(',', array_fill(0, count($types), '?'));
        $now = $this->sql->utcNow();
        $n = $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE state = 'queued' AND offered_count = 0 AND type IN ($in)$scope", [self::JOB_REASON, $now, ...$types, ...$sp]);
        // a job the sweep only GUESSED was lost or never started (it never reported running) is closed too: it may still be started by its agent
        $n += $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE state = 'failed' AND reason IN ('never_started','result_lost') AND started_at IS NULL AND expires_at > ? AND (destructive = 0 OR finished_at >= ?) AND type IN ($in)$scope",
            [self::JOB_REASON, $now, $now, $this->sql->utcAt(-600), ...$types, ...$sp]);
        // The jobs the agent already holds are fenced, not cancelled: they must never be offered again (a lift of the suspension would re-send them with a new
        // signature and no re-check of the requester), yet their reports are accepted.
        $fenced = $this->sql->run("UPDATE endpoint_agent_jobs SET reason = ? WHERE state = 'queued' AND offered_count > 0 AND (reason IS NULL OR reason <> ?) AND type IN ($in)$scope",
            [self::JOB_REASON_DELIVERED, self::JOB_REASON_DELIVERED, ...$types, ...$sp]);
        if ($n > 0 || $fenced > 0) {
            $this->wipeSecretsOfCancelled();
        }

        return $n;
    }

    /**
     * How many script jobs of the scope were already delivered to their agent and not yet reported started (`queued`, `offered_count > 0`): the agent may still run
     * them after the suspension, and nothing on the server can stop that. Not cancelled; their results are accepted normally.
     *
     * @param list<string> $types the script-execution job types
     */
    public function deliveredQueued(string $scopeType, int $scopeId, int $clientId, array $types): int
    {
        if ($types === []) {
            return 0;
        }
        [$scope, $sp] = $this->scopeSql($scopeType, $scopeId, $clientId);
        $in = implode(',', array_fill(0, count($types), '?'));
        $r = $this->sql->one("SELECT COUNT(*) AS n FROM endpoint_agent_jobs WHERE state = 'queued' AND offered_count > 0 AND type IN ($in)$scope", [...$types, ...$sp]);

        return (int) ($r['n'] ?? 0);
    }

    /** @return array{0:string,1:list<int>} the device filter of a scope (empty = every device) and its parameters */
    private function scopeSql(string $scopeType, int $scopeId, int $clientId): array
    {
        return match ($scopeType) {
            self::SCOPE_INSTANCE => ['', []],
            self::SCOPE_CLIENT => [' AND device_id IN (SELECT d.device_id FROM endpoint_agent_devices d WHERE d.client_id = ?)', [$scopeId]],
            self::SCOPE_SITE => [' AND device_id IN (SELECT d.device_id FROM endpoint_agent_devices d WHERE d.location_id = ? AND d.client_id = ?)', [$scopeId, $clientId]],
            self::SCOPE_GROUP => [' AND device_id IN (SELECT d.device_id FROM endpoint_agent_devices d WHERE ' . GroupService::membershipPredicate('d') . ')', [$scopeId, $scopeId]],
            self::SCOPE_DEVICE => [' AND device_id = ?', [$scopeId]],
            default => throw new \InvalidArgumentException('Unknown scope type.'),
        };
    }

    /** Cancel one queued, never-delivered job of a suspended device at delivery time (a job that slipped in while the suspension was being written). True when it was cancelled. */
    public function cancelJob(string $jobId): bool
    {
        $n = $this->sql->run("UPDATE endpoint_agent_jobs SET state = 'cancelled', reason = ?, finished_at = ? WHERE job_id = ? AND state = 'queued' AND offered_count = 0", [self::JOB_REASON, $this->sql->utcNow(), $jobId]);
        if ($n > 0) {
            $this->sql->run('UPDATE rmm_job_extra SET secret_params_enc = NULL WHERE job_id = ? AND secret_params_enc IS NOT NULL', [$jobId]);
        }

        return $n > 0;
    }

    private function wipeSecretsOfCancelled(): void
    {
        $this->sql->run("UPDATE rmm_job_extra e JOIN endpoint_agent_jobs j ON j.job_id = e.job_id SET e.secret_params_enc = NULL
            WHERE e.secret_params_enc IS NOT NULL AND ((j.state = 'cancelled' AND j.reason = ?) OR (j.state = 'queued' AND j.reason = ?))", [self::JOB_REASON, self::JOB_REASON_DELIVERED]);
    }

    private static function key(string $scopeType, int $scopeId): string
    {
        return $scopeType . ':' . ($scopeType === self::SCOPE_INSTANCE ? 0 : $scopeId);
    }

    /**
     * @param array<string,mixed> $r
     * @return array<string,mixed>
     */
    private static function row(array $r): array
    {
        return [
            'suspension_id' => (int) $r['suspension_id'],
            'scope_type' => (string) $r['scope_type'],
            'scope_id' => (int) $r['scope_id'],
            'client_id' => (int) $r['client_id'],
            'reason' => (string) $r['reason'],
            'created_by' => (int) $r['created_by'],
            'created_at' => Sql::iso((string) $r['created_at']),
            'cancelled_jobs' => (int) $r['cancelled_jobs'],
            'active' => $r['lifted_at'] === null,
            'lifted_by' => $r['lifted_by'] === null ? null : (int) $r['lifted_by'],
            'lifted_at' => $r['lifted_at'] === null ? null : Sql::iso((string) $r['lifted_at']),
            'lift_reason' => $r['lift_reason'] === null ? null : (string) $r['lift_reason'],
        ];
    }
}
