<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Exec;

use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Technician\ActionResult;

/**
 * Reads the execution audit trail ({@see ExecAudit}: the `audit_events` rows of type `rmm.exec.*`), newest first, a page at a time, with filters, inside the
 * caller's clients. REST: `GET endpoint_devices/exec_audit` ({@see \RivetCore\Rmm\Http\ExecAuditApi}).
 *
 * WHO MAY. `rmm.audit.read` ({@see RmmAbility::AUDIT_READ}) or `rmm.admin`, asked for every client the caller is shown: a caller whose access is limited to some
 * clients sees only the rows whose tenant key (`client_id`, {@see ExecAudit::normalise()}) is one of those clients for which he holds the ability; a row of no
 * client or of several (the instance-wide suspension, a policy change, a run or approval that reaches several clients) is shown only to a caller whose access is
 * not limited. A refusal (403) is audited (`rmm.exec.denied`, reason `audit_read_permission`). A filter that names a client, device or job outside the caller's
 * clients answers an empty page, exactly as one that does not exist (no oracle, nothing written).
 *
 * FILTERS (all optional, AND-ed): `device_id`, `client_id`, `requested_by`, `approver_id` (who approved: approval steps, approved runs, job outcomes), `context`
 * (the execution context asked for), `actual_context` (the one the agent reported), `result` (a job state: succeeded, failed, refused, ...), `event` (one of
 * {@see ExecAudit::EVENTS}, or several separated by commas), `job_id`, `from` and `to` (inclusive: `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`, in the database's time
 * zone like `audit_events.created_at`). A filter value of the wrong shape is a 422.
 *
 * A row: `audit_id`, `event` (without the `rmm.exec.` prefix), `created_at`, `actor_user_id`, `entity_type`, `entity_id`, `summary`, `data` (the metadata: never a
 * script body, a parameter value, output or a secret, see {@see ExecAudit}). User names belong to the edition: join them by id.
 *
 * Cost: the type prefix uses the `(event_type, created_at)` index; the other filters read the metadata of the matching rows (`JSON_VALUE` / `JSON_CONTAINS`), so
 * give a date range on a large trail.
 *
 * @api
 */
final class ExecAuditReader
{
    public const MAX_PER_PAGE = 200;
    public const DEFAULT_PER_PAGE = 50;
    /** The query filters {@see page()} accepts. */
    public const FILTERS = ['device_id', 'client_id', 'requested_by', 'approver_id', 'context', 'actual_context', 'result', 'event', 'job_id', 'from', 'to'];

    public function __construct(private readonly Sql $sql, private readonly RmmAuthorizer $authz, private readonly ?ExecAudit $audit = null)
    {
    }

    /**
     * @param array<string,mixed> $filters see the class comment; unknown keys are ignored
     * @return ActionResult data: {rows, total, page, pages, per_page}
     */
    public function page(RmmPrincipal $who, array $filters = [], int $page = 1, int $perPage = self::DEFAULT_PER_PAGE): ActionResult
    {
        $denied = $this->roleDenial($who->userId);
        if ($denied !== null) {
            $this->audit?->event(ExecAudit::EVENT_DENIED, 'Execution Audit Denied', "User {$who->userId} was refused the execution audit trail: $denied", $who->userId, 0, 0, 'rmm_exec_audit', null,
                ['reason' => 'audit_read_permission', 'ability' => RmmAbility::AUDIT_READ]);

            return ActionResult::fail(403, 'forbidden', $denied);
        }
        [$f, $bad] = self::parse($filters);
        if ($f === null) {
            return ActionResult::fail(422, 'invalid', (string) $bad);
        }
        $perPage = max(1, min(self::MAX_PER_PAGE, $perPage));
        $tenants = $this->tenants($who->userId);   // null = every row; [] = nothing
        $empty = ['rows' => [], 'total' => 0, 'page' => 1, 'pages' => 1, 'per_page' => $perPage];
        if ($tenants === [] || ($tenants !== null && isset($f['client_id']) && !in_array($f['client_id'], $tenants, true))) {
            return ActionResult::ok('ok', 200, 'ok', $empty);
        }
        [$where, $params] = self::where($f, $tenants);
        $total = (int) $this->sql->val("SELECT COUNT(*) FROM audit_events e WHERE $where", $params);
        $pages = max(1, (int) ceil($total / $perPage));
        $page = max(1, min($page, $pages));
        $offset = ($page - 1) * $perPage;
        $rows = $this->sql->all("SELECT e.audit_id, e.event_type, e.actor_user_id, e.entity_type, e.entity_id, e.summary, e.metadata_json, e.created_at FROM audit_events e
            WHERE $where ORDER BY e.audit_id DESC LIMIT $perPage OFFSET $offset", $params);

        return ActionResult::ok('ok', 200, 'ok', ['rows' => array_map(self::row(...), $rows), 'total' => $total, 'page' => $page, 'pages' => $pages, 'per_page' => $perPage]);
    }

    /** Null when the caller may read the trail at all (role level), otherwise the reason. */
    private function roleDenial(int $userId): ?string
    {
        $why = $this->authz->check($userId, RmmAbility::AUDIT_READ, 0);
        if ($why === null || $this->authz->allowed($userId, RmmAbility::ADMIN, 0)) {
            return null;
        }

        return $why;
    }

    /**
     * The clients whose rows the caller may read: null for a caller whose access is not limited (every row, including those of no or several clients), else the
     * visible clients for which he holds `rmm.audit.read` or `rmm.admin`.
     *
     * @return list<int>|null
     */
    private function tenants(int $userId): ?array
    {
        $visible = $this->authz->visibleClientIds($userId);
        if ($visible === null) {
            return null;
        }
        $out = [];
        foreach ($visible as $c) {
            if ($c > 0 && ($this->authz->allowed($userId, RmmAbility::AUDIT_READ, $c) || $this->authz->allowed($userId, RmmAbility::ADMIN, $c))) {
                $out[] = $c;
            }
        }

        return $out;
    }

    /**
     * @param array<string,mixed> $in
     * @return array{0:?array<string,mixed>,1:?string} [parsed filters, error]
     */
    private static function parse(array $in): array
    {
        $f = [];
        foreach (['device_id', 'client_id', 'requested_by', 'approver_id'] as $k) {
            $v = $in[$k] ?? null;
            if ($v === null || $v === '') {
                continue;
            }
            if (!(is_int($v) && $v > 0) && !(is_string($v) && preg_match('/^[1-9][0-9]{0,9}$/D', $v) === 1 && (int) $v <= 2147483647)) {
                return [null, "$k must be a positive whole number."];
            }
            $f[$k] = (int) $v;
        }
        foreach (['context', 'actual_context'] as $k) {
            $v = $in[$k] ?? null;
            if ($v === null || $v === '') {
                continue;
            }
            if (!ExecutionContext::valid($v)) {
                return [null, "$k must be one of: " . implode(', ', ExecutionContext::ALL) . '.'];
            }
            $f[$k] = (string) $v;
        }
        $result = $in['result'] ?? null;
        if ($result !== null && $result !== '') {
            if (!is_string($result) || !in_array($result, RmmProtocol::JOB_FINAL_STATES, true)) {
                return [null, 'result must be one of: ' . implode(', ', RmmProtocol::JOB_FINAL_STATES) . '.'];
            }
            $f['result'] = $result;
        }
        $event = $in['event'] ?? null;
        if ($event !== null && $event !== '') {
            $list = is_string($event) ? array_values(array_unique(array_filter(array_map('trim', explode(',', $event)), static fn (string $e): bool => $e !== ''))) : [];
            foreach ($list as $e) {
                if (!in_array($e, ExecAudit::EVENTS, true)) {
                    return [null, 'event must be one or more of: ' . implode(', ', ExecAudit::EVENTS) . '.'];
                }
            }
            if ($list === []) {
                return [null, 'event must be one or more of: ' . implode(', ', ExecAudit::EVENTS) . '.'];
            }
            $f['event'] = $list;
        }
        $job = $in['job_id'] ?? null;
        if ($job !== null && $job !== '') {
            if (!is_string($job) || preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $job) !== 1) {
                return [null, 'job_id must be a job id (a UUID).'];
            }
            $f['job_id'] = $job;
        }
        foreach (['from' => '00:00:00', 'to' => '23:59:59'] as $k => $day) {
            $v = $in[$k] ?? null;
            if ($v === null || $v === '') {
                continue;
            }
            $b = is_string($v) ? self::bound($v, $day) : null;
            if ($b === null) {
                return [null, "$k must be YYYY-MM-DD or YYYY-MM-DD HH:MM:SS."];
            }
            $f[$k] = $b;
        }

        return [$f, null];
    }

    private static function bound(string $v, string $dayTime): ?string
    {
        $v = trim($v);
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/D', $v) === 1 && checkdate((int) substr($v, 5, 2), (int) substr($v, 8, 2), (int) substr($v, 0, 4))) {
            return $v . ' ' . $dayTime;
        }
        if (preg_match('/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$/D', $v) === 1 && \DateTimeImmutable::createFromFormat('Y-m-d H:i:s', str_replace('T', ' ', $v)) !== false) {
            return str_replace('T', ' ', $v);
        }

        return null;
    }

    /**
     * @param array<string,mixed> $f parsed filters
     * @param list<int>|null $tenants
     * @return array{0:string,1:list<string>}
     */
    private static function where(array $f, ?array $tenants): array
    {
        $w = ["e.event_type LIKE 'rmm.exec.%'"];
        $p = [];
        $m = 'e.metadata_json';
        if ($tenants !== null) {
            // a caller limited to some clients: only the rows of exactly one of his clients (never one of no or several clients)
            $w[] = "JSON_VALUE($m, '$.client_id') IN (" . implode(', ', array_fill(0, count($tenants), '?')) . ')';
            array_push($p, ...array_map('strval', $tenants));
        }
        if (isset($f['client_id'])) {
            $w[] = "(JSON_VALUE($m, '$.client_id') = ? OR JSON_CONTAINS($m, ?, '$.client_ids'))";
            array_push($p, (string) $f['client_id'], (string) $f['client_id']);
        }
        if (isset($f['device_id'])) {
            $w[] = "JSON_CONTAINS($m, ?, '$.device_ids')";
            $p[] = (string) $f['device_id'];
        }
        if (isset($f['requested_by'])) {
            $w[] = "JSON_VALUE($m, '$.requested_by') = ?";
            $p[] = (string) $f['requested_by'];
        }
        if (isset($f['approver_id'])) {
            $w[] = "JSON_CONTAINS($m, ?, '$.approver_ids')";
            $p[] = (string) $f['approver_id'];
        }
        if (isset($f['context'])) {
            // job outcomes say execution_context_requested; runs, approvals and denials say execution_context
            $w[] = "COALESCE(JSON_VALUE($m, '$.execution_context_requested'), JSON_VALUE($m, '$.execution_context')) = ?";
            $p[] = (string) $f['context'];
        }
        if (isset($f['actual_context'])) {
            $w[] = "JSON_VALUE($m, '$.execution_context_actual') = ?";
            $p[] = (string) $f['actual_context'];
        }
        if (isset($f['result'])) {
            $w[] = "JSON_VALUE($m, '$.state') = ?";
            $p[] = (string) $f['result'];
        }
        if (isset($f['event'])) {
            $w[] = 'e.event_type IN (' . implode(', ', array_fill(0, count($f['event']), '?')) . ')';
            foreach ($f['event'] as $e) {
                $p[] = ExecAudit::PREFIX . $e;
            }
        }
        if (isset($f['job_id'])) {
            $w[] = "((e.entity_type = 'rmm_job' AND e.entity_id = ?) OR JSON_VALUE($m, '$.job_id') = ?)";
            array_push($p, (string) $f['job_id'], (string) $f['job_id']);
        }
        if (isset($f['from'])) {
            $w[] = 'e.created_at >= ?';
            $p[] = (string) $f['from'];
        }
        if (isset($f['to'])) {
            $w[] = 'e.created_at <= ?';
            $p[] = (string) $f['to'];
        }

        return [implode(' AND ', $w), $p];
    }

    /**
     * @param array<string,mixed> $r
     * @return array<string,mixed>
     */
    private static function row(array $r): array
    {
        $meta = is_string($r['metadata_json'] ?? null) ? json_decode((string) $r['metadata_json'], true) : null;
        $type = (string) $r['event_type'];

        return ['audit_id' => (int) $r['audit_id'], 'event' => str_starts_with($type, ExecAudit::PREFIX) ? substr($type, strlen(ExecAudit::PREFIX)) : $type, 'created_at' => (string) $r['created_at'],
            'actor_user_id' => $r['actor_user_id'] === null ? null : (int) $r['actor_user_id'], 'entity_type' => $r['entity_type'] === null ? null : (string) $r['entity_type'],
            'entity_id' => $r['entity_id'] === null ? null : (string) $r['entity_id'], 'summary' => $r['summary'] === null ? null : (string) $r['summary'], 'data' => is_array($meta) ? $meta : null];
    }
}
