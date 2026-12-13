<?php

declare(strict_types=1);

namespace RivetCore\Reporting\Feed;

use RivetCore\Contracts\ClockInterface;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Reporting\ReportingCatalog;
use RivetCore\Reporting\ReportingView;
use RivetCore\Rmm\Http\ApiError;
use RivetCore\Rmm\Store\Postgres\PostgresConnectionInterface;

/**
 * The read-only reporting feed service (#91 phase 3): `page()` returns rows of ONE catalog view, with exactly the catalog's columns, for a {@see ReportingPrincipal}.
 *
 * What the caller cannot do: send SQL (a view name from the catalog, filters from a typed set, a limit between 1 and 10 000); read a client its token does not
 * cover (the client filter is the intersection of the token's scope and the request; a request naming a client outside the token is a 403, never a silent widening);
 * page with OFFSET (keyset paging on the view's unique key, so rows inserted during a refresh are neither skipped nor repeated); read the hot views without a time
 * window (at most 31 days per request; the default is the last 31 days).
 *
 * Stores: the hot views (health, check results, patch and software history, change events) are read from the PostgreSQL store when a connection is given, else from the
 * control database. The PostgreSQL copies of three views have no `client_id`: for a client-scoped token the service resolves that client's device (or asset) ids from
 * `rpt_devices` in the control database and filters by them, up to {@see MAX_SCOPE_IDS}; a bigger client gets 422 `scope_too_large` (fail closed) until `client_id` is
 * denormalised into those tables (open point 1 of docs/design/reporting.md).
 *
 * @api
 */
final class ReportingFeed
{
    public const DEFAULT_LIMIT = 1000;
    public const MAX_LIMIT = 10000;
    /** Longest from..to a hot view is read for in one request. */
    public const HOT_MAX_SPAN_DAYS = 31;
    public const MAX_SCOPE_IDS = 5000;
    public const PARAMS = ['limit', 'cursor', 'client_id', 'device_id', 'from', 'to'];

    /** The column `from` / `to` filter on, per view; a view not listed here is a snapshot of current state and takes no time filter. */
    public const TIME_COLUMNS = [
        'rpt_devices' => 'last_checkin_at', 'rpt_device_health_hourly' => 'hour_start', 'rpt_device_health_daily' => 'day_start', 'rpt_alerts' => 'opened_at',
        'rpt_check_status' => 'last_changed_at', 'rpt_check_results' => 'reported_at', 'rpt_patch_compliance' => 'scanned_at', 'rpt_patch_updates' => 'last_seen_at',
        'rpt_patch_history' => 'occurred_at', 'rpt_software_inventory' => 'last_seen_at', 'rpt_software_changes' => 'occurred_at', 'rpt_hypervisor_hosts' => 'last_report_at',
        'rpt_hypervisor_vms' => 'last_seen_at', 'rpt_change_events' => 'occurred_at', 'rpt_audit_events' => 'created_at',
    ];

    /** The columns that make a row unique, in sort order: the keyset of the paging. */
    public const SORT_KEYS = [
        'rpt_devices' => ['device_id'], 'rpt_device_groups' => ['device_id', 'group_id'], 'rpt_device_tags' => ['device_id', 'tag_id'],
        'rpt_device_health_hourly' => ['asset_id', 'metric_name', 'instance', 'hour_start'], 'rpt_device_health_daily' => ['asset_id', 'metric_name', 'instance', 'day_start'],
        'rpt_alerts' => ['alert_row_id'], 'rpt_check_status' => ['device_id', 'check_name'], 'rpt_check_results' => ['result_id'], 'rpt_patch_compliance' => ['device_id'],
        'rpt_patch_updates' => ['patch_row_id'], 'rpt_patch_history' => ['patch_history_id'], 'rpt_software_inventory' => ['device_id', 'software_name', 'source'],
        'rpt_software_changes' => ['software_change_id'], 'rpt_hypervisor_hosts' => ['device_id'], 'rpt_hypervisor_vms' => ['vm_id'], 'rpt_change_events' => ['change_id'],
        'rpt_audit_events' => ['audit_id'],
    ];

    /**
     * @param (\Closure(string):string)|null $statementTimeout wraps a SELECT so the server stops it after the edition's limit, e.g. {@see mariadbTimeout()}; null = no per-statement limit
     */
    public function __construct(
        private readonly DatabaseInterface $control,
        private readonly ClockInterface $clock,
        private readonly ?PostgresConnectionInterface $postgres = null,
        private readonly ?\Closure $statementTimeout = null,
    ) {
    }

    /** MariaDB: `SET STATEMENT max_statement_time=N FOR SELECT ...` (MySQL has no equivalent syntax; use `MAX_EXECUTION_TIME` there). */
    public static function mariadbTimeout(int $seconds = 30): \Closure
    {
        return static fn (string $sql): string => 'SET STATEMENT max_statement_time=' . max(1, $seconds) . ' FOR ' . $sql;
    }

    /** MySQL 8: the `MAX_EXECUTION_TIME(ms)` optimizer hint right after SELECT (the MariaDB `SET STATEMENT ... FOR` form is a syntax error there). */
    public static function mysqlTimeout(int $seconds = 30): \Closure
    {
        return static fn (string $sql): string => preg_replace('/^SELECT\b/', 'SELECT /*+ MAX_EXECUTION_TIME(' . (max(1, $seconds) * 1000) . ') */', $sql, 1) ?? $sql;
    }

    /**
     * @param array<string,string> $query the request's query values (limit, cursor, client_id, device_id, from, to)
     * @return array{view:string, columns:list<string>, rows:list<array<string,mixed>>, next_cursor:?string, row_count:int}
     * @throws ApiError 403 forbidden, 404 not_found, 422 invalid / scope_too_large, 503 store_unavailable
     */
    public function page(ReportingPrincipal $p, string $viewName, array $query): array
    {
        try {
            $view = ReportingCatalog::get($viewName);
        } catch (\InvalidArgumentException) {
            throw new ApiError(404, 'not_found', 'Unknown reporting view.');
        }
        // Defence in depth: the principal's list is already narrowed, but a client-scoped principal never reads a view without client_id.
        if (!$p->mayRead($view->name) || ($p->clients !== null && !$view->clientScoped)) {
            throw new ApiError(403, 'forbidden', 'This token cannot read that view.');
        }
        foreach (array_keys($query) as $k) {
            if (!in_array($k, self::PARAMS, true)) {
                throw new ApiError(422, 'invalid', 'Unknown parameter ' . substr(preg_replace('/[^A-Za-z0-9_.-]/', '?', (string) $k) ?? '', 0, 40) . '.');
            }
        }
        $usePg = $view->store === ReportingView::STORE_HOT && $this->postgres !== null && $view->inPostgres();
        $dialect = $usePg ? 'postgres' : 'mariadb';
        $cols = $view->columnNames($dialect);
        $q = $usePg ? '"' : '`';

        $limit = $this->intParam($query, 'limit', self::DEFAULT_LIMIT, 1, self::MAX_LIMIT);
        $where = [];
        $args = [];

        // ---- tenant scope: the token's clients, narrowed (never widened) by the request
        $clients = $p->clients;
        if ($clients === []) {
            throw new ApiError(403, 'forbidden', 'This token has no clients in scope.');
        }
        if (isset($query['client_id'])) {
            if (!$view->clientScoped) {
                throw new ApiError(422, 'invalid', 'This view has no client_id to filter on.');
            }
            $asked = $this->idList($query['client_id'], 'client_id');
            if ($clients !== null && array_diff($asked, $clients) !== []) {
                throw new ApiError(403, 'forbidden', 'This token cannot read that client.');
            }
            $clients = $asked;
        }
        if ($clients !== null) {
            if (in_array('client_id', $cols, true)) {
                $where[] = $q . 'client_id' . $q . ' IN (' . $this->marks(count($clients)) . ')';
                array_push($args, ...$clients);
            } else {
                $ids = $this->resolveIds($clients, in_array('device_id', $cols, true) ? 'device_id' : 'asset_id');
                if ($ids === []) {
                    return ['view' => $view->name, 'columns' => $cols, 'rows' => [], 'next_cursor' => null, 'row_count' => 0];
                }
                $idCol = in_array('device_id', $cols, true) ? 'device_id' : 'asset_id';
                $where[] = $q . $idCol . $q . ' IN (' . $this->marks(count($ids)) . ')';
                array_push($args, ...$ids);
            }
        }
        if (isset($query['device_id'])) {
            if (!in_array('device_id', $cols, true)) {
                throw new ApiError(422, 'invalid', 'This view has no device_id to filter on.');
            }
            $d = $this->idList($query['device_id'], 'device_id');
            $where[] = $q . 'device_id' . $q . ' IN (' . $this->marks(count($d)) . ')';
            array_push($args, ...$d);
        }

        // ---- time window
        $timeCol = self::TIME_COLUMNS[$view->name] ?? null;
        if (($timeCol === null || !in_array($timeCol, $cols, true)) && (isset($query['from']) || isset($query['to']))) {
            throw new ApiError(422, 'invalid', 'This view is a snapshot of the current state; it takes no from / to.');
        }
        if ($timeCol !== null) {
            $to = isset($query['to']) ? $this->time($query['to'], 'to') : null;
            $from = isset($query['from']) ? $this->time($query['from'], 'from') : null;
            if ($view->store === ReportingView::STORE_HOT) {
                $to ??= $from !== null ? min($from->modify('+' . self::HOT_MAX_SPAN_DAYS . ' days'), $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))) : $this->clock->now()->setTimezone(new \DateTimeZone('UTC'));
                $from ??= $to->modify('-' . self::HOT_MAX_SPAN_DAYS . ' days');
                if ($to->getTimestamp() - $from->getTimestamp() > self::HOT_MAX_SPAN_DAYS * 86400) {
                    throw new ApiError(422, 'invalid', 'At most ' . self::HOT_MAX_SPAN_DAYS . ' days per request for this view; page over the window with from / to.');
                }
            }
            if ($from !== null) {
                $where[] = $q . $timeCol . $q . ' >= ?';
                $args[] = $from->format('Y-m-d H:i:s');
            }
            if ($to !== null) {
                $where[] = $q . $timeCol . $q . ' < ?';
                $args[] = $to->format('Y-m-d H:i:s');
            }
        }

        // ---- keyset
        $sort = self::SORT_KEYS[$view->name];
        foreach ($sort as $s) {
            if (!in_array($s, $cols, true)) {
                $sort = array_values(array_filter($sort, static fn (string $c): bool => in_array($c, $cols, true)));
                break;
            }
        }
        if (isset($query['cursor']) && $query['cursor'] !== '') {
            $after = $this->decodeCursor($query['cursor'], $view->name, $sort);
            $or = [];
            for ($i = 0; $i < count($sort); $i++) {
                $and = [];
                for ($j = 0; $j < $i; $j++) {
                    $and[] = $q . $sort[$j] . $q . ' = ?';
                    $args[] = $after[$j];
                }
                $and[] = $q . $sort[$i] . $q . ' > ?';
                $args[] = $after[$i];
                $or[] = '(' . implode(' AND ', $and) . ')';
            }
            $where[] = '(' . implode(' OR ', $or) . ')';
        }

        $sql = 'SELECT ' . implode(', ', array_map(static fn (string $c): string => $q . $c . $q, $cols)) . ' FROM ' . $q . $view->name . $q
            . ($where === [] ? '' : ' WHERE ' . implode(' AND ', $where))
            . ' ORDER BY ' . implode(', ', array_map(static fn (string $c): string => $q . $c . $q, $sort)) . ' LIMIT ' . ($limit + 1);
        if (!$usePg && $this->statementTimeout !== null) {
            $sql = ($this->statementTimeout)($sql);
        }
        try {
            $raw = $usePg ? $this->postgres->query($sql, $args) : $this->control->fetchAll($sql, $args);
        } catch (\Throwable $e) {
            error_log('reporting feed: ' . get_class($e) . ' reading ' . $view->name);   // the message may carry bound values: not logged
            throw new ApiError(503, 'store_unavailable', 'The reporting data could not be read right now.', ['Retry-After' => '30']);
        }

        $next = null;
        if (count($raw) > $limit) {
            $raw = array_slice($raw, 0, $limit);
            $last = $raw[$limit - 1];
            $next = $this->encodeCursor($view->name, array_map(static fn (string $c): mixed => $last[$c], $sort));
        }
        $types = [];
        foreach ($view->columnsFor($dialect) as [$name, $type]) {
            $types[$name] = $type;
        }
        $rows = [];
        foreach ($raw as $r) {
            $row = [];
            foreach ($cols as $c) {
                $row[$c] = $this->cast($r[$c] ?? null, $types[$c]);
            }
            $rows[] = $row;
        }

        return ['view' => $view->name, 'columns' => $cols, 'rows' => $rows, 'next_cursor' => $next, 'row_count' => count($rows)];
    }

    // ---------------------------------------------------------------- internals

    /**
     * Device or asset ids of the given clients, from the control database.
     *
     * @param list<int> $clients
     * @return list<int>
     */
    private function resolveIds(array $clients, string $column): array
    {
        $rows = $this->control->fetchAll('SELECT DISTINCT ' . $column . ' AS id FROM rpt_devices WHERE client_id IN (' . $this->marks(count($clients)) . ') AND ' . $column . ' IS NOT NULL AND ' . $column . ' > 0 LIMIT ' . (self::MAX_SCOPE_IDS + 1), $clients);
        if (count($rows) > self::MAX_SCOPE_IDS) {
            throw new ApiError(422, 'scope_too_large', 'That client has too many devices for this view; read it by device_id, or use the database account.');
        }

        return array_map(static fn (array $r): int => (int) $r['id'], $rows);
    }

    private function marks(int $n): string
    {
        return implode(', ', array_fill(0, $n, '?'));
    }

    /** @param array<string,string> $query */
    private function intParam(array $query, string $name, int $default, int $min, int $max): int
    {
        if (!isset($query[$name]) || $query[$name] === '') {
            return $default;
        }
        if (preg_match('/^\d{1,9}$/D', $query[$name]) !== 1 || (int) $query[$name] < $min || (int) $query[$name] > $max) {
            throw new ApiError(422, 'invalid', "$name must be a whole number from $min to $max.");
        }

        return (int) $query[$name];
    }

    /** @return list<int> */
    private function idList(string $raw, string $name): array
    {
        $out = [];
        foreach (explode(',', $raw) as $part) {
            if (preg_match('/^[1-9]\d{0,9}$/D', trim($part)) !== 1 || count($out) >= 200) {
                throw new ApiError(422, 'invalid', "$name must be up to 200 positive whole numbers separated by commas.");
            }
            $out[(int) trim($part)] = (int) trim($part);
        }

        return array_values($out);
    }

    private function time(string $raw, string $name): \DateTimeImmutable
    {
        if (preg_match('/^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?$/D', $raw) !== 1) {
            throw new ApiError(422, 'invalid', "$name must be a UTC date or date-time (2026-12-01 or 2026-12-01T08:00:00Z).");
        }
        try {
            return (new \DateTimeImmutable($raw, new \DateTimeZone('UTC')))->setTimezone(new \DateTimeZone('UTC'));
        } catch (\Throwable) {
            throw new ApiError(422, 'invalid', "$name is not a valid date.");
        }
    }

    /** @param list<mixed> $values */
    private function encodeCursor(string $view, array $values): string
    {
        return rtrim(strtr(base64_encode((string) json_encode(['v' => $view, 'k' => array_map(static fn (mixed $v): mixed => is_int($v) ? $v : (string) $v, $values)])), '+/', '-_'), '=');
    }

    /**
     * A cursor only says where to resume inside the SAME scoped query (the scope filters are always applied), so a forged one can at worst skip or repeat rows the token may read.
     *
     * @param list<string> $sort
     * @return list<int|string>
     */
    private function decodeCursor(string $cursor, string $view, array $sort): array
    {
        $d = preg_match('/^[A-Za-z0-9_-]{1,2000}$/D', $cursor) === 1 ? json_decode((string) base64_decode(strtr($cursor, '-_', '+/'), true), true) : null;
        if (!is_array($d) || ($d['v'] ?? null) !== $view || !is_array($d['k'] ?? null) || count($d['k']) !== count($sort)) {
            throw new ApiError(422, 'invalid', 'The cursor is not valid for this view.');
        }
        foreach ($d['k'] as $v) {
            if (!is_int($v) && !is_string($v)) {
                throw new ApiError(422, 'invalid', 'The cursor is not valid for this view.');
            }
        }

        return array_values($d['k']);
    }

    private function cast(mixed $v, string $type): mixed
    {
        if ($v === null) {
            return null;
        }

        return match ($type) {
            'int', 'flag' => (int) $v,
            'double' => (float) $v,
            'datetime' => $this->utcDateTime((string) $v),
            default => (string) $v,
        };
    }

    /** PostgreSQL returns `2026-01-02 03:04:05+00`; MariaDB `2026-01-02 03:04:05`: both leave as `2026-01-02 03:04:05` (UTC). */
    private function utcDateTime(string $v): string
    {
        if (preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $v) === 1) {
            return $v;
        }
        try {
            return (new \DateTimeImmutable($v))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        } catch (\Throwable) {
            return $v;
        }
    }
}
