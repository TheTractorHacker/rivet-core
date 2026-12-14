<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * The query side of vulnerability scanning: per device, per client, the whole fleet, the advisories and the software that affect the most devices, and the freshness
 * of the feed. Read only, and scope aware: every method takes `$clientIds`, the clients the caller may see (null = all, [] = none; an edition passes what
 * `RmmTenancyInterface::visibleClientIds()` answers), so a limited user never sees another client's counts or devices. Muted and accepted findings are never counted as
 * open; they are listed apart (`status`).
 *
 * @api
 */
final class VulnReadModel
{
    private const RANK = "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";

    public function __construct(private readonly Sql $sql, private readonly ?RmmSettings $settings = null)
    {
    }

    /**
     * @param ?list<int> $clientIds
     * @return array{0:string,1:list<mixed>} SQL fragment (starts with AND, empty for "all") and its parameters
     */
    private static function scope(?array $clientIds, string $alias = 'd'): array
    {
        if ($clientIds === null) {
            return ['', []];
        }
        if ($clientIds === []) {
            return [' AND 1 = 0', []];
        }
        $ids = array_map('intval', $clientIds);

        return [" AND $alias.client_id IN (" . implode(',', array_fill(0, count($ids), '?')) . ')', $ids];
    }

    /**
     * Counters of one device, or null when the device is missing or outside the scope.
     *
     * @param ?list<int> $clientIds
     * @return array<string,mixed>|null
     */
    public function deviceSummary(int $deviceId, ?array $clientIds = null): ?array
    {
        [$sc, $sp] = self::scope($clientIds);
        $dev = $this->sql->one("SELECT d.device_id, d.client_id, d.hostname FROM endpoint_agent_devices d WHERE d.device_id = ?$sc", array_merge([$deviceId], $sp));
        if ($dev === null) {
            return null;
        }
        $v = $this->sql->one('SELECT * FROM rmm_vuln_device_state WHERE device_id = ?', [$deviceId]);
        $muted = (int) $this->sql->val("SELECT COUNT(*) FROM rmm_vuln_finding WHERE device_id = ? AND status IN ('muted','accepted')", [$deviceId]);

        return ['device_id' => $deviceId, 'client_id' => (int) $dev['client_id'], 'scanned' => $v !== null, 'last_scanned_at' => $v['last_scanned_at'] ?? null,
            'open' => ['critical' => (int) ($v['open_critical'] ?? 0), 'high' => (int) ($v['open_high'] ?? 0), 'medium' => (int) ($v['open_medium'] ?? 0), 'low' => (int) ($v['open_low'] ?? 0), 'unknown' => (int) ($v['open_unknown'] ?? 0)],
            'exploited_open' => (int) ($v['exploited_open'] ?? 0), 'muted' => $muted,
            'coverage' => ['covered' => (int) ($v['covered'] ?? 0), 'uncovered' => (int) ($v['uncovered'] ?? 0)], 'truncated' => (int) ($v['truncated'] ?? 0) === 1, 'feed' => $this->feed()];
    }

    /**
     * Findings of one device, exploited first, then by severity and age.
     *
     * @param ?list<int> $clientIds
     * @param array{status?:string,min_severity?:string,exploited?:bool} $filters status: open (default), fixed, muted, accepted, all
     * @return list<array<string,mixed>>|null null when the device is missing or outside the scope
     */
    public function deviceFindings(int $deviceId, array $filters = [], ?array $clientIds = null, int $limit = 500): ?array
    {
        [$sc, $sp] = self::scope($clientIds);
        if ($this->sql->one("SELECT 1 FROM endpoint_agent_devices d WHERE d.device_id = ?$sc", array_merge([$deviceId], $sp)) === null) {
            return null;
        }
        $where = ['f.device_id = ?'];
        $p = [$deviceId];
        $status = $filters['status'] ?? 'open';
        if ($status !== 'all') {
            $where[] = 'f.status = ?';
            $p[] = in_array($status, ['open', 'fixed', 'muted', 'accepted'], true) ? $status : 'open';
        }
        if (isset($filters['min_severity']) && Severity::rank((string) $filters['min_severity']) > 0) {
            $where[] = self::RANK . ' >= ?';
            $p[] = Severity::rank((string) $filters['min_severity']);
        }
        if (!empty($filters['exploited'])) {
            $where[] = 'f.exploited = 1';
        }
        $p[] = max(1, min(2000, $limit));

        return $this->sql->all('SELECT f.id, f.software_key, f.software_name, f.installed_version, f.fixed_version, f.severity, f.confidence, f.exploited, f.status, f.mute_rule_id, f.first_seen_at, f.last_seen_at, f.fixed_at, f.reopened,
            f.advisory_id, a.summary FROM rmm_vuln_finding f LEFT JOIN rmm_vuln_advisory a ON a.advisory_id = f.advisory_id WHERE ' . implode(' AND ', $where) . '
            ORDER BY f.exploited DESC, ' . self::RANK . ' DESC, f.first_seen_at ASC, f.id ASC LIMIT ?', $p);
    }

    /**
     * Counters of the fleet (or of the clients given): open findings by severity, how many devices are affected, how many are covered.
     *
     * @param ?list<int> $clientIds
     * @return array<string,mixed>
     */
    public function fleetSummary(?array $clientIds = null): array
    {
        [$sc, $sp] = self::scope($clientIds);
        $r = $this->sql->one("SELECT COUNT(*) AS devices, COALESCE(SUM(v.open_critical),0) AS critical, COALESCE(SUM(v.open_high),0) AS high, COALESCE(SUM(v.open_medium),0) AS medium,
            COALESCE(SUM(v.open_low),0) AS low, COALESCE(SUM(v.open_unknown),0) AS unknown_sev, COALESCE(SUM(v.exploited_open),0) AS exploited,
            COALESCE(SUM(v.open_critical + v.open_high + v.open_medium + v.open_low + v.open_unknown > 0),0) AS affected, COALESCE(SUM(v.covered),0) AS covered, COALESCE(SUM(v.uncovered),0) AS uncovered
            FROM rmm_vuln_device_state v JOIN endpoint_agent_devices d ON d.device_id = v.device_id WHERE d.retired_at IS NULL$sc", $sp) ?? [];
        $total = (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE d.retired_at IS NULL$sc", $sp);

        return ['devices' => $total, 'devices_scanned' => (int) ($r['devices'] ?? 0), 'devices_affected' => (int) ($r['affected'] ?? 0),
            'open' => ['critical' => (int) ($r['critical'] ?? 0), 'high' => (int) ($r['high'] ?? 0), 'medium' => (int) ($r['medium'] ?? 0), 'low' => (int) ($r['low'] ?? 0), 'unknown' => (int) ($r['unknown_sev'] ?? 0)],
            'exploited_open' => (int) ($r['exploited'] ?? 0), 'coverage' => ['covered' => (int) ($r['covered'] ?? 0), 'uncovered' => (int) ($r['uncovered'] ?? 0)], 'feed' => $this->feed()];
    }

    /**
     * The same counters for one client (compliance cards, quarterly reports). Null when the client is outside the scope.
     *
     * @param ?list<int> $clientIds
     * @return array<string,mixed>|null
     */
    public function clientSummary(int $clientId, ?array $clientIds = null): ?array
    {
        if ($clientIds !== null && !in_array($clientId, array_map('intval', $clientIds), true)) {
            return null;
        }

        return ['client_id' => $clientId] + $this->fleetSummary([$clientId]);
    }

    /**
     * Advisories open on the most devices.
     *
     * @param ?list<int> $clientIds
     * @return list<array<string,mixed>>
     */
    public function topAdvisories(?array $clientIds = null, int $limit = 20): array
    {
        [$sc, $sp] = self::scope($clientIds);

        return $this->sql->all("SELECT f.advisory_id, MAX(a.summary) AS summary, MAX(f.exploited) AS exploited, MAX(" . self::RANK . ") AS severity_rank, COUNT(DISTINCT f.device_id) AS devices, MAX(f.fixed_version) AS fixed_version
            FROM rmm_vuln_finding f JOIN endpoint_agent_devices d ON d.device_id = f.device_id LEFT JOIN rmm_vuln_advisory a ON a.advisory_id = f.advisory_id
            WHERE f.status = 'open' AND d.retired_at IS NULL$sc GROUP BY f.advisory_id ORDER BY exploited DESC, severity_rank DESC, devices DESC, f.advisory_id LIMIT ?", array_merge($sp, [max(1, min(500, $limit))]));
    }

    /**
     * Software with the most vulnerable devices (the "vulnerable applications" view).
     *
     * @param ?list<int> $clientIds
     * @return list<array<string,mixed>>
     */
    public function topSoftware(?array $clientIds = null, int $limit = 20): array
    {
        [$sc, $sp] = self::scope($clientIds);

        return $this->sql->all("SELECT f.software_name, COUNT(DISTINCT f.device_id) AS devices, COUNT(*) AS findings, MAX(f.exploited) AS exploited, MAX(" . self::RANK . ") AS severity_rank
            FROM rmm_vuln_finding f JOIN endpoint_agent_devices d ON d.device_id = f.device_id WHERE f.status = 'open' AND d.retired_at IS NULL$sc
            GROUP BY f.software_name ORDER BY exploited DESC, devices DESC, severity_rank DESC, f.software_name LIMIT ?", array_merge($sp, [max(1, min(500, $limit))]));
    }

    /**
     * One advisory with its CVE ids, the KEV entry if any, and the visible devices it is open on.
     *
     * @param ?list<int> $clientIds
     * @return array<string,mixed>|null
     */
    public function advisoryDetail(string $advisoryId, ?array $clientIds = null, int $deviceLimit = 200): ?array
    {
        $a = $this->sql->one('SELECT advisory_id, source, summary, severity, cvss, published_at, modified_at, withdrawn_at, exploited FROM rmm_vuln_advisory WHERE advisory_id = ?', [$advisoryId]);
        if ($a === null) {
            return null;
        }
        [$sc, $sp] = self::scope($clientIds);
        $a['cves'] = array_column($this->sql->all('SELECT cve_id FROM rmm_vuln_cve WHERE advisory_id = ? ORDER BY cve_id', [$advisoryId]), 'cve_id');
        $a['kev'] = $this->sql->all('SELECT k.cve_id, k.added_at, k.due_at, k.ransomware FROM rmm_vuln_kev k JOIN rmm_vuln_cve c ON c.cve_id = k.cve_id WHERE c.advisory_id = ?', [$advisoryId]);
        $a['devices'] = $this->sql->all("SELECT f.device_id, d.hostname, d.client_id, f.software_name, f.installed_version, f.fixed_version, f.status, f.confidence, f.first_seen_at FROM rmm_vuln_finding f
            JOIN endpoint_agent_devices d ON d.device_id = f.device_id WHERE f.advisory_id = ? AND f.status = 'open'$sc ORDER BY f.first_seen_at, f.id LIMIT ?", array_merge([$advisoryId], $sp, [max(1, min(1000, $deviceLimit))]));

        return $a;
    }

    /**
     * Time to fix: how long findings that were fixed stayed open, in the buckets 7, 30, 90 days and longer.
     *
     * @param ?list<int> $clientIds
     * @return array{fixed:int,within_7d:int,within_30d:int,within_90d:int,longer:int}
     */
    public function ageing(?array $clientIds = null): array
    {
        [$sc, $sp] = self::scope($clientIds);
        $r = $this->sql->one("SELECT COUNT(*) AS n, COALESCE(SUM(TIMESTAMPDIFF(DAY, f.first_seen_at, f.fixed_at) < 7),0) AS d7, COALESCE(SUM(TIMESTAMPDIFF(DAY, f.first_seen_at, f.fixed_at) < 30),0) AS d30,
            COALESCE(SUM(TIMESTAMPDIFF(DAY, f.first_seen_at, f.fixed_at) < 90),0) AS d90 FROM rmm_vuln_finding f JOIN endpoint_agent_devices d ON d.device_id = f.device_id WHERE f.status = 'fixed' AND f.fixed_at IS NOT NULL$sc", $sp) ?? [];
        $n = (int) ($r['n'] ?? 0);
        $d7 = (int) ($r['d7'] ?? 0);
        $d30 = (int) ($r['d30'] ?? 0);
        $d90 = (int) ($r['d90'] ?? 0);

        return ['fixed' => $n, 'within_7d' => $d7, 'within_30d' => $d30 - $d7, 'within_90d' => $d90 - $d30, 'longer' => $n - $d90];
    }

    /**
     * Freshness of the cached feed. `stale` is true when no source has succeeded within `vuln_feed_stale_days` (and findings are then only as good as that copy).
     *
     * @return array{stale:bool,never_synced:bool,last_success_at:?string,sources:list<array<string,mixed>>}
     */
    public function feed(): array
    {
        $rows = $this->sql->all("SELECT source, scope, last_success_at, last_attempt_at, last_error, advisory_count FROM rmm_vuln_feed_state WHERE source <> 'meta' ORDER BY source, scope");
        $days = (int) ($this->settings?->limits()['vuln_feed_stale_days'] ?? RmmSettings::LIMIT_DEFAULTS_VULN['vuln_feed_stale_days']);
        $cut = $this->sql->utcAt(-$days * 86400);
        $last = null;
        $stale = false;
        foreach ($rows as $r) {
            if ($r['last_success_at'] !== null && ($last === null || $r['last_success_at'] > $last)) {
                $last = $r['last_success_at'];
            }
            if ($r['last_success_at'] === null || (string) $r['last_success_at'] < $cut) {
                $stale = true;
            }
        }

        return ['stale' => $stale || $rows === [], 'never_synced' => $last === null, 'last_success_at' => $last, 'sources' => $rows];
    }

    /** @return list<array<string,mixed>> */
    public function mutes(): array
    {
        return (new MuteRules($this->sql))->all();
    }
}
