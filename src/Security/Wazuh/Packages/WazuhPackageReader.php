<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh\Packages;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\AppsToUpdate\AppsQuery;
use RivetCore\Security\AppsToUpdate\AppsToUpdateSource;
use RivetCore\Security\SecurityAbility;

/**
 * The "apps to update" list from the stored Wazuh packages ({@see PackageSync}). Reads the database only; a page costs a few indexed queries and no network.
 *
 * Who sees what: the clients in scope are the visible ones the user may view Security on (as {@see \RivetCore\Security\SecurityOverviewService::scope()}); every
 * statement filters on them, and a row counts only while the computer's link is in force (active, not suspended, not missing: a waiting, hidden or suspended
 * link shows nothing). Totals, counts and `data` cover those clients only. A computer that has not been read yet is "not read", never "nothing to update".
 *
 * @api
 */
final class WazuhPackageReader implements AppsToUpdateSource
{
    private const MAX_CLIENTS = 5000;
    private const SOURCE = 'wazuh';
    /** Stored rows of one app looked at for its versions and CVE list. */
    private const DETAIL_ROWS = 5000;
    private const LIVE = 'JOIN security_wazuh_link l ON l.device_id = p.device_id AND l.client_id = p.client_id AND l.agent_id = p.agent_id AND l.connection_key = p.connection_key AND l.suspended_at IS NULL AND l.missing_count = 0';

    public function __construct(private readonly Sql $sql, private readonly ?AccessPolicyInterface $policy = null, private readonly int $detailRows = self::DETAIL_ROWS)
    {
    }

    /**
     * @param list<int>|null $visibleClientIds
     * @return list<int>
     */
    public function scope(?int $actorUserId, ?array $visibleClientIds, ?int $clientId = null): array
    {
        if ($clientId !== null) {
            $candidates = $clientId > 0 && ($visibleClientIds === null || in_array($clientId, $visibleClientIds, true)) ? [$clientId] : [];
        } elseif ($visibleClientIds !== null) {
            $candidates = array_values(array_unique(array_filter(array_map('intval', $visibleClientIds), static fn (int $c): bool => $c > 0)));
        } else {
            $candidates = array_map(static fn (array $r): int => (int) $r['client_id'], $this->sql->all('SELECT DISTINCT client_id FROM security_wazuh_link WHERE client_id > 0 AND suspended_at IS NULL ORDER BY client_id LIMIT ' . self::MAX_CLIENTS));
        }
        $candidates = array_slice($candidates, 0, self::MAX_CLIENTS);
        if ($this->policy === null) {
            return $candidates;
        }

        return array_values(array_filter($candidates, fn (int $c): bool => $this->policy->can($actorUserId, SecurityAbility::VIEW, 'client', $c)));
    }

    public function byApp(?int $actorUserId, ?array $visibleClientIds, AppsQuery $query): array
    {
        $clients = $this->scope($actorUserId, $visibleClientIds, $query->clientId);
        $data = $this->data($clients, null);
        if ($clients === []) {
            return ['total' => 0, 'items' => [], 'data' => $data];
        }
        [$where, $params] = $this->filter($clients, $query, null);
        $from = 'FROM security_wazuh_package p ' . self::LIVE . ' WHERE ' . $where . ' GROUP BY p.name, p.type';
        $having = $this->having($query);
        $total = (int) $this->sql->val('SELECT COUNT(*) FROM (SELECT 1 ' . $from . $having[0] . ') t', [...$params, ...$having[1]]);
        $order = match ($query->sort) {
            'computers' => 'computers',
            'cves' => 'cve_max',
            'score' => 'score',
            'name' => 'p.name',
            default => 'worst_rank',
        };
        $dir = $query->desc ? 'DESC' : 'ASC';
        $rows = $this->sql->all(
            'SELECT p.name, p.type, COUNT(DISTINCT p.device_id) AS computers, MAX(p.severity_rank) AS worst_rank, MAX(p.top_score) AS score, MAX(p.cve_count) AS cve_max, '
            . 'SUM(p.evaluating_count) AS ev, SUM(p.unknown_count) AS unk, SUM(p.fix_state = \'known\') AS kn, SUM(p.fix_state = \'partial\') AS pa, COUNT(*) AS n '
            . $from . $having[0] . ' ORDER BY ' . $order . ' ' . $dir . ($order === 'p.name' ? '' : ', computers DESC') . ', p.name, p.type LIMIT ' . $query->limit . ' OFFSET ' . $query->offset,
            [...$params, ...$having[1]],
        );
        $items = [];
        foreach ($rows as $r) {
            $items[] = $this->appRow($r, $clients, $where, $params);
        }

        return ['total' => $total, 'items' => $items, 'data' => $data];
    }

    public function byDevice(?int $actorUserId, ?array $visibleClientIds, int $clientId, int $deviceId, AppsQuery $query): ?array
    {
        $clients = $this->scope($actorUserId, $visibleClientIds, $clientId);
        if ($clients === [] || $this->sql->val('SELECT 1 FROM security_wazuh_link WHERE client_id = ? AND device_id = ? AND suspended_at IS NULL AND missing_count = 0', [$clientId, $deviceId]) === null) {
            return null;
        }
        $data = $this->data($clients, $deviceId);
        [$where, $params] = $this->filter($clients, $query, $deviceId);
        $having = $this->having($query, false);
        $order = match ($query->sort) {
            'computers', 'severity' => 'p.severity_rank',
            'cves' => 'p.cve_count',
            'score' => 'p.top_score',
            'name' => 'p.name',
            default => 'p.severity_rank',
        };
        $dir = $query->desc ? 'DESC' : 'ASC';
        $base = 'FROM security_wazuh_package p ' . self::LIVE . ' WHERE ' . $where . $having[0];
        $total = (int) $this->sql->val('SELECT COUNT(*) ' . $base, [...$params, ...$having[1]]);
        $items = [];
        foreach ($this->sql->all('SELECT p.* ' . $base . ' ORDER BY ' . $order . ' ' . $dir . ', p.cve_count DESC, p.name, p.version LIMIT ' . $query->limit . ' OFFSET ' . $query->offset, [...$params, ...$having[1]]) as $r) {
            $cves = json_decode((string) ($r['cve_json'] ?? '[]'), true);
            $fixValues = json_decode((string) ($r['fix_values_json'] ?? '[]'), true);
            $items[] = [
                'key' => PackageText::appKey((string) $r['type'], (string) $r['name']), 'name' => (string) $r['name'], 'type' => (string) $r['type'], 'computers' => 1, 'versions' => (string) $r['version'] === '' ? [] : [(string) $r['version']],
                'fixed_version' => (string) $r['fix_state'] === 'known' ? (string) $r['fixed_version'] : null, 'fix_state' => (string) $r['fix_state'],
                'fixed_versions' => is_array($fixValues) ? array_values(array_filter($fixValues, 'is_string')) : [],
                'cve_count' => (int) $r['cve_count'], 'cve_count_exact' => true, 'cves_cut' => (int) $r['cves_cut'] === 1, 'cves_listed' => is_array($cves) ? count($cves) : 0,
                'evaluating_count' => (int) $r['evaluating_count'], 'unknown_count' => (int) $r['unknown_count'],
                'worst_severity' => (string) $r['worst_severity'], 'top_score' => $r['top_score'] === null ? null : (float) $r['top_score'],
                'detected_at' => self::iso($r['detected_at'] ?? null), 'read_at' => self::iso($r['read_at']), 'sources' => [self::SOURCE], 'can_install' => false,
            ];
        }

        return ['total' => $total, 'items' => $items, 'data' => $data];
    }

    public function cves(?int $actorUserId, ?array $visibleClientIds, int $clientId, int $deviceId, string $name, string $type, string $version): ?array
    {
        $clients = $this->scope($actorUserId, $visibleClientIds, $clientId);
        if ($clients === []) {
            return null;
        }
        $r = $this->sql->one(
            'SELECT p.name, p.type, p.version, p.cve_count, p.cve_json, p.cves_cut FROM security_wazuh_package p ' . self::LIVE . ' WHERE p.client_id = ? AND p.device_id = ? AND p.package_key = ?',
            [$clientId, $deviceId, sha1(strtolower($type) . '|' . $name . '|' . $version)],
        );
        if ($r === null) {
            return null;
        }
        $cves = json_decode((string) $r['cve_json'], true);

        return ['name' => (string) $r['name'], 'type' => (string) $r['type'], 'version' => (string) $r['version'], 'cve_count' => (int) $r['cve_count'],
            'cves' => is_array($cves) ? array_values(array_filter($cves, 'is_string')) : [], 'cves_cut' => (int) $r['cves_cut'] === 1];
    }

    /**
     * @param list<int> $clients
     * @return array{0:string,1:list<int|string>}
     */
    private function filter(array $clients, AppsQuery $q, ?int $deviceId): array
    {
        $where = 'p.client_id IN (' . implode(',', array_fill(0, count($clients), '?')) . ')';
        $params = $clients;
        if ($deviceId !== null) {
            $where .= ' AND p.device_id = ?';
            $params[] = $deviceId;
        }
        if ($q->search !== '') {
            $where .= " AND p.name LIKE ? ESCAPE '!'";
            $params[] = '%' . str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $q->search) . '%';
        }

        return [$where, $params];
    }

    /**
     * @return array{0:string,1:list<int>}
     */
    private function having(AppsQuery $q, bool $grouped = true): array
    {
        $parts = [];
        $params = [];
        if ($q->minSeverity !== null) {
            $parts[] = $grouped ? 'MAX(p.severity_rank) >= ?' : 'p.severity_rank >= ?';
            $params[] = PackageText::rank($q->minSeverity);
        }
        if ($q->fix !== null) {
            $parts[] = $grouped ? ($q->fix ? "SUM(p.fix_state <> 'none') > 0" : "SUM(p.fix_state <> 'none') = 0") : ($q->fix ? "p.fix_state <> 'none'" : "p.fix_state = 'none'");
        }
        if ($parts === []) {
            return ['', []];
        }

        return [($grouped ? ' HAVING ' : ' AND ') . implode(' AND ', $parts), $params];
    }

    /**
     * One app over the computers in scope: versions, fix, CVEs from the stored lists of the page's rows only.
     *
     * @param array<string,mixed> $r
     * @param list<int> $clients
     * @param list<int|string> $params
     * @return array<string,mixed>
     */
    private function appRow(array $r, array $clients, string $where, array $params): array
    {
        $detail = $this->sql->all(
            'SELECT p.version, p.fixed_version, p.fix_state, p.fix_values_json, p.cve_json, p.cves_cut FROM security_wazuh_package p ' . self::LIVE . ' WHERE ' . $where . ' AND p.name = ? AND p.type = ? LIMIT ' . ($this->detailRows + 1),
            [...$params, (string) $r['name'], (string) $r['type']],
        );
        $limited = count($detail) > $this->detailRows;   // more rows than are looked at: the CVE list is then not the whole one
        $detail = array_slice($detail, 0, $this->detailRows);
        $versions = [];
        $known = [];
        $other = [];
        $cves = [];
        $cut = $limited;
        $states = [];
        foreach ($detail as $d) {
            if ((string) $d['version'] !== '') {
                $versions[(string) $d['version']] = true;
            }
            $states[(string) $d['fix_state']] = true;
            if ((string) $d['fix_state'] === 'known' && $d['fixed_version'] !== null) {
                $known[(string) $d['fixed_version']] = true;
            }
            foreach (json_decode((string) ($d['fix_values_json'] ?? '[]'), true) ?: [] as $v) {
                if (is_string($v)) {
                    $other[$v] = true;
                }
            }
            foreach (json_decode((string) ($d['cve_json'] ?? '[]'), true) ?: [] as $c) {
                if (is_string($c)) {
                    $cves[$c] = true;
                }
            }
            $cut = $cut || (int) $d['cves_cut'] === 1;
        }
        $n = (int) $r['n'];
        $kn = (int) $r['kn'];
        $pa = (int) $r['pa'];
        $fixed = null;
        $fixState = 'none';
        $fixedValues = [];
        if ($kn + $pa > 0) {
            $fixState = 'partial';
            $fixedValues = array_slice(array_keys($known + $other), 0, 10);
            if ($kn === $n) {
                $fixed = PackageText::highest((string) $r['type'], array_map('strval', array_keys($known)));
                if ($fixed !== null) {
                    $fixState = 'known';
                    $fixedValues = [];
                }
            }
        }
        $v = array_keys($versions);
        usort($v, static fn (string $a, string $b): int => strnatcasecmp($a, $b));
        $exact = !$cut;

        return [
            'key' => PackageText::appKey((string) $r['type'], (string) $r['name']), 'name' => (string) $r['name'], 'type' => (string) $r['type'], 'computers' => (int) $r['computers'], 'versions' => array_slice($v, 0, 10),
            'fixed_version' => $fixState === 'known' ? $fixed : null, 'fix_state' => $fixState, 'fixed_versions' => array_map('strval', $fixedValues),
            'cve_count' => $exact ? count($cves) : (int) $r['cve_max'], 'cve_count_exact' => $exact,
            'evaluating_count' => (int) $r['ev'], 'unknown_count' => (int) $r['unk'],
            'worst_severity' => array_search((int) $r['worst_rank'], ['unknown' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4], true) ?: 'unknown',
            'top_score' => $r['score'] === null ? null : (float) $r['score'], 'sources' => [self::SOURCE], 'can_install' => false,
        ];
    }

    /**
     * How much of the fleet in scope is read and how old it is.
     *
     * @param list<int> $clients
     * @return array<string,mixed>
     */
    private function data(array $clients, ?int $deviceId): array
    {
        $out = ['oldest_read_at' => null, 'newest_read_at' => null, 'computers_total' => 0, 'computers_read' => 0, 'computers_not_read' => 0, 'computers_cut' => 0, 'computers_not_shown' => 0, 'being_read' => false, 'held' => false, 'cut_reason' => '', 'cut_text' => ''];
        if ($clients === []) {
            return $out;
        }
        $in = implode(',', array_fill(0, count($clients), '?'));
        $params = $clients;
        $dev = '';
        if ($deviceId !== null) {
            $dev = ' AND l.device_id = ?';
            $params[] = $deviceId;
        }
        $r = $this->sql->one(
            'SELECT COUNT(*) AS total, SUM(s.read_at IS NOT NULL) AS read_n, SUM(s.device_id IS NOT NULL AND s.complete = 0) AS cut_n, MIN(s.read_at) AS oldest, MAX(s.read_at) AS newest, SUM(s.cut_reason = \'not_understood\') AS misread, MAX(s.cut_reason) AS reason '
            . 'FROM security_wazuh_link l LEFT JOIN security_wazuh_package_state s ON s.device_id = l.device_id AND s.client_id = l.client_id AND s.agent_id = l.agent_id AND s.connection_key = l.connection_key '
            . "WHERE l.client_id IN ($in) AND l.suspended_at IS NULL AND l.missing_count = 0" . $dev,
            $params,
        ) ?? [];
        $total = (int) ($r['total'] ?? 0);
        $read = (int) ($r['read_n'] ?? 0);
        $out['computers_total'] = $total;
        $out['computers_read'] = $read;
        $out['computers_not_read'] = max(0, $total - $read);
        $out['computers_cut'] = (int) ($r['cut_n'] ?? 0);
        $out['being_read'] = $out['computers_not_read'] > 0;   // the next scheduled sync reads the computers that were never read
        // linked computers of the caller's clients that are not in the list: their link is suspended or their agent is missing from the manager
        $hidden = $this->sql->one("SELECT COUNT(*) AS n FROM security_wazuh_link l WHERE l.client_id IN ($in) AND (l.suspended_at IS NOT NULL OR l.missing_count > 0)" . $dev, $params);
        $out['computers_not_shown'] = (int) ($hidden['n'] ?? 0);
        $out['oldest_read_at'] = self::iso($r['oldest'] ?? null);
        $out['newest_read_at'] = self::iso($r['newest'] ?? null);
        $out['cut_reason'] = (int) ($r['misread'] ?? 0) > 0 ? 'not_understood' : (string) ($r['reason'] ?? '');
        $out['cut_text'] = match ($out['cut_reason']) {
            'not_understood' => 'The answer of Wazuh was not understood for some computers; their lists are shown as they were.',
            'gone' => 'Some computers are not on the manager any more; their lists are shown as they were.',
            'read_failed', 'identity' => 'Some computers could not be read; their lists are shown as they were.',
            'cap', 'budget' => 'Some computers have more apps than are read in one run; their lists are shown as they were.',
            default => '',
        };
        $held = $this->sql->val("SELECT 1 FROM security_wazuh_sync_state WHERE hold_reason IS NOT NULL AND (client_id = 0 OR client_id IN ($in)) LIMIT 1", $clients);
        $out['held'] = $held !== null;

        return $out;
    }

    private static function iso(mixed $v): ?string
    {
        return is_string($v) && $v !== '' ? gmdate('Y-m-d\TH:i:s\Z', (int) strtotime($v . ' UTC')) : null;
    }
}
