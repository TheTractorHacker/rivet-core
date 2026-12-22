<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;

/**
 * Read model of the Security dashboard and of the device page's Security tab. Returns plain arrays (the JSON shapes are in docs/modules/security-dashboard.md); Core
 * has no UI. It only reads stored data (findings, device state, the last provider health snapshot): it never calls a provider, so a page costs a handful of
 * indexed aggregate queries and no network.
 *
 * Scope: the caller passes the clients it may see (`$visibleClientIds`, null for "all", as {@see \RivetCore\Rmm\Authz\RmmAuthorizer::visibleClientIds()} returns it).
 * With a policy, a client is also dropped unless the user holds `security.view` on it. Every statement filters on `client_id IN (...)`; no client in scope gives an
 * empty overview. The switches are the caller's to check (the HTTP handler does); this class does not look at them.
 *
 * @api
 */
final class SecurityOverviewService
{
    private const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
    private const MAX_CLIENTS = 5000;

    public function __construct(
        private readonly Sql $sql,
        private readonly ?AccessPolicyInterface $policy = null,
        private readonly SecurityOverviewOptions $options = new SecurityOverviewOptions(),
    ) {
    }

    /**
     * The clients a request covers: the requested one when it is in scope, else every client in scope that has any Security data and on which the user may view.
     *
     * @param list<int>|null $visibleClientIds null = unrestricted
     * @return list<int>
     */
    public function scope(?int $actorUserId, ?array $visibleClientIds, ?int $clientId = null): array
    {
        if ($clientId !== null) {
            $candidates = $clientId > 0 && ($visibleClientIds === null || in_array($clientId, $visibleClientIds, true)) ? [$clientId] : [];
        } elseif ($visibleClientIds !== null) {
            $candidates = array_values(array_unique(array_filter(array_map('intval', $visibleClientIds), static fn (int $c): bool => $c > 0)));
        } else {
            $candidates = [];
            $rows = $this->sql->all(
                'SELECT client_id FROM security_integration WHERE client_id > 0 UNION SELECT client_id FROM security_finding UNION SELECT client_id FROM security_device_state UNION SELECT client_id FROM security_provider_health WHERE client_id > 0 ORDER BY client_id LIMIT ' . self::MAX_CLIENTS
            );
            foreach ($rows as $r) {
                $candidates[] = (int) $r['client_id'];
            }
        }
        $candidates = array_slice($candidates, 0, self::MAX_CLIENTS);
        if ($this->policy === null) {
            return $candidates;
        }

        return array_values(array_filter($candidates, fn (int $c): bool => $this->policy->can($actorUserId, SecurityAbility::VIEW, 'client', $c)));
    }

    /**
     * The overview for the clients in scope.
     *
     * @param list<int>|null $visibleClientIds
     * @return array<string,mixed>
     */
    public function overview(?int $actorUserId, ?array $visibleClientIds, ?int $clientId = null): array
    {
        $clients = $this->scope($actorUserId, $visibleClientIds, $clientId);
        $out = [
            'generated_at' => $this->sql->isoNow(),
            'client_ids' => $clients,
            'providers' => [],
            'provider_summary' => ['ok' => 0, 'degraded' => 0, 'down' => 0, 'unknown' => 0],
            'coverage' => ['devices_total' => 0, 'devices_covered' => 0, 'devices_uncovered' => 0, 'percent' => null, 'by_provider' => new \stdClass(), 'providers' => new \stdClass(), 'hidden' => ['hidden_links' => 0, 'findings_hidden' => 0, 'missing_agents' => 0]],
            'findings' => ['open_total' => 0, 'by_severity' => self::zeroSeverities(), 'by_provider' => new \stdClass(), 'hidden' => 0],
            'top_devices' => [],
            'stale' => [
                'signatures_threshold_seconds' => $this->options->staleSignaturesSeconds,
                'rules_threshold_seconds' => $this->options->staleRulesSeconds,
                'signatures_count' => 0,
                'rules_count' => 0,
                'signatures' => [],
                'rules' => [],
            ],
            'recent_threats' => [],
            'deployments' => ['available' => false, 'items' => []],
        ];
        if ($clients === []) {
            return $out;
        }
        $in = implode(',', array_fill(0, count($clients), '?'));

        $out['providers'] = $this->providers($clients, $in);
        foreach ($out['providers'] as $p) {
            ++$out['provider_summary'][$p['status']];
        }
        $out['coverage'] = $this->coverage($clients, $in);
        $out['findings'] = $this->findings($clients, $in);
        $out['top_devices'] = $this->topDevices($clients, $in);
        $out['stale'] = $this->stale($clients, $in) + $out['stale'];
        $out['recent_threats'] = $this->recentThreats($clients, $in);
        $out['deployments'] = $this->deployments($clients, $in, null);

        return $out;
    }

    /**
     * Everything the device page's Security tab shows, or null when the device is not in a client the caller may see.
     *
     * @return array<string,mixed>|null
     */
    public function deviceSecurity(?int $actorUserId, int $clientId, int $deviceId, int $findingLimit = 50): ?array
    {
        if ($clientId <= 0 || $deviceId <= 0 || $this->policy !== null && !$this->policy->can($actorUserId, SecurityAbility::VIEW, 'client', $clientId)) {
            return null;
        }
        $dev = $this->sql->one('SELECT device_id, hostname, os FROM endpoint_agent_devices WHERE device_id = ? AND client_id = ?', [$deviceId, $clientId]);
        if ($dev === null) {
            return null;
        }
        $now = $this->sql->time();
        $health = [];
        foreach ($this->sql->all('SELECT provider, status, message, checked_at FROM security_provider_health WHERE client_id = ?', [$clientId]) as $h) {
            $health[(string) $h['provider']] = $h;
        }
        $providers = [];
        foreach ($this->sql->all('SELECT * FROM security_device_state WHERE client_id = ? AND device_id = ? ORDER BY provider', [$clientId, $deviceId]) as $r) {
            $sig = self::age((string) ($r['signatures_updated_at'] ?? ''), $now);
            $rules = self::age((string) ($r['rules_updated_at'] ?? ''), $now);
            $h = $health[(string) $r['provider']] ?? null;
            $providers[] = [
                'provider' => (string) $r['provider'],
                'installed_version' => is_string($r['installed_version'] ?? null) ? $r['installed_version'] : null,
                'service_health' => (string) $r['service_health'],
                'signatures_updated_at' => Sql::iso($r['signatures_updated_at'] ?? null),
                'signatures_age_seconds' => $sig,
                'signatures_stale' => $sig !== null && $sig > $this->options->staleSignaturesSeconds,
                'rules_updated_at' => Sql::iso($r['rules_updated_at'] ?? null),
                'rules_age_seconds' => $rules,
                'rules_stale' => $rules !== null && $rules > $this->options->staleRulesSeconds,
                'last_seen' => Sql::iso($r['last_seen'] ?? null),
                'connection' => $h === null ? null : ['status' => (string) $h['status'], 'message' => (string) $h['message'], 'checked_at' => Sql::iso((string) $h['checked_at'])],
            ];
        }
        $by = self::zeroSeverities();
        foreach ($this->sql->all("SELECT severity, COUNT(*) AS n FROM security_finding WHERE suspended_at IS NULL AND client_id = ? AND device_id = ? AND status = 'open' GROUP BY severity", [$clientId, $deviceId]) as $r) {
            if (isset($by[(string) $r['severity']])) {
                $by[(string) $r['severity']] = (int) $r['n'];
            }
        }
        $findings = [];
        foreach ($this->sql->all(
            "SELECT * FROM security_finding WHERE suspended_at IS NULL AND client_id = ? AND device_id = ? AND status IN ('open','acknowledged') ORDER BY FIELD(severity,'critical','high','medium','low','info'), last_seen DESC, id DESC LIMIT " . max(1, min(200, $findingLimit)),
            [$clientId, $deviceId]
        ) as $f) {
            $findings[] = self::findingRow($f);
        }

        return [
            'generated_at' => $this->sql->isoNow(),
            'device' => ['device_id' => (int) $dev['device_id'], 'client_id' => $clientId, 'hostname' => (string) $dev['hostname'], 'os' => (string) $dev['os']],
            'covered' => $providers !== [] || (int) $this->sql->val('SELECT COUNT(*) FROM security_wazuh_link WHERE client_id = ? AND device_id = ? AND suspended_at IS NULL AND missing_count = 0', [$clientId, $deviceId]) > 0,
            'providers' => $providers,
            'findings' => ['open_total' => array_sum($by), 'by_severity' => $by, 'items' => $findings],
            'hidden' => $this->deviceHidden($clientId, $deviceId),
            'deployments' => $this->deployments([$clientId], '?', $deviceId),
        ];
    }

    /**
     * @param list<int> $clients
     * @return list<array<string,mixed>>
     */
    private function providers(array $clients, string $in): array
    {
        $now = $this->sql->time();
        // A client's own row wins over the company-wide one (client_id 0), which then applies to the client; health is stored per client either way.
        $integrations = $this->sql->all('SELECT client_id, provider, enabled FROM security_integration WHERE client_id IN (' . $in . ',?) ORDER BY client_id, provider LIMIT ' . (self::MAX_CLIENTS * 8), [...$clients, SecurityIntegrationStore::GLOBAL_CLIENT_ID]);
        $health = [];
        foreach ($this->sql->all("SELECT client_id, provider, status, message, checked_at FROM security_provider_health WHERE client_id IN ($in)", $clients) as $h) {
            $health[(int) $h['client_id'] . '|' . (string) $h['provider']] = $h;
        }
        $global = [];
        $own = [];
        foreach ($integrations as $i) {
            if ((int) $i['client_id'] === 0) {
                $global[(string) $i['provider']] = $i;
            } else {
                $own[(int) $i['client_id']][(string) $i['provider']] = $i;
            }
        }
        $rows = [];
        foreach ($clients as $c) {
            $mine = $own[$c] ?? [];
            $effective = $mine + $global;   // an own row of a provider hides the global one
            ksort($effective);
            foreach ($effective as $provider => $i) {
                $rows[] = ['client_id' => $c, 'scope' => isset($mine[$provider]) ? 'client' : 'global', 'provider' => $provider, 'enabled' => $i['enabled']] + ($health[$c . '|' . $provider] ?? []);
            }
            if (count($rows) >= self::MAX_CLIENTS) {
                break;
            }
        }
        $out = [];
        foreach (array_slice($rows, 0, self::MAX_CLIENTS) as $r) {
            $status = in_array((string) ($r['status'] ?? ''), ['ok', 'degraded', 'down'], true) ? (string) $r['status'] : 'unknown';
            $age = self::age((string) ($r['checked_at'] ?? ''), $now);
            $out[] = [
                'client_id' => (int) $r['client_id'],
                'provider' => (string) $r['provider'],
                'scope' => $r['scope'],
                'enabled' => (int) $r['enabled'] === 1,
                'status' => $status,
                'message' => (string) ($r['message'] ?? ''),
                'checked_at' => Sql::iso($r['checked_at'] ?? null),
                'stale' => $age === null || $age > $this->options->healthStaleSeconds,
            ];
        }

        return $out;
    }

    /**
     * What is not shown for this computer: `hidden_link` (its Wazuh link waits for a person), `findings_hidden` (open findings behind it) and `agent_missing_since`
     * (UTC ISO 8601, or null: its Wazuh agent was not in the manager's last complete agent list). Numbers and times only, never the agent or what the doubt is.
     *
     * @return array{hidden_link:bool,findings_hidden:int,agent_missing_since:?string}
     */
    private function deviceHidden(int $clientId, int $deviceId): array
    {
        $l = $this->sql->one('SELECT suspended_at, missing_count, missing_since FROM security_wazuh_link WHERE client_id = ? AND device_id = ?', [$clientId, $deviceId]);

        return [
            'hidden_link' => $l !== null && $l['suspended_at'] !== null,
            'findings_hidden' => (int) $this->sql->val("SELECT COUNT(*) FROM security_finding WHERE client_id = ? AND device_id = ? AND suspended_at IS NOT NULL AND status = 'open'", [$clientId, $deviceId]),
            'agent_missing_since' => $l !== null && $l['suspended_at'] === null && (int) $l['missing_count'] > 0 ? Sql::iso($l['missing_since'] ?? null) : null,
        ];
    }

    /**
     * @param list<int> $clients
     * @return array<string,mixed>
     */
    private function coverage(array $clients, string $in): array
    {
        $c = SecurityCoverage::of($this->sql, $clients);
        $c['by_provider'] = $c['by_provider'] === [] ? new \stdClass() : $c['by_provider'];
        $c['providers'] = $c['providers'] === [] ? new \stdClass() : $c['providers'];

        return $c;
    }

    /**
     * @param list<int> $clients
     * @return array<string,mixed>
     */
    private function findings(array $clients, string $in): array
    {
        $sev = self::zeroSeverities();
        $by = [];
        foreach ($this->sql->all("SELECT provider, severity, COUNT(*) AS n FROM security_finding WHERE suspended_at IS NULL AND client_id IN ($in) AND status = 'open' GROUP BY provider, severity ORDER BY provider", $clients) as $r) {
            $s = (string) $r['severity'];
            if (!isset($sev[$s])) {
                continue;
            }
            $n = (int) $r['n'];
            $sev[$s] += $n;
            $p = (string) $r['provider'];
            $by[$p] ??= ['total' => 0] + self::zeroSeverities();
            $by[$p]['total'] += $n;
            $by[$p][$s] += $n;
        }

        return ['open_total' => array_sum($sev), 'by_severity' => $sev, 'by_provider' => $by === [] ? new \stdClass() : $by, 'hidden' => (int) $this->sql->val("SELECT COUNT(*) FROM security_finding WHERE suspended_at IS NOT NULL AND client_id IN ($in) AND status = 'open'", $clients)];
    }

    /**
     * @param list<int> $clients
     * @return list<array<string,mixed>>
     */
    private function topDevices(array $clients, string $in): array
    {
        $rows = $this->sql->all(
            "SELECT f.client_id, f.device_id, d.hostname, COUNT(*) AS open_total,
                SUM(f.severity = 'critical') AS critical, SUM(f.severity = 'high') AS high, SUM(f.severity = 'medium') AS medium, SUM(f.severity = 'low') AS low, SUM(f.severity = 'info') AS info
             FROM security_finding f LEFT JOIN endpoint_agent_devices d ON d.device_id = f.device_id AND d.client_id = f.client_id
             WHERE f.client_id IN ($in) AND f.status = 'open' AND f.suspended_at IS NULL AND f.device_id IS NOT NULL
             GROUP BY f.client_id, f.device_id, d.hostname
             ORDER BY critical DESC, high DESC, open_total DESC, f.device_id LIMIT " . max(1, $this->options->topDevices),
            $clients
        );

        return array_map(static fn (array $r): array => [
            'client_id' => (int) $r['client_id'],
            'device_id' => (int) $r['device_id'],
            'hostname' => (string) ($r['hostname'] ?? ''),
            'open_total' => (int) $r['open_total'],
            'critical' => (int) $r['critical'],
            'high' => (int) $r['high'],
            'medium' => (int) $r['medium'],
            'low' => (int) $r['low'],
            'info' => (int) $r['info'],
        ], $rows);
    }

    /**
     * @param list<int> $clients
     * @return array<string,mixed>
     */
    private function stale(array $clients, string $in): array
    {
        $out = [];
        foreach (['signatures' => ['signatures_updated_at', $this->options->staleSignaturesSeconds], 'rules' => ['rules_updated_at', $this->options->staleRulesSeconds]] as $key => [$col, $limit]) {
            $cut = $this->sql->utcAt(-$limit);
            $count = (int) $this->sql->val("SELECT COUNT(*) FROM security_device_state WHERE client_id IN ($in) AND $col IS NOT NULL AND $col < ?", [...$clients, $cut]);
            $rows = $this->sql->all(
                "SELECT s.client_id, s.device_id, s.provider, s.$col AS at, d.hostname FROM security_device_state s LEFT JOIN endpoint_agent_devices d ON d.device_id = s.device_id AND d.client_id = s.client_id
                 WHERE s.client_id IN ($in) AND s.$col IS NOT NULL AND s.$col < ? ORDER BY s.$col ASC, s.device_id LIMIT " . max(1, $this->options->listLimit),
                [...$clients, $cut]
            );
            $now = $this->sql->time();
            $out[$key . '_count'] = $count;
            $out[$key] = array_map(static fn (array $r): array => [
                'client_id' => (int) $r['client_id'],
                'device_id' => (int) $r['device_id'],
                'hostname' => (string) ($r['hostname'] ?? ''),
                'provider' => (string) $r['provider'],
                'updated_at' => Sql::iso((string) $r['at']),
                'age_seconds' => self::age((string) $r['at'], $now),
            ], $rows);
        }

        return $out;
    }

    /**
     * @param list<int> $clients
     * @return list<array<string,mixed>>
     */
    private function recentThreats(array $clients, string $in): array
    {
        $kinds = $this->options->threatKinds;
        if ($kinds === []) {
            return [];
        }
        $k = implode(',', array_fill(0, count($kinds), '?'));
        $rows = $this->sql->all(
            "SELECT * FROM security_finding WHERE suspended_at IS NULL AND client_id IN ($in) AND kind IN ($k) AND status IN ('open','acknowledged') ORDER BY last_seen DESC, id DESC LIMIT " . max(1, $this->options->recentThreats),
            [...$clients, ...$kinds]
        );

        return array_map(self::findingRow(...), $rows);
    }

    /**
     * Recent configuration deployments, only when the configuration lane's table exists. Any failure reads as "not available": the overview never breaks on it.
     *
     * @param list<int> $clients
     * @return array{available:bool,items:list<array<string,mixed>>}
     */
    private function deployments(array $clients, string $in, ?int $deviceId): array
    {
        $none = ['available' => false, 'items' => []];
        $table = $this->options->deploymentTable;
        if (preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $table) !== 1) {
            return $none;
        }
        try {
            if ($this->sql->val('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?', [$table]) < 1) {
                return $none;
            }
            $filter = '';
            $args = $clients;
            if ($deviceId !== null) {
                if ($this->sql->val("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = 'device_id'", [$table]) > 0) {
                    $filter = ' AND device_id = ?';
                } else {
                    // The configuration lane keeps devices in `<table>_device` (one row per deployment and device).
                    $filter = " AND id IN (SELECT deployment_id FROM `{$table}_device` WHERE device_id = ?)";
                }
                $args[] = $deviceId;
            }
            $rows = $this->sql->all("SELECT * FROM `$table` WHERE client_id IN ($in)" . $filter . ' ORDER BY id DESC LIMIT ' . max(1, $this->options->listLimit), $args);
        } catch (\Throwable) {
            return $none;
        }
        $items = [];
        foreach ($rows as $r) {
            $items[] = [
                'id' => (int) ($r['id'] ?? 0),
                'client_id' => (int) ($r['client_id'] ?? 0),
                'device_id' => isset($r['device_id']) ? (int) $r['device_id'] : null,
                'state' => (string) ($r['state'] ?? $r['status'] ?? ''),
                'created_at' => Sql::iso(isset($r['created_at']) ? (string) $r['created_at'] : null),
            ];
        }

        return ['available' => true, 'items' => $items];
    }

    /**
     * @param array<string,mixed> $f
     * @return array<string,mixed>
     */
    private static function findingRow(array $f): array
    {
        return [
            'id' => (int) $f['id'],
            'client_id' => (int) $f['client_id'],
            'device_id' => $f['device_id'] === null ? null : (int) $f['device_id'],
            'provider' => (string) $f['provider'],
            'severity' => (string) $f['severity'],
            'kind' => (string) $f['kind'],
            'title' => (string) $f['title'],
            'ref' => (string) $f['ref_url'],
            'status' => (string) $f['status'],
            'first_seen' => Sql::iso((string) $f['first_seen']),
            'last_seen' => Sql::iso((string) $f['last_seen']),
        ];
    }

    /** @return array<string,int> */
    private static function zeroSeverities(): array
    {
        return array_fill_keys(self::SEVERITIES, 0);
    }

    private static function age(string $utc, int $now): ?int
    {
        if ($utc === '') {
            return null;
        }
        $t = Sql::ts($utc);

        return $t === 0 ? null : max(0, $now - $t);
    }
}
