<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\Wazuh\WazuhSyncStateStore;

/**
 * Security coverage of a set of clients: how many enrolled devices (not revoked, retired or RivetPanel-only) really have a provider, and what is the state of each
 * provider on each device. A device is **covered** when at least one provider is installed on it: a provider state whose `installed_version` is set (ClamAV, any
 * other provider) or, for Wazuh, a link to an agent (a Wazuh state row alone is not coverage). A state row that says "not installed" (`installed_version` NULL) is an answer, not coverage.
 *
 * Per provider, each live device falls in exactly one bucket:
 *  - `installed_ok`: installed and the service is `ok`;
 *  - `installed_problem`: installed and the service is not `ok` (degraded, down, unknown);
 *  - `not_installed`: the provider answered that it is not there (Wazuh: the device is not linked to an agent);
 *  - `never_checked`: no answer yet although the device can give one;
 *  - `hidden` (not per provider): `hidden_links` (links hidden until a person confirms them), `findings_hidden` (open findings behind them) and `missing_agents` (linked
 *    agents the manager did not list). A hidden or missing link is never counted as covered.
 *  - `unsupported`: the device's agent does not announce the capability (ClamAV: `clamav:status`), so it cannot be asked.
 *
 * @internal
 */
final class SecurityCoverage
{
    private const LIVE = "d.revoked_at IS NULL AND d.retired_at IS NULL AND d.link_state <> 'panel'";

    /**
     * @param list<int> $clients
     * @return array{devices_total:int,devices_covered:int,devices_uncovered:int,percent:?float,by_provider:array<string,int>,providers:array<string,array{installed_ok:int,installed_problem:int,not_installed:int,never_checked:int,unsupported:int}>,hidden:array{hidden_links:int,findings_hidden:int,missing_agents:int}}
     */
    public static function of(Sql $sql, array $clients): array
    {
        $empty = ['devices_total' => 0, 'devices_covered' => 0, 'devices_uncovered' => 0, 'percent' => null, 'by_provider' => [], 'providers' => [], 'hidden' => ['hidden_links' => 0, 'findings_hidden' => 0, 'missing_agents' => 0]];
        if ($clients === []) {
            return $empty;
        }
        $in = implode(',', array_fill(0, count($clients), '?'));
        $live = 'd.client_id IN (' . $in . ') AND ' . self::LIVE;
        $total = (int) $sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE $live", $clients);
        $covered = (int) $sql->val(
            "SELECT COUNT(*) FROM endpoint_agent_devices d WHERE $live AND (
                EXISTS (SELECT 1 FROM security_device_state s WHERE s.client_id = d.client_id AND s.device_id = d.device_id AND s.provider <> 'wazuh' AND s.installed_version IS NOT NULL)
                OR EXISTS (SELECT 1 FROM security_wazuh_link l WHERE l.client_id = d.client_id AND l.device_id = d.device_id AND l.suspended_at IS NULL AND l.missing_count = 0))",
            $clients
        );
        $providers = [];
        foreach ($sql->all('SELECT DISTINCT provider FROM security_device_state WHERE client_id IN (' . $in . ') ORDER BY provider', $clients) as $r) {
            $providers[(string) $r['provider']] = true;
        }
        if ((int) $sql->val('SELECT COUNT(*) FROM security_wazuh_link WHERE client_id IN (' . $in . ')', $clients) > 0) {
            $providers['wazuh'] = true;
        }
        $cap = '%"clamav:status"%';
        if (!isset($providers['clamav']) && (int) $sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d JOIN rmm_device_state r ON r.device_id = d.device_id WHERE $live AND r.capabilities_json LIKE ?", [...$clients, $cap]) > 0) {
            $providers['clamav'] = true;
        }
        ksort($providers);
        $by = [];
        $detail = [];
        foreach (array_keys($providers) as $p) {
            if ($p === 'wazuh') {
                $row = $sql->one(
                    "SELECT COALESCE(SUM(l.device_id IS NOT NULL AND (s.device_id IS NULL OR s.service_health = 'ok')), 0) AS ok,
                            COALESCE(SUM(l.device_id IS NOT NULL AND s.device_id IS NOT NULL AND s.service_health <> 'ok'), 0) AS prob,
                            COALESCE(SUM(l.device_id IS NULL), 0) AS notinst
                     FROM endpoint_agent_devices d
                     LEFT JOIN security_wazuh_link l ON l.client_id = d.client_id AND l.device_id = d.device_id AND l.suspended_at IS NULL AND l.missing_count = 0
                     LEFT JOIN security_device_state s ON s.client_id = d.client_id AND s.device_id = d.device_id AND s.provider = 'wazuh'
                     WHERE $live",
                    $clients
                ) ?? [];
                $detail[$p] = ['installed_ok' => (int) ($row['ok'] ?? 0), 'installed_problem' => (int) ($row['prob'] ?? 0), 'not_installed' => (int) ($row['notinst'] ?? 0), 'never_checked' => 0, 'unsupported' => 0];
            } else {
                $can = $p === 'clamav' ? "COALESCE(r.capabilities_json LIKE ?, 0)" : '1';
                $row = $sql->one(
                    "SELECT COALESCE(SUM(s.device_id IS NOT NULL AND s.installed_version IS NOT NULL AND s.service_health = 'ok'), 0) AS ok,
                            COALESCE(SUM(s.device_id IS NOT NULL AND s.installed_version IS NOT NULL AND s.service_health <> 'ok'), 0) AS prob,
                            COALESCE(SUM(s.device_id IS NOT NULL AND s.installed_version IS NULL), 0) AS notinst,
                            COALESCE(SUM(s.device_id IS NULL AND $can), 0) AS never,
                            COALESCE(SUM(s.device_id IS NULL AND NOT $can), 0) AS unsup
                     FROM endpoint_agent_devices d
                     LEFT JOIN security_device_state s ON s.client_id = d.client_id AND s.device_id = d.device_id AND s.provider = ?
                     LEFT JOIN rmm_device_state r ON r.device_id = d.device_id
                     WHERE $live",
                    $p === 'clamav' ? [$cap, $cap, $p, ...$clients] : [$p, ...$clients]
                ) ?? [];
                $detail[$p] = ['installed_ok' => (int) ($row['ok'] ?? 0), 'installed_problem' => (int) ($row['prob'] ?? 0), 'not_installed' => (int) ($row['notinst'] ?? 0), 'never_checked' => (int) ($row['never'] ?? 0), 'unsupported' => (int) ($row['unsup'] ?? 0)];
            }
            $by[$p] = $detail[$p]['installed_ok'] + $detail[$p]['installed_problem'];
        }
        $covered = min($covered, $total);

        return ['devices_total' => $total, 'devices_covered' => $covered, 'devices_uncovered' => $total - $covered, 'percent' => $total > 0 ? round(100 * $covered / $total, 1) : null, 'by_provider' => $by, 'providers' => $detail, 'hidden' => WazuhSyncStateStore::counts($sql, $clients)];
    }
}
