<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh\Packages;

use RivetCore\Rmm\Support\Sql;

/**
 * Writes the stored vulnerable-packages list (`security_wazuh_package`, `security_wazuh_package_state`, migration 0081). Only the scheduled sync and the
 * link purge write here; nothing is written by a page load. A computer's rows are replaced only by a **complete** read: a cut-off read changes the state only
 * (and keeps what was stored), so nothing is marked fixed from missing data. No authorization here: the readers decide who sees what, and every read joins to
 * the links that are in force.
 *
 * @internal
 */
final class PackageStore
{
    private const OLD = '1970-01-02 00:00:00';

    public function __construct(private readonly Sql $sql)
    {
    }

    /**
     * A complete read of one computer: its rows are exactly these.
     *
     * @param list<array<string,mixed>> $rows {@see PackageRows::fromBucket()}
     */
    public function replace(int $clientId, int $deviceId, string $agentId, string $connectionKey, array $rows): void
    {
        $now = $this->sql->utcNow();
        $this->sql->transaction(function () use ($clientId, $deviceId, $agentId, $connectionKey, $rows, $now): void {
            // every old row is marked; the rows of this read take the mark away, and what keeps it is gone (also when two reads fall in the same second)
            $this->sql->run('UPDATE security_wazuh_package SET read_at = ? WHERE device_id = ?', [self::OLD, $deviceId]);
            foreach (array_chunk($rows, 100) as $chunk) {
                $values = [];
                $params = [];
                foreach ($chunk as $r) {
                    $values[] = '(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)';
                    array_push(
                        $params,
                        $deviceId, sha1($r['type'] . '|' . $r['name'] . '|' . $r['version']), $clientId, $agentId, $connectionKey, $r['name'], $r['type'], $r['version'],
                        $r['cve_count'], $r['evaluating_count'], $r['unknown_count'], json_encode($r['cves']), $r['cves_cut'] ? 1 : 0, $r['worst_severity'], PackageText::rank($r['worst_severity']),
                        $r['top_score'], $r['fixed_version'], $r['fix_state'] . '', $r['fix_values'] === [] ? null : json_encode($r['fix_values']), $r['detected_at'], $now,
                    );
                }
                $this->sql->run(
                    'INSERT INTO security_wazuh_package (device_id, package_key, client_id, agent_id, connection_key, name, type, version, cve_count, evaluating_count, unknown_count, cve_json, cves_cut, worst_severity, severity_rank, top_score, fixed_version, fix_state, fix_values_json, detected_at, read_at) VALUES '
                    . implode(',', $values)
                    . ' ON DUPLICATE KEY UPDATE client_id = VALUES(client_id), agent_id = VALUES(agent_id), connection_key = VALUES(connection_key), cve_count = VALUES(cve_count), evaluating_count = VALUES(evaluating_count), unknown_count = VALUES(unknown_count), cve_json = VALUES(cve_json), cves_cut = VALUES(cves_cut), worst_severity = VALUES(worst_severity), severity_rank = VALUES(severity_rank), top_score = VALUES(top_score), fixed_version = VALUES(fixed_version), fix_state = VALUES(fix_state), fix_values_json = VALUES(fix_values_json), detected_at = VALUES(detected_at), read_at = VALUES(read_at)',
                    $params,
                );
            }
            // what the complete read did not list is fixed (or removed): gone
            $this->sql->run('DELETE FROM security_wazuh_package WHERE device_id = ? AND read_at = ?', [$deviceId, self::OLD]);
            $this->state($clientId, $deviceId, $agentId, $connectionKey, $now, $now, true, count($rows), '');
        });
    }

    /** A read that did not finish (time, size, an error): the rows stay as they were, the state says why. */
    public function cut(int $clientId, int $deviceId, string $agentId, string $connectionKey, string $reason): void
    {
        $now = $this->sql->utcNow();
        $old = $this->sql->one('SELECT read_at, packages FROM security_wazuh_package_state WHERE device_id = ?', [$deviceId]);
        $this->state($clientId, $deviceId, $agentId, $connectionKey, is_string($old['read_at'] ?? null) ? $old['read_at'] : null, $now, false, (int) ($old['packages'] ?? 0), $reason);
    }

    private function state(int $clientId, int $deviceId, string $agentId, string $connectionKey, ?string $readAt, string $attempted, bool $complete, int $packages, string $reason): void
    {
        $this->sql->run(
            'INSERT INTO security_wazuh_package_state (device_id, client_id, agent_id, connection_key, read_at, attempted_at, complete, packages, cut_reason) VALUES (?,?,?,?,?,?,?,?,?) '
            . 'ON DUPLICATE KEY UPDATE client_id = VALUES(client_id), agent_id = VALUES(agent_id), connection_key = VALUES(connection_key), read_at = VALUES(read_at), attempted_at = VALUES(attempted_at), complete = VALUES(complete), packages = VALUES(packages), cut_reason = VALUES(cut_reason)',
            [$deviceId, $clientId, $agentId, $connectionKey, $readAt, $attempted, $complete ? 1 : 0, $packages, $reason],
        );
    }

    /**
     * The devices of a client that may be read, oldest read first (never read first, then the ones that failed longest ago).
     *
     * @param array<string,int> $links agent id => device id
     * @return list<array{agent_id:string,device_id:int}>
     */
    public function dueOrder(int $clientId, array $links): array
    {
        if ($links === []) {
            return [];
        }
        $state = [];
        foreach ($this->sql->all('SELECT device_id, read_at, attempted_at FROM security_wazuh_package_state WHERE client_id = ?', [$clientId]) as $r) {
            $state[(int) $r['device_id']] = [$r['read_at'] === null ? '' : (string) $r['read_at'], (string) $r['attempted_at']];
        }
        $out = [];
        foreach ($links as $agent => $device) {
            $st = $state[(int) $device] ?? null;
            // never read first, then oldest read first; among those, the attempt that is oldest
            $out[] = ['agent_id' => (string) $agent, 'device_id' => (int) $device, 'k' => ($st === null || $st[0] === '' ? '0' : '1') . ($st[0] ?? '') . '|' . ($st[1] ?? '')];
        }
        usort($out, static fn (array $a, array $b): int => $a['k'] <=> $b['k'] ?: $a['device_id'] <=> $b['device_id']);

        return array_map(static fn (array $r): array => ['agent_id' => $r['agent_id'], 'device_id' => $r['device_id']], $out);
    }

    /** The computer's rows and state go (its link ended, it moved to another client, it is waiting for a person). */
    public function purgeDevice(int $deviceId): void
    {
        $this->sql->run('DELETE FROM security_wazuh_package WHERE device_id = ?', [$deviceId]);
        $this->sql->run('DELETE FROM security_wazuh_package_state WHERE device_id = ?', [$deviceId]);
    }

    /**
     * Rows of computers that have no link in force any more (a link ended without this class being told: a manual SQL change, an older version). Cheap, runs
     * with each sync of the client.
     */
    public function pruneOrphans(int $clientId): int
    {
        $join = 'LEFT JOIN security_wazuh_link l ON l.device_id = %1$s.device_id AND l.client_id = %1$s.client_id AND l.agent_id = %1$s.agent_id AND l.connection_key = %1$s.connection_key WHERE %1$s.client_id = ? AND l.device_id IS NULL';
        $n = $this->sql->run('DELETE p FROM security_wazuh_package p ' . sprintf($join, 'p'), [$clientId]);
        $this->sql->run('DELETE p FROM security_wazuh_package_state p ' . sprintf($join, 'p'), [$clientId]);

        return $n;
    }

    /**
     * Everything of agents that a link purge ended.
     *
     * @param list<string> $agentIds
     */
    public function purgeAgents(int $clientId, array $agentIds): void
    {
        foreach (array_chunk($agentIds, 100) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            $this->sql->run("DELETE FROM security_wazuh_package WHERE client_id = ? AND agent_id IN ($in)", [$clientId, ...$chunk]);
            $this->sql->run("DELETE FROM security_wazuh_package_state WHERE client_id = ? AND agent_id IN ($in)", [$clientId, ...$chunk]);
        }
    }
}
