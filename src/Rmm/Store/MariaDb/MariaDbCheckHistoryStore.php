<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Store\MariaDb;

use RivetCore\Rmm\Store\CheckHistoryBatchReader;
use RivetCore\Rmm\Store\CheckHistoryStore;
use RivetCore\Rmm\Support\Sql;

/**
 * {@see CheckHistoryStore} on MariaDB / MySQL: the statements the check evaluator, the read model and the housekeeping ran before the store existed, unchanged.
 *
 * @internal
 */
final class MariaDbCheckHistoryStore implements CheckHistoryStore, CheckHistoryBatchReader
{
    public function __construct(private readonly Sql $sql)
    {
    }

    public function append(int $deviceId, array $entries): void
    {
        foreach (array_chunk($entries, 200) as $chunk) {
            $params = [];
            foreach ($chunk as $e) {
                array_push($params, $deviceId, $e['key'], $e['status'], $e['detail'], $e['at']);
            }
            $this->sql->run('INSERT INTO endpoint_agent_check_history (device_id, check_key, status, detail, reported_at) VALUES ' . implode(',', array_fill(0, count($chunk), '(?, ?, ?, ?, ?)')), $params);
        }
    }

    public function since(int $deviceId, string $checkKey, string $sinceUtc, int $limit): array
    {
        $rows = $this->sql->all('SELECT status, detail, reported_at FROM endpoint_agent_check_history WHERE device_id = ? AND check_key = ? AND reported_at >= ? ORDER BY reported_at, hist_id LIMIT ' . $limit,
            [$deviceId, $checkKey, $sinceUtc]);
        $out = [];
        foreach ($rows as $r) {
            $out[] = ['status' => (string) $r['status'], 'detail' => (string) $r['detail'], 'reported_at' => (string) $r['reported_at']];
        }

        return $out;
    }

    public function lastBefore(int $deviceId, string $checkKey, string $beforeUtc): ?array
    {
        $r = $this->sql->one('SELECT status, reported_at FROM endpoint_agent_check_history WHERE device_id = ? AND check_key = ? AND reported_at < ? ORDER BY reported_at DESC, hist_id DESC LIMIT 1',
            [$deviceId, $checkKey, $beforeUtc]);

        return $r === null ? null : ['status' => (string) $r['status'], 'reported_at' => (string) $r['reported_at']];
    }

    public function sinceMany(int $deviceId, array $checkKeys, string $sinceUtc, int $limit): array
    {
        $keys = array_values(array_unique($checkKeys));
        $out = [];
        // One statement: a UNION ALL of the single-key query, so each arm keeps its own index range scan and its own LIMIT.
        foreach (array_chunk($keys, 100) as $chunk) {
            $arms = [];
            $params = [];
            foreach ($chunk as $k) {
                $arms[] = '(SELECT check_key, status, detail, reported_at, hist_id FROM endpoint_agent_check_history WHERE device_id = ? AND check_key = ? AND reported_at >= ? ORDER BY reported_at, hist_id LIMIT ' . $limit . ')';
                array_push($params, $deviceId, $k, $sinceUtc);
            }
            foreach ($this->sql->all('SELECT * FROM (' . implode(' UNION ALL ', $arms) . ') u ORDER BY u.check_key, u.reported_at, u.hist_id', $params) as $r) {
                $out[(string) $r['check_key']][] = ['status' => (string) $r['status'], 'detail' => (string) $r['detail'], 'reported_at' => (string) $r['reported_at']];
            }
        }

        return $out;
    }

    public function lastBeforeMany(int $deviceId, array $checkKeys, string $beforeUtc): array
    {
        $keys = array_values(array_unique($checkKeys));
        $out = [];
        foreach (array_chunk($keys, 100) as $chunk) {
            $arms = [];
            $params = [];
            foreach ($chunk as $k) {
                $arms[] = '(SELECT check_key, status, reported_at FROM endpoint_agent_check_history WHERE device_id = ? AND check_key = ? AND reported_at < ? ORDER BY reported_at DESC, hist_id DESC LIMIT 1)';
                array_push($params, $deviceId, $k, $beforeUtc);
            }
            foreach ($this->sql->all(implode(' UNION ALL ', $arms), $params) as $r) {
                $out[(string) $r['check_key']] = ['status' => (string) $r['status'], 'reported_at' => (string) $r['reported_at']];
            }
        }

        return $out;
    }

    public function deleteOlderThan(string $cutoffUtc, int $limit): int
    {
        return $this->sql->run('DELETE FROM `endpoint_agent_check_history` WHERE reported_at < ? LIMIT ' . $limit, [$cutoffUtc]);
    }
}
