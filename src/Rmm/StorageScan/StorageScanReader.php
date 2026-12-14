<?php

declare(strict_types=1);

namespace RivetCore\Rmm\StorageScan;

use RivetCore\Rmm\Contracts\RmmMetricReaderInterface;
use RivetCore\Rmm\Device\DeviceState;
use RivetCore\Rmm\Presentation\DeviceHeader;
use RivetCore\Rmm\Support\Sql;

/**
 * The read model of the Storage tab of a device: its volumes (from the latest check-in) with the usage trend and a projected days until full, and, per volume, the
 * largest directories and files of the last scan with how much each grew since the scan before. Opt-in: the default device detail does not carry any of it.
 *
 * @api
 */
final class StorageScanReader
{
    public function __construct(
        private readonly Sql $sql,
        private readonly StorageScanService $scans,
        private readonly ?RmmMetricReaderInterface $metrics = null,
        private readonly ?DeviceState $deviceState = null,
    ) {
    }

    /**
     * @param array<string,mixed> $dev the device row
     * @param bool $paths false leaves the directory and file listings out (the caller may not see paths); volumes, usage and trend are always included
     * @return array<string,mixed>
     */
    public function tab(array $dev, bool $paths = true): array
    {
        $deviceId = (int) $dev['device_id'];
        $client = $this->scans->clientSettings((int) $dev['client_id']);
        $inv = self::decode($dev['inventory_json'] ?? null);
        $met = self::decode($dev['last_metrics_json'] ?? null);
        $header = DeviceHeader::build(['inventory' => $inv, 'metrics' => $met, 'os_version' => (string) ($dev['os_version'] ?? '')]);
        $scans = $this->scans->scans($deviceId);
        $latest = $scans[0] ?? null;
        $prev = $scans[1] ?? null;
        $assetId = (int) ($dev['asset_id'] ?? 0);
        $until = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $since = $until->modify('-' . StorageScanProtocol::TREND_DAYS . ' days');

        $volumes = [];
        foreach ($header['volumes'] as $v) {
            $mount = (string) $v['mount'];
            $pct = isset($v['used_pct']) && is_numeric($v['used_pct']) ? (float) $v['used_pct'] : null;
            $trend = null;
            if ($this->metrics !== null && $assetId > 0 && !($v['pseudo'] ?? false)) {
                try {
                    $trend = StorageTrend::build(array_map(static fn (array $p): array => ['at' => $p['at'], 'avg' => (float) $p['avg']],
                        $this->metrics->series($assetId, 'disk.utilization', mb_substr($mount, 0, 64), $since, $until)), $pct);
                } catch (\Throwable) {
                    $trend = null;   // a history store that is down must not take the tab with it
                }
            }
            $scan = $latest === null ? null : self::volumeScan($latest['doc'], $prev['doc'] ?? null, $mount);
            if ($scan !== null && !$paths) {
                $scan['dirs'] = [];
                $scan['files'] = [];
            }
            $volumes[] = ['mount' => $mount, 'label' => $v['label'] ?? $mount, 'fs_type' => $v['fs_type'] ?? null, 'used_pct' => $pct, 'free_bytes' => $v['free_bytes'] ?? null,
                'total_bytes' => $v['total_bytes'] ?? null, 'level' => $v['level'] ?? null, 'pseudo' => (bool) ($v['pseudo'] ?? false),
                'warning' => $pct !== null && $pct >= $client['warn_pct'], 'trend' => $trend, 'scan' => $scan];
        }
        $pending = $this->scans->pendingJob($deviceId);
        $caps = $this->deviceState === null ? null : DeviceState::announces($this->deviceState->get($deviceId), StorageScanProtocol::CAP);
        $state = $this->sql->one('SELECT last_requested_at FROM rmm_storage_scan_state WHERE device_id = ?', [$deviceId]);

        return [
            'device_id' => $deviceId,
            'warn_pct' => $client['warn_pct'],
            'scan_enabled' => $client['scan_enabled'],
            'interval_days' => $client['interval_days'],
            'agent_can_scan' => $caps,
            'pending_job_id' => $pending,
            'last_requested_at' => $state === null ? null : Sql::iso((string) $state['last_requested_at']),
            'last_scan' => $latest === null ? null : ['job_id' => $latest['job_id'], 'scanned_at' => $latest['scanned_at'], 'complete' => $latest['complete'], 'truncated' => $latest['truncated']],
            'previous_scan_at' => $prev['scanned_at'] ?? null,
            'empty' => $latest === null,
            'paths_visible' => $paths,
            'volumes' => $volumes,
        ];
    }

    /**
     * One volume's part of a scan, with each directory's change against the scan before (null when the earlier scan did not list it).
     *
     * @param array<string,mixed> $doc
     * @param array<string,mixed>|null $prev
     * @return array<string,mixed>|null
     */
    private static function volumeScan(array $doc, ?array $prev, string $mount): ?array
    {
        $cur = null;
        foreach ($doc['volumes'] ?? [] as $v) {
            if (($v['mount'] ?? null) === $mount) {
                $cur = $v;
            }
        }
        if ($cur === null) {
            return null;
        }
        $before = [];
        $beforeFiles = [];
        foreach ($prev['volumes'] ?? [] as $v) {
            if (($v['mount'] ?? null) === $mount) {
                foreach ($v['dirs'] ?? [] as $d) {
                    $before[$d['path']] = (int) $d['bytes'];
                }
                foreach ($v['files'] ?? [] as $f) {
                    $beforeFiles[$f['path']] = (int) $f['bytes'];
                }
            }
        }
        $hasPrev = $prev !== null;
        foreach ($cur['dirs'] as $i => $d) {
            $cur['dirs'][$i]['delta_bytes'] = $hasPrev && isset($before[$d['path']]) ? (int) $d['bytes'] - $before[$d['path']] : null;
        }
        foreach ($cur['files'] as $i => $f) {
            $cur['files'][$i]['delta_bytes'] = $hasPrev && isset($beforeFiles[$f['path']]) ? (int) $f['bytes'] - $beforeFiles[$f['path']] : null;
        }

        return $cur;
    }

    /**
     * @return array<string,mixed>
     */
    private static function decode(mixed $json): array
    {
        $d = is_string($json) && $json !== '' ? json_decode($json, true) : null;

        return is_array($d) ? $d : [];
    }
}
