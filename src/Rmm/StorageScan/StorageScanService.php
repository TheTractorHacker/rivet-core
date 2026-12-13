<?php

declare(strict_types=1);

namespace RivetCore\Rmm\StorageScan;

use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Crypto\Redactor;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Device\DeviceState;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Remote\PathPolicy;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * Queues storage scans, keeps what the devices report and runs the weekly schedule. A scan returns paths and sizes only (the agent never reads a file and skips every
 * path its path policy denies); this class additionally redacts each path, caps every list and keeps just the last {@see StorageScanProtocol::KEEP_SCANS} scans per device.
 *
 * @api
 */
final class StorageScanService
{
    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly JobService $jobs,
        private readonly DeviceRepository $devices,
        private readonly ?DeviceState $deviceState = null,
        private readonly ?RmmAuditInterface $audit = null,
    ) {
    }

    // ------------------------------------------------------------------ per-client settings

    /**
     * @return array{scan_enabled:bool,interval_days:int,warn_pct:int,stored:bool}
     */
    public function clientSettings(int $clientId): array
    {
        $r = $this->sql->one('SELECT scan_enabled, interval_days, warn_pct FROM rmm_client_storage_scan WHERE client_id = ?', [$clientId]);

        return $r === null
            ? ['scan_enabled' => true, 'interval_days' => StorageScanProtocol::INTERVAL_DAYS_DEFAULT, 'warn_pct' => StorageScanProtocol::WARN_PCT_DEFAULT, 'stored' => false]
            : ['scan_enabled' => (int) $r['scan_enabled'] === 1, 'interval_days' => (int) $r['interval_days'], 'warn_pct' => (int) $r['warn_pct'], 'stored' => true];
    }

    /**
     * Validate and store a client's settings. Returns the error text or null.
     *
     * @param array<string,mixed> $in {scan_enabled?: bool, interval_days?: 0..90 (0 = on demand only), warn_pct?: 50..99}
     */
    public function saveClientSettings(int $clientId, array $in, int $userId): ?string
    {
        if (array_diff(array_keys($in), ['scan_enabled', 'interval_days', 'warn_pct']) !== []) {
            return 'Only scan_enabled, interval_days and warn_pct can be set.';
        }
        $cur = $this->clientSettings($clientId);
        if (array_key_exists('scan_enabled', $in)) {
            if (!is_bool($in['scan_enabled'])) {
                return 'scan_enabled must be true or false.';
            }
            $cur['scan_enabled'] = $in['scan_enabled'];
        }
        if (array_key_exists('interval_days', $in)) {
            if (!is_int($in['interval_days']) || $in['interval_days'] < 0 || $in['interval_days'] > StorageScanProtocol::INTERVAL_DAYS_MAX) {
                return 'interval_days must be a whole number from 0 (scan on demand only) to ' . StorageScanProtocol::INTERVAL_DAYS_MAX . '.';
            }
            $cur['interval_days'] = $in['interval_days'];
        }
        if (array_key_exists('warn_pct', $in)) {
            if (!is_int($in['warn_pct']) || $in['warn_pct'] < 50 || $in['warn_pct'] > 99) {
                return 'warn_pct must be a whole number from 50 to 99.';
            }
            $cur['warn_pct'] = $in['warn_pct'];
        }
        $now = $this->sql->utcNow();
        $this->sql->run('INSERT INTO rmm_client_storage_scan (client_id, scan_enabled, interval_days, warn_pct, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE scan_enabled = VALUES(scan_enabled), interval_days = VALUES(interval_days), warn_pct = VALUES(warn_pct), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)',
            [$clientId, $cur['scan_enabled'] ? 1 : 0, $cur['interval_days'], $cur['warn_pct'], $userId, $now]);

        return null;
    }

    // ------------------------------------------------------------------ queueing

    /**
     * Queue a scan unless one is already waiting or running for the device. The caller has already checked the person, the feature and the client.
     *
     * @param array<string,mixed> $dev the device row
     * @param array<string,mixed> $params validated by {@see \RivetCore\Rmm\Remote\RemoteJobTypes::storageScan()} when the job is created
     * @return array{ok:bool,job_id?:string,skipped?:string,error?:string,code?:string}
     */
    public function request(array $dev, int $userId, array $params = [], string $source = 'manual'): array
    {
        $deviceId = (int) $dev['device_id'];
        $pending = $this->pendingJob($deviceId);
        if ($pending !== null) {
            return ['ok' => true, 'skipped' => 'already_queued', 'job_id' => $pending];
        }
        $now = $this->sql->utcNow();
        // The request is recorded first: whatever happens next, the scheduler waits a full interval before asking this device again.
        $this->sql->run('INSERT INTO rmm_storage_scan_state (device_id, last_requested_at, last_job_id, last_source) VALUES (?, ?, NULL, ?)
            ON DUPLICATE KEY UPDATE last_requested_at = VALUES(last_requested_at), last_source = VALUES(last_source)', [$deviceId, $now, $source]);
        $r = $this->jobs->create($dev, StorageScanProtocol::JOB, null, $params, null, false, $userId);
        if (!$r['ok']) {
            return ['ok' => false, 'error' => (string) ($r['error'] ?? 'The scan could not be queued.')] + (isset($r['code']) ? ['code' => (string) $r['code']] : []);
        }
        $jobId = (string) ($r['job_id'] ?? '');
        $this->sql->run('UPDATE rmm_storage_scan_state SET last_job_id = ? WHERE device_id = ?', [$jobId, $deviceId]);

        return ['ok' => true, 'job_id' => $jobId];
    }

    public function pendingJob(int $deviceId): ?string
    {
        $r = $this->sql->one("SELECT job_id FROM endpoint_agent_jobs WHERE device_id = ? AND type = ? AND state IN ('queued','running') AND created_at > ? ORDER BY created_at DESC LIMIT 1",
            [$deviceId, StorageScanProtocol::JOB, $this->sql->utcAt(-86400)]);

        return $r === null ? null : (string) $r['job_id'];
    }

    /**
     * The scheduled scans: every linked, active device whose client allows scheduled scans and that was not asked for a scan within the client's interval and announced the
     * capability gets one job, at most {@see StorageScanProtocol::SCHEDULE_BATCH} per run. Does nothing while the sub-switch is off.
     *
     * @return array{queued:int,skipped:int}
     */
    public function runDue(): array
    {
        $out = ['queued' => 0, 'skipped' => 0];
        if (!$this->settings->featureOn(StorageScanProtocol::FEATURE) || !$this->settings->featureOn('jobs')) {
            return $out;
        }
        $now = $this->sql->utcNow();
        $rows = $this->sql->all("SELECT d.device_id, COALESCE(c.interval_days, ?) AS interval_days, s.last_requested_at
            FROM endpoint_agent_devices d
            LEFT JOIN rmm_client_storage_scan c ON c.client_id = d.client_id
            LEFT JOIN rmm_storage_scan_state s ON s.device_id = d.device_id
            WHERE d.revoked_at IS NULL AND d.retired_at IS NULL AND d.link_state = 'linked' AND COALESCE(c.scan_enabled, 1) = 1 AND COALESCE(c.interval_days, ?) > 0
            ORDER BY s.last_requested_at IS NOT NULL, s.last_requested_at, d.device_id LIMIT 500",
            [StorageScanProtocol::INTERVAL_DAYS_DEFAULT, StorageScanProtocol::INTERVAL_DAYS_DEFAULT]);
        foreach ($rows as $r) {
            if ($out['queued'] >= StorageScanProtocol::SCHEDULE_BATCH) {
                break;
            }
            if ($r['last_requested_at'] !== null && Sql::ts((string) $r['last_requested_at']) + (int) $r['interval_days'] * 86400 > $this->sql->time()) {
                continue;
            }
            $dev = $this->devices->find((int) $r['device_id']);
            if ($dev === null) {
                continue;
            }
            if ($this->deviceState !== null && !DeviceState::announces($this->deviceState->get((int) $dev['device_id']), StorageScanProtocol::CAP)) {
                // An agent that cannot scan (old version, remote tools switched off locally) is asked again after a full interval, not every run.
                $this->sql->run('INSERT INTO rmm_storage_scan_state (device_id, last_requested_at, last_job_id, last_source) VALUES (?, ?, NULL, ?)
                    ON DUPLICATE KEY UPDATE last_requested_at = VALUES(last_requested_at), last_source = VALUES(last_source)', [(int) $dev['device_id'], $now, 'schedule']);
                $out['skipped']++;
                continue;
            }
            $res = $this->request($dev, 0, [], 'schedule');
            if ($res['ok'] && !isset($res['skipped'])) {
                $out['queued']++;
                $this->audit?->record('Storage Scan Scheduled', "Weekly storage scan queued on device {$dev['device_id']}.", (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));
            } else {
                $out['skipped']++;
            }
        }

        return $out;
    }

    // ------------------------------------------------------------------ results

    /**
     * Store the result of a finished storage_scan job. Called when the report arrives (and safe to call again: one row per job).
     *
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $job the endpoint_agent_jobs row
     */
    public function applyJob(array $dev, array $job): bool
    {
        if (($job['type'] ?? '') !== StorageScanProtocol::JOB || ($job['state'] ?? '') !== 'succeeded') {
            return false;
        }
        $doc = json_decode((string) ($job['output'] ?? ''), true);
        $clean = is_array($doc) ? self::sanitize($doc) : null;
        if ($clean === null) {
            return false;
        }
        $json = json_encode($clean['doc'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        if (strlen($json) > StorageScanProtocol::RESULT_MAX_BYTES) {
            return false;
        }
        $deviceId = (int) $dev['device_id'];
        $now = $this->sql->utcNow();
        $n = $this->sql->run('INSERT IGNORE INTO rmm_storage_scans (device_id, client_id, job_id, scanned_at, complete, truncated, volume_count, result_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$deviceId, (int) $dev['client_id'], (string) $job['job_id'], $clean['scanned_at'], $clean['doc']['complete'] ? 1 : 0, $clean['doc']['truncated'] ? 1 : 0, count($clean['doc']['volumes']), $json, $now]);
        if ($n === 0) {
            return false;   // already applied
        }
        $old = $this->sql->all('SELECT id FROM rmm_storage_scans WHERE device_id = ? ORDER BY scanned_at DESC, id DESC LIMIT 100 OFFSET ' . StorageScanProtocol::KEEP_SCANS, [$deviceId]);
        foreach ($old as $o) {
            $this->sql->run('DELETE FROM rmm_storage_scans WHERE id = ?', [(int) $o['id']]);
        }
        $this->audit?->record('Storage Scan Stored', "Storage scan {$job['job_id']} stored for device $deviceId (" . count($clean['doc']['volumes']) . ' volumes' . ($clean['doc']['complete'] ? '' : ', partial') . ').',
            (int) $dev['client_id'], (int) ($dev['asset_id'] ?? 0));

        return true;
    }

    /**
     * The last scans of a device, newest first (at most {@see StorageScanProtocol::KEEP_SCANS}), each decoded.
     *
     * @return list<array{job_id:string,scanned_at:string,complete:bool,truncated:bool,doc:array<string,mixed>}>
     */
    public function scans(int $deviceId): array
    {
        $out = [];
        foreach ($this->sql->all('SELECT job_id, scanned_at, complete, truncated, result_json FROM rmm_storage_scans WHERE device_id = ? ORDER BY scanned_at DESC, id DESC LIMIT ' . StorageScanProtocol::KEEP_SCANS, [$deviceId]) as $r) {
            $doc = json_decode((string) $r['result_json'], true);
            if (is_array($doc)) {
                $out[] = ['job_id' => (string) $r['job_id'], 'scanned_at' => (string) Sql::iso((string) $r['scanned_at']), 'complete' => (int) $r['complete'] === 1, 'truncated' => (int) $r['truncated'] === 1, 'doc' => $doc];
            }
        }

        return $out;
    }

    /**
     * Delete the stored scans and request records of devices that no longer exist.
     *
     * @return int rows deleted
     */
    public function prune(): int
    {
        $n = $this->sql->run('DELETE s FROM rmm_storage_scans s LEFT JOIN endpoint_agent_devices d ON d.device_id = s.device_id WHERE d.device_id IS NULL');
        $n += $this->sql->run('DELETE s FROM rmm_storage_scan_state s LEFT JOIN endpoint_agent_devices d ON d.device_id = s.device_id WHERE d.device_id IS NULL');

        return $n;
    }

    /** Delete a device's stored scans (a retired device). */
    public function forget(int $deviceId): void
    {
        $this->sql->run('DELETE FROM rmm_storage_scans WHERE device_id = ?', [$deviceId]);
        $this->sql->run('DELETE FROM rmm_storage_scan_state WHERE device_id = ?', [$deviceId]);
    }

    /**
     * Rebuild what the agent sent from a strict allow-list: known keys only, bounded lists, clean numbers, redacted paths without control characters. Anything else is dropped.
     *
     * @param array<mixed> $in
     * @return array{scanned_at:string,doc:array<string,mixed>}|null null when it is not a scan document
     */
    public static function sanitize(array $in): ?array
    {
        if (($in['v'] ?? null) !== 1 || ($in['ok'] ?? null) !== true || !is_array($in['volumes'] ?? null)) {
            return null;
        }
        $at = is_string($in['scanned_at'] ?? null) ? strtotime($in['scanned_at']) : false;
        $scannedAt = gmdate('Y-m-d H:i:s', $at === false ? time() : $at);
        $vols = [];
        foreach (array_slice(array_values($in['volumes']), 0, 64) as $v) {
            if (!is_array($v) || !is_string($v['mount'] ?? null) || ($mount = self::path($v['mount'], $win = self::isWindowsPath($v['mount']))) === null) {
                continue;
            }
            $status = in_array($v['status'] ?? null, StorageScanProtocol::VOLUME_STATUSES, true) ? (string) $v['status'] : 'skipped';
            $dirs = [];
            foreach (array_slice(is_array($v['dirs'] ?? null) ? array_values($v['dirs']) : [], 0, StorageScanProtocol::TOP_MAX) as $d) {
                if (is_array($d) && is_string($d['path'] ?? null) && ($p = self::path($d['path'], $win)) !== null) {
                    $dirs[] = ['path' => $p, 'bytes' => self::int($d['bytes'] ?? 0), 'files' => self::int($d['files'] ?? 0)];
                }
            }
            $files = [];
            foreach (array_slice(is_array($v['files'] ?? null) ? array_values($v['files']) : [], 0, StorageScanProtocol::TOP_MAX) as $f) {
                if (is_array($f) && is_string($f['path'] ?? null) && ($p = self::path($f['path'], $win)) !== null) {
                    $files[] = ['path' => $p, 'bytes' => self::int($f['bytes'] ?? 0)];
                }
            }
            $vols[] = ['mount' => $mount, 'fs' => self::text($v['fs'] ?? '', 20), 'total_bytes' => self::int($v['total_bytes'] ?? 0), 'free_bytes' => self::int($v['free_bytes'] ?? 0),
                'status' => $status, 'reason' => self::text($v['reason'] ?? '', 30), 'scanned_bytes' => self::int($v['scanned_bytes'] ?? 0), 'entries' => self::int($v['entries'] ?? 0),
                'skipped_denied' => self::int($v['skipped_denied'] ?? 0), 'skipped_mounts' => self::int($v['skipped_mounts'] ?? 0), 'elapsed_ms' => self::int($v['elapsed_ms'] ?? 0), 'dirs' => $dirs, 'files' => $files];
        }

        return ['scanned_at' => $scannedAt, 'doc' => ['v' => 1, 'scanned_at' => $scannedAt, 'depth' => max(1, min(StorageScanProtocol::DEPTH_MAX, self::int($in['depth'] ?? 0))),
            'complete' => ($in['complete'] ?? false) === true, 'truncated' => ($in['truncated'] ?? false) === true, 'volumes' => $vols]];
    }

    private static function int(mixed $v): int
    {
        return is_int($v) && $v >= 0 ? $v : (is_float($v) && $v >= 0 && $v < 9.0e18 ? (int) $v : 0);
    }

    private static function text(mixed $v, int $max): string
    {
        return is_string($v) ? substr(preg_replace('/[\x00-\x1f\x7f]/', '', $v) ?? '', 0, $max) : '';
    }

    private static function isWindowsPath(string $mount): bool
    {
        return preg_match('/^[A-Za-z]:/', $mount) === 1;
    }

    /**
     * A path as the tab shows it: valid UTF-8, no control characters, at most 1000 bytes, secrets redacted, and not on the deny list. The agent never reports a protected
     * path, but core does not rely on that: an old, rogue or tampered agent cannot get a credential file or key folder into a stored scan (the row is dropped).
     */
    private static function path(string $p, bool $windows): ?string
    {
        if ($p === '' || strlen($p) > StorageScanProtocol::PATH_MAX || preg_match('//u', $p) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $p) === 1) {
            return null;
        }
        if (PathPolicy::isDenied($p, $windows ? 'windows' : 'linux')) {
            return null;
        }

        return Redactor::redact($p);
    }
}
