<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAccess;

/**
 * Recurring scans (table `clamav_schedule`, one row per device). {@see runDue()} is for the host's cron: it does nothing while the `clamav` switch is off, queues
 * at most `$limit` scans per pass, and a device that already has a scan waiting or running is skipped (its schedule is tried again next pass).
 *
 * @api
 */
final class ClamAvScheduler
{
    public const MAX_INTERVAL_HOURS = 24 * 90;

    /** A device whose ClamAV state is older than this (or missing) gets a scheduled `clamav_status` job: 24 hours. */
    public const STATUS_MAX_AGE_SECONDS = 86400;

    /** At most this many status jobs are queued by one pass. */
    public const STATUS_LIMIT = 200;

    /** A device that had a status job in this window (finished, failed or expired) is not asked again: an offline device is not retried every pass. */
    public const STATUS_RETRY_AFTER_SECONDS = 3600;

    private readonly SecurityAccess $access;

    public function __construct(private readonly Sql $sql, private readonly RmmSettings $settings, private readonly ClamAvService $service, ?AccessPolicyInterface $policy = null)
    {
        $this->access = new SecurityAccess($policy);
    }

    /** Creates a schedule for a device. Returns its id. */
    public function create(?int $actorUserId, int $clientId, int $deviceId, ScanRequest $scan, int $intervalHours = 24): int
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);
        if ($clientId <= 0 || $deviceId <= 0 || $intervalHours < 1 || $intervalHours > self::MAX_INTERVAL_HOURS) {
            throw new \InvalidArgumentException('A schedule needs a client, a device and an interval of 1 to ' . self::MAX_INTERVAL_HOURS . ' hours.');
        }
        if (strlen(implode("\n", $scan->paths)) > ClamAvProtocol::PATHS_MAX_CHARS) {
            throw new \InvalidArgumentException('Too many paths.');
        }

        return $this->sql->insert('INSERT INTO clamav_schedule (client_id, device_id, paths, recurse, interval_hours, enabled, created_by, created_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)',
            [$clientId, $deviceId, implode("\n", $scan->paths), $scan->recursive ? 1 : 0, $intervalHours, $actorUserId, $this->sql->utcNow()]);
    }

    public function setEnabled(?int $actorUserId, int $clientId, int $id, bool $enabled): bool
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);

        return $this->sql->run('UPDATE clamav_schedule SET enabled = ? WHERE client_id = ? AND id = ?', [$enabled ? 1 : 0, $clientId, $id]) > 0;
    }

    public function delete(?int $actorUserId, int $clientId, int $id): bool
    {
        $this->access->require($actorUserId, SecurityAbility::MANAGE, $clientId);

        return $this->sql->run('DELETE FROM clamav_schedule WHERE client_id = ? AND id = ?', [$clientId, $id]) > 0;
    }

    /**
     * @param callable(int):?array<string,mixed> $deviceLookup device id => device row (null: gone)
     * @return int scans queued
     */
    public function runDue(callable $deviceLookup, int $limit = 50): int
    {
        if (!$this->settings->featureOn(ClamAvProtocol::FEATURE)) {
            return 0;
        }
        $rows = $this->sql->all('SELECT * FROM clamav_schedule WHERE enabled = 1 AND (last_run_at IS NULL OR last_run_at <= DATE_SUB(?, INTERVAL interval_hours HOUR)) ORDER BY last_run_at IS NULL DESC, last_run_at, id LIMIT ' . max(1, min(500, $limit)), [$this->sql->utcNow()]);
        $queued = 0;
        foreach ($rows as $s) {
            $dev = $deviceLookup((int) $s['device_id']);
            if ($dev === null || (int) $dev['client_id'] !== (int) $s['client_id']) {
                $this->sql->run('UPDATE clamav_schedule SET enabled = 0 WHERE id = ?', [$s['id']]);
                continue;
            }
            try {
                $scan = ScanRequest::fromLines((string) $s['paths'], (int) $s['recurse'] === 1);
            } catch (\InvalidArgumentException) {
                $this->sql->run('UPDATE clamav_schedule SET enabled = 0 WHERE id = ?', [$s['id']]);
                continue;
            }
            $r = $this->service->requestScheduledScan($dev, $scan);
            if ($r['ok'] && !isset($r['skipped'])) {
                $this->sql->run('UPDATE clamav_schedule SET last_run_at = ? WHERE id = ?', [$this->sql->utcNow(), $s['id']]);
                ++$queued;
            } elseif (!$r['ok'] && ($r['code'] ?? '') !== 'feature_disabled') {
                $this->sql->run('UPDATE clamav_schedule SET last_run_at = ? WHERE id = ?', [$this->sql->utcNow(), $s['id']]);   // an offline or refused device is tried again next interval, not every pass
            }
        }

        return $queued;
    }

    /**
     * The scheduled status pass: queues one `clamav_status` job, as the system, for every live device that announced `clamav:status` and has no ClamAV device
     * state, or one older than `$maxAgeSeconds` (default 24 hours), so a device's ClamAV state exists without a technician pressing "Check now". Each device is
     * judged against the state of its own client only. Devices without state are asked first, then the stalest, at most `$limit` per pass.
     *
     * Never queued: a device with a status job still queued or running (`already_waiting`), a device that had a status job in the last
     * {@see STATUS_RETRY_AFTER_SECONDS} (its job failed, expired or was lost: no retry loop), a device that never announced the capability
     * (`skipped_unsupported`; an agent that withdrew its remote features announces nothing, so it lands here), a revoked, retired, rejected or panel-only device.
     * A device the job service refuses is counted in `refused` and left alone; a refusal because a switch is off ends the pass.
     *
     * @return array{queued:int,already_waiting:int,skipped_unsupported:int,refused:int,capped:int} `capped`: devices that were due but are left for the next pass
     */
    public function runStatusDue(int $maxAgeSeconds = self::STATUS_MAX_AGE_SECONDS, int $limit = self::STATUS_LIMIT): array
    {
        $out = ['queued' => 0, 'already_waiting' => 0, 'skipped_unsupported' => 0, 'refused' => 0, 'capped' => 0];
        if (!$this->settings->featureOn(ClamAvProtocol::FEATURE)) {
            return $out;
        }
        $limit = max(1, min(1000, $limit));
        $maxAgeSeconds = max(60, $maxAgeSeconds);
        $cap = '%"' . ClamAvProtocol::CAP_STATUS . '"%';
        $due = "d.revoked_at IS NULL AND d.retired_at IS NULL AND d.link_state = 'linked' AND d.client_id > 0
            AND NOT EXISTS (SELECT 1 FROM security_device_state s WHERE s.client_id = d.client_id AND s.device_id = d.device_id AND s.provider = ? AND s.updated_at > ?)";
        $dueP = [ClamAvProtocol::PROVIDER, $this->sql->utcAt(-$maxAgeSeconds)];
        $pending = "EXISTS (SELECT 1 FROM clamav_job c JOIN endpoint_agent_jobs j ON j.job_id = c.job_id WHERE c.device_id = d.device_id AND c.type = ? AND j.state IN ('queued','running') AND c.created_at > ?)";
        $pendingP = [ClamAvProtocol::JOB_STATUS, $this->sql->utcAt(-86400)];
        $asked = 'EXISTS (SELECT 1 FROM clamav_job c WHERE c.device_id = d.device_id AND c.type = ? AND c.created_at > ?)';
        $askedP = [ClamAvProtocol::JOB_STATUS, $this->sql->utcAt(-self::STATUS_RETRY_AFTER_SECONDS)];
        $hasCap = 'EXISTS (SELECT 1 FROM rmm_device_state r WHERE r.device_id = d.device_id AND r.capabilities_json LIKE ?)';

        $out['skipped_unsupported'] = (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE $due AND NOT $hasCap", [...$dueP, $cap]);
        $out['already_waiting'] = (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE $due AND $hasCap AND $pending", [...$dueP, $cap, ...$pendingP]);
        $ready = "$due AND $hasCap AND NOT $pending AND NOT $asked";
        $readyP = [...$dueP, $cap, ...$pendingP, ...$askedP];
        $order = "COALESCE((SELECT s2.updated_at FROM security_device_state s2 WHERE s2.client_id = d.client_id AND s2.device_id = d.device_id AND s2.provider = ?), '1970-01-01 00:00:00'), d.device_id";
        $rows = $this->sql->all("SELECT d.* FROM endpoint_agent_devices d WHERE $ready ORDER BY $order LIMIT " . ($limit + 1), [...$readyP, ClamAvProtocol::PROVIDER]);
        if (count($rows) > $limit) {
            $out['capped'] = (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE $ready", $readyP) - $limit;
            $rows = array_slice($rows, 0, $limit);
        }
        foreach ($rows as $dev) {
            $r = $this->service->requestScheduledStatus($dev);
            if ($r['ok'] && !isset($r['skipped'])) {
                ++$out['queued'];
            } elseif ($r['ok']) {
                ++$out['already_waiting'];
            } else {
                ++$out['refused'];
                if (($r['code'] ?? '') === 'feature_disabled') {
                    break;   // a switch is off: every other device would be refused the same way
                }
            }
        }

        return $out;
    }
}
