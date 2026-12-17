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
}
