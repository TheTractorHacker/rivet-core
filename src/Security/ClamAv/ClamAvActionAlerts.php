<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Rmm\Contracts\RmmBridgeInterface;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\SecurityAudit;

/**
 * The alert for a ClamAV quarantine, restore or delete that did not go through, opened the way {@see \RivetCore\Security\SecurityAlerter} opens one: a row of
 * `security_alert_state` (unique on client, key and episode) is written before the edition's bridge is called ({@see RmmBridgeInterface::openAlert()}, so the
 * edition's alert list, notifications and ticket rules apply), then `rmm.security.alert_opened` is published with the real alert id. Behind the `security_providers`
 * switch, like every Security alert.
 *
 * One alert per subject, not per attempt: the key is `clamav:finding:<id>` for a finding, `clamav:record:<id>` for a held item and `clamav:path:<device>:<sha1 of the path>` for a
 * file without a finding. While an alert of that key is open a failed retry opens nothing. The row has kind `clamav_action`, which the Security alerter leaves
 * alone (so it neither closes it nor takes it for its own alert on the finding: the finding keeps its detection alert). The alert closes ({@see close()}) when a
 * later quarantine, restore or delete of the same subject succeeds, and ({@see closeResolved()}, from `ClamAvService::applyPending()` in the housekeeping pass) when
 * its finding was resolved or ignored. A bridge failure is not recorded as raised.
 *
 * @internal
 */
final class ClamAvActionAlerts
{
    public const KIND_ACTION = 'clamav_action';
    private const PENDING_DELAYS = [60, 300, 900, 3600, 21600];
    private const PENDING_MAX_ATTEMPTS = 20;
    /** Seconds a housekeeping run holds a waiting alert while it opens it. */
    private const PENDING_LEASE = 300;

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly RmmBridgeInterface $bridge,
        private readonly ?RmmEventPublisher $events = null,
        private readonly ?SecurityAudit $audit = null,
    ) {
    }

    public static function findingKey(int $findingId): string
    {
        return 'clamav:finding:' . $findingId;
    }

    public static function recordKey(int $recordId): string
    {
        return 'clamav:record:' . $recordId;
    }

    public static function pathKey(int $deviceId, string $path): string
    {
        return 'clamav:path:' . $deviceId . ':' . sha1($path);
    }

    /**
     * @param array<string,mixed> $dev the device row
     * @param array<string,mixed> $fields fields of the event beyond the common ones
     * @return bool true when a new alert was opened
     */
    public function open(array $dev, string $key, ?int $findingId, string $severity, string $title, array $fields): bool
    {
        try {
            return $this->openNow($dev, $key, $findingId, $severity, $title, $fields, false);
        } catch (\Throwable $e) {
            // Saving the result must not depend on the alert: the host's bridge or the alert table failed, so the alert is kept as a pending row that the housekeeping pass opens later.
            error_log('clamav alerts: open failed, kept pending: ' . get_class($e));
            $this->queue($dev, $key, $findingId, $severity, $title, $fields);

            return false;
        }
    }

    /**
     * A device moved to another client ({@see \RivetCore\Rmm\Device\DeviceService::moveCarriedRows()}, same transaction, after its findings moved): its waiting alerts of
     * the old client are deleted, never carried over. For a finding that moved with the device and is still open a waiting alert is made again for the new client by the
     * normal rule: the same subject key, severity and fixed sentence rebuilt from the finding's own outcome record (no text of the old client). A waiting alert of a file
     * without a finding has nothing to follow and ends.
     */
    public static function moveWaiting(Sql $sql, int $deviceId, int $newClient): void
    {
        $rows = $sql->all('SELECT * FROM clamav_alert_pending WHERE device_id = ? AND client_id <> ?', [$deviceId, $newClient]);
        foreach ($rows as $r) {
            $sql->run('DELETE FROM clamav_alert_pending WHERE client_id = ? AND dedupe_key = ?', [(int) $r['client_id'], (string) $r['dedupe_key']]);
            if ($r['finding_id'] === null) {
                continue;
            }
            $d = $sql->one("SELECT d.outcome, d.outcome_reason, d.links_remaining FROM clamav_finding_detail d JOIN security_finding f ON f.id = d.finding_id
                WHERE f.client_id = ? AND f.id = ? AND f.device_id = ? AND f.status IN ('open','acknowledged') AND d.outcome <> ''", [$newClient, (int) $r['finding_id'], $deviceId]);
            if ($d === null) {
                continue;   // the finding did not move or is done: nothing to alert about
            }
            $sql->run('INSERT IGNORE INTO clamav_alert_pending (client_id, dedupe_key, device_id, finding_id, severity, title, fields_json, created_at, attempts, next_try) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)',
                [$newClient, (string) $r['dedupe_key'], $deviceId, (int) $r['finding_id'], (string) $r['severity'], mb_substr('ClamAV: ' . FindingOutcome::describe((string) $d['outcome'], (string) $d['outcome_reason'], $d['links_remaining'] === null ? null : (int) $d['links_remaining']), 0, 300),
                    (string) $r['fields_json'], $sql->utcNow(), $sql->utcNow()]);
        }
    }

    /**
     * The alerts that could not be opened (see {@see open()}): tried again by the housekeeping pass, spaced out (1, 5, 15, 60 minutes, then every 6 hours), at most 20 times.
     * A subject whose finding was resolved or ignored meanwhile, or whose device is gone, is dropped. Returns how many alerts were opened.
     *
     * @param callable(int):?array<string,mixed> $deviceLookup
     */
    public function openPending(callable $deviceLookup, int $limit = 50): int
    {
        if (!$this->settings->featureOn('security_providers')) {
            return 0;
        }
        $rows = $this->sql->all('SELECT * FROM clamav_alert_pending WHERE next_try <= ? ORDER BY created_at LIMIT ' . max(1, min(200, $limit)), [$this->sql->utcNow()]);
        $n = 0;
        foreach ($rows as $r) {
            $client = (int) $r['client_id'];
            $key = (string) $r['dedupe_key'];
            $dev = $deviceLookup((int) $r['device_id']);
            $finding = $r['finding_id'] === null ? null : (int) $r['finding_id'];
            $gone = $dev === null || (int) $dev['client_id'] !== $client
                || ($finding !== null && $this->sql->val("SELECT COUNT(*) FROM security_finding WHERE client_id = ? AND id = ? AND status NOT IN ('resolved','ignored')", [$client, $finding]) === 0);
            if ($gone || (int) $r['attempts'] >= self::PENDING_MAX_ATTEMPTS) {
                if ($this->sql->run('DELETE FROM clamav_alert_pending WHERE client_id = ? AND dedupe_key = ? AND attempts = ?', [$client, $key, (int) $r['attempts']]) === 1 && !$gone && $this->audit !== null) {
                    try {
                        $this->audit->record('clamav.alert.given_up', null, 'endpoint_agent_device', (int) $r['device_id'], 'A ClamAV alert could not be opened and is not tried again', ['client_id' => $client, 'device_id' => (int) $r['device_id'], 'finding_id' => $finding, 'attempts' => (int) $r['attempts']]);
                    } catch (\Throwable $e) {
                        error_log('clamav alerts: audit failed: ' . get_class($e));
                    }
                }

                continue;
            }
            // One run at a time: the row is claimed by one conditional UPDATE (a lease), and deleted only after the alert is open.
            if ($this->sql->run('UPDATE clamav_alert_pending SET next_try = ? WHERE client_id = ? AND dedupe_key = ? AND attempts = ? AND next_try <= ?', [$this->sql->utcAt(self::PENDING_LEASE), $client, $key, (int) $r['attempts'], $this->sql->utcNow()]) !== 1) {
                continue;
            }
            $fields = json_decode((string) $r['fields_json'], true);
            try {
                $opened = $this->openNow($dev, $key, $finding, (string) $r['severity'], (string) $r['title'], is_array($fields) ? $fields : [], true);
                if ($opened || $this->sql->val('SELECT COUNT(*) FROM security_alert_state WHERE client_id = ? AND dedupe_key = ? AND resolved_at IS NULL AND alert_id > 0', [$client, $key]) > 0) {
                    $this->sql->run('DELETE FROM clamav_alert_pending WHERE client_id = ? AND dedupe_key = ?', [$client, $key]);
                }   // else another run is opening it right now: the row stays and is looked at again after the lease
                $n += $opened ? 1 : 0;
            } catch (\Throwable $e) {
                error_log('clamav alerts: pending open failed: ' . get_class($e));
                $a = (int) $r['attempts'] + 1;
                $this->sql->run('UPDATE clamav_alert_pending SET attempts = ?, next_try = ? WHERE client_id = ? AND dedupe_key = ?', [$a, $this->sql->utcAt(self::PENDING_DELAYS[min($a, count(self::PENDING_DELAYS)) - 1]), $client, $key]);
            }
        }

        return $n;
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $fields
     */
    private function queue(array $dev, string $key, ?int $findingId, string $severity, string $title, array $fields): void
    {
        try {
            $this->sql->run('INSERT IGNORE INTO clamav_alert_pending (client_id, dedupe_key, device_id, finding_id, severity, title, fields_json, created_at, attempts, next_try) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)',
                [(int) $dev['client_id'], $key, (int) $dev['device_id'], $findingId, $severity, mb_substr($title, 0, 300), (string) json_encode($fields), $this->sql->utcNow(), $this->sql->utcAt(self::PENDING_DELAYS[0])]);
        } catch (\Throwable $e) {
            error_log('clamav alerts: could not keep the alert pending: ' . get_class($e));
        }
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $fields
     */
    private function openNow(array $dev, string $key, ?int $findingId, string $severity, string $title, array $fields, bool $fromPending): bool
    {
        if (!$this->settings->featureOn('security_providers')) {
            return false;
        }
        $client = (int) $dev['client_id'];
        if (!$fromPending && $this->sql->val('SELECT COUNT(*) FROM clamav_alert_pending WHERE client_id = ? AND dedupe_key = ?', [$client, $key]) > 0) {
            return false;   // the alert of this subject is already waiting to be opened
        }
        // One alert per subject: an alert of this key is open already. A row whose alert id is still 0 after a minute is the trace of an attempt that ended between writing
        // the row and recording the id: it is completed with the same bridge key (the bridge returns the alert it has for a key, see RmmBridgeInterface::openAlert()).
        $open = $this->sql->one('SELECT episode, alert_id, opened_at FROM security_alert_state WHERE client_id = ? AND dedupe_key = ? AND resolved_at IS NULL ORDER BY episode DESC LIMIT 1', [$client, $key]);
        $integration = $this->settings->integrationId();
        if ($open !== null) {
            if ((int) $open['alert_id'] > 0 || strtotime((string) $open['opened_at'] . ' UTC') > $this->sql->time() - 60) {
                return false;
            }
            $episode = (int) $open['episode'];
        } else {
            $episode = 1 + (int) $this->sql->val('SELECT COALESCE(MAX(episode), 0) FROM security_alert_state WHERE client_id = ? AND dedupe_key = ?', [$client, $key]);
            $inserted = $this->sql->run('INSERT IGNORE INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, finding_id, severity, alert_id, opened_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
                [$client, $key, $episode, self::KIND_ACTION, ClamAvProtocol::PROVIDER, $findingId, $severity, $this->sql->utcNow()]);
            if ($inserted < 1) {
                return false;
            }
        }
        $title = mb_substr($title, 0, 300);
        $assetId = ($dev['asset_id'] ?? null) === null || (int) $dev['asset_id'] <= 0 ? null : (int) $dev['asset_id'];
        try {
            $alertId = $this->bridge->openAlert($integration, 'security:' . $client . ':' . $key . ':' . $episode, $assetId, $client, $severity, mb_substr('Security (clamav): ' . $title, 0, 500),
                ['source' => 'security', 'kind' => 'finding', 'provider' => ClamAvProtocol::PROVIDER, 'finding_id' => $findingId, 'device_id' => (int) $dev['device_id'], 'severity' => $severity === 'error' ? 'high' : 'medium'] + $fields);
        } catch (\Throwable $e) {
            if ($open === null) {
                $this->sql->run('DELETE FROM security_alert_state WHERE client_id = ? AND dedupe_key = ? AND episode = ? AND alert_id = 0', [$client, $key, $episode]);
            }

            throw $e;   // open() keeps the alert pending
        }
        $this->sql->run('UPDATE security_alert_state SET alert_id = ? WHERE client_id = ? AND dedupe_key = ? AND episode = ?', [$alertId, $client, $key, $episode]);
        $this->emit(RmmEvent::SECURITY_ALERT_OPENED, $dev, ['kind' => 'finding', 'provider' => ClamAvProtocol::PROVIDER, 'severity' => $severity, 'alert_id' => $alertId, 'dedupe_key' => $key, 'title' => $title] + $fields);

        return true;
    }

    /**
     * The housekeeping pass: closes the open alerts whose finding was resolved or ignored (or is no longer that client's: a device that moved to another client takes
     * its findings along), and the alerts of a held item or a file whose device now belongs to another client. Returns how many were closed.
     */
    public function closeResolved(int $limit = 100): int
    {
        $limit = max(1, min(500, $limit));
        $rows = $this->sql->all("SELECT s.client_id, s.dedupe_key FROM security_alert_state s LEFT JOIN security_finding f ON f.client_id = s.client_id AND f.id = s.finding_id
            WHERE s.kind = ? AND s.provider = ? AND s.resolved_at IS NULL AND s.alert_id > 0 AND s.finding_id IS NOT NULL AND (f.id IS NULL OR f.status IN ('resolved','ignored')) ORDER BY s.id LIMIT " . $limit, [self::KIND_ACTION, ClamAvProtocol::PROVIDER]);
        $rows = array_merge($rows, $this->sql->all("SELECT s.client_id, s.dedupe_key FROM security_alert_state s JOIN clamav_quarantine q ON q.id = CAST(SUBSTRING_INDEX(s.dedupe_key, ':', -1) AS UNSIGNED)
            JOIN endpoint_agent_devices d ON d.device_id = q.device_id
            WHERE s.kind = ? AND s.provider = ? AND s.resolved_at IS NULL AND s.alert_id > 0 AND s.dedupe_key LIKE 'clamav:record:%' AND d.client_id <> s.client_id ORDER BY s.id LIMIT " . $limit, [self::KIND_ACTION, ClamAvProtocol::PROVIDER]));
        $rows = array_merge($rows, $this->sql->all("SELECT s.client_id, s.dedupe_key FROM security_alert_state s JOIN endpoint_agent_devices d ON d.device_id = CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(s.dedupe_key, ':', 3), ':', -1) AS UNSIGNED)
            WHERE s.kind = ? AND s.provider = ? AND s.resolved_at IS NULL AND s.alert_id > 0 AND s.dedupe_key LIKE 'clamav:path:%' AND d.client_id <> s.client_id ORDER BY s.id LIMIT " . $limit, [self::KIND_ACTION, ClamAvProtocol::PROVIDER]));
        $n = 0;
        foreach ($rows as $r) {
            $n += $this->close((int) $r['client_id'], (string) $r['dedupe_key']) ? 1 : 0;
        }

        return $n;
    }

    /** Closes the open alert of a subject (nothing when there is none). Returns true when an alert was closed. */
    public function close(int $clientId, string $key): bool
    {
        try {
            $this->sql->run('DELETE FROM clamav_alert_pending WHERE client_id = ? AND dedupe_key = ?', [$clientId, $key]);   // a waiting alert of a subject that is done is not opened
        } catch (\Throwable $e) {
            error_log('clamav alerts: pending delete failed: ' . get_class($e));
        }
        $r = $this->sql->one('SELECT id, alert_id, kind FROM security_alert_state WHERE client_id = ? AND dedupe_key = ? AND resolved_at IS NULL AND alert_id > 0 ORDER BY episode DESC LIMIT 1', [$clientId, $key]);
        if ($r === null) {
            return false;
        }
        try {
            $this->bridge->resolveAlert($this->settings->integrationId(), (int) $r['alert_id']);
        } catch (\Throwable $e) {
            error_log('clamav alerts: resolve failed: ' . get_class($e));

            return false;   // stays open; the next success (or the Security alerter, for a finding) closes it
        }
        $this->sql->run('UPDATE security_alert_state SET resolved_at = ? WHERE id = ? AND client_id = ? AND resolved_at IS NULL', [$this->sql->utcNow(), (int) $r['id'], $clientId]);
        $this->emit(RmmEvent::SECURITY_ALERT_RESOLVED, ['device_id' => 0, 'asset_id' => null, 'client_id' => $clientId, 'hostname' => ''],
            ['kind' => 'finding', 'provider' => ClamAvProtocol::PROVIDER, 'alert_id' => (int) $r['alert_id'], 'dedupe_key' => $key]);

        return true;
    }

    /**
     * @param array<string,mixed> $dev
     * @param array<string,mixed> $fields
     */
    private function emit(string $event, array $dev, array $fields): void
    {
        try {
            $this->events?->emit($event, $dev, $fields);
        } catch (\Throwable $e) {
            error_log('clamav alerts: event failed: ' . get_class($e));
        }
    }
}
