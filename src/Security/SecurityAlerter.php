<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Rmm\Contracts\RmmBridgeInterface;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;

/**
 * Raises alerts for the Security module through the same path as the RMM alerts: the edition's bridge ({@see RmmBridgeInterface::openAlert()} /
 * {@see RmmBridgeInterface::resolveAlert()}, so the edition's notification channels, tickets and escalation apply) and the `rmm.*` event bus
 * ({@see RmmEvent::SECURITY_ALERT_OPENED}, {@see RmmEvent::SECURITY_ALERT_RESOLVED}). Two conditions, both behind the `security_providers` switch (and its parent):
 *
 *  - a finding that is `open` with severity high or critical and was seen in the last `$maxAgeSeconds`;
 *  - a provider connection whose stored health ({@see SecurityProviderHealthStore}) is `down` or `degraded`.
 *
 * Each condition alerts exactly once while it holds: a row of `security_alert_state` (unique on client, key and episode) is written before the bridge is called, so a second run,
 * or a second process, finds it and does nothing. The alert resolves when the condition clears (finding resolved or ignored, provider ok or gone); if the condition comes back it
 * opens a new episode. An acknowledged finding keeps its alert open. A bridge failure is not recorded as raised: the next run tries again. {@see run()} is meant for a cron job.
 *
 * @api
 */
final class SecurityAlerter
{
    public const MAX_PER_RUN = 200;
    /** A provider alert also opens when this many checks failed within {@see SecurityProviderHealthStore::FLAP_WINDOW_SECONDS}, even if none of the last few in a row did. */
    public const FLAP_FAILURES = 5;

    /** A provider connection alerts after this many failed health checks in a row (`security_provider_health.failure_streak`). */
    public const FAILURES_BEFORE_ALERT = 3;

    /** A provider alert that was resolved does not open again for this long, however often the connection flaps. */
    public const REOPEN_COOLDOWN_SECONDS = 3600;

    /** Detections of one grouped provider on one device whose first-seen times fall in the same window of this length share one alert. */
    public const GROUP_WINDOW_SECONDS = 900;

    /** Providers whose detections are alerted per device and window, with the number of files in the alert, not one alert per file. */
    public const GROUPED_PROVIDERS = ['clamav'];

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly RmmBridgeInterface $bridge,
        private readonly ?RmmEventPublisher $events = null,
        private readonly int $maxAgeSeconds = 604800,
        private readonly int $failuresBeforeAlert = self::FAILURES_BEFORE_ALERT,
        private readonly int $reopenCooldownSeconds = self::REOPEN_COOLDOWN_SECONDS,
        private readonly int $groupWindowSeconds = self::GROUP_WINDOW_SECONDS,
        private readonly int $flapFailures = self::FLAP_FAILURES,
    ) {
    }

    /** @return array{opened:int,resolved:int,failed:int} */
    public function run(): array
    {
        $out = ['opened' => 0, 'resolved' => 0, 'failed' => 0];
        if (!$this->settings->featureOn('security_providers')) {
            return $out;
        }
        // Two runs at once (two cron processes, a manual run) would both pick the same candidates: only the one that holds the named lock works.
        $lock = 'rivetcore_security_alerter:' . (string) $this->sql->val('SELECT DATABASE()');
        if ((int) $this->sql->val('SELECT GET_LOCK(?, 0)', [$lock]) !== 1) {
            return $out;
        }
        try {
            return $this->pass($out);
        } finally {
            $this->sql->val('SELECT RELEASE_LOCK(?)', [$lock]);
        }
    }

    /**
     * @param array{opened:int,resolved:int,failed:int} $out
     * @return array{opened:int,resolved:int,failed:int}
     */
    private function pass(array $out): array
    {
        // A row whose alert id never arrived (the process died between the two writes) would block its condition for good: drop it so the next pass retries.
        $this->sql->run('DELETE FROM security_alert_state WHERE alert_id = 0 AND resolved_at IS NULL AND opened_at < ?', [$this->sql->utcAt(-600)]);
        $integration = $this->settings->integrationId();
        $this->resolveCleared($integration, $out);
        $this->openFindings($integration, $out);
        $this->openProviders($integration, $out);

        return $out;
    }

    /** @param array{opened:int,resolved:int,failed:int} $out */
    private function resolveCleared(int $integration, array &$out): void
    {
        $rows = $this->sql->all(
            "SELECT s.id, s.client_id, s.kind, s.provider, s.dedupe_key, s.alert_id FROM security_alert_state s
             LEFT JOIN security_finding f ON s.kind = 'finding' AND f.client_id = s.client_id AND f.id = s.finding_id
             LEFT JOIN security_provider_health h ON s.kind = 'provider' AND h.client_id = s.client_id AND h.provider = s.provider
             WHERE s.resolved_at IS NULL AND s.alert_id > 0 AND (
                (s.kind = 'finding' AND (f.id IS NULL OR (f.suspended_at IS NULL AND (f.status IN ('resolved','ignored') OR f.severity NOT IN ('high','critical')))))
                OR (s.kind = 'provider' AND (h.status IS NULL OR (h.status NOT IN ('down','degraded')
                    AND (h.window_started_at IS NULL OR h.window_started_at < ? OR h.window_failures < ?)))))
             ORDER BY s.id LIMIT " . self::MAX_PER_RUN,
            [$this->sql->utcAt(-SecurityProviderHealthStore::FLAP_WINDOW_SECONDS), max(1, $this->flapFailures)]
        );
        // Findings of one device that were alerted together share one alert: it is resolved with the last of them, the others only close their own row.
        $byAlert = [];
        foreach ($rows as $r) {
            $byAlert[(int) $r['alert_id']][] = $r;
        }
        foreach ($byAlert as $alertId => $members) {
            $ids = array_map(static fn (array $r): int => (int) $r['id'], $members);
            $left = (int) $this->sql->val('SELECT COUNT(*) FROM security_alert_state WHERE alert_id = ? AND resolved_at IS NULL AND id NOT IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', [$alertId, ...$ids]);
            $first = $members[0];
            if ($left === 0) {
                try {
                    $this->bridge->resolveAlert($integration, $alertId);
                } catch (\Throwable $e) {
                    error_log('security alerter: resolve failed: ' . get_class($e));
                    ++$out['failed'];
                    continue;
                }
            }
            foreach ($members as $r) {
                $this->sql->run('UPDATE security_alert_state SET resolved_at = ? WHERE id = ? AND client_id = ? AND resolved_at IS NULL', [$this->sql->utcNow(), (int) $r['id'], (int) $r['client_id']]);
            }
            if ($left === 0) {
                ++$out['resolved'];
                $this->emit(RmmEvent::SECURITY_ALERT_RESOLVED, ['device_id' => 0, 'asset_id' => null, 'client_id' => (int) $first['client_id'], 'hostname' => ''], [
                    'kind' => (string) $first['kind'], 'provider' => (string) $first['provider'], 'alert_id' => $alertId, 'dedupe_key' => (string) $first['dedupe_key'],
                ]);
            }
        }
    }

    /** @param array{opened:int,resolved:int,failed:int} $out */
    private function openFindings(int $integration, array &$out): void
    {
        $rows = $this->sql->all(
            "SELECT f.id, f.client_id, f.provider, f.device_id, f.severity, f.kind, f.title, f.ref_url, f.first_seen, d.asset_id, d.hostname
             FROM security_finding f
             LEFT JOIN security_alert_state a ON a.client_id = f.client_id AND a.kind = 'finding' AND a.finding_id = f.id AND a.resolved_at IS NULL
             LEFT JOIN endpoint_agent_devices d ON d.device_id = f.device_id AND d.client_id = f.client_id
             WHERE f.status = 'open' AND f.suspended_at IS NULL AND f.severity IN ('high','critical') AND f.last_seen >= ? AND a.id IS NULL
               AND NOT EXISTS (SELECT 1 FROM security_integration i WHERE i.provider = f.provider AND i.enabled = 0 AND (i.client_id = f.client_id OR (i.client_id = 0 AND NOT EXISTS (SELECT 1 FROM security_integration o WHERE o.client_id = f.client_id AND o.provider = f.provider))))
             ORDER BY f.id LIMIT " . self::MAX_PER_RUN,
            [$this->sql->utcAt(-$this->maxAgeSeconds)]
        );
        $groups = [];
        $single = [];
        foreach ($rows as $r) {
            if (in_array((string) $r['provider'], self::GROUPED_PROVIDERS, true)) {
                $bucket = intdiv((int) strtotime((string) $r['first_seen'] . ' UTC'), max(1, $this->groupWindowSeconds));
                $groups[(int) $r['client_id'] . '|' . $r['provider'] . '|' . (int) ($r['device_id'] ?? 0) . '|' . $bucket][] = $r;
            } else {
                $single[] = $r;
            }
        }
        foreach ($groups as $members) {
            if (count($members) === 1) {
                $single[] = $members[0];
            } else {
                $this->openGroup($integration, $out, $members);
            }
        }
        usort($single, static fn (array $x, array $y): int => (int) $x['id'] <=> (int) $y['id']);
        foreach ($single as $r) {
            $client = (int) $r['client_id'];
            $key = 'finding:' . (int) $r['id'];
            $dev = $r['device_id'] === null ? null : (int) $r['device_id'];
            $title = mb_substr((string) $r['title'], 0, 300);
            $this->open($integration, $out, [
                'client_id' => $client, 'key' => $key, 'kind' => 'finding', 'provider' => (string) $r['provider'], 'finding_id' => (int) $r['id'], 'device_id' => $dev,
                'severity' => 'error', 'title' => $title,
                'message' => mb_substr('Security ' . $r['severity'] . ' finding (' . $r['provider'] . '): ' . $title, 0, 500),
                'asset_id' => $r['asset_id'] === null ? null : (int) $r['asset_id'],
                'raw' => ['source' => 'security', 'kind' => 'finding', 'provider' => (string) $r['provider'], 'finding_id' => (int) $r['id'], 'finding_kind' => (string) $r['kind'], 'severity' => (string) $r['severity'], 'ref' => (string) $r['ref_url'], 'device_id' => $dev],
                'dev' => ['device_id' => $dev ?? 0, 'asset_id' => $r['asset_id'] === null ? null : (int) $r['asset_id'], 'client_id' => $client, 'hostname' => (string) ($r['hostname'] ?? '')],
            ]);
        }
    }

    /**
     * Several detections of one grouped provider on one device that were first seen in the same window: one alert that says how many there were. Every finding
     * still gets its own `security_alert_state` row (they share the alert id), so none is dropped: a detection that shows up after this alert opened has no row
     * yet and is alerted by the next run, as a group of its own. The alert resolves when the last of its findings is resolved or ignored.
     *
     * @param array{opened:int,resolved:int,failed:int} $out
     * @param list<array<string,mixed>> $members
     */
    private function openGroup(int $integration, array &$out, array $members): void
    {
        $first = $members[0];
        $client = (int) $first['client_id'];
        $now = $this->sql->utcNow();
        $mine = [];
        $worst = 'high';
        foreach ($members as $m) {
            $key = 'finding:' . (int) $m['id'];
            $episode = 1 + (int) $this->sql->val('SELECT COALESCE(MAX(episode), 0) FROM security_alert_state WHERE client_id = ? AND dedupe_key = ?', [$client, $key]);
            $inserted = $this->sql->run(
                'INSERT IGNORE INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, finding_id, severity, alert_id, opened_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
                [$client, $key, $episode, 'finding', $m['provider'], (int) $m['id'], 'error', $now]
            );
            if ($inserted >= 1) {
                $mine[] = ['key' => $key, 'episode' => $episode, 'id' => (int) $m['id']];
                $worst = $m['severity'] === 'critical' ? 'critical' : $worst;
            }
        }
        if ($mine === []) {
            return;
        }
        $n = count($mine);
        $dev = $first['device_id'] === null ? null : (int) $first['device_id'];
        $host = mb_substr((string) ($first['hostname'] ?? ''), 0, 100);
        $title = $n . ' ' . $first['provider'] . ' detections' . ($host === '' ? '' : ' on ' . $host);
        $message = mb_substr('Security ' . $worst . ' findings (' . $first['provider'] . '): ' . $title . ' (' . $n . ' ' . ($n === 1 ? 'file' : 'files') . ')', 0, 500);
        // the alert key carries the first finding of this group and its episode: a detection that comes back after its alert was resolved is a new episode, so a bridge that
        // answers a known key with the old (resolved) alert cannot swallow it
        $anchor = 'findings:' . $first['provider'] . ':' . (int) ($first['device_id'] ?? 0) . ':' . $mine[0]['id'] . ':' . $mine[0]['episode'];
        try {
            $alertId = $this->bridge->openAlert($integration, 'security:' . $client . ':' . $anchor, $first['asset_id'] === null ? null : (int) $first['asset_id'], $client, 'error', $message, [
                'source' => 'security', 'kind' => 'finding', 'provider' => (string) $first['provider'], 'finding_ids' => array_map(static fn (array $m): int => (int) $m['id'], array_slice($members, 0, 50)),
                'count' => $n, 'severity' => $worst, 'device_id' => $dev,
            ]);
        } catch (\Throwable $e) {
            error_log('security alerter: open failed: ' . get_class($e));
            foreach ($mine as $m) {
                $this->sql->run('DELETE FROM security_alert_state WHERE client_id = ? AND dedupe_key = ? AND episode = ? AND alert_id = 0', [$client, $m['key'], $m['episode']]);
            }
            ++$out['failed'];

            return;
        }
        foreach ($mine as $m) {
            $this->sql->run('UPDATE security_alert_state SET alert_id = ? WHERE client_id = ? AND dedupe_key = ? AND episode = ?', [$alertId, $client, $m['key'], $m['episode']]);
        }
        ++$out['opened'];
        $this->emit(RmmEvent::SECURITY_ALERT_OPENED, ['device_id' => $dev ?? 0, 'asset_id' => $first['asset_id'] === null ? null : (int) $first['asset_id'], 'client_id' => $client, 'hostname' => (string) ($first['hostname'] ?? '')], [
            'kind' => 'finding', 'provider' => (string) $first['provider'], 'severity' => 'error', 'alert_id' => $alertId, 'dedupe_key' => $anchor, 'title' => $title, 'count' => $n,
        ]);
    }

    /**
     * A provider connection alerts when its stored health has been `down` or `degraded` for `failuresBeforeAlert` checks in a row and has not been resolved in the last
     * `reopenCooldownSeconds`. A connection shared by several clients (the company-wide one) alerts once, under client 0, and says nothing about fleet totals or versions;
     * the clients that use it get no alert of their own.
     *
     * @param array{opened:int,resolved:int,failed:int} $out
     */
    private function openProviders(int $integration, array &$out): void
    {
        $rows = $this->sql->all(
            "SELECT h.client_id, h.provider, h.status, h.message FROM security_provider_health h
             LEFT JOIN security_alert_state a ON a.client_id = h.client_id AND a.kind = 'provider' AND a.provider = h.provider AND a.resolved_at IS NULL
             WHERE (h.status IN ('down','degraded') OR h.window_failures >= ?) AND a.id IS NULL AND (h.failure_streak >= ? OR (h.window_failures >= ? AND h.window_started_at >= ?))
               AND NOT EXISTS (SELECT 1 FROM security_alert_state r WHERE r.client_id = h.client_id AND r.kind = 'provider' AND r.provider = h.provider AND r.resolved_at > ?)
               AND (h.client_id = 0 OR NOT EXISTS (SELECT 1 FROM security_integration g WHERE g.client_id = 0 AND g.provider = h.provider
                       AND NOT EXISTS (SELECT 1 FROM security_integration o WHERE o.client_id = h.client_id AND o.provider = h.provider)))
               AND NOT EXISTS (SELECT 1 FROM security_integration i WHERE i.provider = h.provider AND i.enabled = 0 AND (i.client_id = h.client_id OR (i.client_id = 0 AND NOT EXISTS (SELECT 1 FROM security_integration o WHERE o.client_id = h.client_id AND o.provider = h.provider)))) ORDER BY h.client_id, h.provider LIMIT " . self::MAX_PER_RUN,
            [max(1, $this->flapFailures), max(1, $this->failuresBeforeAlert), max(1, $this->flapFailures), $this->sql->utcAt(-SecurityProviderHealthStore::FLAP_WINDOW_SECONDS), $this->sql->utcAt(-$this->reopenCooldownSeconds)]
        );
        foreach ($rows as $r) {
            $client = (int) $r['client_id'];
            $shared = $client === SecurityIntegrationStore::GLOBAL_CLIENT_ID;
            // the shared connection's full answer holds fleet totals and the server version: it stays in the health row, never in an alert or a ticket
            $flapping = !in_array($r['status'], ['down', 'degraded'], true);   // answering now, but failing again and again
            $msg = $shared ? '' : mb_substr(trim((string) $r['message']), 0, 300);
            $state = $flapping ? 'failing on and off' : (string) $r['status'];
            $this->open($integration, $out, [
                'client_id' => $client, 'key' => 'provider:' . $r['provider'], 'kind' => 'provider', 'provider' => (string) $r['provider'], 'finding_id' => null, 'device_id' => null,
                'severity' => $r['status'] === 'down' ? 'error' : 'warning', 'title' => $shared ? 'Company-wide ' . $r['provider'] . ' connection ' . $state : ($flapping ? 'Security provider ' . $r['provider'] . ' ' . $state : $msg),
                'message' => mb_substr('Security provider ' . $r['provider'] . ($shared ? ' (company-wide connection)' : '') . ' is ' . $state . ($msg === '' ? '' : ': ' . $msg), 0, 500),
                'asset_id' => null,
                'raw' => ['source' => 'security', 'kind' => 'provider', 'provider' => (string) $r['provider'], 'status' => (string) $r['status'], 'shared' => $shared],
                'dev' => ['device_id' => 0, 'asset_id' => null, 'client_id' => $client, 'hostname' => ''],
            ]);
        }
    }

    /**
     * @param array{opened:int,resolved:int,failed:int} $out
     * @param array<string,mixed> $c
     */
    private function open(int $integration, array &$out, array $c): void
    {
        $client = (int) $c['client_id'];
        $episode = 1 + (int) $this->sql->val('SELECT COALESCE(MAX(episode), 0) FROM security_alert_state WHERE client_id = ? AND dedupe_key = ?', [$client, $c['key']]);
        // The row first: its unique key is the dedupe, so a concurrent run that loses the insert does nothing.
        $inserted = $this->sql->run(
            'INSERT IGNORE INTO security_alert_state (client_id, dedupe_key, episode, kind, provider, finding_id, severity, alert_id, opened_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
            [$client, $c['key'], $episode, $c['kind'], $c['provider'], $c['finding_id'], $c['severity'], $this->sql->utcNow()]
        );
        if ($inserted < 1) {
            return;
        }
        try {
            $alertId = $this->bridge->openAlert($integration, 'security:' . $client . ':' . $c['key'] . ':' . $episode, $c['asset_id'], $client, (string) $c['severity'], (string) $c['message'], (array) $c['raw']);
        } catch (\Throwable $e) {
            error_log('security alerter: open failed: ' . get_class($e));
            $this->sql->run('DELETE FROM security_alert_state WHERE client_id = ? AND dedupe_key = ? AND episode = ? AND alert_id = 0', [$client, $c['key'], $episode]);
            ++$out['failed'];

            return;
        }
        $this->sql->run('UPDATE security_alert_state SET alert_id = ? WHERE client_id = ? AND dedupe_key = ? AND episode = ?', [$alertId, $client, $c['key'], $episode]);
        ++$out['opened'];
        $this->emit(RmmEvent::SECURITY_ALERT_OPENED, (array) $c['dev'], [
            'kind' => $c['kind'], 'provider' => $c['provider'], 'severity' => $c['severity'], 'alert_id' => $alertId, 'dedupe_key' => $c['key'], 'title' => $c['title'],
        ]);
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
            error_log('security alerter: event failed: ' . get_class($e));
        }
    }
}
