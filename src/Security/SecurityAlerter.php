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

    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly RmmBridgeInterface $bridge,
        private readonly ?RmmEventPublisher $events = null,
        private readonly int $maxAgeSeconds = 604800,
    ) {
    }

    /** @return array{opened:int,resolved:int,failed:int} */
    public function run(): array
    {
        $out = ['opened' => 0, 'resolved' => 0, 'failed' => 0];
        if (!$this->settings->featureOn('security_providers')) {
            return $out;
        }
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
                (s.kind = 'finding' AND (f.id IS NULL OR f.status IN ('resolved','ignored') OR f.severity NOT IN ('high','critical')))
                OR (s.kind = 'provider' AND (h.status IS NULL OR h.status NOT IN ('down','degraded'))))
             ORDER BY s.id LIMIT " . self::MAX_PER_RUN
        );
        foreach ($rows as $r) {
            try {
                $this->bridge->resolveAlert($integration, (int) $r['alert_id']);
            } catch (\Throwable $e) {
                error_log('security alerter: resolve failed: ' . get_class($e));
                ++$out['failed'];
                continue;
            }
            $this->sql->run('UPDATE security_alert_state SET resolved_at = ? WHERE id = ? AND client_id = ? AND resolved_at IS NULL', [$this->sql->utcNow(), (int) $r['id'], (int) $r['client_id']]);
            ++$out['resolved'];
            $this->emit(RmmEvent::SECURITY_ALERT_RESOLVED, ['device_id' => 0, 'asset_id' => null, 'client_id' => (int) $r['client_id'], 'hostname' => ''], [
                'kind' => (string) $r['kind'], 'provider' => (string) $r['provider'], 'alert_id' => (int) $r['alert_id'], 'dedupe_key' => (string) $r['dedupe_key'],
            ]);
        }
    }

    /** @param array{opened:int,resolved:int,failed:int} $out */
    private function openFindings(int $integration, array &$out): void
    {
        $rows = $this->sql->all(
            "SELECT f.id, f.client_id, f.provider, f.device_id, f.severity, f.kind, f.title, f.ref_url, d.asset_id, d.hostname
             FROM security_finding f
             LEFT JOIN security_alert_state a ON a.client_id = f.client_id AND a.kind = 'finding' AND a.finding_id = f.id AND a.resolved_at IS NULL
             LEFT JOIN endpoint_agent_devices d ON d.device_id = f.device_id AND d.client_id = f.client_id
             WHERE f.status = 'open' AND f.severity IN ('high','critical') AND f.last_seen >= ? AND a.id IS NULL
               AND NOT EXISTS (SELECT 1 FROM security_integration i WHERE i.provider = f.provider AND i.enabled = 0 AND (i.client_id = f.client_id OR (i.client_id = 0 AND NOT EXISTS (SELECT 1 FROM security_integration o WHERE o.client_id = f.client_id AND o.provider = f.provider))))
             ORDER BY f.id LIMIT " . self::MAX_PER_RUN,
            [$this->sql->utcAt(-$this->maxAgeSeconds)]
        );
        foreach ($rows as $r) {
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

    /** @param array{opened:int,resolved:int,failed:int} $out */
    private function openProviders(int $integration, array &$out): void
    {
        $rows = $this->sql->all(
            "SELECT h.client_id, h.provider, h.status, h.message FROM security_provider_health h
             LEFT JOIN security_alert_state a ON a.client_id = h.client_id AND a.kind = 'provider' AND a.provider = h.provider AND a.resolved_at IS NULL
             WHERE h.status IN ('down','degraded') AND a.id IS NULL
               AND NOT EXISTS (SELECT 1 FROM security_integration i WHERE i.provider = h.provider AND i.enabled = 0 AND (i.client_id = h.client_id OR (i.client_id = 0 AND NOT EXISTS (SELECT 1 FROM security_integration o WHERE o.client_id = h.client_id AND o.provider = h.provider)))) ORDER BY h.client_id, h.provider LIMIT " . self::MAX_PER_RUN
        );
        foreach ($rows as $r) {
            $client = (int) $r['client_id'];
            $msg = mb_substr(trim((string) $r['message']), 0, 300);
            $this->open($integration, $out, [
                'client_id' => $client, 'key' => 'provider:' . $r['provider'], 'kind' => 'provider', 'provider' => (string) $r['provider'], 'finding_id' => null, 'device_id' => null,
                'severity' => $r['status'] === 'down' ? 'error' : 'warning', 'title' => $msg,
                'message' => mb_substr('Security provider ' . $r['provider'] . ' is ' . $r['status'] . ($msg === '' ? '' : ': ' . $msg), 0, 500),
                'asset_id' => null,
                'raw' => ['source' => 'security', 'kind' => 'provider', 'provider' => (string) $r['provider'], 'status' => (string) $r['status']],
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
