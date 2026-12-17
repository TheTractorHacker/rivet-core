<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Rmm\Support\Sql;

/**
 * Per-device provider state (table `security_device_state`, one row per client, device and provider), tenant-scoped on `client_id`. {@see record()} is the
 * sync's write (no ability check); reads need `security.view`.
 *
 * @api
 */
final class SecurityDeviceStateStore
{
    public const PAGE_MAX = 200;

    private readonly SecurityAccess $access;

    public function __construct(private readonly Sql $sql, ?AccessPolicyInterface $policy = null)
    {
        $this->access = new SecurityAccess($policy);
    }

    public function record(SecurityDeviceState $s): void
    {
        if ($s->clientId <= 0 || $s->deviceId <= 0 || preg_match(ProviderRegistry::TOKEN_RE, $s->provider) !== 1) {
            throw new \InvalidArgumentException('Device state needs a client, a device and a provider token.');
        }
        $this->sql->run(
            'INSERT INTO security_device_state (client_id, device_id, provider, installed_version, service_health, signatures_updated_at, rules_updated_at, last_seen, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) '
            . 'ON DUPLICATE KEY UPDATE installed_version = VALUES(installed_version), service_health = VALUES(service_health), signatures_updated_at = VALUES(signatures_updated_at), rules_updated_at = VALUES(rules_updated_at), last_seen = VALUES(last_seen), updated_at = VALUES(updated_at)',
            [$s->clientId, $s->deviceId, $s->provider, $s->installedVersion === null ? null : mb_substr($s->installedVersion, 0, 64), $s->serviceHealth->value, self::fmt($s->signaturesUpdatedAt), self::fmt($s->rulesUpdatedAt), self::fmt($s->lastSeen), $this->sql->utcNow()]
        );
    }

    public function get(?int $actorUserId, int $clientId, int $deviceId, string $provider): ?SecurityDeviceState
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $row = $this->sql->one('SELECT * FROM security_device_state WHERE client_id = ? AND device_id = ? AND provider = ?', [$clientId, $deviceId, $provider]);

        return $row === null ? null : self::hydrate($row);
    }

    /** @return list<SecurityDeviceState> every provider's state for one device */
    public function forDevice(?int $actorUserId, int $clientId, int $deviceId): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);

        return array_map(self::hydrate(...), $this->sql->all('SELECT * FROM security_device_state WHERE client_id = ? AND device_id = ? ORDER BY provider', [$clientId, $deviceId]));
    }

    /** @return list<SecurityDeviceState> one provider across the client's devices, optionally only those not `ok` */
    public function forProvider(?int $actorUserId, int $clientId, string $provider, bool $unhealthyOnly = false): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $sql = 'SELECT * FROM security_device_state WHERE client_id = ? AND provider = ?' . ($unhealthyOnly ? " AND service_health <> 'ok'" : '') . ' ORDER BY device_id LIMIT 5000';

        return array_map(self::hydrate(...), $this->sql->all($sql, [$clientId, $provider]));
    }

    /**
     * One client's states across its devices, paged (newest report first), optionally one provider and one health. Needs `security.view`. Every row also carries
     * the device's host name; a state whose device is not the client's is never listed.
     *
     * @return array{total:int,rows:list<array{state:SecurityDeviceState,hostname:?string}>}
     */
    public function page(?int $actorUserId, int $clientId, ?string $provider, ?HealthStatus $health, int $limit, int $offset): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $from = ' FROM security_device_state s JOIN endpoint_agent_devices d ON d.device_id = s.device_id AND d.client_id = s.client_id WHERE s.client_id = ?';
        $p = [$clientId];
        if ($provider !== null) {
            $from .= ' AND s.provider = ?';
            $p[] = $provider;
        }
        if ($health !== null) {
            $from .= ' AND s.service_health = ?';
            $p[] = $health->value;
        }
        $total = (int) $this->sql->val('SELECT COUNT(*)' . $from, $p);
        $rows = [];
        foreach ($this->sql->all('SELECT s.*, d.hostname' . $from . ' ORDER BY s.provider, s.device_id LIMIT ' . max(1, min(self::PAGE_MAX, $limit)) . ' OFFSET ' . max(0, $offset), $p) as $r) {
            $rows[] = ['state' => self::hydrate($r), 'hostname' => is_string($r['hostname'] ?? null) ? $r['hostname'] : null];
        }

        return ['total' => $total, 'rows' => $rows];
    }

    /**
     * The dashboard's coverage numbers for one client (same rules as the overview: enrolled devices, not revoked, retired or panel-only). Needs `security.view`.
     *
     * @return array{devices_total:int,devices_covered:int,devices_uncovered:int,percent:?float,by_provider:array<string,int>}
     */
    public function coverage(?int $actorUserId, int $clientId): array
    {
        $this->access->require($actorUserId, SecurityAbility::VIEW, $clientId);
        $live = "d.revoked_at IS NULL AND d.retired_at IS NULL AND d.link_state <> 'panel'";
        $total = (int) $this->sql->val("SELECT COUNT(*) FROM endpoint_agent_devices d WHERE d.client_id = ? AND $live", [$clientId]);
        $covered = min($total, (int) $this->sql->val("SELECT COUNT(DISTINCT s.device_id) FROM security_device_state s JOIN endpoint_agent_devices d ON d.device_id = s.device_id AND d.client_id = s.client_id WHERE s.client_id = ? AND $live", [$clientId]));
        $by = [];
        foreach ($this->sql->all('SELECT provider, COUNT(DISTINCT device_id) AS n FROM security_device_state WHERE client_id = ? GROUP BY provider ORDER BY provider', [$clientId]) as $r) {
            $by[(string) $r['provider']] = (int) $r['n'];
        }

        return ['devices_total' => $total, 'devices_covered' => $covered, 'devices_uncovered' => $total - $covered, 'percent' => $total > 0 ? round(100 * $covered / $total, 1) : null, 'by_provider' => $by];
    }

    private static function fmt(?\DateTimeImmutable $t): ?string
    {
        return $t?->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    /** @param array<string,mixed> $r */
    private static function hydrate(array $r): SecurityDeviceState
    {
        $utc = new \DateTimeZone('UTC');
        $t = static fn (mixed $v): ?\DateTimeImmutable => is_string($v) && $v !== '' ? new \DateTimeImmutable($v, $utc) : null;

        return new SecurityDeviceState(
            (string) $r['provider'],
            (int) $r['client_id'],
            (int) $r['device_id'],
            is_string($r['installed_version'] ?? null) ? $r['installed_version'] : null,
            HealthStatus::tryFrom((string) $r['service_health']) ?? HealthStatus::Unknown,
            $t($r['signatures_updated_at'] ?? null),
            $t($r['rules_updated_at'] ?? null),
            $t($r['last_seen'] ?? null),
        );
    }
}
