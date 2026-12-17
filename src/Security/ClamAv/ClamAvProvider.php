<?php

declare(strict_types=1);

namespace RivetCore\Security\ClamAv;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\DeployStep;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderHealth;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityProvider;
use RivetCore\Security\Severity;
use RivetCore\Security\UpgradeInfo;

/**
 * ClamAV as a {@see SecurityProvider}: an open source scanner that stays a separate program on each device (GPL: the agent only starts clamscan, clamdscan and
 * freshclam, nothing is linked). It is NOT an EDR: scans are on demand or scheduled, there is no real-time blocking, no behavioural detection and no
 * response beyond moving a file to the agent's quarantine on request.
 *
 * There is no central ClamAV server, so `health($clientId)` summarises the devices. The provider only reads Rivet's own tables (device state and findings it
 * wrote); give it a device state store built WITHOUT an access policy (it answers for Core, which has already checked the ability).
 *
 * @api
 */
final class ClamAvProvider implements SecurityProvider
{
    public function __construct(private readonly Sql $sql, private readonly SecurityDeviceStateStore $states)
    {
    }

    public function id(): string
    {
        return ClamAvProtocol::PROVIDER;
    }

    public function label(): string
    {
        return 'ClamAV';
    }

    public function discover(int $clientId, int $deviceId): ?SecurityDeviceState
    {
        return $this->states->get(null, $clientId, $deviceId, ClamAvProtocol::PROVIDER);
    }

    public function version(int $clientId, ?int $deviceId = null): ?string
    {
        return $deviceId === null ? null : $this->discover($clientId, $deviceId)?->installedVersion;
    }

    public function health(int $clientId, ?int $deviceId = null): ProviderHealth
    {
        $now = new \DateTimeImmutable('@' . $this->sql->time());
        if ($deviceId !== null) {
            $s = $this->discover($clientId, $deviceId);

            return $s === null ? ProviderHealth::unknown('No ClamAV report from this device yet.') : self::deviceHealth($s, $now);
        }
        $all = $this->states->forProvider(null, $clientId, ClamAvProtocol::PROVIDER);
        if ($all === []) {
            return ProviderHealth::unknown('No device has reported ClamAV yet.');
        }
        $bad = 0;
        foreach ($all as $s) {
            if (self::deviceHealth($s, $now)->status !== HealthStatus::Ok) {
                ++$bad;
            }
        }

        return $bad === 0
            ? new ProviderHealth(HealthStatus::Ok, count($all) . ' device(s) report a healthy ClamAV.', $now)
            : new ProviderHealth(HealthStatus::Degraded, "$bad of " . count($all) . ' device(s) need attention (service not running, signatures out of date, or ClamAV missing).', $now);
    }

    /** A device is healthy when ClamAV is installed, its resident services (if any) run and its signatures are no older than three days. */
    public static function deviceHealth(SecurityDeviceState $s, \DateTimeImmutable $now): ProviderHealth
    {
        if ($s->installedVersion === null) {
            return new ProviderHealth(HealthStatus::Down, 'ClamAV is not installed.', $now);
        }
        if ($s->serviceHealth === HealthStatus::Down || $s->serviceHealth === HealthStatus::Degraded) {
            return new ProviderHealth(HealthStatus::Degraded, 'A ClamAV service is not running.', $now);
        }
        $age = $s->signatureAgeSeconds($now);
        if ($age !== null && $age > ClamAvProtocol::SIGNATURES_STALE_AFTER_S) {
            return new ProviderHealth(HealthStatus::Degraded, 'The virus signatures are ' . intdiv($age, 86400) . ' days old.', $now);
        }

        return new ProviderHealth($s->serviceHealth === HealthStatus::Unknown ? HealthStatus::Unknown : HealthStatus::Ok, '', $now);
    }

    public function configSchema(): array
    {
        return ClamAvConfig::schema();
    }

    public function validate(array $config): array
    {
        return ClamAvConfig::validate($config);
    }

    /** Both files, as text. The proxy password is shown masked. */
    public function render(array $config, string $os): string
    {
        $os = strtolower($os);
        if (!in_array($os, ['windows', 'linux', 'macos'], true)) {
            throw new \InvalidArgumentException('Unknown operating system.');
        }
        $out = '';
        foreach (ClamAvConfig::FILES as $file) {
            $own = array_filter($config, static fn (string $k): bool => str_starts_with($k, $file . '.'), ARRAY_FILTER_USE_KEY);
            $out .= ($out === '' ? '' : "\n") . ClamAvConfig::render($file, $own, $os);
        }

        return $out;
    }

    public function deployPlan(string $revisionHash, array $config, int $deviceId): array
    {
        $problems = $this->validate($config);
        if ($problems !== []) {
            throw new \InvalidArgumentException(implode(' ', $problems));
        }
        $steps = [];
        foreach (ClamAvConfig::FILES as $file) {
            $steps[] = new DeployStep('backup', "Keep a copy of the current {$file}.conf", ['file' => $file . '.conf']);
            $steps[] = new DeployStep('write', "Write {$file}.conf for revision " . substr($revisionHash, 0, 12), ['file' => $file . '.conf', 'revision' => substr($revisionHash, 0, 64)]);
            $steps[] = new DeployStep('validate', "Check {$file}.conf with the ClamAV program itself (clamconf)", ['file' => $file . '.conf']);
        }
        $steps[] = new DeployStep('reload', 'Restart the ClamAV services that read the files');
        $steps[] = new DeployStep('verify', 'Ask the device for its ClamAV status', ['job' => ClamAvProtocol::JOB_STATUS]);

        return $steps;
    }

    public function actions(): array
    {
        return ['scan' => 'Scan paths now', 'status' => 'Refresh ClamAV status', 'quarantine' => 'Quarantine a file', 'restore' => 'Restore a quarantined file', 'delete' => 'Delete a quarantined file'];
    }

    public function events(int $clientId, \DateTimeImmutable $since): array
    {
        $utc = new \DateTimeZone('UTC');
        $rows = $this->sql->all('SELECT * FROM security_finding WHERE client_id = ? AND provider = ? AND last_seen >= ? ORDER BY last_seen ASC, id ASC LIMIT 500',
            [$clientId, ClamAvProtocol::PROVIDER, $since->setTimezone($utc)->format('Y-m-d H:i:s')]);
        $out = [];
        foreach ($rows as $r) {
            $out[] = new SecurityFinding(ClamAvProtocol::PROVIDER, (int) $r['client_id'], $r['device_id'] === null ? null : (int) $r['device_id'], Severity::tryFrom((string) $r['severity']) ?? Severity::Info,
                (string) $r['kind'], (string) $r['title'], (string) $r['ref_url'], new \DateTimeImmutable((string) $r['first_seen'], $utc), new \DateTimeImmutable((string) $r['last_seen'], $utc),
                (string) $r['external_id'], FindingStatus::tryFrom((string) $r['status']) ?? FindingStatus::Open, (int) $r['id']);
        }

        return $out;
    }

    public function upgradeInfo(): UpgradeInfo
    {
        // 0.103 is the oldest line still maintained as an LTS; tested against the 1.4 line. Versions end of life upstream are never installed by Rivet.
        return new UpgradeInfo('0.103.0', '1.4.99', null, ['0.100', '0.101', '0.102']);
    }
}
