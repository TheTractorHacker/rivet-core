<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Security\DeployStep;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderHealth;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityProvider;
use RivetCore\Security\UpgradeInfo;

/**
 * Reference {@see SecurityProvider} for the kit's own tests and for editions' wiring tests: it holds devices, findings and a version in memory and talks to nothing.
 * Add what it should report with {@see addDevice()} and {@see addFinding()}.
 *
 * @api
 */
class InMemorySecurityProvider implements SecurityProvider
{
    /** @var array<string,SecurityDeviceState> key "client:device" */
    private array $devices = [];
    /** @var list<SecurityFinding> */
    private array $findings = [];

    public function __construct(private readonly string $id = 'inmemory', private readonly string $version = '1.2.3')
    {
    }

    public function addDevice(SecurityDeviceState $s): self
    {
        $this->devices[$s->clientId . ':' . $s->deviceId] = $s;

        return $this;
    }

    public function addFinding(SecurityFinding $f): self
    {
        $this->findings[] = $f;

        return $this;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function label(): string
    {
        return 'In-memory provider';
    }

    public function discover(int $clientId, int $deviceId): ?SecurityDeviceState
    {
        return $this->devices["$clientId:$deviceId"] ?? null;
    }

    public function version(int $clientId, ?int $deviceId = null): ?string
    {
        if ($deviceId === null) {
            return $this->version;
        }

        return ($this->devices["$clientId:$deviceId"] ?? null)?->installedVersion;
    }

    public function health(int $clientId, ?int $deviceId = null): ProviderHealth
    {
        if ($deviceId === null) {
            return new ProviderHealth(HealthStatus::Ok, 'reachable');
        }
        $d = $this->devices["$clientId:$deviceId"] ?? null;

        return $d === null ? ProviderHealth::unknown('not installed') : new ProviderHealth($d->serviceHealth);
    }

    public function configSchema(): array
    {
        return [
            'endpoint' => ['type' => 'string', 'required' => true, 'secret' => false, 'label' => 'Endpoint'],
            'api_key' => ['type' => 'string', 'required' => false, 'secret' => true, 'label' => 'API key'],
        ];
    }

    public function validate(array $config): array
    {
        $errors = [];
        if (!isset($config['endpoint']) || !is_string($config['endpoint']) || $config['endpoint'] === '') {
            $errors[] = 'endpoint is required.';
        }

        return $errors;
    }

    public function render(array $config, string $os): string
    {
        return 'endpoint=' . (is_string($config['endpoint'] ?? null) ? $config['endpoint'] : '') . "\nos=" . $os . "\n";
    }

    public function deployPlan(string $revisionHash, array $config, int $deviceId): array
    {
        return [
            new DeployStep('backup', 'Back up the current configuration'),
            new DeployStep('write', 'Write the configuration', ['revision' => $revisionHash]),
            new DeployStep('verify', 'Verify the service and the effective configuration'),
        ];
    }

    public function actions(): array
    {
        return ['scan' => 'Scan now'];
    }

    public function events(int $clientId, \DateTimeImmutable $since): array
    {
        return array_values(array_filter($this->findings, static fn (SecurityFinding $f): bool => $f->clientId === $clientId && $f->lastSeen >= $since));
    }

    public function upgradeInfo(): UpgradeInfo
    {
        return new UpgradeInfo('1.0.0', $this->version, null, ['0.9.0']);
    }
}
