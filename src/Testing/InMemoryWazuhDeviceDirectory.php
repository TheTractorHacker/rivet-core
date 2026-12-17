<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Security\Wazuh\WazuhDeviceCandidate;
use RivetCore\Security\Wazuh\WazuhDeviceDirectory;

/**
 * In-memory {@see WazuhDeviceDirectory} for tests and edition wiring tests; it keeps devices and links per client and refuses to link a device
 * that belongs to another client.
 *
 * @api
 */
final class InMemoryWazuhDeviceDirectory implements WazuhDeviceDirectory
{
    /** @var array<int,array<int,WazuhDeviceCandidate>> client => device id => device */
    private array $devices = [];
    /** @var array<int,array<string,int>> */
    private array $links = [];
    public int $linkCalls = 0;

    /** @param list<string> $ips */
    public function addDevice(int $clientId, int $deviceId, string $hostname, array $ips = []): self
    {
        $this->devices[$clientId][$deviceId] = new WazuhDeviceCandidate($deviceId, $hostname, $ips);

        return $this;
    }

    public function candidates(int $clientId): array
    {
        return array_values($this->devices[$clientId] ?? []);
    }

    public function links(int $clientId): array
    {
        return $this->links[$clientId] ?? [];
    }

    public function link(int $clientId, int $deviceId, string $agentId): void
    {
        if (!isset($this->devices[$clientId][$deviceId])) {
            throw new \InvalidArgumentException('The device does not belong to the client.');
        }
        $this->linkCalls++;
        $this->links[$clientId][$agentId] = $deviceId;
    }
}
