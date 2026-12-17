<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * An existing Rivet device a Wazuh agent may be mapped to: its id, host name and known addresses.
 *
 * @api
 */
final class WazuhDeviceCandidate
{
    /** @param list<string> $ips */
    public function __construct(public readonly int $deviceId, public readonly string $hostname, public readonly array $ips = [])
    {
    }
}
