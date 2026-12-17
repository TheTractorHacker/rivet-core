<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * What the edition tells the Wazuh sync about its devices, and where it keeps the agent-to-device link. Core never creates a device: an agent that
 * matches no device stays unmatched. Every method is scoped to one client; an implementation must not return another client's devices or links.
 *
 * @api
 */
interface WazuhDeviceDirectory
{
    /** @return list<WazuhDeviceCandidate> the client's existing devices */
    public function candidates(int $clientId): array;

    /** @return array<string,int> Wazuh agent id => device id, for the client's linked devices */
    public function links(int $clientId): array;

    /** Stores the link (idempotent). The device must belong to the client. */
    public function link(int $clientId, int $deviceId, string $agentId): void;
}
