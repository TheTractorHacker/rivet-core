<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Security\SecurityIntegrationStore;

/**
 * Resolves a client's connection from {@see SecurityIntegrationStore} (provider `wazuh`): non-secret settings from the row, the passwords unsealed for
 * the duration of the call only. `$actorUserId` is the acting user (null for a system actor such as cron); the store enforces `security.manage`.
 *
 * @api
 */
final class StoreWazuhConnectionResolver implements WazuhConnectionResolver
{
    public function __construct(private readonly SecurityIntegrationStore $store, private readonly ?int $actorUserId = null)
    {
    }

    public function resolve(int $clientId): ?WazuhConnection
    {
        if ($clientId <= 0) {
            return null;
        }
        $integration = $this->store->get($this->actorUserId, $clientId, WazuhProvider::ID);
        if ($integration === null || !$integration->enabled) {
            return null;
        }
        $settings = $integration->settings;

        return $this->store->withSecrets($this->actorUserId, $clientId, WazuhProvider::ID, static fn (array $secrets): ?WazuhConnection => WazuhConnection::fromParts($settings, $secrets));
    }
}
