<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Security\SecurityIntegrationStore;

/**
 * Resolves a client's connection from {@see SecurityIntegrationStore} (provider `wazuh`): the client's own row, else the company-wide one. Non-secret
 * settings come from the row, the passwords are unsealed for the duration of the call only. A client row that is disabled (or incomplete) means "no Wazuh for
 * this client"; it never falls back to the global connection. `$actorUserId` is the acting user (null for a system actor such as cron); the store enforces `security.manage`.
 *
 * @api
 */
final class StoreWazuhConnectionResolver implements WazuhConnectionResolver, WazuhGlobalScope, WazuhConnectionDiagnostics
{
    public function __construct(private readonly SecurityIntegrationStore $store, private readonly ?int $actorUserId = null)
    {
    }

    public function resolve(int $clientId): ?WazuhConnection
    {
        if ($clientId <= 0) {
            return null;
        }
        $integration = $this->store->forClient($this->actorUserId, $clientId, WazuhProvider::ID);
        if ($integration === null || !$integration->enabled) {
            return null;
        }
        $settings = $integration->settings;
        $rowId = $integration->id;

        return $this->store->withSecretsFor($this->actorUserId, $clientId, WazuhProvider::ID, static fn (array $secrets): ?WazuhConnection => WazuhConnection::fromParts($settings, $secrets, $rowId));
    }

    public function whyMissing(int $clientId): array
    {
        $i = $clientId > 0 ? $this->store->forClient($this->actorUserId, $clientId, WazuhProvider::ID) : null;
        if ($i === null) {
            return [self::NONE, 'Wazuh is not configured for this client.'];
        }
        if (!$i->enabled) {
            return [self::DISABLED, 'The Wazuh connection for this client is switched off.'];
        }

        return [self::INCOMPLETE, 'The Wazuh connection is incomplete: the manager URL, API user and API password are all required' . ($i->isGlobal() ? ' (company-wide connection).' : '.')];
    }

    public function usesGlobal(int $clientId): bool
    {
        return $clientId > 0 && !$this->store->hasOwn($clientId, WazuhProvider::ID) && $this->globalEnabled();
    }

    public function servedClients(): array
    {
        return $this->globalEnabled() ? $this->store->servedClients(WazuhProvider::ID) : [];
    }

    private function globalEnabled(): bool
    {
        return $this->store->globalEnabled(WazuhProvider::ID);
    }
}
