<?php

declare(strict_types=1);

namespace RivetCore\Security;

use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;

/**
 * One health pass for a cron job: asks every enabled provider about every client that has it enabled and stores the answer ({@see SecurityProviderHealthStore}).
 * Does nothing unless `security_config` and `security_providers` are on. A provider that throws is recorded as `down` with a fixed message (an exception text may
 * hold a host or a credential and is never stored). A client whose integration was removed or disabled has its snapshot dropped.
 *
 * A company-wide connection (client_id 0, see {@see SecurityIntegrationStore}) is checked for every client that has no row of its own for the provider: a
 * {@see SharedHealthProvider} is asked once and its answer is stored for each served client (a {@see DetailedSharedHealthProvider} gives the client a general
 * answer, and the full one is stored under client id 0, the connection itself); any other provider is asked per client.
 *
 * @api
 */
final class SecurityHealthMonitor
{
    public function __construct(
        private readonly Sql $sql,
        private readonly RmmSettings $settings,
        private readonly ProviderRegistry $registry,
        private readonly SecurityProviderHealthStore $store,
    ) {
    }

    /** @return array{checked:int,failed:int} */
    public function run(): array
    {
        $out = ['checked' => 0, 'failed' => 0];
        if (!$this->settings->featureOn('security_providers')) {
            return $out;
        }
        $providers = $this->registry->enabled($this->settings->features());
        $seen = [];
        $own = [];   // provider => [client => true]: a client row, enabled or not, overrides the global one
        $global = [];
        foreach ($this->sql->all('SELECT client_id, provider, enabled FROM security_integration ORDER BY client_id, provider LIMIT 5000') as $row) {
            $client = (int) $row['client_id'];
            $id = (string) $row['provider'];
            if ($client === SecurityIntegrationStore::GLOBAL_CLIENT_ID) {
                $global[$id] = (int) $row['enabled'] === 1;
                continue;
            }
            $own[$id][$client] = true;
            $seen[$client . '|' . $id] = true;
            if ((int) $row['enabled'] !== 1 || !isset($providers[$id])) {
                $this->store->forget($client, $id);
                continue;
            }
            $this->check($providers[$id], $client, $out);
        }
        foreach ($global as $id => $enabled) {
            if (!$enabled || !isset($providers[$id])) {
                continue;
            }
            $served = array_values(array_filter($this->servedClients(), static fn (int $c): bool => !isset($own[$id][$c])));
            if ($served === []) {
                continue;
            }
            foreach ($served as $c) {
                $seen[$c . '|' . $id] = true;
            }
            if ($providers[$id] instanceof SharedHealthProvider) {
                $full = $providers[$id] instanceof DetailedSharedHealthProvider ? $this->askFull($providers[$id], $served[0]) : null;
                $health = $full === null ? $this->ask($providers[$id], $served[0], $out) : $providers[$id]->clientView($full);
                foreach ($served as $c) {
                    $this->store->record($c, $id, $health);   // what a client may see of the shared connection
                }
                // the connection itself (client 0): the full answer, for administrators and for the one shared alert
                $this->store->record(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $id, $full ?? $health);
                $seen[SecurityIntegrationStore::GLOBAL_CLIENT_ID . '|' . $id] = true;
                ++$out['checked'];
                continue;
            }
            foreach ($served as $c) {
                $this->check($providers[$id], $c, $out);
            }
        }
        foreach ($this->sql->all('SELECT client_id, provider FROM security_provider_health LIMIT 5000') as $row) {
            if (!isset($seen[(int) $row['client_id'] . '|' . (string) $row['provider']])) {
                $this->store->forget((int) $row['client_id'], (string) $row['provider']);
            }
        }

        return $out;
    }

    /** @param array{checked:int,failed:int} $out */
    private function check(SecurityProvider $provider, int $client, array &$out): void
    {
        $this->store->record($client, $provider->id(), $this->ask($provider, $client, $out));
        ++$out['checked'];
    }

    /** @param array{checked:int,failed:int} $out */
    private function ask(SecurityProvider $provider, int $client, array &$out): ProviderHealth
    {
        try {
            return $provider->health($client);
        } catch (\Throwable) {
            ++$out['failed'];

            return new ProviderHealth(HealthStatus::Down, 'The health check failed.');
        }
    }

    private function askFull(DetailedSharedHealthProvider $provider, int $client): ?ProviderHealth
    {
        try {
            return $provider->sharedHealth($client);
        } catch (\Throwable) {
            return null;
        }
    }

    /** @return list<int> clients with an active enrolled device */
    private function servedClients(): array
    {
        return array_map(static fn (array $r): int => (int) $r['client_id'], $this->sql->all('SELECT DISTINCT client_id FROM endpoint_agent_devices WHERE client_id > 0 AND revoked_at IS NULL AND retired_at IS NULL ORDER BY client_id LIMIT 5000'));
    }
}
