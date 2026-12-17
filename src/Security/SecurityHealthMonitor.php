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
        foreach ($this->sql->all('SELECT client_id, provider, enabled FROM security_integration ORDER BY client_id, provider LIMIT 5000') as $row) {
            $client = (int) $row['client_id'];
            $id = (string) $row['provider'];
            $seen[$client . '|' . $id] = true;
            if ((int) $row['enabled'] !== 1 || !isset($providers[$id])) {
                $this->store->forget($client, $id);
                continue;
            }
            try {
                $health = $providers[$id]->health($client);
            } catch (\Throwable) {
                $health = new ProviderHealth(HealthStatus::Down, 'The health check failed.');
                ++$out['failed'];
            }
            $this->store->record($client, $id, $health);
            ++$out['checked'];
        }
        foreach ($this->sql->all('SELECT client_id, provider FROM security_provider_health LIMIT 5000') as $row) {
            if (!isset($seen[(int) $row['client_id'] . '|' . (string) $row['provider']])) {
                $this->store->forget((int) $row['client_id'], (string) $row['provider']);
            }
        }

        return $out;
    }
}
