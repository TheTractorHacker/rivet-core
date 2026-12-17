<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecuritySystemActor;

/**
 * The scheduled Wazuh work for every client with an enabled Wazuh integration: link agents to devices ({@see WazuhManagement::syncAgents()}, acting as the
 * system) and write the findings summary ({@see WazuhProvider::events()}) through {@see SecurityFindingStore::record()}. A finding of the client that the
 * summary no longer reports is resolved, but only after a pass whose manager answered `ok` and whose Indexer query succeeded ({@see WazuhProvider::queryEvents()}; an outage returns an empty summary and must not resolve
 * anything). One client failing never stops the others; nothing a manager returned is logged.
 *
 * A company-wide connection ({@see \RivetCore\Security\SecurityIntegrationStore::GLOBAL_CLIENT_ID}) is one more "manager": its health is read once and its agents
 * are read and matched once across every client it serves ({@see WazuhManagement::syncGlobalAgents()}); each served client's findings are then imported
 * from its own linked agents only (links are disjoint, so no agent is polled twice and no finding is counted for two clients) and stored with that client's id.
 * A client with a row of its own for Wazuh is handled by that row and never by the global one.
 *
 * @api
 */
final class WazuhScheduledSync
{
    public function __construct(
        private readonly Sql $sql,
        private readonly WazuhManagement $management,
        private readonly WazuhProvider $provider,
        private readonly SecurityFindingStore $findings,
    ) {
    }

    /** @return array{clients:int,linked:int,findings:int,resolved:int,failed:int} */
    public function run(): array
    {
        $out = ['clients' => 0, 'linked' => 0, 'findings' => 0, 'resolved' => 0, 'failed' => 0];
        foreach ($this->sql->all("SELECT client_id FROM security_integration WHERE provider = 'wazuh' AND enabled = 1 AND client_id > 0 ORDER BY client_id LIMIT 1000") as $row) {
            $client = (int) $row['client_id'];
            ++$out['clients'];
            try {
                $out['linked'] += count($this->management->syncAgents(SecuritySystemActor::instance(), $client)->linked);
                if ($this->provider->health($client)->status !== HealthStatus::Ok) {
                    continue;
                }
                $this->importFindings($client, $out);
            } catch (\Throwable $e) {
                ++$out['failed'];
                error_log('security wazuh sync: ' . get_class($e));   // the class only: nothing the manager sent
            }
        }
        $served = $this->management->globalScope()?->servedClients() ?? [];
        if ($served !== []) {
            $out['clients'] += count($served);
            try {
                foreach ($this->management->syncGlobalAgents(SecuritySystemActor::instance()) as $result) {
                    $out['linked'] += count($result->linked);
                }
                $ok = $this->provider->health($served[0])->status === HealthStatus::Ok;   // one manager: one health answer for all of its clients
            } catch (\Throwable $e) {
                ++$out['failed'];
                error_log('security wazuh sync: ' . get_class($e));
                $ok = false;
            }
            foreach ($ok ? $served : [] as $client) {
                try {
                    $this->importFindings($client, $out);
                } catch (\Throwable $e) {
                    ++$out['failed'];
                    error_log('security wazuh sync: ' . get_class($e));
                }
            }
        }

        return $out;
    }

    /** @param array{clients:int,linked:int,findings:int,resolved:int,failed:int} $out */
    private function importFindings(int $client, array &$out): void
    {
        $events = $this->provider->queryEvents($client, new \DateTimeImmutable('-1 hour', new \DateTimeZone('UTC')));
        if ($events === null) {
            return;   // the Indexer could not be read (outage, bad credentials, removed): resolve nothing
        }
        $seen = [];
        foreach ($events as $finding) {
            $this->findings->record($finding);
            $seen[$finding->externalId] = true;
            ++$out['findings'];
        }
        foreach ($this->sql->all("SELECT id, external_id FROM security_finding WHERE client_id = ? AND provider = 'wazuh' AND status IN ('open','acknowledged') LIMIT 5000", [$client]) as $f) {
            if (!isset($seen[(string) $f['external_id']]) && $this->findings->setStatus(SecuritySystemActor::instance(), $client, (int) $f['id'], FindingStatus::Resolved)) {
                ++$out['resolved'];
            }
        }
    }
}
