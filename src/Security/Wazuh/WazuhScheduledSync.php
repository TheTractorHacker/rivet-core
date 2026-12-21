<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecurityIntegrationStore;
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
 * With a {@see WazuhSyncStateStore} each connection's outcome is stored once per run (client id 0 for the company-wide connection, each agent counted once): the
 * agent counts and the findings read on success, `last_error` (and the attempt time only) on a failure. Without one, {@see WazuhManagement} stores the agent counts
 * itself. Storing never breaks the run.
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
        private readonly ?WazuhSyncStateStore $state = null,
    ) {
    }

    /** @return array{clients:int,linked:int,findings:int,resolved:int,failed:int} */
    public function run(): array
    {
        $out = ['clients' => 0, 'linked' => 0, 'findings' => 0, 'resolved' => 0, 'failed' => 0];
        $record = $this->state === null;   // without a state store of its own the management stores the agent counts
        foreach ($this->sql->all("SELECT client_id FROM security_integration WHERE provider = 'wazuh' AND enabled = 1 AND client_id > 0 ORDER BY client_id LIMIT 1000") as $row) {
            $client = (int) $row['client_id'];
            ++$out['clients'];
            $result = null;
            try {
                $result = $this->management->syncAgents(SecuritySystemActor::instance(), $client, $record);
                $out['linked'] += count($result->linked);
                $health = $this->provider->health($client);
                $read = null;
                if ($health->status === HealthStatus::Ok) {
                    $before = $out['findings'];
                    $this->importFindings($client, $out);
                    $read = $out['findings'] - $before;
                }
                $this->storeSuccess($client, [$client => $result], $read, $health->status === HealthStatus::Ok ? null : $health->message);
            } catch (\Throwable $e) {
                ++$out['failed'];
                error_log('security wazuh sync: ' . get_class($e));   // the class only: nothing the manager sent
                $this->storeFailure($client, $e, $result !== null);
            }
        }
        $served = $this->management->globalScope()?->servedClients() ?? [];
        if ($served !== []) {
            $out['clients'] += count($served);
            $results = [];
            $done = false;
            $note = null;
            try {
                $results = $this->management->syncGlobalAgents(SecuritySystemActor::instance(), $record);
                foreach ($results as $result) {
                    $out['linked'] += count($result->linked);
                }
                $health = $this->provider->health($served[0]);   // one manager: one health answer for all of its clients
                $ok = $health->status === HealthStatus::Ok;
                $note = $ok ? null : $health->message;
                $done = true;
            } catch (\Throwable $e) {
                ++$out['failed'];
                error_log('security wazuh sync: ' . get_class($e));
                $this->storeFailure(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $e, $results !== []);
                $ok = false;
            }
            $before = $out['findings'];
            foreach ($ok ? $served : [] as $client) {
                try {
                    $this->importFindings($client, $out);
                } catch (\Throwable $e) {
                    ++$out['failed'];
                    error_log('security wazuh sync: ' . get_class($e));
                }
            }
            if ($done) {
                $this->storeSuccess(SecurityIntegrationStore::GLOBAL_CLIENT_ID, $results, $ok ? $out['findings'] - $before : null, $note);
            }
        }

        return $out;
    }

    /**
     * Stores one connection's outcome. `$results` is client id => result (several for the company-wide connection): each agent is counted once.
     *
     * @param array<int,WazuhSyncResult> $results
     */
    private function storeSuccess(int $scope, array $results, ?int $findingsRead, ?string $note): void
    {
        if ($this->state === null || $results === []) {
            return;
        }
        $total = 0;
        $matched = [];
        $ambiguous = [];
        $unmatched = 0;
        foreach ($results as $r) {
            $total = max($total, $r->agentsTotal ?? 0);
            foreach ([...$r->alreadyLinked, ...array_keys($r->linked)] as $id) {
                $matched[(string) $id] = true;
            }
            foreach (array_keys($r->ambiguous) as $id) {
                $ambiguous[(string) $id] = true;
            }
            $unmatched = max($unmatched, count($r->unmatched));
        }
        $this->state->recordSuccess($scope, $total, count($matched), count(array_diff_key($ambiguous, $matched)), $unmatched, $findingsRead, $note);
    }

    /** A failed run: the attempt and the error only. After the agents were read (`$agentsRead`) the error is about what came later. */
    private function storeFailure(int $scope, \Throwable $e, bool $agentsRead): void
    {
        $this->state?->recordFailure($scope, $e instanceof WazuhException ? $e->getMessage() : ($agentsRead ? 'The Wazuh findings could not be imported.' : 'The Wazuh sync failed.'));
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
