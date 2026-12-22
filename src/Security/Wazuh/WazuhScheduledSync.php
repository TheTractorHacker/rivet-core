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
    /** A manual sync of one connection is refused when the connection was synced less than this many seconds ago. */
    public const MANUAL_COOLDOWN_SECONDS = 60;

    public function __construct(
        private readonly Sql $sql,
        private readonly WazuhManagement $management,
        private readonly WazuhProvider $provider,
        private readonly SecurityFindingStore $findings,
        private readonly ?WazuhSyncStateStore $state = null,
        private readonly int $manualCooldownSeconds = self::MANUAL_COOLDOWN_SECONDS,
    ) {
    }

    /**
     * The scheduled pass: {@see syncConnection()} for every client with a Wazuh connection of its own and once for the company-wide connection. One connection
     * failing never stops the others.
     *
     * @return array{clients:int,linked:int,findings:int,resolved:int,failed:int}
     */
    public function run(): array
    {
        $out = ['clients' => 0, 'linked' => 0, 'findings' => 0, 'resolved' => 0, 'failed' => 0];
        $system = SecuritySystemActor::instance();
        foreach ($this->sql->all("SELECT client_id FROM security_integration WHERE provider = 'wazuh' AND enabled = 1 AND client_id > 0 ORDER BY client_id LIMIT 1000") as $row) {
            ++$out['clients'];
            $this->runOne($system, (int) $row['client_id'], $out);
        }
        $served = $this->management->globalScope()?->servedClients() ?? [];
        if ($served !== []) {
            $out['clients'] += count($served);
            $this->runOne($system, SecurityIntegrationStore::GLOBAL_CLIENT_ID, $out);
        }

        return $out;
    }

    /** @param array{clients:int,linked:int,findings:int,resolved:int,failed:int} $out */
    private function runOne(SecuritySystemActor $actor, int $clientId, array &$out): void
    {
        try {
            $r = $this->execute($actor, $clientId);
            $out['linked'] += $r['linked'];
            $out['findings'] += $r['findings'];
            $out['resolved'] += $r['resolved'];
            $out['failed'] += $r['failed'];
        } catch (WazuhException $e) {
            if ($e->getCode() !== WazuhException::BUSY) {   // another run of this connection is going on: that one does the work
                ++$out['failed'];
                error_log('security wazuh sync: ' . get_class($e));
            }
        } catch (\Throwable $e) {
            ++$out['failed'];
            error_log('security wazuh sync: ' . get_class($e));   // the class only: nothing the manager sent
        }
    }

    /**
     * Syncs one connection now: reads its health, matches the agents to devices, imports the findings of the linked agents and resolves those the manager no longer
     * reports, and stores the outcome (health answer into `security_wazuh_sync_state`, agent counts, findings read). This is what the scheduler runs for each
     * connection, so a manual "sync now" and the cron do the same.
     *
     * `$clientId` 0 is the company-wide connection (every client it serves; needs `security.manage` on each of them), a client id is that client: its own
     * connection, or, when it has none, the company-wide one restricted to this client (its agents are matched and its findings imported, nobody else's).
     * The actor needs `security.manage` on the client; the system actor is accepted.
     *
     * One sync of a connection runs at a time (a named database lock per connection, shared with the scheduled run), and a person's request is refused with
     * {@see WazuhException::BUSY} when the same connection was synced less than {@see MANUAL_COOLDOWN_SECONDS} ago, by anyone. The scheduled pass is not refused for that,
     * only skipped while a run of the same connection is going on.
     *
     * Findings are imported while the manager's health is `ok` or `degraded` (a manager newer than the tested version is only degraded), but a finding that the
     * manager no longer reports is resolved only when the health is `ok` and the read was complete. They are skipped, and nothing is resolved, when it is `down` or `unknown`, when the Indexer is missing or could not be read completely; `reason` then says why:
     * `health_down`, `health_unknown` or `indexer_unavailable`. A read that failed never resolves an existing finding.
     *
     * Result: `agents` the manager's agents (for a client that uses the company-wide connection: the agents linked to that client, never the fleet),
     * `matched` the agents linked to a device, `findings` the findings read, `resolved` the findings that were resolved, and `reason` only when findings were not read.
     *
     * @return array{agents:int,matched:int,findings:int,resolved:int,reason?:string}
     * @throws WazuhException when there is no connection or the manager cannot be read
     * @throws \RivetCore\Contracts\AccessDenied when the actor may not manage the client
     */
    public function syncConnection(int|SecuritySystemActor|null $actor, int $clientId): array
    {
        $this->management->assertMaySync($actor, $clientId);   // before anything is claimed or written
        $r = $this->execute($actor, $clientId);
        unset($r['linked'], $r['failed']);

        return $r;
    }

    /** @return array{agents:int,matched:int,findings:int,resolved:int,linked:int,failed:int,reason?:string} */
    private function execute(int|SecuritySystemActor|null $actor, int $clientId): array
    {
        $global = $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID || ($this->management->globalScope()?->usesGlobal($clientId) ?? false);
        $scope = $global ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId;
        $lock = 'rivetcore_wazuh_sync:' . (string) $this->sql->val('SELECT DATABASE()') . ':' . $scope;
        if ((int) $this->sql->val('SELECT GET_LOCK(?, 0)', [$lock]) !== 1) {
            throw new WazuhException('A sync of this connection is already running.', WazuhException::BUSY);
        }
        try {
            if (!$this->claimSlot($scope, !$actor instanceof SecuritySystemActor)) {
                throw new WazuhException('This connection was synced less than a minute ago. Try again in a moment.', WazuhException::BUSY);
            }

            return $this->executeLocked($actor, $clientId);
        } finally {
            $this->sql->run('DO RELEASE_LOCK(?)', [$lock]);
        }
    }

    /** Notes that the connection is being synced now; false when a person asks within the cooldown of the last run. */
    private function claimSlot(int $scope, bool $manual): bool
    {
        $name = 'wazuh_sync_' . $scope;
        $now = $this->sql->utcNow();
        if (!$manual || $this->manualCooldownSeconds <= 0) {
            $this->sql->run('INSERT INTO security_job_run (name, last_run_at) VALUES (?, ?) ON DUPLICATE KEY UPDATE last_run_at = VALUES(last_run_at)', [$name, $now]);

            return true;
        }
        if ($this->sql->run('UPDATE security_job_run SET last_run_at = ? WHERE name = ? AND last_run_at <= ?', [$now, $name, $this->sql->utcAt(-$this->manualCooldownSeconds)]) === 1) {
            return true;
        }

        return $this->sql->run('INSERT IGNORE INTO security_job_run (name, last_run_at) VALUES (?, ?)', [$name, $now]) === 1;
    }

    /** @return array{agents:int,matched:int,findings:int,resolved:int,linked:int,failed:int,reason?:string} */
    private function executeLocked(int|SecuritySystemActor|null $actor, int $clientId): array
    {
        $record = $this->state === null;   // without a state store of its own the management stores the agent counts
        $system = SecuritySystemActor::instance();
        $res = ['agents' => 0, 'matched' => 0, 'findings' => 0, 'resolved' => 0, 'linked' => 0, 'failed' => 0];
        $global = $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID || ($this->management->globalScope()?->usesGlobal($clientId) ?? false);
        $scope = $global ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId;
        // a run for one client of the company-wide connection never writes the company-wide row: that row is the administrator's run
        $store = !$global || $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID;
        $results = [];
        $import = [];
        try {
            if ($clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID) {
                $results = $this->management->syncGlobalAgents($actor, $record);
                $import = array_keys($results);
                $probe = $import[0] ?? 0;
            } else {
                $results = [$clientId => $this->management->syncAgents($actor, $clientId, $record)];
                $import = [$clientId];
                $probe = $clientId;
            }
            foreach ($results as $r) {
                $res['linked'] += count($r->linked);
            }
            $health = $this->provider->health($probe);   // one manager: one health answer for all of its clients
            $read = null;
            if (in_array($health->status, [HealthStatus::Ok, HealthStatus::Degraded], true)) {
                $before = $res['findings'];
                $complete = true;
                foreach ($import as $client) {
                    try {
                        $complete = $this->importFindings($client, $res, $health->status === HealthStatus::Ok) && $complete;
                    } catch (\Throwable $e) {
                        ++$res['failed'];
                        $complete = false;
                        error_log('security wazuh sync: ' . get_class($e));
                    }
                }
                if ($complete) {
                    $read = $res['findings'] - $before;
                } else {
                    $res['reason'] = 'indexer_unavailable';
                }
            } else {
                $res['reason'] = $health->status === HealthStatus::Down ? 'health_down' : 'health_unknown';
            }
            if ($store) {
                $this->storeSuccess($scope, $results, $read, $health->status === HealthStatus::Ok ? null : $health->message);
            }
        } catch (\Throwable $e) {
            if ($store) {
                $this->storeFailure($scope, $e, $results !== []);
            }
            throw $e;
        }
        $total = 0;
        $matched = [];
        foreach ($results as $c => $r) {
            $total = max($total, $r->agentsTotal ?? 0);
            foreach ([...$r->alreadyLinked, ...array_keys($r->linked)] as $id) {
                $matched[(string) $id] = true;
            }
        }
        $res['matched'] = count($matched);
        // a client of the company-wide connection learns its own numbers only
        $res['agents'] = $global && $clientId !== SecurityIntegrationStore::GLOBAL_CLIENT_ID ? $res['matched'] : $total;

        return $res;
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

    /**
     * @param array{findings:int,resolved:int,...} $out
     * @return bool false when the findings could not be read (nothing was changed for this client)
     */
    private function importFindings(int $client, array &$out, bool $mayResolve): bool
    {
        $events = $this->provider->queryEvents($client, new \DateTimeImmutable('-1 hour', new \DateTimeZone('UTC')));
        if ($events === null) {
            return false;   // the Indexer could not be read (outage, bad credentials, removed): resolve nothing
        }
        $mayResolve = $mayResolve && $this->provider->lastReadWasComplete();
        $seen = [];
        foreach ($events as $finding) {
            $this->findings->record($finding);
            $seen[$finding->externalId] = true;
            ++$out['findings'];
        }
        if (!$mayResolve) {
            return true;   // a manager that is not plainly healthy (newer than tested, say) may answer differently: what it does not report now is not resolved
        }
        foreach ($this->sql->all("SELECT id, external_id FROM security_finding WHERE client_id = ? AND provider = 'wazuh' AND status IN ('open','acknowledged') AND suspended_at IS NULL LIMIT 5000", [$client]) as $f) {
            if (!isset($seen[(string) $f['external_id']]) && $this->findings->setStatus(SecuritySystemActor::instance(), $client, (int) $f['id'], FindingStatus::Resolved)) {
                ++$out['resolved'];
            }
        }

        return true;
    }
}
