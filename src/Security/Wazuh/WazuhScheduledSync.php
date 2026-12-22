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
    /** Time one run may spend on reading the vulnerable-packages lists of all its clients (the rest is read by the next run). */
    public const PACKAGE_BUDGET_SECONDS = 90;

    /** A manual sync of one connection is refused when the connection was synced less than this many seconds ago. */
    public const MANUAL_COOLDOWN_SECONDS = 60;

    /** A new agent that took over a computer from one that vanished resolves that agent's findings only after this long (its first scan may not have run yet). */
    public const REPLACEMENT_SECONDS = 86400;

    public function __construct(
        private readonly Sql $sql,
        private readonly WazuhManagement $management,
        private readonly WazuhProvider $provider,
        private readonly SecurityFindingStore $findings,
        private readonly ?WazuhSyncStateStore $state = null,
        private readonly int $manualCooldownSeconds = self::MANUAL_COOLDOWN_SECONDS,
        private readonly ?Packages\PackageSync $packages = null,
        private readonly int $packageBudgetSeconds = self::PACKAGE_BUDGET_SECONDS,
    ) {
    }

    /**
     * The scheduled pass: {@see syncConnection()} for every client with a Wazuh connection of its own and once for the company-wide connection. One connection
     * failing never stops the others.
     *
     * `skipped` counts the connections (or clients of the company-wide one) that were left to a run that was going on: they were not synced this time, which is not a failure.
     *
     * @return array{clients:int,linked:int,findings:int,resolved:int,failed:int,skipped:int}
     */
    public function run(): array
    {
        $out = ['clients' => 0, 'linked' => 0, 'findings' => 0, 'resolved' => 0, 'failed' => 0, 'skipped' => 0];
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

    /** @param array{clients:int,linked:int,findings:int,resolved:int,failed:int,skipped:int} $out */
    private function runOne(SecuritySystemActor $actor, int $clientId, array &$out): void
    {
        try {
            $r = $this->execute($actor, $clientId);
            $out['linked'] += $r['linked'];
            $out['findings'] += $r['findings'];
            $out['resolved'] += $r['resolved'];
            $out['failed'] += $r['failed'];
            $out['skipped'] += $r['skipped'];
        } catch (WazuhException $e) {
            if ($e->getCode() === WazuhException::BUSY) {   // another run of this connection is going on: that one does the work
                ++$out['skipped'];
            } else {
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
     * `skipped` appears only when clients of the company-wide connection were left to a run of their own that was going on; `waiting` only when linked agents were not read because the manager lists another computer under their id.
     *
     * @return array{agents:int,matched:int,findings:int,resolved:int,skipped?:int,waiting?:int,reason?:string}
     * @throws WazuhException when there is no connection or the manager cannot be read
     * @throws \RivetCore\Contracts\AccessDenied when the actor may not manage the client
     */
    public function syncConnection(int|SecuritySystemActor|null $actor, int $clientId): array
    {
        $this->management->assertMaySync($actor, $clientId);   // before anything is claimed or written
        $r = $this->execute($actor, $clientId);
        unset($r['linked'], $r['failed']);
        if ($r['skipped'] === 0) {
            unset($r['skipped']);
        }
        if ($r['waiting'] === 0) {
            unset($r['waiting']);
        }

        return $r;
    }

    /** @return array{agents:int,matched:int,findings:int,resolved:int,linked:int,failed:int,skipped:int,waiting:int,reason?:string} */
    private function execute(int|SecuritySystemActor|null $actor, int $clientId): array
    {
        $global = $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID || ($this->management->globalScope()?->usesGlobal($clientId) ?? false);
        // one lock and one limit per connection and client: a run for one client of the company-wide connection does not hold up another client's, nor the company-wide run
        $part = $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? '0' : ($global ? '0:' . $clientId : (string) $clientId);
        $lock = $this->lockName($part);
        if (!$this->tryLock($lock)) {
            throw new WazuhException('A sync of this connection is already running.', WazuhException::BUSY);
        }
        try {
            if (!$this->claimSlot('wazuh_sync_' . str_replace(':', '_', $part), !$actor instanceof SecuritySystemActor)) {
                throw new WazuhException('This connection was synced less than a minute ago. Try again in a moment.', WazuhException::BUSY);
            }

            return $this->executeLocked($actor, $clientId);
        } finally {
            $this->sql->run('DO RELEASE_LOCK(?)', [$lock]);
        }
    }

    private function lockName(string $part): string
    {
        return 'rivetcore_wazuh_sync:' . (string) $this->sql->val('SELECT DATABASE()') . ':' . $part;
    }

    private function tryLock(string $name): bool
    {
        return (int) $this->sql->val('SELECT GET_LOCK(?, 0)', [$name]) === 1;
    }

    /** Notes that the connection is being synced now; false when a person asks within the cooldown of the last run. */
    private function claimSlot(string $name, bool $manual): bool
    {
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

    /** @return array{agents:int,matched:int,findings:int,resolved:int,linked:int,failed:int,skipped:int,waiting:int,reason?:string} */
    private function executeLocked(int|SecuritySystemActor|null $actor, int $clientId): array
    {
        $record = $this->state === null;   // without a state store of its own the management stores the agent counts
        $res = ['agents' => 0, 'matched' => 0, 'findings' => 0, 'resolved' => 0, 'linked' => 0, 'failed' => 0, 'skipped' => 0, 'waiting' => 0];
        $global = $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID || ($this->management->globalScope()?->usesGlobal($clientId) ?? false);
        $scope = $global ? SecurityIntegrationStore::GLOBAL_CLIENT_ID : $clientId;
        // a run for one client of the company-wide connection never writes the company-wide row: that row is the administrator's run
        $store = !$global || $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID;
        $results = [];
        $import = [];
        $kinds = [];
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
                $res['waiting'] += $r->waiting;   // linked agents the manager lists as another computer now: not read, a run of the whole connection decides
            }
            $hold = $this->management->hold($scope);
            $health = $this->provider->health($probe);   // one manager: one health answer for all of its clients
            $read = null;
            $note = $health->status === HealthStatus::Ok ? null : $health->message;
            if ($res['waiting'] > 0 && $hold === null) {
                $note = ($note === null ? '' : $note . ' ') . $res['waiting'] . ' linked agent(s) are another computer on the manager now and wait for a full sync of the connection.';
            }
            if ($hold !== null) {
                // many links changed at once: nothing is imported or resolved until an administrator accepts it (or the manager is back to what the links say)
                $res['reason'] = 'held';
                $note = 'The manager looks restored or rebuilt: many agents changed at once. Nothing was changed. An administrator has to accept it.';
            } elseif (in_array($health->status, [HealthStatus::Ok, HealthStatus::Degraded], true)) {
                $before = $res['findings'];
                $complete = true;
                $kinds = ['vulnerability' => 'ok', 'sca' => 'ok', 'fim' => 'ok'];
                if ($actor instanceof SecuritySystemActor) {
                    $this->readPackages($import, $global && $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID);   // before the findings, so their text can say which apps need updating
                }
                foreach ($import as $client) {
                    // one client of the company-wide connection at a time, never while that client's own run is going on
                    $clientLock = $global && $clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID ? $this->lockName('0:' . $client) : null;
                    if ($clientLock !== null && !$this->tryLock($clientLock)) {
                        ++$res['skipped'];
                        $complete = false;
                        continue;
                    }
                    try {
                        $complete = $this->importFindings($client, $res, $health->status === HealthStatus::Ok, $kinds) && $complete;
                    } catch (\Throwable $e) {
                        ++$res['failed'];
                        $complete = false;
                        error_log('security wazuh sync: ' . get_class($e));
                    } finally {
                        if ($clientLock !== null) {
                            $this->sql->run('DO RELEASE_LOCK(?)', [$clientLock]);
                        }
                    }
                }
                if ($complete) {
                    $read = $res['findings'] - $before;
                } elseif ($res['skipped'] === 0) {
                    $res['reason'] = 'indexer_unavailable';
                }
            } else {
                $res['reason'] = $health->status === HealthStatus::Down ? 'health_down' : 'health_unknown';
            }
            // what a run did not read because the manager lists another computer under the id of a link: kept for the status page, for each client of the run and for the connection
            foreach ($results as $c => $r) {
                if ($r->waiting > 0 || ($this->state?->waiting((int) $c) ?? 0) > 0) {
                    $this->state?->setWaiting((int) $c, $r->waiting);
                }
            }
            if ($clientId === SecurityIntegrationStore::GLOBAL_CLIENT_ID && ($res['waiting'] > 0 || ($this->state?->waiting(0) ?? 0) > 0)) {
                $this->state?->setWaiting(0, $res['waiting']);
            }
            if ($store) {
                $this->storeSuccess($scope, $results, $read, $note);
                if ($kinds !== []) {
                    $this->state?->recordKinds($scope, $kinds);
                }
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

    /** @var array<int,array{read:int,cut:int,failed:int,left:int,stopped:?string}> client id => what the last run of the package sync did */
    private array $packageRuns = [];

    /**
     * What the last runs did with the vulnerable-packages list, per client (for the status page and tests).
     *
     * @return array<int,array{read:int,cut:int,failed:int,left:int,stopped:?string}>
     */
    public function lastPackageRuns(): array
    {
        return $this->packageRuns;
    }

    /**
     * Reads the package lists of these clients, all in one run with one time budget and one order (oldest read first over all of them). Only the scheduled
     * run does this: a person's "sync now" returns at once and the next scheduled run reads (the page says "is being read"). Never breaks the sync: a package list
     * that cannot be read is shown as it was, with its age.
     *
     * @param list<int> $clients
     */
    private function readPackages(array $clients, bool $lockClients): void
    {
        if ($this->packages === null) {
            return;
        }
        $held = [];
        try {
            $sources = [];
            foreach ($clients as $client) {
                if ($lockClients) {
                    // one client of the company-wide connection at a time, never while that client's own run is going on
                    $name = $this->lockName('0:' . $client);
                    if (!$this->tryLock($name)) {
                        continue;
                    }
                    $held[] = $name;
                }
                $src = $this->provider->packageSource($client);
                if ($src !== null) {
                    $sources[$client] = $src;
                }
            }
            if ($sources === []) {
                return;
            }
            $fresh = [];
            // is the agent still the computer the link was made with? asked again right before rows are replaced (at most every 10 seconds per client)
            $still = function (int $client, string $agentId, int $deviceId) use (&$fresh): bool {
                $now = hrtime(true);
                if (!isset($fresh[$client]) || ($now - $fresh[$client][0]) / 1e9 > 10) {
                    $src = $this->provider->packageSource($client);
                    $fresh[$client] = [$now, $src === null ? [] : $src['links']];
                }

                return ($fresh[$client][1][$agentId] ?? null) === $deviceId;
            };
            $this->packageRuns = $this->packages->runAll($sources, hrtime(true) + $this->packageBudgetSeconds * 1_000_000_000, $still) + $this->packageRuns;
        } catch (\Throwable $e) {
            error_log('security wazuh packages: ' . get_class($e));
        } finally {
            foreach ($held as $name) {
                $this->sql->run('DO RELEASE_LOCK(?)', [$name]);
            }
        }
    }

    /**
     * Imports one client's findings and resolves the ones the manager no longer reports, by kind of finding. A finding is resolved only when all of this holds:
     * the manager's health is `ok`; the read of **its kind** was complete (`ok`, not `index_missing` or `read_failed`); and its agent is present (linked and listed
     * in the last complete agent read), or the computer is linked to another agent that is present and was linked at least a day ago (the agent was replaced; its first scan has run). Missing data never resolves anything.
     * `$kinds` is updated with the first reason a kind was paused (`manager_degraded`, `index_missing`, `read_failed`).
     *
     * @param array{findings:int,resolved:int,...} $out
     * @param array<string,string> $kinds
     * @return bool false when the findings could not be read at all (nothing was changed for this client)
     */
    private function importFindings(int $client, array &$out, bool $healthy, array &$kinds): bool
    {
        $events = $this->provider->queryEvents($client, new \DateTimeImmutable('-1 hour', new \DateTimeZone('UTC')));
        if ($events === null) {
            foreach ($kinds as $k => $v) {
                $kinds[$k] = $v === 'ok' ? 'read_failed' : $v;
            }

            return false;   // the Indexer could not be read (outage, bad credentials, removed): resolve nothing
        }
        $status = $this->provider->lastKindStatus();
        // linked agents the manager lists as another computer now: nothing of them was read, and nothing of theirs is updated or resolved here
        $waitAgents = [];
        $waitDevices = [];
        foreach ($this->provider->lastWaiting() as $w) {
            $waitAgents[$w['agent_id']] = true;
            $waitDevices[$w['device_id']] = true;
        }
        $may = [];
        foreach (['vulnerability', 'sca', 'fim'] as $k) {
            $st = $healthy ? ($status[$k] ?? 'ok') : 'manager_degraded';
            $may[$k] = $st === 'ok';
            if ($st !== 'ok' && ($kinds[$k] ?? 'ok') === 'ok') {
                $kinds[$k] = $st;
            }
        }
        $seen = [];
        foreach ($events as $finding) {
            $this->findings->record($finding);
            $seen[$finding->externalId] = true;
            ++$out['findings'];
        }
        if (!in_array(true, $may, true)) {
            return true;
        }
        $present = [];   // agent id => whether it is listed (not missing)
        $byDevice = [];
        foreach ($this->sql->all('SELECT agent_id, device_id, missing_count, linked_at FROM security_wazuh_link WHERE client_id = ? AND suspended_at IS NULL', [$client]) as $l) {
            $present[(string) $l['agent_id']] = (int) $l['missing_count'] === 0;
            if (isset($waitAgents[(string) $l['agent_id']])) {
                unset($present[(string) $l['agent_id']]);
                continue;
            }
            if ((int) $l['missing_count'] === 0 && strtotime((string) $l['linked_at'] . ' UTC') <= $this->sql->time() - self::REPLACEMENT_SECONDS) {
                $byDevice[(int) $l['device_id']] = true;
            }
        }
        foreach ($this->sql->all("SELECT id, external_id, device_id FROM security_finding WHERE client_id = ? AND provider = 'wazuh' AND status IN ('open','acknowledged') AND suspended_at IS NULL LIMIT 5000", [$client]) as $f) {
            $ext = (string) $f['external_id'];
            if (isset($f['device_id']) && isset($waitDevices[(int) $f['device_id']])) {
                continue;   // not a complete read for this computer
            }
            if (isset($seen[$ext]) || preg_match('/^agent:(.+):(vulnerability|sca|fim)$/D', $ext, $m) !== 1 || !$may[$m[2]]) {
                continue;
            }
            // present agent: its kind was read completely and does not list this. No link any more: only when the same computer is linked to an agent that is present.
            $ok = isset($present[$m[1]]) ? $present[$m[1]] : (isset($f['device_id']) && isset($byDevice[(int) $f['device_id']]));
            if ($ok && $this->findings->setStatus(SecuritySystemActor::instance(), $client, (int) $f['id'], FindingStatus::Resolved)) {
                ++$out['resolved'];
            }
        }

        return true;
    }
}
