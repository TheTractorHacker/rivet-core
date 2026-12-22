<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh\Packages;

use RivetCore\Security\Wazuh\WazuhConnection;
use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhIndexerClient;

/**
 * Fills the stored vulnerable-packages list from the Indexer. It runs only inside the scheduled sync (and "sync now"), never on a page load, and only for the
 * agents that may be read now: the links in force, minus the ones that wait for a person (their rows are removed). A run reads at most {@see AGENTS_PER_RUN}
 * computers of a client, the ones read longest ago first (so 300 computers take 12 runs), one computer at a time in pages of {@see WazuhIndexerClient::vulnerablePackagesPage()},
 * within a time budget given by the caller. A computer's rows are replaced only when its read was complete; a read that ran out of time, rows or pages, or
 * failed, leaves its rows as they were and says why in `security_wazuh_package_state.cut_reason` (`budget`, `cap`, `read_failed`, `not_understood`, `identity`, `gone`): nothing is marked fixed from
 * missing data. A missing or refused Indexer ends the run for the client without touching anything.
 *
 * @internal
 */
final class PackageSync
{
    public const AGENTS_PER_RUN = 25;
    public const PAGE_SIZE = 500;
    /** Rows kept for one computer. More is reported as `cap`. */
    public const MAX_ROWS = 10000;

    public function __construct(private readonly PackageStore $store, private readonly int $agentsPerRun = self::AGENTS_PER_RUN, private readonly int $pageSize = self::PAGE_SIZE, private readonly int $maxRows = self::MAX_ROWS)
    {
    }

    /**
     * One client: {@see runAll()} with only this client.
     *
     * @param array<string,int> $links agent id => device id of the links that may be read now
     * @param list<array{agent_id:string,device_id:int}> $waiting links that wait for a person: nothing is kept for them
     * @param int $deadline `hrtime(true)` value at which the run must stop
     * @param (\Closure(int,string,int):string)|null $stillReadable asked right before a computer's rows are replaced (client, agent id, device id): `same`, `gone`, `different` or `unknown`
     * @return array{read:int,cut:int,failed:int,left:int,stopped:?string}
     */
    public function run(int $clientId, WazuhConnection $conn, WazuhIndexerClient $indexer, array $links, array $waiting, int $deadline, ?\Closure $stillReadable = null): array
    {
        return $this->runAll([$clientId => ['conn' => $conn, 'indexer' => $indexer, 'links' => $links, 'waiting' => $waiting]], $deadline, $stillReadable)[$clientId];
    }

    /**
     * Several clients (the clients of a company-wide connection) share one time budget. The computers of **all** of them are put in one order, never read first
     * and then the ones read longest ago, so with too little time the next run starts where this one stopped and no client is always last. A client reads at
     * most {@see AGENTS_PER_RUN} computers per run. A computer that failed waits longer after each failure ({@see PackageStore::cut()}) and so does not hold up the others.
     *
     * @param array<int,array{conn:WazuhConnection,indexer:WazuhIndexerClient,links:array<string,int>,waiting:list<array{agent_id:string,device_id:int}>}> $sources client id => what {@see \RivetCore\Security\Wazuh\WazuhProvider::packageSource()} gave
     * @param (\Closure(int,string,int):string)|null $stillReadable
     * @return array<int,array{read:int,cut:int,failed:int,left:int,stopped:?string}>
     */
    public function runAll(array $sources, int $deadline, ?\Closure $stillReadable = null): array
    {
        $out = [];
        $targets = [];
        foreach ($sources as $clientId => $src) {
            $out[$clientId] = ['read' => 0, 'cut' => 0, 'failed' => 0, 'left' => 0, 'stopped' => null];
            if ($src['conn']->identity === '') {
                continue;
            }
            $this->store->pruneOrphans($clientId);
            foreach ($src['waiting'] as $w) {
                $this->store->purgeDevice($w['device_id']);
            }
            $order = $this->store->dueOrder($clientId, $src['links']);
            $out[$clientId]['left'] = max(0, count($order) - $this->agentsPerRun);
            foreach (array_slice($order, 0, $this->agentsPerRun) as $pos => $t) {
                $targets[] = $t + ['client' => $clientId, 'pos' => $pos];
            }
        }
        // never read first (the first computer of each client, then the second of each, ...), then the oldest read over all clients
        usort($targets, static fn (array $a, array $b): int => [$a['k'][0], $a['k'][0] === '0' ? 0 : $a['k'], $a['pos'], $a['device_id']] <=> [$b['k'][0], $b['k'][0] === '0' ? 0 : $b['k'], $b['pos'], $b['device_id']]);
        $stopped = [];
        foreach ($targets as $i => $t) {
            $c = $t['client'];
            if (isset($stopped[$c])) {
                ++$out[$c]['left'];
                continue;
            }
            if (hrtime(true) >= $deadline) {
                foreach (array_slice($targets, $i) as $rest) {
                    ++$out[$rest['client']]['left'];
                    $out[$rest['client']]['stopped'] = 'budget';
                }
                break;
            }
            $src = $sources[$c];
            $key = $src['conn']->identity;
            try {
                $rows = $this->readAgent($src['indexer'], $t['agent_id'], $deadline, $reason);
            } catch (WazuhException $e) {
                $this->store->cut($c, $t['device_id'], $t['agent_id'], $key, 'read_failed');
                ++$out[$c]['failed'];
                if (in_array($e->getCode(), [WazuhException::NOT_FOUND, WazuhException::AUTH, WazuhException::REFUSED], true)) {
                    $out[$c]['stopped'] = 'indexer';   // every other computer of this Indexer would fail the same way
                    $stopped[$c] = true;
                }
                continue;
            }
            if ($rows === null) {
                $this->store->cut($c, $t['device_id'], $t['agent_id'], $key, (string) $reason);
                ++$out[$c]['cut'];
                if ($reason === 'budget') {
                    foreach (array_slice($targets, $i + 1) as $rest) {
                        ++$out[$rest['client']]['left'];
                        $out[$rest['client']]['stopped'] = 'budget';
                    }
                    $out[$c]['stopped'] = 'budget';
                    break;
                }
                continue;
            }
            // right before the rows are replaced: is this still the computer the link was made with (a rebuilt manager hands ids out again)?
            $same = $stillReadable === null ? 'same' : $stillReadable($c, $t['agent_id'], $t['device_id']);
            if ($same !== 'same') {
                // `gone`: the manager has no such agent any more, the stored rows stay and nothing is counted as a failure; anything else is not stored
                $this->store->cut($c, $t['device_id'], $t['agent_id'], $key, $same === 'gone' ? 'gone' : 'identity');
                ++$out[$c]['cut'];
                continue;
            }
            if ($this->store->replace($c, $t['device_id'], $t['agent_id'], $key, $rows)) {
                ++$out[$c]['read'];
            } else {
                ++$out[$c]['cut'];   // the link ended while the Indexer was read: nothing is written
            }
        }

        return $out;
    }

    /**
     * @param-out string|null $reason
     * @return list<array<string,mixed>>|null the rows of a complete read, or null (`$reason` says why not)
     */
    private function readAgent(WazuhIndexerClient $indexer, string $agentId, int $deadline, ?string &$reason): ?array
    {
        $rows = [];
        $seen = [];
        $after = null;
        $pages = 0;
        $maxPages = (int) ceil($this->maxRows / max(1, $this->pageSize)) + 2;
        do {
            if (hrtime(true) >= $deadline) {
                $reason = 'budget';

                return null;
            }
            if (++$pages > $maxPages) {
                $reason = 'cap';

                return null;
            }
            $page = $indexer->vulnerablePackagesPage($agentId, $after, $this->pageSize);
            if ($page['skipped'] > 0) {
                $reason = 'not_understood';   // a bucket this version cannot read: the list is not complete, nothing is replaced, nothing looks fixed

                return null;
            }
            foreach ($page['rows'] as $r) {
                $k = $r['type'] . '|' . $r['name'] . '|' . $r['version'];
                if (isset($seen[$k])) {
                    continue;   // two raw values that read the same once cleaned: one row
                }
                $seen[$k] = true;
                $rows[] = $r;
            }
            if (count($rows) > $this->maxRows) {
                $reason = 'cap';

                return null;
            }
            $after = $page['after'];
        } while ($after !== null);
        $reason = null;

        return $rows;
    }
}
