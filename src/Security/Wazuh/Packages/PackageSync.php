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
 * failed, leaves its rows as they were and says why in `security_wazuh_package_state.cut_reason` (`budget`, `cap`, `read_failed`): nothing is marked fixed from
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
     * @param array<string,int> $links agent id => device id of the links that may be read now
     * @param list<array{agent_id:string,device_id:int}> $waiting links that wait for a person: nothing is kept for them
     * @param int $deadline `hrtime(true)` value at which the run must stop
     * @return array{read:int,cut:int,failed:int,left:int,stopped:?string}
     */
    public function run(int $clientId, WazuhConnection $conn, WazuhIndexerClient $indexer, array $links, array $waiting, int $deadline): array
    {
        $out = ['read' => 0, 'cut' => 0, 'failed' => 0, 'left' => 0, 'stopped' => null];
        $key = $conn->identity;
        if ($key === '') {
            return $out;
        }
        $this->store->pruneOrphans($clientId);
        foreach ($waiting as $w) {
            $this->store->purgeDevice($w['device_id']);
        }
        $order = $this->store->dueOrder($clientId, $links);
        $out['left'] = max(0, count($order) - $this->agentsPerRun);
        foreach (array_slice($order, 0, $this->agentsPerRun) as $t) {
            if (hrtime(true) >= $deadline) {
                $out['stopped'] = 'budget';
                $out['left'] = count($order) - $out['read'] - $out['cut'] - $out['failed'];
                break;
            }
            try {
                $rows = $this->readAgent($indexer, $t['agent_id'], $deadline, $reason);
            } catch (WazuhException $e) {
                $this->store->cut($clientId, $t['device_id'], $t['agent_id'], $key, 'read_failed');
                ++$out['failed'];
                if (in_array($e->getCode(), [WazuhException::NOT_FOUND, WazuhException::AUTH, WazuhException::REFUSED], true)) {
                    $out['stopped'] = 'indexer';   // every other computer would fail the same way
                    break;
                }
                continue;
            }
            if ($rows === null) {
                $this->store->cut($clientId, $t['device_id'], $t['agent_id'], $key, (string) $reason);
                ++$out['cut'];
                if ($reason === 'budget') {
                    $out['stopped'] = 'budget';
                    break;
                }
                continue;
            }
            $this->store->replace($clientId, $t['device_id'], $t['agent_id'], $key, $rows);
            ++$out['read'];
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
