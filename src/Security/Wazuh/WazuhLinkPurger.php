<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Rmm\Support\Sql;

/**
 * Ends Wazuh agent links, and what was imported through them. A link says "this Wazuh agent is this device"; when the connection that made it is created, removed
 * or pointed at another address, or the agent is gone, the link is wrong. Ending a link also resolves the open and acknowledged Wazuh findings of that agent
 * (`agent:<id>:vulnerability|sca|fim`) for that client, so findings imported through a wrong link stop showing; a finding that is still true is opened again by the
 * next import through a correct link. Never throws: a failure is logged by class name only.
 *
 * @internal
 */
final class WazuhLinkPurger
{
    private const KINDS = ['vulnerability', 'sca', 'fim'];

    public const AUDIT_LINKS_ENDED = 'security.wazuh.links_ended';

    public function __construct(private readonly Sql $sql, private readonly ?\RivetCore\Security\SecurityAudit $audit = null)
    {
    }

    /** Every link of one client. @return int links ended */
    public function purgeClient(int $clientId): int
    {
        return $clientId <= 0 ? 0 : $this->end($this->sql->all('SELECT client_id, agent_id FROM security_wazuh_link WHERE client_id = ?', [$clientId]), true, 'connection_changed');
    }

    /** The links of every client that has no Wazuh connection of its own, i.e. those made under the company-wide one. @return int links ended */
    public function purgeCompanyWide(): int
    {
        return $this->end($this->sql->all("SELECT l.client_id, l.agent_id FROM security_wazuh_link l WHERE NOT EXISTS (SELECT 1 FROM security_integration i WHERE i.client_id = l.client_id AND i.provider = 'wazuh')"), true, 'connection_changed');
    }

    /**
     * Ends these links. `$resolve` false keeps the findings of the agents as they are (an agent that is merely missing from the manager is not evidence that its
     * findings are gone). Every call that ends something is audited (`security.wazuh.links_ended`: client, reason, count and the first agent ids).
     *
     * @param list<string> $agentIds
     * @return int links ended
     */
    public function purgeAgents(int $clientId, array $agentIds, string $reason = 'ended', bool $resolve = true): int
    {
        $rows = [];
        foreach ($agentIds as $id) {
            $rows[] = ['client_id' => $clientId, 'agent_id' => (string) $id];
        }

        return $clientId <= 0 ? 0 : $this->end($rows, $resolve, $reason);
    }

    /** The stored result of the last sync of one connection scope (client id, or 0 for the company-wide connection). */
    public function forgetState(int $scope): void
    {
        try {
            $this->sql->run('DELETE FROM security_wazuh_sync_state WHERE client_id = ?', [$scope]);
        } catch (\Throwable $e) {
            error_log('security wazuh state: ' . get_class($e));
        }
    }

    /**
     * @param list<array<string,mixed>> $rows client_id and agent_id of each link
     */
    private function end(array $rows, bool $resolve, string $reason): int
    {
        $n = 0;
        try {
            $byClient = [];
            foreach ($rows as $r) {
                if (!isset($r['client_id'], $r['agent_id'])) {
                    continue;
                }
                $byClient[(int) $r['client_id']][] = (string) $r['agent_id'];
            }
            $now = $this->sql->utcNow();
            foreach ($byClient as $client => $ids) {
                foreach (array_chunk($ids, 100) as $chunk) {
                    $n += $this->sql->run('DELETE FROM security_wazuh_link WHERE client_id = ? AND agent_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', [$client, ...$chunk]);
                    // the stored list of vulnerable packages of those computers goes with the link (migration 0081; an install that has not run it has nothing to remove)
                    try {
                        (new \RivetCore\Security\Wazuh\Packages\PackageStore($this->sql))->purgeAgents($client, $chunk);
                    } catch (\Throwable $e) {
                        if ($e->getCode() !== 1146 && !str_contains($e->getMessage(), "doesn't exist")) {
                            error_log('security wazuh packages: ' . get_class($e));
                        }
                    }
                    $ext = [];
                    foreach ($chunk as $id) {
                        foreach (self::KINDS as $k) {
                            $ext[] = 'agent:' . $id . ':' . $k;
                        }
                    }
                    if (!$resolve) {
                        // the findings stay as they are, and visible: nothing is resolved from missing data, nothing stays hidden without a link
                        $this->sql->run("UPDATE security_finding SET suspended_at = NULL WHERE client_id = ? AND provider = 'wazuh' AND suspended_at IS NOT NULL AND external_id IN (" . implode(',', array_fill(0, count($ext), '?')) . ')', [$client, ...$ext]);
                        continue;
                    }
                    $this->sql->run(
                        "UPDATE security_finding SET status = 'resolved', status_by = NULL, status_at = ?, suspended_at = NULL WHERE client_id = ? AND provider = 'wazuh' AND status IN ('open','acknowledged','ignored') AND external_id IN (" . implode(',', array_fill(0, count($ext), '?')) . ')',
                        [$now, $client, ...$ext]
                    );
                }
                $this->audit?->record(self::AUDIT_LINKS_ENDED, null, 'client', $client, 'Wazuh agent links ended', ['client_id' => $client, 'reason' => $reason, 'count' => count($ids), 'agent_ids' => array_slice($ids, 0, 50), 'findings_resolved' => $resolve]);
            }
        } catch (\RivetCore\Database\TransactionLostException $e) {
            throw $e;   // the caller's transaction is gone: it must not go on
        } catch (\Throwable $e) {
            error_log('security wazuh links: ' . get_class($e));
        }

        return $n;
    }
}
