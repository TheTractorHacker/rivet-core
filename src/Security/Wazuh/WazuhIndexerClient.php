<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

/**
 * Read-only counts from the Wazuh Indexer's state indices (`wazuh-states-vulnerabilities`, `wazuh-states-sca`, `wazuh-states-fim-files`), grouped per
 * agent with a terms aggregation and `size: 0`: no document is fetched, so nothing of the Wazuh index is copied. HTTP Basic auth, TLS verified.
 *
 * @api
 */
final class WazuhIndexerClient
{
    public const INDEX_VULNERABILITIES = 'wazuh-states-vulnerabilities';
    public const INDEX_SCA = 'wazuh-states-sca';
    public const INDEX_FIM_FILES = 'wazuh-states-fim-files';

    public function __construct(private readonly WazuhConnection $conn, private readonly WazuhTransport $transport)
    {
    }

    /**
     * Vulnerabilities per agent and severity.
     *
     * @param list<string> $agentIds
     * @return array<string,array<string,int>> agent id => lower-case severity => count
     */
    public function vulnerabilitiesBySeverity(array $agentIds): array
    {
        return $this->grouped(self::INDEX_VULNERABILITIES, $agentIds, null, 'vulnerability.severity');
    }

    /**
     * Failed SCA checks per agent (`check.result` equal to `failed`, case-insensitive).
     *
     * @param list<string> $agentIds
     * @return array<string,int>
     */
    public function scaFailedByAgent(array $agentIds): array
    {
        $filter = ['term' => ['check.result' => ['value' => 'failed', 'case_insensitive' => true]]];

        return $this->flat($this->grouped(self::INDEX_SCA, $agentIds, $filter, null));
    }

    /**
     * Files in the FIM state per agent.
     *
     * @param list<string> $agentIds
     * @return array<string,int>
     */
    public function fimFilesByAgent(array $agentIds): array
    {
        return $this->flat($this->grouped(self::INDEX_FIM_FILES, $agentIds, null, null));
    }

    /**
     * @param array<string,array<string,int>> $g
     * @return array<string,int>
     */
    private function flat(array $g): array
    {
        $out = [];
        foreach ($g as $agent => $buckets) {
            $out[$agent] = array_sum($buckets);
        }

        return $out;
    }

    /**
     * @param list<string> $agentIds
     * @param array<string,mixed>|null $filter
     * @return array<string,array<string,int>>
     */
    private function grouped(string $index, array $agentIds, ?array $filter, ?string $subField): array
    {
        $agentIds = array_values(array_unique(array_filter($agentIds, static fn (string $a): bool => preg_match('/^\d{3,}$/D', $a) === 1)));
        if ($agentIds === []) {
            return [];
        }
        if (!$this->conn->hasIndexer()) {
            throw new WazuhException('No Wazuh Indexer is configured.', WazuhException::REFUSED);
        }
        $must = [['terms' => ['wazuh.agent.id' => $agentIds]]];
        if ($filter !== null) {
            $must[] = $filter;
        }
        $agg = ['terms' => ['field' => 'wazuh.agent.id', 'size' => count($agentIds)]];
        if ($subField !== null) {
            $agg['aggs'] = ['sub' => ['terms' => ['field' => $subField, 'size' => 20]]];
        }
        $body = (string) json_encode(['size' => 0, 'track_total_hits' => false, 'query' => ['bool' => ['filter' => $must]], 'aggs' => ['by_agent' => $agg]]);
        $basic = base64_encode((string) $this->conn->indexerUser . ':' . (string) $this->conn->indexerPassword());
        $url = rtrim((string) $this->conn->indexerUrl, '/') . '/' . $index . '/_search';
        $r = $this->transport->send(new WazuhRequest('POST', $url, ['Authorization' => 'Basic ' . $basic, 'Content-Type' => 'application/json', 'Accept' => 'application/json'], $body, $this->conn->caPem, $this->conn->allowedNetworks));
        if ($r->status === 401 || $r->status === 403) {
            throw new WazuhException('The Wazuh Indexer refused the credentials.', WazuhException::AUTH);
        }
        if ($r->status === 404) {
            // a missing index is not "nothing is reported": a newer Wazuh names its indexes differently, and a caller must not resolve anything from that
            throw new WazuhException('The Wazuh Indexer has no such index (HTTP 404).', WazuhException::NOT_FOUND);
        }
        $d = $r->status === 200 ? $r->json() : null;
        $buckets = $d['aggregations']['by_agent']['buckets'] ?? null;
        if (!is_array($buckets)) {
            throw new WazuhException('The Wazuh Indexer answered unexpectedly (HTTP ' . $r->status . ').', WazuhException::PROTOCOL);
        }
        // a search that timed out or lost shards answers 200 with part of the data: that is not "nothing is reported", and must never resolve a finding
        if (($d['timed_out'] ?? false) === true || (int) ($d['_shards']['failed'] ?? 0) > 0) {
            throw new WazuhException('The Wazuh Indexer answered with an incomplete result.', WazuhException::PROTOCOL);
        }
        $out = [];
        foreach ($buckets as $b) {
            if (!is_array($b) || !isset($b['key'])) {
                continue;
            }
            $agent = (string) $b['key'];
            if ($subField === null) {
                $out[$agent] = ['total' => (int) ($b['doc_count'] ?? 0)];
                continue;
            }
            foreach (is_array($b['sub']['buckets'] ?? null) ? $b['sub']['buckets'] : [] as $s) {
                if (is_array($s) && isset($s['key'])) {
                    $k = strtolower((string) $s['key']);
                    $out[$agent][$k] = ($out[$agent][$k] ?? 0) + (int) ($s['doc_count'] ?? 0);
                }
            }
        }

        return $out;
    }
}
