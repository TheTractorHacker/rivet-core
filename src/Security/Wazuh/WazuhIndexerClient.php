<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Security\Wazuh\Packages\PackageRows;
use RivetCore\Security\Wazuh\Packages\PackageText;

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
        $d = $this->post($index, ['size' => 0, 'track_total_hits' => false, 'query' => ['bool' => ['filter' => $must]], 'aggs' => ['by_agent' => $agg]]);
        $buckets = $d['aggregations']['by_agent']['buckets'] ?? null;
        if (!is_array($buckets)) {
            throw new WazuhException('The Wazuh Indexer answered unexpectedly.', WazuhException::PROTOCOL);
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

    /**
     * One search. Throws for bad credentials, a missing index, an unexpected answer, a search that timed out or lost shards (a partial answer is never "nothing
     * is reported").
     *
     * @param array<string,mixed> $body
     * @return array<string,mixed>
     */
    private function post(string $index, array $body): array
    {
        if (!$this->conn->hasIndexer()) {
            throw new WazuhException('No Wazuh Indexer is configured.', WazuhException::REFUSED);
        }
        $basic = base64_encode((string) $this->conn->indexerUser . ':' . (string) $this->conn->indexerPassword());
        $url = rtrim((string) $this->conn->indexerUrl, '/') . '/' . $index . '/_search';
        $r = $this->transport->send(new WazuhRequest('POST', $url, ['Authorization' => 'Basic ' . $basic, 'Content-Type' => 'application/json', 'Accept' => 'application/json'], (string) json_encode($body), $this->conn->caPem, $this->conn->allowedNetworks));
        if ($r->status === 401 || $r->status === 403) {
            throw new WazuhException('The Wazuh Indexer refused the credentials.', WazuhException::AUTH);
        }
        if ($r->status === 404) {
            // a missing index is not "nothing is reported": a newer Wazuh names its indexes differently, and a caller must not resolve anything from that
            throw new WazuhException('The Wazuh Indexer has no such index (HTTP 404).', WazuhException::NOT_FOUND);
        }
        $d = $r->status === 200 ? $r->json() : null;
        if (!is_array($d) || !isset($d['aggregations'])) {
            throw new WazuhException('The Wazuh Indexer answered unexpectedly (HTTP ' . $r->status . ').', WazuhException::PROTOCOL);
        }
        if (($d['timed_out'] ?? false) === true || (int) ($d['_shards']['failed'] ?? 0) > 0) {
            throw new WazuhException('The Wazuh Indexer answered with an incomplete result.', WazuhException::PROTOCOL);
        }

        return $d;
    }

    /**
     * One page of the vulnerable packages of one agent, as `size` composite buckets (computer, package name, version, type; OS rows have no package fields and
     * are one bucket). Per bucket: the CVE count, the ids of the worst CVEs (at most {@see PackageRows::MAX_CVES}), the severities and the highest score of the
     * CVEs that are evaluated, how many are still under evaluation, and the scanner's conditions. Nothing is fetched as a document. The Wazuh 5.0.0 index
     * `wazuh-states-vulnerabilities` (strict mapping, `vulnerability.*`, `package.*`, `wazuh.agent.id`) has no field for the fixed version: `scanner.condition`
     * ("Fixed in <version>") is the only source, see {@see PackageText::fixedIn()}.
     *
     * @param array<string,mixed>|null $after the `after_key` of the page before
     * @return array{rows:list<array<string,mixed>>,after:?array<string,mixed>,skipped:int} `skipped` counts the buckets that were not understood: a read with any of them is not a complete read
     * @throws WazuhException
     */
    public function vulnerablePackagesPage(string $agentId, ?array $after, int $size = 500): array
    {
        if (preg_match('/^\d{3,}$/D', $agentId) !== 1) {
            return ['rows' => [], 'after' => null, 'skipped' => 0];
        }
        $composite = [
            'size' => max(10, min(1000, $size)),
            'sources' => [
                ['name' => ['terms' => ['field' => 'package.name', 'missing_bucket' => true]]],
                ['version' => ['terms' => ['field' => 'package.version', 'missing_bucket' => true]]],
                ['type' => ['terms' => ['field' => 'package.type', 'missing_bucket' => true]]],
            ],
        ];
        if ($after !== null) {
            $composite['after'] = $after;
        }
        $notEvaluating = ['bool' => ['must_not' => [['term' => ['vulnerability.under_evaluation' => true]]]]];
        $body = [
            'size' => 0, 'track_total_hits' => false, 'timeout' => '20s',
            'query' => ['bool' => ['filter' => [['term' => ['wazuh.agent.id' => $agentId]]]]],
            'aggs' => ['pkgs' => ['composite' => $composite, 'aggs' => [
                'ok' => ['filter' => $notEvaluating, 'aggs' => ['sev' => ['terms' => ['field' => 'vulnerability.severity', 'size' => 10]], 'score' => ['max' => ['field' => 'vulnerability.score.base']]]],
                'evaluating' => ['filter' => ['term' => ['vulnerability.under_evaluation' => true]]],
                'cve_n' => ['cardinality' => ['field' => 'vulnerability.id', 'precision_threshold' => 3000]],
                'cves' => ['terms' => ['field' => 'vulnerability.id', 'size' => PackageRows::MAX_CVES, 'order' => ['top' => 'desc']], 'aggs' => ['top' => ['max' => ['field' => 'vulnerability.score.base']]]],
                'cond' => ['terms' => ['field' => 'vulnerability.scanner.condition', 'size' => 50]],
                'seen' => ['min' => ['field' => 'vulnerability.detected_at']],
                'cat' => ['terms' => ['field' => 'vulnerability.category', 'size' => 4]],
            ]]],
        ];
        $d = $this->post(self::INDEX_VULNERABILITIES, $body);
        $agg = $d['aggregations']['pkgs'] ?? null;
        if (!is_array($agg) || !is_array($agg['buckets'] ?? null)) {
            throw new WazuhException('The Wazuh Indexer answered unexpectedly.', WazuhException::PROTOCOL);
        }
        $rows = [];
        $skipped = 0;
        foreach ($agg['buckets'] as $b) {
            $row = is_array($b) ? PackageRows::fromBucket($b) : null;
            if ($row !== null) {
                $rows[] = $row;
            } else {
                ++$skipped;
            }
        }
        $next = $agg['after_key'] ?? null;

        return ['rows' => $rows, 'skipped' => $skipped, 'after' => count($agg['buckets']) < $composite['size'] || !is_array($next) ? null : $next];
    }
}
