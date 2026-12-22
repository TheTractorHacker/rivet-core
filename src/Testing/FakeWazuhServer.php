<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Security\Wazuh\WazuhException;
use RivetCore\Security\Wazuh\WazuhRequest;
use RivetCore\Security\Wazuh\WazuhResponse;
use RivetCore\Security\Wazuh\WazuhTransport;

/**
 * An in-process fake of a Wazuh 5.x Manager API (JWT login, `GET /`, agents, status summary, groups) and Indexer (`_search` with terms aggregations on the
 * state indices), shaped after the endpoints documented in docs/modules/wazuh.md. No socket is opened: it is a {@see WazuhTransport}, so tests never reach
 * a real Wazuh. It records every request (without header values) so a test can check what was called, and it can expire tokens, refuse credentials or
 * simulate an unreachable or untrusted server.
 *
 * @api
 */
final class FakeWazuhServer implements WazuhTransport
{
    /** @var list<array<string,mixed>> */
    private array $agents = [];
    /** @var array<string,int> */
    private array $groups = ['default' => 0];
    /** @var list<array{agent:string,severity:string,doc?:array{cve:string,score:?float,package:?string,version:string,type:string,condition:?string,category:string,evaluating:bool,detected:string}}> */
    private array $vulns = [];
    /** @var list<array{agent:string,result:string}> */
    private array $sca = [];
    /** @var list<string> */
    private array $fim = [];
    /** @var array<string,true> */
    private array $tokens = [];
    /** @var list<string> "METHOD path" of every request */
    public array $log = [];

    /** How many agent records the manager's agent list answered so far (what a test counts to see how much a caller asked for). */
    public int $agentsReturned = 0;
    public int $logins = 0;
    public ?string $failWith = null; // 'unreachable' or 'tls'
    public ?string $lastCaPem = null;
    /** @var int searches the Indexer part has answered (every kind) */
    public int $searches = 0;
    /** Make the Nth search from now (1 = the next) end with a shard failure, as an Indexer that lost a shard does; null = never. */
    public ?int $failSearchNumber = null;

    /** Package buckets come with a key the reader does not understand (an index mapping that differs from the one it knows). */
    public bool $garbleBuckets = false;

    /** Milliseconds every package search takes (a slow Indexer), 0 = none. */
    public int $packageDelayMs = 0;

    /** Called after every package search was answered, with the agent id (a test changes the manager between the read and the store). */
    public ?\Closure $afterPackageSearch = null;

    public function __construct(
        public string $managerBase = 'https://wazuh.example.test:55000',
        public string $indexerBase = 'https://wazuh.example.test:9200',
        private readonly string $user = 'wazuh-wui',
        private readonly string $password = 'api-pass',
        private readonly string $indexerUser = 'admin',
        private readonly string $indexerPassword = 'idx-pass',
        public string $apiVersion = 'v5.0.0',
    ) {
        $this->addAgent('000', 'wazuh-manager', '127.0.0.1');
    }

    /** @param list<string> $groups */
    public function addAgent(string $id, string $name, string $ip, string $status = 'active', string $version = 'Wazuh v5.0.0', array $groups = ['default'], string $registeredAt = '2026-01-01T00:00:00Z'): self
    {
        $this->agents[] = ['id' => $id, 'name' => $name, 'ip' => $ip, 'registerIP' => $ip, 'status' => $status, 'version' => $version, 'group' => $groups, 'os' => ['name' => 'Ubuntu', 'platform' => 'ubuntu'], 'lastKeepAlive' => '2026-12-16T10:00:00Z', 'dateAdd' => $registeredAt];

        return $this;
    }

    /** Takes an agent off the manager (as if it were deleted there), with whatever the Indexer holds for it. */
    public function removeAgent(string $id): self
    {
        $this->agents = array_values(array_filter($this->agents, static fn (array $a): bool => $a['id'] !== $id));
        $this->vulns = array_values(array_filter($this->vulns, static fn (array $v): bool => $v['agent'] !== $id));
        $this->sca = array_values(array_filter($this->sca, static fn (array $v): bool => $v['agent'] !== $id));
        $this->fim = array_values(array_filter($this->fim, static fn (string $a): bool => $a !== $id));

        return $this;
    }

    /** Forgets what the Indexer reports for one agent, or for every agent (the findings are fixed on the endpoints). */
    public function clearFindings(?string $agent = null): self
    {
        $keep = static fn (string $a): bool => $agent !== null && $a !== $agent;
        $this->vulns = array_values(array_filter($this->vulns, static fn (array $v): bool => $keep($v['agent'])));
        $this->sca = array_values(array_filter($this->sca, static fn (array $v): bool => $keep($v['agent'])));
        $this->fim = array_values(array_filter($this->fim, $keep));

        return $this;
    }

    public function addVulnerability(string $agent, string $severity): self
    {
        $this->vulns[] = ['agent' => $agent, 'severity' => $severity];

        return $this;
    }

    /**
     * One document of `wazuh-states-vulnerabilities` as Wazuh 5.0.0 writes it (strict mapping, `package.*`, `vulnerability.*`, `wazuh.agent.id`): one per CVE and
     * package of an agent. `$package` null is an operating system row (`vulnerability.category` OS, no `package.*`). `$condition` is `vulnerability.scanner.condition`
     * (for example `Fixed in 131.0.1`). Counts in the severity aggregations too.
     */
    public function addVulnerabilityDoc(string $agent, string $cve, string $severity, ?float $score, ?string $package, string $version = '', string $type = 'deb', ?string $condition = null, bool $evaluating = false, string $detectedAt = '2026-12-01T10:00:00Z'): self
    {
        $this->vulns[] = ['agent' => $agent, 'severity' => $severity, 'doc' => ['cve' => $cve, 'score' => $score, 'package' => $package, 'version' => $version, 'type' => $type, 'condition' => $condition,
            'category' => $package === null ? 'OS' : 'Packages', 'evaluating' => $evaluating, 'detected' => $detectedAt]];

        return $this;
    }

    public function addScaCheck(string $agent, string $result): self
    {
        $this->sca[] = ['agent' => $agent, 'result' => $result];

        return $this;
    }

    public function addFimFile(string $agent): self
    {
        $this->fim[] = $agent;

        return $this;
    }

    /** @return list<string> group names */
    public function groupNames(): array
    {
        return array_keys($this->groups);
    }

    /** @return list<string> the groups of an agent */
    public function agentGroups(string $id): array
    {
        foreach ($this->agents as $a) {
            if ($a['id'] === $id) {
                return $a['group'];
            }
        }

        return [];
    }

    /** Makes every issued token invalid (as after a security config change). */
    public function expireTokens(): void
    {
        $this->tokens = [];
    }

    public function send(WazuhRequest $request): WazuhResponse
    {
        $this->log[] = $request->method . ' ' . (string) preg_replace('#^https://[^/]+#', '', $request->url);
        $this->lastCaPem = $request->caPem;
        if ($this->failWith === 'unreachable') {
            throw new WazuhException('The Wazuh server could not be reached.', WazuhException::UNREACHABLE);
        }
        if ($this->failWith === 'tls') {
            throw new WazuhException('TLS verification failed: the certificate is not trusted or does not match the host.', WazuhException::TLS);
        }
        $p = parse_url($request->url);
        $origin = ($p['scheme'] ?? '') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '');
        $path = $p['path'] ?? '/';
        parse_str($p['query'] ?? '', $q);
        $auth = $request->headers()['Authorization'] ?? '';
        if ($origin === $this->indexerBase) {
            return $this->indexer($request, $path, $auth);
        }
        if ($origin !== $this->managerBase) {
            throw new WazuhException('The Wazuh server could not be reached.', WazuhException::UNREACHABLE);
        }
        if ($path === '/security/user/authenticate' && $request->method === 'POST') {
            if ($auth !== 'Basic ' . base64_encode($this->user . ':' . $this->password)) {
                return new WazuhResponse(401, '{"title":"Unauthorized","detail":"Invalid credentials"}');
            }
            $this->logins++;
            $tok = 'eyJhbGciOiJFUzUxMiJ9.' . rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=') . '.' . rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '=');
            $this->tokens[$tok] = true;
            if (($q['raw'] ?? '') === 'true') {
                return new WazuhResponse(200, $tok);
            }

            return new WazuhResponse(200, (string) json_encode(['data' => ['token' => $tok], 'error' => 0]));
        }
        if (!str_starts_with($auth, 'Bearer ') || !isset($this->tokens[substr($auth, 7)])) {
            return new WazuhResponse(401, '{"title":"Unauthorized","detail":"Invalid token"}');
        }

        return $this->manager($request, $path, $q);
    }

    /** @param array<string,mixed> $q */
    private function manager(WazuhRequest $r, string $path, array $q): WazuhResponse
    {
        if ($path === '/' && $r->method === 'GET') {
            return $this->ok(['title' => 'Wazuh API REST', 'api_version' => $this->apiVersion, 'revision' => '1', 'license_name' => 'GPL 2.0', 'license_url' => 'https://example.test/', 'hostname' => 'wazuh', 'timestamp' => '2026-12-16T10:00:00Z']);
        }
        if ($path === '/agents' && $r->method === 'GET') {
            $limit = max(1, min(500, (int) ($q['limit'] ?? 500)));
            $offset = max(0, (int) ($q['offset'] ?? 0));
            $all = $this->agents;
            if (isset($q['agents_list'])) {
                $want = explode(',', (string) $q['agents_list']);
                $all = array_values(array_filter($all, static fn (array $a): bool => in_array((string) ($a['id'] ?? ''), $want, true)));
            }
            $page = array_slice($all, $offset, $limit);
            $this->agentsReturned += count($page);
            if (isset($want)) {
                $have = array_map(static fn (array $a): string => (string) ($a['id'] ?? ''), $all);
                $missing = array_values(array_diff($want, $have));
                if ($missing !== []) {
                    // as Wazuh 5.0.0 answers for ids it does not know (framework/wazuh/agent.py get_agents adds WazuhResourceNotFound 1701 as a failed item): 200, error 1 when nothing was found
                    return new WazuhResponse(200, (string) json_encode(['data' => ['affected_items' => $page, 'total_affected_items' => count($all), 'total_failed_items' => count($missing), 'failed_items' => [['error' => ['code' => 1701, 'message' => 'Agent does not exist', 'remediation' => 'Please, use GET /agents to find all available agents'], 'id' => $missing]]], 'error' => $page === [] ? 1 : 2, 'message' => $page === [] ? 'Could not find any agent' : 'Some agents were not found']));
                }
            }

            return $this->items($page, count($all));
        }
        if ($path === '/agents/summary/status' && $r->method === 'GET') {
            $c = ['active' => 0, 'disconnected' => 0, 'never_connected' => 0, 'pending' => 0, 'total' => 0];
            foreach ($this->agents as $a) {
                $c[$a['status']] = ($c[$a['status']] ?? 0) + 1;
                $c['total']++;
            }

            return new WazuhResponse(200, (string) json_encode(['data' => ['connection' => $c], 'error' => 0]));
        }
        if ($path === '/groups' && $r->method === 'GET') {
            $items = [];
            foreach ($this->groups as $name => $_) {
                $count = 0;
                foreach ($this->agents as $a) {
                    $count += in_array($name, $a['group'], true) ? 1 : 0;
                }
                $items[] = ['name' => $name, 'count' => $count];
            }

            return $this->items($items, count($items));
        }
        if ($path === '/groups' && $r->method === 'POST') {
            $b = json_decode((string) $r->body, true);
            $name = is_array($b) && is_string($b['group_id'] ?? null) ? $b['group_id'] : '';
            if (preg_match('/^[A-Za-z0-9_.-]{1,128}$/D', $name) !== 1 || isset($this->groups[$name])) {
                return new WazuhResponse(400, '{"title":"Bad Request","detail":"invalid or existing group"}');
            }
            $this->groups[$name] = 0;

            return new WazuhResponse(200, '{"message":"Group created","error":0}');
        }
        if ($r->method === 'PUT' && preg_match('#^/agents/(\d{3,})/group/([^/]+)$#D', $path, $m) === 1) {
            $group = rawurldecode($m[2]);
            if (!isset($this->groups[$group])) {
                return new WazuhResponse(404, '{"title":"Not Found","detail":"group does not exist"}');
            }
            foreach ($this->agents as $i => $a) {
                if ($a['id'] === $m[1]) {
                    $this->agents[$i]['group'] = array_values(array_unique([...$a['group'], $group]));

                    return $this->items([$m[1]], 1);
                }
            }

            return new WazuhResponse(404, '{"title":"Not Found","detail":"agent does not exist"}');
        }

        return new WazuhResponse(404, '{"title":"Not Found"}');
    }

    private function indexer(WazuhRequest $r, string $path, string $auth): WazuhResponse
    {
        if ($auth !== 'Basic ' . base64_encode($this->indexerUser . ':' . $this->indexerPassword)) {
            return new WazuhResponse(401, '{"error":"Unauthorized"}');
        }
        if ($r->method !== 'POST' || preg_match('#^/(wazuh-states-[a-z-]+)/_search$#D', $path, $m) !== 1) {
            return new WazuhResponse(404, '{"error":"no such index"}');
        }
        $b = json_decode((string) $r->body, true);
        ++$this->searches;
        $shardFailure = false;
        if ($this->failSearchNumber !== null && --$this->failSearchNumber <= 0) {
            $this->failSearchNumber = null;
            $shardFailure = true;
        }
        if (isset($b['aggs']['pkgs']['composite']) && $m[1] === 'wazuh-states-vulnerabilities') {
            if ($this->packageDelayMs > 0) {
                usleep($this->packageDelayMs * 1000);
            }
            $one = $this->packages($b, $shardFailure);
            if ($this->afterPackageSearch !== null) {
                ($this->afterPackageSearch)((string) ($b['query']['bool']['filter'][0]['term']['wazuh.agent.id'] ?? ''));
            }

            return $one;
        }
        $ids = $b['query']['bool']['filter'][0]['terms']['wazuh.agent.id'] ?? [];
        $sub = $b['aggs']['by_agent']['aggs']['sub']['terms']['field'] ?? null;
        $failedOnly = isset($b['query']['bool']['filter'][1]['term']['check.result']);
        $rows = match ($m[1]) {
            'wazuh-states-vulnerabilities' => array_map(static fn (array $v): array => ['agent' => $v['agent'], 'sub' => $v['severity']], $this->vulns),
            'wazuh-states-sca' => array_map(static fn (array $v): array => ['agent' => $v['agent'], 'sub' => $v['result']], array_values(array_filter($this->sca, static fn (array $s): bool => !$failedOnly || strtolower($s['result']) === 'failed'))),
            'wazuh-states-fim-files' => array_map(static fn (string $a): array => ['agent' => $a, 'sub' => ''], $this->fim),
            default => null,
        };
        if ($rows === null) {
            return new WazuhResponse(404, '{"error":"no such index"}');
        }
        $by = [];
        foreach ($rows as $row) {
            if (is_array($ids) && in_array($row['agent'], $ids, true)) {
                $by[$row['agent']][$row['sub']] = ($by[$row['agent']][$row['sub']] ?? 0) + 1;
            }
        }
        $buckets = [];
        foreach ($by as $agent => $subs) {
            $bucket = ['key' => (string) $agent, 'doc_count' => array_sum($subs)];
            if ($sub !== null) {
                $bucket['sub'] = ['buckets' => array_map(static fn ($k, $n): array => ['key' => (string) $k, 'doc_count' => $n], array_keys($subs), array_values($subs))];
            }
            $buckets[] = $bucket;
        }

        return new WazuhResponse(200, (string) json_encode(['took' => 1, 'hits' => ['hits' => []], 'aggregations' => ['by_agent' => ['buckets' => $buckets]]]));
    }

    /**
     * The composite aggregation of {@see \RivetCore\Security\Wazuh\WazuhIndexerClient::vulnerablePackagesPage()}, worked out over the documents added with
     * {@see addVulnerabilityDoc()}: buckets by (package name, version, type), missing values first, paged by `after`.
     *
     * @param array<string,mixed> $b
     */
    private function packages(array $b, bool $shardFailure): WazuhResponse
    {
        $agent = (string) ($b['query']['bool']['filter'][0]['term']['wazuh.agent.id'] ?? '');
        $c = $b['aggs']['pkgs']['composite'];
        $size = max(1, (int) ($c['size'] ?? 10));
        $after = $c['after'] ?? null;
        $groups = [];
        foreach ($this->vulns as $v) {
            if ($v['agent'] === $agent && isset($v['doc'])) {
                $d = $v['doc'];
                $key = [$d['package'], $d['package'] === null ? null : $d['version'], $d['package'] === null ? null : $d['type']];
                $groups[json_encode($key)]['key'] = $key;
                $groups[json_encode($key)]['docs'][] = $v;
            }
        }
        $cmp = static function (array $x, array $y): int {
            foreach ([0, 1, 2] as $i) {
                if ($x[$i] === $y[$i]) {
                    continue;
                }

                return $x[$i] === null ? -1 : ($y[$i] === null ? 1 : strcmp((string) $x[$i], (string) $y[$i]));
            }

            return 0;
        };
        $keys = array_values($groups);
        usort($keys, static fn (array $x, array $y): int => $cmp($x['key'], $y['key']));
        if (is_array($after)) {
            $a = [$after['name'] ?? null, $after['version'] ?? null, $after['type'] ?? null];
            $keys = array_values(array_filter($keys, static fn (array $g): bool => $cmp($g['key'], $a) > 0));
        }
        $page = array_slice($keys, 0, $size);
        $buckets = [];
        foreach ($page as $g) {
            $docs = $g['docs'];
            $ok = array_values(array_filter($docs, static fn (array $v): bool => !$v['doc']['evaluating']));
            $sev = [];
            $scores = [];
            foreach ($ok as $v) {
                $sev[$v['severity']] = ($sev[$v['severity']] ?? 0) + 1;
                if ($v['doc']['score'] !== null) {
                    $scores[] = $v['doc']['score'];
                }
            }
            $cves = [];
            foreach ($docs as $v) {
                $cves[$v['doc']['cve']] = max($cves[$v['doc']['cve']] ?? -1.0, (float) ($v['doc']['score'] ?? 0));
            }
            arsort($cves);
            $cond = [];
            $cat = [];
            $seen = null;
            foreach ($docs as $v) {
                if ($v['doc']['condition'] !== null) {
                    $cond[$v['doc']['condition']] = ($cond[$v['doc']['condition']] ?? 0) + 1;
                }
                $cat[$v['doc']['category']] = ($cat[$v['doc']['category']] ?? 0) + 1;
                $seen = $seen === null || $v['doc']['detected'] < $seen ? $v['doc']['detected'] : $seen;
            }
            $buckets[] = [
                'key' => $this->garbleBuckets ? ['package_name' => $g['key'][0]] : ['name' => $g['key'][0], 'version' => $g['key'][1], 'type' => $g['key'][2]],
                'doc_count' => count($docs),
                'ok' => ['doc_count' => count($ok), 'sev' => ['buckets' => array_map(static fn ($k, $n): array => ['key' => (string) $k, 'doc_count' => $n], array_keys($sev), array_values($sev))], 'score' => ['value' => $scores === [] ? null : max($scores)]],
                'evaluating' => ['doc_count' => count($docs) - count($ok)],
                'cve_n' => ['value' => count($cves)],
                'cves' => ['buckets' => array_map(static fn ($k): array => ['key' => (string) $k, 'doc_count' => 1], array_slice(array_keys($cves), 0, (int) ($b['aggs']['pkgs']['aggs']['cves']['terms']['size'] ?? 25)))],
                'cond' => ['buckets' => array_map(static fn ($k, $n): array => ['key' => (string) $k, 'doc_count' => $n], array_keys($cond), array_values($cond))],
                'seen' => ['value_as_string' => $seen],
                'cat' => ['buckets' => array_map(static fn ($k, $n): array => ['key' => (string) $k, 'doc_count' => $n], array_keys($cat), array_values($cat))],
            ];
        }
        $last = $page === [] ? null : end($buckets)['key'];

        return new WazuhResponse(200, (string) json_encode(['took' => 1, 'timed_out' => false, '_shards' => ['total' => 1, 'successful' => $shardFailure ? 0 : 1, 'failed' => $shardFailure ? 1 : 0],
            'hits' => ['hits' => []], 'aggregations' => ['pkgs' => ['after_key' => $last, 'buckets' => $buckets]]]));
    }

    /** @param array<string,mixed> $data */
    private function ok(array $data): WazuhResponse
    {
        return new WazuhResponse(200, (string) json_encode(['data' => $data, 'error' => 0]));
    }

    /** @param list<mixed> $items */
    private function items(array $items, int $total): WazuhResponse
    {
        return $this->ok(['affected_items' => $items, 'total_affected_items' => $total, 'total_failed_items' => 0, 'failed_items' => []]);
    }
}
