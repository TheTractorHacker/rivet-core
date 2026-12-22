<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Contracts\ClockInterface;

/**
 * {@see WazuhManagerApi} over a {@see WazuhTransport}. Logs in with Basic auth on `POST /security/user/authenticate?raw=true`, keeps the JWT in memory
 * until shortly before its 900 s default lifetime ends, and logs in again once on a 401. It never calls the logout endpoint (that revokes every token of
 * the API user, including other consumers'). Credentials and tokens are never put in an exception message.
 *
 * @api
 */
final class WazuhManagerClient implements WazuhManagerApi
{
    private const PAGE = 500;
    /** The most agents one read returns; a list this long may be cut short. */
    public const MAX_AGENTS = 20000;
    private const TOKEN_TTL = 840;

    private ?string $token = null;
    private int $tokenExpires = 0;

    public function __construct(private readonly WazuhConnection $conn, private readonly WazuhTransport $transport, private readonly ?ClockInterface $clock = null)
    {
    }

    public function version(): string
    {
        $d = $this->getJson('/');
        $v = $d['data']['api_version'] ?? null;
        if (!is_string($v) || preg_match('/^v?(\d+\.\d+\.\d+)/', $v, $m) !== 1) {
            throw new WazuhException('The manager did not report a version.', WazuhException::PROTOCOL);
        }

        return $m[1];
    }

    /**
     * Every agent of the manager, read completely or not at all: an answer that carries an error, failed items, no total, a total that is not met by the items
     * read, or more agents than {@see MAX_AGENTS} is a protocol failure, never a shorter list. A caller that ends links or resolves findings from the list
     * can therefore trust it.
     */
    public function agents(): array
    {
        $out = [];
        $seen = 0;
        $total = -1;
        for ($offset = 0; $offset < self::MAX_AGENTS; $offset += self::PAGE) {
            $d = $this->getJson('/agents?limit=' . self::PAGE . '&offset=' . $offset . '&sort=%2Bid');
            $items = $d['data']['affected_items'] ?? null;
            $t = $d['data']['total_affected_items'] ?? null;
            if (!is_array($items) || !is_int($t) || $t < 0 || (int) ($d['error'] ?? 0) !== 0 || !empty($d['data']['failed_items'])) {
                throw new WazuhException('Unexpected or incomplete agent list.', WazuhException::PROTOCOL);
            }
            if ($total >= 0 && $t !== $total) {
                throw new WazuhException('The agent list changed while it was read.', WazuhException::PROTOCOL);
            }
            $total = $t;
            if ($total > self::MAX_AGENTS) {
                throw new WazuhException('The manager has more agents than can be read.', WazuhException::PROTOCOL);
            }
            foreach ($items as $item) {
                ++$seen;
                $a = is_array($item) ? WazuhAgent::fromApi($item) : null;
                if ($a !== null && !$a->isManager()) {
                    $out[$a->id] = $a;
                }
            }
            if ($offset + self::PAGE >= $total) {
                break;
            }
            if ($items === []) {
                throw new WazuhException('The agent list ended early.', WazuhException::PROTOCOL);
            }
        }
        if ($seen < $total) {
            throw new WazuhException('The agent list is incomplete.', WazuhException::PROTOCOL);
        }

        return array_values($out);
    }

    /**
     * One agent by id (`agents_list`): what a caller needs to ask when it only wants to know whether this agent is still the same computer. For an id the
     * manager does not know, Wazuh 5.0.0 answers 200 with `error` 1, no affected items and the id in `failed_items` with code 1701 (`WazuhResourceNotFound`,
     * framework/wazuh/agent.py `get_agents`): that is "no such agent", not a failure. Any other failed item is a failure.
     *
     * @return WazuhAgent|null null when the manager has no such agent
     * @throws WazuhException when the answer is not the one asked for
     */
    public function agent(string $id): ?WazuhAgent
    {
        if (preg_match('/^\d{3,}$/D', $id) !== 1) {
            return null;
        }
        $d = $this->getJson('/agents?agents_list=' . $id . '&limit=2');
        $items = $d['data']['affected_items'] ?? null;
        $failed = $d['data']['failed_items'] ?? [];
        if (!is_array($items) || !is_array($failed) || count($items) > 1) {
            throw new WazuhException('Unexpected agent answer.', WazuhException::PROTOCOL);
        }
        foreach ($failed as $f) {
            if (!is_array($f) || (int) ($f['error']['code'] ?? 0) !== 1701) {
                throw new WazuhException('Unexpected agent answer.', WazuhException::PROTOCOL);
            }
        }
        if ($items === []) {
            if ($failed === [] && (int) ($d['error'] ?? 0) !== 0) {
                throw new WazuhException('Unexpected agent answer.', WazuhException::PROTOCOL);
            }

            return null;   // not on the manager (any more)
        }
        $a = is_array($items[0]) ? WazuhAgent::fromApi($items[0]) : null;
        if ($a === null || $a->id !== $id) {
            throw new WazuhException('Unexpected agent answer.', WazuhException::PROTOCOL);
        }

        return $a;
    }

    public function agentStatusSummary(): array
    {
        $d = $this->getJson('/agents/summary/status');
        $conn = $d['data']['connection'] ?? null;
        if (!is_array($conn)) {
            throw new WazuhException('Unexpected status summary.', WazuhException::PROTOCOL);
        }
        $out = [];
        foreach ($conn as $k => $v) {
            if (is_string($k) && is_int($v)) {
                $out[$k] = $v;
            }
        }

        return $out;
    }

    public function groups(): array
    {
        $out = [];
        for ($offset = 0; $offset < 5000; $offset += 500) {
            $d = $this->getJson('/groups?limit=500&offset=' . $offset);
            $items = $d['data']['affected_items'] ?? null;
            if (!is_array($items)) {
                throw new WazuhException('Unexpected group list.', WazuhException::PROTOCOL);
            }
            foreach ($items as $g) {
                if (is_array($g) && is_string($g['name'] ?? null) && $g['name'] !== '') {
                    $out[$g['name']] = new WazuhGroup($g['name'], (int) ($g['count'] ?? 0));
                }
            }
            if ($items === [] || $offset + 500 >= (int) ($d['data']['total_affected_items'] ?? 0)) {
                break;
            }
        }

        return array_values($out);
    }

    public function createGroup(string $name): void
    {
        self::assertGroupName($name);
        $this->call('POST', '/groups', (string) json_encode(['group_id' => $name]));
    }

    public function assignAgentToGroup(string $agentId, string $group): void
    {
        self::assertGroupName($group);
        if (preg_match('/^\d{3,}$/D', $agentId) !== 1 || $agentId === '000') {
            throw new \InvalidArgumentException('Not an agent id.');
        }
        $this->call('PUT', '/agents/' . $agentId . '/group/' . rawurlencode($group));
    }

    /** Wazuh group names: a-z A-Z 0-9 _ - . , at most 128 characters, never `.` or `..` (Manager API spec, CreateGroupBody). */
    public static function assertGroupName(string $name): void
    {
        if (preg_match('/^[A-Za-z0-9_.-]{1,128}$/D', $name) !== 1 || $name === '.' || $name === '..') {
            throw new \InvalidArgumentException('Not a valid Wazuh group name.');
        }
    }

    /** @return array<string,mixed> */
    private function getJson(string $path): array
    {
        $r = $this->call('GET', $path);
        $d = $r->json();
        if ($d === null) {
            throw new WazuhException('The manager answered with something that is not JSON.', WazuhException::PROTOCOL);
        }

        return $d;
    }

    private function call(string $method, string $path, ?string $body = null): WazuhResponse
    {
        $r = $this->attempt($method, $path, $body);
        if ($r->status === 401) { // the token may have been revoked or expired early: log in once more
            $this->token = null;
            $r = $this->attempt($method, $path, $body);
        }

        return $this->checked($r);
    }

    private function attempt(string $method, string $path, ?string $body): WazuhResponse
    {
        $headers = ['Authorization' => 'Bearer ' . $this->token(), 'Accept' => 'application/json'];
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
        }

        return $this->transport->send(new WazuhRequest($method, $this->url($path), $headers, $body, $this->conn->caPem, $this->conn->allowedNetworks));
    }

    private function checked(WazuhResponse $r): WazuhResponse
    {
        if ($r->status === 401) {
            throw new WazuhException('The manager refused the credentials.', WazuhException::AUTH);
        }
        if ($r->status === 403) {
            throw new WazuhException('The Wazuh API user is not allowed to do that (check its role).', WazuhException::AUTH);
        }
        if ($r->status < 200 || $r->status >= 300) {
            throw new WazuhException('The manager answered HTTP ' . $r->status . '.', WazuhException::PROTOCOL);
        }

        return $r;
    }

    private function token(): string
    {
        if ($this->token !== null && $this->now() < $this->tokenExpires) {
            return $this->token;
        }
        $basic = base64_encode($this->conn->apiUser . ':' . $this->conn->apiPassword());
        $r = $this->transport->send(new WazuhRequest('POST', $this->url('/security/user/authenticate?raw=true'), ['Authorization' => 'Basic ' . $basic, 'Accept' => 'text/plain'], null, $this->conn->caPem, $this->conn->allowedNetworks));
        if ($r->status === 401 || $r->status === 403) {
            throw new WazuhException('The manager refused the credentials.', WazuhException::AUTH);
        }
        $t = trim($r->body);
        if ($r->status !== 200 || preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/D', $t) !== 1) {
            throw new WazuhException('The manager did not return a token (HTTP ' . $r->status . ').', WazuhException::PROTOCOL);
        }
        $this->token = $t;
        $this->tokenExpires = $this->now() + self::TOKEN_TTL;

        return $t;
    }

    private function url(string $path): string
    {
        return rtrim($this->conn->managerUrl, '/') . $path;
    }

    private function now(): int
    {
        return $this->clock !== null ? $this->clock->now()->getTimestamp() : time();
    }
}
