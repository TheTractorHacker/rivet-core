<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh;

use RivetCore\Contracts\ClockInterface;
use RivetCore\Security\DeployStep;
use RivetCore\Security\DetailedSharedHealthProvider;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderHealth;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityProvider;
use RivetCore\Security\UpgradeInfo;

/**
 * Wazuh 5.x as a {@see SecurityProvider}: it answers from the client's Manager API (agents, version, health) and Indexer (finding counts). It never
 * decides authorization, never throws for an unreachable manager (it answers `down`), and keeps no copy of Wazuh data beyond a 60 second in-memory
 * cache of the version and agent list. TLS verification is always on. The `wazuh` switch is checked by {@see \RivetCore\Security\ProviderRegistry}.
 *
 * Devices are mapped to agents through the edition's {@see WazuhDeviceDirectory}; without one, per-device questions answer null/unknown.
 *
 * @api
 */
final class WazuhProvider implements SecurityProvider, DetailedSharedHealthProvider
{
    public const ID = 'wazuh';
    private const CACHE_SECONDS = 60;

    /** @var array<int,array{at:int,version:string,agents:list<WazuhAgent>|null}> */
    private array $cache = [];

    public function __construct(
        private readonly WazuhConnectionResolver $connections,
        private readonly WazuhTransport $transport,
        private readonly ?WazuhDeviceDirectory $directory = null,
        private readonly ?ClockInterface $clock = null,
        private readonly ?WazuhCompatibility $compatibility = null,
        private readonly ?WazuhLinkStore $linkStore = null,
        private readonly ?Packages\PackageSummary $packages = null,
    ) {
    }

    public function id(): string
    {
        return self::ID;
    }

    public function label(): string
    {
        return 'Wazuh';
    }

    public function discover(int $clientId, int $deviceId): ?SecurityDeviceState
    {
        $agent = $this->agentFor($clientId, $deviceId);
        if ($agent === null) {
            return null;
        }
        $health = match ($agent->status) {
            'active' => HealthStatus::Ok,
            'disconnected' => HealthStatus::Down,
            'pending' => HealthStatus::Degraded,
            default => HealthStatus::Unknown,
        };

        return new SecurityDeviceState(self::ID, $clientId, $deviceId, $agent->version, $health, null, null, $agent->lastKeepAlive);
    }

    public function version(int $clientId, ?int $deviceId = null): ?string
    {
        if ($deviceId !== null) {
            return $this->agentFor($clientId, $deviceId)?->version;
        }
        if ($this->connections instanceof WazuhGlobalScope && $this->connections->usesGlobal($clientId)) {
            return null;   // the manager's version belongs to the company-wide connection, not to a client that shares it (an agent's own version is answered above)
        }
        try {
            return $this->managerVersion($clientId);
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * The health of the connection. For a client that uses the company-wide connection the message is a general sentence: the manager's fleet totals and its
     * version belong to the connection, not to the client ({@see sharedHealth()} has the full answer for an administrator).
     */
    public function health(int $clientId, ?int $deviceId = null): ProviderHealth
    {
        if ($deviceId !== null) {
            $s = $this->discover($clientId, $deviceId);

            return $s === null ? ProviderHealth::unknown('No Wazuh agent is linked to this device.') : new ProviderHealth($s->serviceHealth, 'Agent ' . $s->serviceHealth->value . '.', $s->lastSeen);
        }
        $h = $this->sharedHealth($clientId);

        return $this->connections instanceof WazuhGlobalScope && $this->connections->usesGlobal($clientId) ? $this->clientView($h) : $h;
    }

    public function clientView(ProviderHealth $full): ProviderHealth
    {
        if ($full->status === HealthStatus::Unknown) {
            return $full;
        }

        return new ProviderHealth($full->status, match ($full->status) {
            HealthStatus::Ok => 'The company-wide Wazuh connection is working.',
            HealthStatus::Degraded => 'The company-wide Wazuh connection works with a warning. Ask an administrator.',
            default => 'The company-wide Wazuh connection is not working. Ask an administrator.',
        }, $full->checkedAt);
    }

    public function sharedHealth(int $clientId): ProviderHealth
    {
        $now = $this->now();
        try {
            $conn = $clientId > 0 ? $this->connections->resolve($clientId) : null;
        } catch (\Throwable) {
            return new ProviderHealth(HealthStatus::Down, 'The Wazuh connection settings could not be read (the stored credentials cannot be opened, or access was refused).', $now);
        }
        if ($conn === null) {
            [$why, $message] = $this->connections instanceof WazuhConnectionDiagnostics ? $this->connections->whyMissing($clientId) : [WazuhConnectionDiagnostics::NONE, 'Wazuh is not configured for this client.'];

            return $why === WazuhConnectionDiagnostics::INCOMPLETE ? new ProviderHealth(HealthStatus::Down, $message, $now) : ProviderHealth::unknown($message);
        }
        try {
            $version = $this->managerVersion($clientId);
            [$status, $message] = $this->compat()->assess($version);
            $summary = (new WazuhManagerClient($conn, $this->transport, $this->clock))->agentStatusSummary();
            $message .= ' ' . ($summary['active'] ?? 0) . ' of ' . ($summary['total'] ?? array_sum($summary)) . ' agents active.';
            if ($conn->hasIndexer() === false) {
                $message .= ' No Indexer configured: findings are unavailable.';
            }

            return new ProviderHealth($status, $message, $now);
        } catch (WazuhException $e) {
            return new ProviderHealth(HealthStatus::Down, $e->getMessage(), $now);
        } catch (\Throwable) {
            return new ProviderHealth(HealthStatus::Down, 'The Wazuh check failed.', $now);
        }
    }

    public function configSchema(): array
    {
        return [
            'manager_url' => ['type' => 'string', 'required' => true, 'secret' => false, 'label' => 'Manager API URL (https, port 55000)'],
            'api_user' => ['type' => 'string', 'required' => true, 'secret' => false, 'label' => 'Manager API user'],
            'api_password' => ['type' => 'string', 'required' => true, 'secret' => true, 'label' => 'Manager API password'],
            'indexer_url' => ['type' => 'string', 'required' => false, 'secret' => false, 'label' => 'Indexer URL (https, port 9200)'],
            'indexer_user' => ['type' => 'string', 'required' => false, 'secret' => false, 'label' => 'Indexer user'],
            'indexer_password' => ['type' => 'string', 'required' => false, 'secret' => true, 'label' => 'Indexer password'],
            'dashboard_url' => ['type' => 'string', 'required' => false, 'secret' => false, 'label' => 'Dashboard URL (for links)'],
            'dashboard_link_template' => ['type' => 'string', 'required' => false, 'secret' => false, 'label' => 'Dashboard link template ({agent_id}, {kind})'],
            'ca_pem' => ['type' => 'string', 'required' => false, 'secret' => false, 'label' => 'Pinned CA certificate (PEM); empty uses the system store'],
            'allowed_networks' => ['type' => 'list', 'required' => false, 'secret' => false, 'label' => 'Internal networks the manager may live in (CIDR)'],
        ];
    }

    public function validate(array $config): array
    {
        $errors = [];
        $text = static fn (string $k): ?string => isset($config[$k]) && is_string($config[$k]) ? trim($config[$k]) : null;
        foreach (['manager_url' => 'Manager API URL', 'api_user' => 'Manager API user'] as $k => $label) {
            if (($text($k) ?? '') === '') {
                $errors[] = "$label is required.";
            }
        }
        if (array_key_exists('api_password', $config) && (!is_string($config['api_password']) || $config['api_password'] === '')) {
            $errors[] = 'Manager API password must be a non-empty text.';
        }
        foreach (['manager_url', 'indexer_url', 'dashboard_url'] as $k) {
            $v = $text($k);
            if ($v !== null && $v !== '' && !self::goodHttpsUrl($v)) {
                $errors[] = "$k must be an https:// URL without a user name or password.";
            }
        }
        $indexerUrl = $text('indexer_url') ?? '';
        if ($indexerUrl !== '' && (($text('indexer_user') ?? '') === '' || (array_key_exists('indexer_password', $config) && (!is_string($config['indexer_password']) || $config['indexer_password'] === '')))) {
            $errors[] = 'An Indexer needs a user and a password.';
        }
        $pem = $text('ca_pem');
        if ($pem !== null && $pem !== '' && (strlen($pem) > 65536 || !str_contains($pem, '-----BEGIN CERTIFICATE-----') || @openssl_x509_read($pem) === false)) {
            $errors[] = 'ca_pem must be a PEM certificate.';
        }
        $tpl = $text('dashboard_link_template');
        if ($tpl !== null && $tpl !== '' && !self::goodHttpsUrl(strtr($tpl, ['{agent_id}' => '000', '{kind}' => 'sca']))) {
            $errors[] = 'dashboard_link_template must be an https:// URL.';
        }
        if (isset($config['allowed_networks'])) {
            if (!is_array($config['allowed_networks'])) {
                $errors[] = 'allowed_networks must be a list.';
            } else {
                foreach ($config['allowed_networks'] as $n) {
                    if (!is_string($n) || preg_match('#^[0-9a-fA-F:.]{2,45}(/\d{1,3})?$#D', $n) !== 1) {
                        $errors[] = 'allowed_networks entries must be addresses or CIDRs.';
                        break;
                    }
                }
            }
        }
        foreach ($config as $v) {
            if (is_string($v) && strlen($v) > 70000) {
                $errors[] = 'A value is too long.';
                break;
            }
        }

        return $errors;
    }

    public function render(array $config, string $os): string
    {
        $v = static fn (string $k): string => isset($config[$k]) && is_string($config[$k]) ? preg_replace('/[\r\n]+/', ' ', trim($config[$k])) ?? '' : '';
        $set = static fn (string $k): string => isset($config[$k]) && is_string($config[$k]) && $config[$k] !== '' ? '[set]' : '[not set]';

        return "# Wazuh connection (preview, read only; nothing is written to a device)\n"
            . 'manager_url=' . $v('manager_url') . "\n"
            . 'api_user=' . $v('api_user') . "\n"
            . 'api_password=' . $set('api_password') . "\n"
            . 'indexer_url=' . $v('indexer_url') . "\n"
            . 'indexer_password=' . $set('indexer_password') . "\n"
            . 'tls_verification=on' . "\n"
            . 'pinned_ca=' . ($v('ca_pem') !== '' ? 'yes' : 'no') . "\n"
            . 'os=' . preg_replace('/[^a-z]/', '', strtolower($os)) . "\n";
    }

    public function deployPlan(string $revisionHash, array $config, int $deviceId): array
    {
        // Centrally managed agent configuration (agent.conf per group) is applied by assigning the agent to a group; local-only settings come with the agent module.
        return [
            new DeployStep('assign_group', 'Assign the Wazuh agent to the configured group', ['revision' => $revisionHash, 'device_id' => $deviceId]),
            new DeployStep('verify', 'Verify the agent is active and reports the group'),
        ];
    }

    public function actions(): array
    {
        return ['sync_agents' => 'Synchronise Wazuh agents', 'create_group' => 'Create a Wazuh group', 'assign_group' => 'Assign an agent to a group'];
    }

    public function events(int $clientId, \DateTimeImmutable $since): array
    {
        return $this->queryEvents($clientId, $since) ?? [];
    }

    /**
     * The same findings as {@see events()}, but a query that could not run (no Indexer, no directory, the Indexer failed) is `null`, not an empty list, so a
     * caller can tell "nothing is reported" from "nothing could be read" (the scheduled sync resolves findings only on the former).
     *
     * @return list<SecurityFinding>|null
     */
    public function queryEvents(int $clientId, \DateTimeImmutable $since): ?array
    {
        $conn = $this->safeResolve($clientId);
        $this->complete = false;
        $this->kinds = [];
        $this->waiting = [];
        if ($conn === null || !$conn->hasIndexer() || $this->directory === null) {
            return null;
        }
        try {
            $r = $this->readableLinks($clientId, $conn);
            $links = $r['links'];
            $this->waiting = $r['waiting'];
            $now = $this->now();
            $summary = new WazuhFindingsSummary();
            $found = $summary->summarise($clientId, $conn, new WazuhIndexerClient($conn, $this->transport), $links, $now, true, $this->packages?->texts($clientId, $links) ?? []);
            $this->complete = $summary->missingKinds === [];
            $this->kinds = $summary->kindStatus;
        } catch (\Throwable) {
            return null;
        }

        return array_values(array_filter($found, static fn ($f): bool => $f->lastSeen >= $since));
    }

    /**
     * What the package sync of {@see \RivetCore\Security\Wazuh\Packages\PackageSync} needs for one client: its connection, an Indexer client and the agents
     * that may be read now (the links in force of this connection, minus the ones that wait for a person, which are listed apart). Null when the client has no
     * connection or Indexer or the manager's agents cannot be read. `$fresh` skips the short cache of the agent list (the check right before rows are replaced).
     *
     * @return array{conn:WazuhConnection,indexer:WazuhIndexerClient,links:array<string,int>,waiting:list<array{agent_id:string,device_id:int}>}|null
     */
    public function packageSource(int $clientId, bool $fresh = false): ?array
    {
        $conn = $this->safeResolve($clientId);
        if ($conn === null || !$conn->hasIndexer() || $this->directory === null || $conn->identity === '') {
            return null;
        }
        try {
            $r = $this->readableLinks($clientId, $conn, $fresh);
        } catch (\Throwable) {
            return null;
        }

        return ['conn' => $conn, 'indexer' => new WazuhIndexerClient($conn, $this->transport), 'links' => $r['links'], 'waiting' => $r['waiting']];
    }

    /**
     * Is this agent still the computer its link was made with? Asks the manager for **this agent only**, fresh (never the short cache), so a package list is
     * stored only for the right computer even when the manager was rebuilt and handed the id out again while the Indexer was read.
     *
     * @return string `same` (store), `gone` (the manager has no such agent any more: the stored rows stay, no failure), `different` (another computer under the
     *                id) or `unknown` (the manager could not be asked, or no link is in force): nothing is stored for the last two
     */
    public function stillReadable(int $clientId, string $agentId, int $deviceId): string
    {
        $conn = $this->safeResolve($clientId);
        if ($conn === null || $conn->identity === '' || $this->linkStore === null) {
            return 'unknown';
        }
        try {
            // one client (one sign-in, token kept in memory) for all the checks of a run
            $agent = ($this->checkClients[$conn->identity] ??= new WazuhManagerClient($conn, $this->transport, $this->clock))->agent($agentId);
        } catch (\Throwable) {
            return 'unknown';
        }
        if ($agent === null) {
            return $this->linkStore->sameComputer($clientId, $conn->identity, $deviceId, $agentId, null) ? 'gone' : 'unknown';
        }

        return $this->linkStore->sameComputer($clientId, $conn->identity, $deviceId, $agentId, $agent) ? 'same' : 'different';
    }

    /** @var array<string,WazuhManagerClient> connection identity => client used by {@see stillReadable()} */
    private array $checkClients = [];

    /** @var list<array{agent_id:string,device_id:int}> the linked agents the last {@see queryEvents()} did not read because the manager's agent is not the one the link was made with */
    private array $waiting = [];

    /**
     * The linked agents that the last {@see queryEvents()} skipped: the manager lists another computer under their id (a rebuilt manager hands ids out again). Their
     * findings are neither imported, updated nor resolved until a run of the whole connection has dealt with them.
     *
     * @return list<array{agent_id:string,device_id:int}>
     */
    public function lastWaiting(): array
    {
        return $this->waiting;
    }

    /** @var bool whether the last {@see queryEvents()} read every kind of finding (an index that was missing leaves its kind unread: nothing may be resolved then) */
    private bool $complete = true;

    /** @var array<string,string> kind => `ok`, `index_missing` or `read_failed` of the last {@see queryEvents()} */
    private array $kinds = [];

    /**
     * What the last {@see queryEvents()} could read, per kind of finding (`vulnerability`, `sca`, `fim`): `ok`, `index_missing` or `read_failed`. Only a kind
     * that is `ok` may resolve findings; the others are paused and the reason is shown ({@see WazuhManagement::syncState()} `kinds`).
     *
     * @return array<string,string>
     */
    public function lastKindStatus(): array
    {
        return $this->kinds;
    }

    /** True when the last {@see queryEvents()} that returned a list read every kind; false when an index was missing. A caller resolves findings only after a complete read. */
    public function lastReadWasComplete(): bool
    {
        return $this->complete;
    }

    public function upgradeInfo(): UpgradeInfo
    {
        return $this->compat()->info();
    }

    /** @return array<string,int> agent id => device id of the links this connection made; links of another connection are not seen */
    private function linksOf(int $clientId, ?WazuhConnection $conn): array
    {
        if ($this->directory === null) {
            return [];
        }
        if ($this->linkStore !== null && $conn !== null && $conn->identity !== '') {
            return $this->linkStore->linksFor($clientId, $conn->identity);
        }

        return $this->directory->links($clientId);
    }

    private function compat(): WazuhCompatibility
    {
        return $this->compatibility ?? WazuhCompatibility::bundled();
    }

    private function missingMessage(int $clientId): string
    {
        return $this->connections instanceof WazuhConnectionDiagnostics ? $this->connections->whyMissing($clientId)[1] : 'Wazuh is not configured for this client.';
    }

    private function safeResolve(int $clientId): ?WazuhConnection
    {
        if ($clientId <= 0) {
            return null;
        }
        try {
            return $this->connections->resolve($clientId);
        } catch (\Throwable) {
            return null;
        }
    }

    private function managerVersion(int $clientId): string
    {
        $c = $this->cached($clientId);
        if ($c['version'] !== '') {
            return $c['version'];
        }
        $conn = $this->safeResolve($clientId) ?? throw new WazuhException($this->missingMessage($clientId), WazuhException::REFUSED);
        $v = (new WazuhManagerClient($conn, $this->transport, $this->clock))->version();
        $this->cache[$this->cacheKey($clientId)] = ['at' => $this->now()->getTimestamp(), 'version' => $v, 'agents' => $this->cache[$this->cacheKey($clientId)]['agents'] ?? null];

        return $v;
    }

    /**
     * The links of this client that may be read now: see {@see WazuhLinkStore::readable()}. An agent whose identity differs from its link is left out, so no reader
     * shows another computer's name, address or findings under this client. Fails closed: when the agents cannot be read nothing may be read.
     *
     * @return array{links:array<string,int>,waiting:list<array{agent_id:string,device_id:int}>}
     * @throws \Throwable when the manager's agents cannot be read
     */
    private function readableLinks(int $clientId, ?WazuhConnection $conn, bool $fresh = false): array
    {
        if ($this->linkStore === null || $conn === null || $conn->identity === '') {
            return ['links' => $this->linksOf($clientId, $conn), 'waiting' => []];
        }

        $r = $this->linkStore->readable($clientId, $conn->identity, $this->agentsOf($clientId, $conn, $fresh));
        if ($r['waiting'] !== [] && !$fresh) {
            // the short cache may be older than the change (or than an administrator's accept): look again before leaving anything out
            $r = $this->linkStore->readable($clientId, $conn->identity, $this->agentsOf($clientId, $conn, true));
        }

        return $r;
    }

    /** @return list<WazuhAgent> the manager's agents, from the short cache unless `$fresh` */
    private function agentsOf(int $clientId, WazuhConnection $conn, bool $fresh = false): array
    {
        $agents = $fresh ? null : $this->cached($clientId)['agents'];
        if ($agents === null) {
            $agents = (new WazuhManagerClient($conn, $this->transport, $this->clock))->agents();
            $this->cache[$this->cacheKey($clientId)] = ['at' => $this->now()->getTimestamp(), 'version' => $this->cache[$this->cacheKey($clientId)]['version'] ?? '', 'agents' => $agents];
        }

        return $agents;
    }

    private function agentFor(int $clientId, int $deviceId): ?WazuhAgent
    {
        if ($this->directory === null || $clientId <= 0) {
            return null;
        }
        try {
            $conn = $this->safeResolve($clientId);
            $agentId = array_search($deviceId, $this->readableLinks($clientId, $conn)['links'], true);
            if ($agentId === false || $conn === null) {
                return null;
            }
            $agents = $this->agentsOf($clientId, $conn);
            foreach ($agents as $a) {
                if ($a->id === (string) $agentId) {
                    return $a;
                }
            }
        } catch (\Throwable) {
            return null;
        }

        return null;
    }

    /** @return array{at:int,version:string,agents:list<WazuhAgent>|null} */
    private function cached(int $clientId): array
    {
        $c = $this->cache[$this->cacheKey($clientId)] ?? null;
        if ($c === null || $this->now()->getTimestamp() - $c['at'] >= self::CACHE_SECONDS) {
            unset($this->cache[$this->cacheKey($clientId)]);

            return ['at' => 0, 'version' => '', 'agents' => null];
        }

        return $c;
    }

    /** Clients served by one company-wide manager share its cached version and agent list (id 0); others cache under their own id. */
    private function cacheKey(int $clientId): int
    {
        return $this->connections instanceof WazuhGlobalScope && $this->connections->usesGlobal($clientId) ? 0 : $clientId;
    }

    private function now(): \DateTimeImmutable
    {
        return $this->clock?->now() ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }

    private static function goodHttpsUrl(string $url): bool
    {
        if (strlen($url) > 500 || preg_match('/[\x00-\x20\x7f\\\\]/', $url) === 1) {
            return false;
        }
        $p = parse_url($url);

        return is_array($p) && ($p['scheme'] ?? '') === 'https' && ($p['host'] ?? '') !== '' && !isset($p['user']) && !isset($p['pass']);
    }
}
