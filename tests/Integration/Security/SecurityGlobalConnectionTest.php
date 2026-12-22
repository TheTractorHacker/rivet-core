<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\RmmResponse;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityHealthMonitor;
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\SecurityOverviewService;
use RivetCore\Security\SecurityProviderHealthStore;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Security\Wazuh\WazuhScheduledSync;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * The company-wide (global) provider connection: one security_integration row with client_id 0 that serves every client without a row of its own. Real scratch
 * database (skipped without one): who may write it, override and fallback, one poll for all clients, findings keep the right client, tenancy.
 */
final class SecurityGlobalConnectionTest extends TestCase
{
    private const SUPER = 1;       // all abilities, role super_admin
    private const TECH = 2;        // manage + wazuh.manager.edit, but only a technician
    private const MANAGER = 3;     // all abilities, role manager
    private const VIEWER = 4;
    private const SCOPED = 5;      // view + manage, restricted to client A
    private const NOBODY = 6;
    private const SUPER_NO_WAZUH = 7;   // super_admin role without the wazuh.manager.edit ability

    private const SETTINGS = ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'];
    private const SECRETS = ['api_password' => 'api-pass', 'indexer_password' => 'idx-pass'];

    private RmmHarness $h;
    private Envelope $env;
    private FakeWazuhServer $wazuh;
    private int $a;
    private int $b;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $view = [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW];
        $policy = new AllowUsersPolicy([
            self::SUPER => true,
            self::TECH => [...$view, SecurityAbility::MANAGE, SecurityAbility::WAZUH_MANAGER_EDIT],
            self::MANAGER => true,
            self::VIEWER => $view,
            self::SCOPED => [...$view, SecurityAbility::MANAGE],
            self::NOBODY => [],
            self::SUPER_NO_WAZUH => [...$view, SecurityAbility::MANAGE],
        ]);
        $this->wazuh = new FakeWazuhServer();
        $roles = new class implements SecurityRoleResolver {
            public function roleOf(int $userId, int $clientId): string
            {
                return match ($userId) {
                    1, 7 => 'super_admin',
                    3 => 'manager',
                    default => 'technician',
                };
            }
        };
        $this->env = new Envelope(KeyRing::single(random_bytes(32), 'k1'));
        $this->h = new RmmHarness(options: ['security_envelope' => $this->env, 'security_roles' => $roles, 'wazuh_transport' => $this->wazuh, 'wazuh_auto_match_by_name' => true], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state', 'security_provider_health', 'security_alert_state', 'security_wazuh_link', 'security_job_run'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->module->settings()->set(['features_json' => json_encode(['security_config' => true, 'security_providers' => true, 'wazuh' => true, 'clamav' => true, 'jobs' => true])]);
        $this->h->enable();
        $this->a = $this->h->clientA;
        $this->b = $this->h->clientB;
        $this->h->tenancy->restrictUser(self::SCOPED, [$this->a]);
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    /**
     * @param list<string> $seg
     * @param array<string,string> $query
     * @param array<string,mixed>|null $body
     * @return array{0:int,1:array<string,mixed>}
     */
    private function call(int $user, string $method, array $seg, array $query = [], ?array $body = null): array
    {
        $stream = null;
        if ($body !== null) {
            $stream = fopen('php://memory', 'w+');
            fwrite($stream, (string) json_encode($body));
            rewind($stream);
        }
        $req = new RmmRequest($method, 'endpoint_devices', $seg, $query, [], '127.0.0.1', null, true, null, $stream);
        $res = $this->h->module->technicianApi()->handle($req, new RmmPrincipal($user, 'u' . $user));
        $this->assertInstanceOf(RmmResponse::class, $res);
        $json = json_decode($res->body, true);

        return [$res->status, is_array($json) ? $json : []];
    }

    private function device(int $client, string $host, string $ip = '10.0.0.5'): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, 'linux', ?, 'linked', ?, ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 9000), $host, $client, $ip, gmdate('Y-m-d H:i:s')]);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    private function createGlobal(int $user = self::SUPER, ?string $provider = null): array
    {
        return $this->call($user, 'POST', ['security_integrations'], ['scope' => 'global'], ['provider' => $provider ?? 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS]);
    }

    private function store(): SecurityIntegrationStore
    {
        return new SecurityIntegrationStore($this->h->module->sql(), $this->env);   // no policy: reads as the system, like the module's resolver
    }

    private function rows(string $sql, array $params = []): int
    {
        return (int) $this->h->db->fetchOne($sql, $params)['c'];
    }

    /** Manager calls that list the agents (the expensive one), counted from the fake's log. */
    private function agentListCalls(): int
    {
        return count(array_filter($this->wazuh->log, static fn (string $l): bool => preg_match('#^GET /agents(\?.*)?$#', $l) === 1));
    }

    private function healthCalls(): int
    {
        return count(array_filter($this->wazuh->log, static fn (string $l): bool => str_starts_with($l, 'GET /agents/summary/status')));
    }

    // ------------------------------------------------------------------ who may write it

    public function testOnlyTheHighestRoleWithTheAbilitiesMayWriteTheGlobalConnection(): void
    {
        foreach ([self::TECH, self::MANAGER, self::VIEWER, self::NOBODY, self::SUPER_NO_WAZUH, self::SCOPED] as $user) {
            $this->assertSame(403, $this->createGlobal($user)[0], "user $user");
        }
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_integration WHERE client_id = 0'));

        [$s, $j] = $this->createGlobal(self::SUPER);
        $this->assertSame(201, $s, json_encode($j));
        $this->assertSame(['global', 0], [$j['scope'], $j['client_id']]);
        $this->assertSame(['api_password', 'indexer_password'], $j['secret_names']);
        $this->assertStringNotContainsString('api-pass', json_encode($j));
        $this->assertSame(409, $this->createGlobal(self::SUPER)[0], 'one per provider');

        // the sealed secrets are bound to client 0 and never stored in clear
        $this->assertStringNotContainsString('api-pass', (string) $this->h->db->fetchOne('SELECT secrets_enc FROM security_integration WHERE client_id = 0')['secrets_enc']);

        // update and delete follow the same rule
        $this->assertSame(403, $this->call(self::MANAGER, 'PUT', ['security_integrations', 'wazuh'], ['scope' => 'global'], ['enabled' => false])[0]);
        $this->assertSame(403, $this->call(self::TECH, 'DELETE', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], ['scope' => 'global'], ['settings' => self::SETTINGS + ['dashboard_url' => 'https://dash.example.test']])[0]);

        // a super admin without wazuh.manager.edit may not write the Wazuh connection, but may write another provider's
        $this->assertSame(403, $this->call(self::SUPER_NO_WAZUH, 'PUT', ['security_integrations', 'wazuh'], ['scope' => 'global'], ['enabled' => false])[0]);
        $this->assertSame(201, $this->call(self::SUPER_NO_WAZUH, 'POST', ['security_integrations'], ['scope' => 'global'], ['provider' => 'clamav', 'settings' => []])[0]);

        // reading it needs only the view ability
        $this->assertSame(200, $this->call(self::VIEWER, 'GET', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
        $this->assertSame(403, $this->call(self::NOBODY, 'GET', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
    }

    public function testAllowedNetworksOfTheGlobalConnectionStayWithTheSuperAdmin(): void
    {
        $settings = ['manager_url' => 'https://10.1.2.3:55000', 'api_user' => 'wazuh-wui', 'allowed_networks' => ['10.0.0.0/8']];
        $this->assertSame(403, $this->call(self::TECH, 'POST', ['security_integrations'], ['scope' => 'global'], ['provider' => 'wazuh', 'settings' => $settings, 'secrets' => ['api_password' => 'p']])[0]);
        $this->assertSame(201, $this->call(self::SUPER, 'POST', ['security_integrations'], ['scope' => 'global'], ['provider' => 'wazuh', 'settings' => $settings, 'secrets' => ['api_password' => 'p']])[0]);
        // an invalid scope value is not global: it needs a client_id like before
        $this->assertSame(422, $this->call(self::SUPER, 'POST', ['security_integrations'], ['scope' => 'everyone'], ['provider' => 'wazuh'])[0]);
    }

    // ------------------------------------------------------------------ global only, override, both

    public function testAClientWithoutARowUsesTheGlobalConnection(): void
    {
        $this->createGlobal();
        $this->assertNull($this->store()->get(null, $this->a, 'wazuh'), 'get() reads exactly one scope');
        $eff = $this->store()->forClient(null, $this->a, 'wazuh');
        $this->assertTrue($eff?->isGlobal());

        [$s, $j] = $this->call(self::TECH, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a, 'effective' => '1']);
        $this->assertSame([200, 'global'], [$s, $j['scope']]);
        $this->assertSame(404, $this->call(self::TECH, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0], 'without effective=1 only the client\'s own row counts');
        [$s, $j] = $this->call(self::TECH, 'GET', ['security_integrations'], ['client_id' => (string) $this->a]);
        $this->assertSame([[], ['wazuh']], [$j['items'], array_column($j['inherited'], 'provider')]);

        // the Wazuh features work for that client through the global connection
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5');
        $this->device($this->a, 'web01');
        $this->assertSame(200, $this->call(self::VIEWER, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame('ok', $this->call(self::SUPER, 'POST', ['security_integrations', 'wazuh', 'test'], [], ['client_id' => $this->a])[1]['status']);
        $this->assertSame('ok', $this->call(self::SUPER, 'POST', ['security_integrations', 'wazuh', 'test'], ['scope' => 'global'])[1]['status']);
    }

    public function testAClientRowOverridesAndDeletingItFallsBackToTheGlobalOne(): void
    {
        $this->createGlobal();
        $own = ['manager_url' => 'https://own.example.test:55000', 'api_user' => 'own-user'];
        $this->assertSame(201, $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->b, 'provider' => 'wazuh', 'settings' => $own, 'secrets' => ['api_password' => 'own-pass']])[0], 'a client row can exist next to the global one');

        $resolver = $this->resolver();
        $this->assertSame('https://wazuh.example.test:55000', $resolver->resolve($this->a)?->managerUrl);
        $this->assertSame('https://own.example.test:55000', $resolver->resolve($this->b)?->managerUrl, 'the override wins');
        $this->assertTrue($resolver->usesGlobal($this->a));
        $this->assertFalse($resolver->usesGlobal($this->b));
        $this->assertFalse($this->store()->forClient(null, $this->b, 'wazuh')?->isGlobal());

        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->b])[0]);
        $this->assertSame('https://wazuh.example.test:55000', $resolver->resolve($this->b)?->managerUrl, 'deleting the override falls back to the global connection');
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_integration WHERE client_id = 0'), 'the global row is untouched');

        // deleting the global row leaves a client without a connection, and a client row still works alone
        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
        $this->assertNull($resolver->resolve($this->a));
        $this->assertSame(404, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);
    }

    public function testADisabledClientRowOptsTheClientOutOfTheGlobalConnection(): void
    {
        $this->device($this->a, 'web01');
        $this->device($this->b, 'web02');
        $this->createGlobal();
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->b, 'provider' => 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS, 'enabled' => false]);
        $resolver = $this->resolver();
        $this->assertNull($resolver->resolve($this->b));
        $this->assertNotNull($resolver->resolve($this->a));
        $this->assertSame([$this->a], array_values(array_intersect($resolver->servedClients(), [$this->a, $this->b])) ?: []);
    }

    public function testExistingPerClientInstallsBehaveAsBefore(): void
    {
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS]);
        $this->device($this->a, 'web01');
        $this->device($this->b, 'web02');
        $resolver = $this->resolver();
        $this->assertNotNull($resolver->resolve($this->a));
        $this->assertNull($resolver->resolve($this->b), 'no global row: a client without a row has no connection');
        $this->assertSame([], $resolver->servedClients());
        $this->assertSame([], $this->call(self::TECH, 'GET', ['security_integrations'], ['client_id' => (string) $this->a])[1]['inherited']);
        $this->assertSame(['client'], array_column($this->call(self::TECH, 'GET', ['security_integrations'], ['client_id' => (string) $this->a])[1]['items'], 'scope'));
    }

    // ------------------------------------------------------------------ one poll, right client, tenancy

    /** @return array{0:int,1:int} the devices of the two clients */
    private function twoClientsOneManager(): array
    {
        $da = $this->device($this->a, 'web01', '10.0.0.5');
        $db = $this->device($this->b, 'web02', '10.0.0.6');
        $this->device($this->a, 'shared', '10.0.1.1');
        $this->device($this->b, 'shared', '10.0.1.2');
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addAgent('003', 'shared', '10.0.9.9')->addAgent('004', 'nobody', '10.9.9.9')
            ->addVulnerability('001', 'High')->addVulnerability('002', 'Critical')->addVulnerability('002', 'Low')->addVulnerability('003', 'High')->addVulnerability('004', 'High');
        $this->assertSame(201, $this->createGlobal()[0]);

        return [$da, $db];
    }

    private function resolver(): \RivetCore\Security\Wazuh\StoreWazuhConnectionResolver
    {
        // like the module's own resolver: a store without a policy, reading as the system
        return new \RivetCore\Security\Wazuh\StoreWazuhConnectionResolver(new SecurityIntegrationStore($this->h->module->sql(), $this->env));
    }

    private function sync(): array
    {
        return (new WazuhScheduledSync($this->h->module->sql(), $this->h->module->wazuhManagement(true), $this->h->module->wazuhProvider(), $this->h->module->securityFindings()))->run();
    }

    public function testOneManagerIsPolledOnceAndFindingsKeepTheirOwnClient(): void
    {
        [$da, $db] = $this->twoClientsOneManager();
        $this->wazuh->log = [];
        $r = $this->sync();
        $this->assertSame(0, $r['failed']);
        $this->assertSame(2, $r['linked'], 'web01 -> client A, web02 -> client B');
        $this->assertLessThanOrEqual(2, $this->agentListCalls(), 'the agent list is read once for the sync and once, shared, for the identity check of both clients, not once per client');
        $this->assertSame(1, $this->healthCalls(), 'one health answer for one manager');

        $this->assertSame([$da], array_map('intval', array_column($this->h->db->fetchAll('SELECT device_id FROM security_wazuh_link WHERE client_id = ?', [$this->a]), 'device_id')));
        $this->assertSame([$db], array_map('intval', array_column($this->h->db->fetchAll('SELECT device_id FROM security_wazuh_link WHERE client_id = ?', [$this->b]), 'device_id')));
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_wazuh_link WHERE agent_id IN ('003','004')"), 'a name that fits two clients, and an agent with no device, are never linked');

        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh' AND client_id = ? AND device_id = ?", [$this->a, $da]));
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh' AND client_id = ? AND device_id = ?", [$this->b, $db]));
        $this->assertSame(2, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh'"), 'no finding for an unlinked agent, none counted twice');
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = 0"));

        // a second pass changes nothing (no duplicate findings, no new links)
        $r2 = $this->sync();
        $this->assertSame(0, $r2['linked']);
        $this->assertSame(2, $this->rows("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh'"));
        $this->assertSame(2, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link'));
    }

    public function testHealthIsCheckedOncePerManagerAndStoredForEveryServedClient(): void
    {
        $this->twoClientsOneManager();
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->b, 'provider' => 'clamav', 'settings' => []]);
        $this->wazuh->log = [];
        $m = new SecurityHealthMonitor($this->h->module->sql(), $this->h->module->settings(), $this->h->module->securityProviders(), new SecurityProviderHealthStore($this->h->module->sql()));
        $out = $m->run();
        $this->assertSame(1, $this->healthCalls());
        $this->assertSame(2, $this->rows("SELECT COUNT(*) c FROM security_provider_health WHERE provider = 'wazuh' AND status = 'ok' AND client_id IN (?, ?)", [$this->a, $this->b]));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_provider_health WHERE client_id = 0'), 'the full answer is kept once under client 0, for the administrator');
        $this->assertGreaterThanOrEqual(2, $out['checked']);

        // an override takes the client out of the global health pass; deleting the global connection drops the snapshots
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->b, 'provider' => 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS, 'enabled' => false]);
        $m->run();
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_provider_health WHERE provider = 'wazuh' AND client_id = ?", [$this->b]));
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_provider_health WHERE provider = 'wazuh' AND client_id = ?", [$this->a]));
        $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['scope' => 'global']);
        $m->run();
        $this->assertSame(0, $this->rows("SELECT COUNT(*) c FROM security_provider_health WHERE provider = 'wazuh'"));
    }

    public function testAClientCannotSeeAnotherClientsDataThroughTheSharedConnection(): void
    {
        $this->twoClientsOneManager();
        $this->sync();

        // SCOPED may act on client A only
        [$s, $j] = $this->call(self::SCOPED, 'GET', ['security_findings'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame([$this->a], array_values(array_unique(array_column($j['items'], 'client_id'))));
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_findings'], ['client_id' => (string) $this->b])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->b, 'effective' => '1'])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->b])[0]);

        // the agent list shows only the agents linked to the client's own devices, never another client's host names
        [$s, $j] = $this->call(self::SCOPED, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame(['web01'], array_column($j['items'], 'name'));

        // a manual sync by client A's user reveals neither the other client's devices nor the host names of agents that fit nothing
        $this->h->db->execute('DELETE FROM security_wazuh_link');
        [$s, $j] = $this->call(self::SCOPED, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s, json_encode($j));
        $this->assertStringNotContainsString('web02', json_encode($j));
        $this->assertStringNotContainsString('nobody', json_encode($j));
        $this->assertSame(1, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ?', [$this->a]));
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_wazuh_link WHERE client_id = ?', [$this->b]), 'client A\'s sync links nothing for client B');
    }

    public function testTheOverviewShowsTheGlobalConnectionToEveryServedClient(): void
    {
        $this->twoClientsOneManager();
        $this->sync();
        (new SecurityHealthMonitor($this->h->module->sql(), $this->h->module->settings(), $this->h->module->securityProviders(), new SecurityProviderHealthStore($this->h->module->sql())))->run();
        $o = (new SecurityOverviewService($this->h->module->sql()))->overview(null, [$this->a, $this->b]);
        $rows = array_filter($o['providers'], static fn (array $p): bool => $p['provider'] === 'wazuh');
        $this->assertSame([$this->a, $this->b], array_values(array_map(static fn (array $p): int => $p['client_id'], $rows)));
        $this->assertSame(['global', 'global'], array_values(array_column($rows, 'scope')));
        $this->assertSame(['ok', 'ok'], array_values(array_column($rows, 'status')));
        $this->assertSame([$this->a], array_map(static fn (array $p): int => $p['client_id'], array_values(array_filter((new SecurityOverviewService($this->h->module->sql()))->overview(null, [$this->a])['providers'], static fn (array $p): bool => $p['provider'] === 'wazuh'))));
    }

    public function testTheGlobalRowIsUniquePerProvider(): void
    {
        $store = $this->h->module->securityIntegrations();   // with the edition's policy
        $store->save(self::SUPER, 0, 'wazuh', self::SETTINGS, self::SECRETS);
        $store->save(self::SUPER, 0, 'wazuh', self::SETTINGS + ['dashboard_url' => 'https://d.example.test']);
        try {
            $store->save(self::SUPER_NO_WAZUH, 0, 'wazuh', self::SETTINGS);
            $this->fail('the role-level wazuh.manager.edit ability is required for the global Wazuh row');
        } catch (\RivetCore\Contracts\AccessDenied) {
            $this->addToAssertionCount(1);
        }
        $this->assertSame(1, $this->rows("SELECT COUNT(*) c FROM security_integration WHERE client_id = 0 AND provider = 'wazuh'"));
        $this->expectException(\Throwable::class);
        $this->h->db->execute("INSERT INTO security_integration (client_id, provider, enabled, created_at, updated_at) VALUES (0, 'wazuh', 1, NOW(), NOW())");
    }

    public function testMessagesTellNotConfiguredFromSwitchedOffIncompleteAndUnreachable(): void
    {
        $p = $this->h->module->wazuhProvider();
        $this->assertNotNull($p);
        $this->device($this->a, 'web01');

        $h = $p->health($this->a);
        $this->assertSame(['unknown', 'Wazuh is not configured for this client.'], [$h->status->value, $h->message]);
        $this->assertSame(502, $this->call(self::TECH, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a])[0]);
        $this->assertStringContainsString('not configured', $this->call(self::TECH, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a])[1]['error']);

        $this->store()->save(null, $this->a, 'wazuh', self::SETTINGS, self::SECRETS, false);
        $h = $p->health($this->a);
        $this->assertSame('unknown', $h->status->value);
        $this->assertStringContainsString('switched off', $h->message);
        $this->assertStringContainsString('switched off', $this->call(self::TECH, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a])[1]['error']);

        $this->store()->save(null, $this->a, 'wazuh', ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'u'], [], true);
        $h = $p->health($this->a);
        $this->assertSame('down', $h->status->value);
        $this->assertStringContainsString('incomplete', $h->message);
        $this->assertStringNotContainsString('not configured', $h->message);

        $this->store()->save(null, $this->a, 'wazuh', self::SETTINGS, self::SECRETS, true);
        $this->wazuh->failWith = 'unreachable';
        $h = $p->health($this->a);
        $this->assertSame('down', $h->status->value);
        $this->assertStringContainsString('could not be reached', $h->message, 'a configured but unreachable manager is down with the reason, never "not configured"');
        $this->assertStringNotContainsString('not configured', $h->message);
        $this->assertStringContainsString('could not be reached', $this->call(self::TECH, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a])[1]['error']);

        // a stored secret that cannot be opened is a read problem, not "not configured"
        $this->wazuh->failWith = null;
        $this->h->db->execute("UPDATE security_integration SET secrets_enc = 'garbage' WHERE client_id = ?", [$this->a]);
        $this->assertStringContainsString('incomplete', $p->health($this->a)->message);
    }
}
