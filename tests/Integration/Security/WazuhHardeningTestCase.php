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
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * Shared set-up of the Wazuh hardening tests: a real scratch database (skipped without one), the module with a fake Wazuh server, two clients, and users with
 * different roles. SUPER is a super admin, TECH a technician who holds the manage abilities, MANAGER a manager, VIEWER can only read, SCOPED is a technician
 * restricted to client A.
 */
abstract class WazuhHardeningTestCase extends TestCase
{
    protected const SUPER = 1;
    protected const TECH = 2;
    protected const MANAGER = 3;
    protected const VIEWER = 4;
    protected const SCOPED = 5;

    protected const SETTINGS = ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'];
    protected const SECRETS = ['api_password' => 'api-pass', 'indexer_password' => 'idx-pass'];

    protected RmmHarness $h;
    protected Envelope $env;
    protected FakeWazuhServer $wazuh;
    protected int $a;
    protected int $b;

    /** @param array<string,mixed> $moduleOptions */
    protected function boot(array $moduleOptions = []): void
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
            self::SCOPED => [...$view, SecurityAbility::MANAGE, SecurityAbility::WAZUH_MANAGER_EDIT],
        ]);
        $this->wazuh = new FakeWazuhServer();
        $roles = new class implements SecurityRoleResolver {
            public function roleOf(int $userId, int $clientId): string
            {
                return match ($userId) {
                    1 => 'super_admin',
                    3 => 'manager',
                    default => 'technician',
                };
            }
        };
        $this->env = new Envelope(KeyRing::single(random_bytes(32), 'k1'));
        // 'wazuh_transport' may be a closure that wraps the fake (to tamper with what the manager answers)
        $wrap = $moduleOptions['wazuh_transport'] ?? null;
        unset($moduleOptions['wazuh_transport']);
        $transport = $wrap instanceof \Closure ? $wrap($this->wazuh) : $this->wazuh;
        $this->h = new RmmHarness(options: ['security_envelope' => $this->env, 'security_roles' => $roles, 'wazuh_transport' => $transport] + $moduleOptions + ['wazuh_sync_cooldown' => 0], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state', 'security_provider_health', 'security_alert_state', 'security_wazuh_link', 'security_job_run', 'security_wazuh_sync_state', 'security_wazuh_suggestion', 'security_wazuh_group_map', 'security_wazuh_agent_snapshot', 'security_wazuh_slow_origin', 'security_wazuh_package', 'security_wazuh_package_state'] as $t) {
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
        try {
            $this->h->db->execute('DELETE FROM security_wazuh_link');   // links of a test are not another test's
        } catch (\Throwable) {
        }
        RmmHarness::closeAll();
    }

    /**
     * @param list<string> $seg
     * @param array<string,string> $query
     * @param array<string,mixed>|null $body
     * @return array{0:int,1:array<string,mixed>}
     */
    protected function call(int $user, string $method, array $seg, array $query = [], ?array $body = null): array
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

    protected function device(int $client, string $host, string $ip = '10.0.0.5'): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, 'linux', ?, 'linked', ?, ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 7000), $host, $client, $ip, gmdate('Y-m-d H:i:s')]);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    protected function createOwn(int $client, int $user = self::SUPER, ?array $settings = null, ?array $secrets = null): array
    {
        return $this->call($user, 'POST', ['security_integrations'], [], ['client_id' => $client, 'provider' => 'wazuh', 'settings' => $settings ?? self::SETTINGS, 'secrets' => $secrets ?? self::SECRETS]);
    }

    protected function createGlobal(int $user = self::SUPER): array
    {
        return $this->call($user, 'POST', ['security_integrations'], ['scope' => 'global'], ['provider' => 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS]);
    }

    /** A store with no policy: reads and writes as the system, for set-up and for checking what is stored. */
    protected function rawStore(): SecurityIntegrationStore
    {
        return new SecurityIntegrationStore($this->h->module->sql(), $this->env);
    }

    /** @param list<mixed> $params */
    protected function rows(string $sql, array $params = []): int
    {
        return (int) $this->h->db->fetchOne($sql, $params)['c'];
    }

    protected function syncAll(): array
    {
        return (new \RivetCore\Security\Wazuh\WazuhScheduledSync($this->h->module->sql(), $this->h->module->wazuhManagement(true), $this->h->module->wazuhProvider(), $this->h->module->securityFindings()))->run();
    }
}
