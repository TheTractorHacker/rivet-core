<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Security\SecurityIntegrationException;
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\SecurityRoleResolver;

/** Only an administrator may create, change, delete or test a client's own provider connection, and a changed address never receives the stored secrets. */
final class WazuhConnectionAdminTest extends WazuhHardeningTestCase
{
    protected function setUp(): void
    {
        $this->boot();
    }

    public function testATechnicianCannotCreateChangeDeleteOrTestAClientConnectionThroughTheRestApi(): void
    {
        $this->assertSame(201, $this->createOwn($this->a, self::SUPER)[0]);
        [$s, $j] = $this->createOwn($this->b, self::TECH);
        $this->assertSame([403, 'admin_required'], [$s, $j['code']]);
        $this->assertSame(0, $this->rows('SELECT COUNT(*) c FROM security_integration WHERE client_id = ?', [$this->b]));

        foreach ([self::TECH, self::MANAGER, self::SCOPED] as $user) {
            [$s, $j] = $this->call($user, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'settings' => ['manager_url' => 'https://evil.example.test:55000'] + self::SETTINGS]);
            $this->assertSame([403, 'admin_required'], [$s, $j['code'] ?? ''], "update by $user");
            $this->assertSame(403, $this->call($user, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'enabled' => false])[0], "disable by $user");
            $this->assertSame(403, $this->call($user, 'POST', ['security_integrations', 'wazuh', 'test'], [], ['client_id' => $this->a])[0], "test by $user");
            $this->assertSame(403, $this->call($user, 'DELETE', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0], "delete by $user");
        }
        $this->assertSame([], array_values(array_filter($this->wazuh->log, static fn (string $l): bool => str_contains($l, 'evil'))));
        $row = $this->h->db->fetchOne('SELECT settings_json, enabled FROM security_integration WHERE client_id = ?', [$this->a]);
        $this->assertStringContainsString('wazuh.example.test', (string) $row['settings_json']);
        $this->assertSame(1, (int) $row['enabled']);

        // the administrator can do all of it
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['security_integrations', 'wazuh', 'test'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'enabled' => false])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0]);
    }

    public function testTheStoreItselfRefusesANonAdministratorForEveryProvider(): void
    {
        $store = $this->h->module->securityIntegrations();
        $this->assertNotNull($store);
        foreach (['wazuh', 'clamav'] as $provider) {
            try {
                $store->save(self::TECH, $this->a, $provider, ['manager_url' => 'https://x.example.test']);
                $this->fail('a technician wrote a connection');
            } catch (SecurityIntegrationException $e) {
                $this->assertSame(SecurityIntegrationException::ADMIN_REQUIRED, $e->reason);
            }
        }
        $i = $store->save(self::SUPER, $this->a, 'wazuh', self::SETTINGS, self::SECRETS);
        $this->assertSame(['api_password', 'indexer_password'], $i->secretNames);
        $this->expectException(SecurityIntegrationException::class);
        $store->withSecrets(self::TECH, $this->a, 'wazuh', static fn (array $s): array => $s);
    }

    public function testAStoreWithAPolicyButNoRoleResolverRefusesEveryWrite(): void
    {
        $policy = new \RivetCore\Tests\Support\AllowUsersPolicy([self::SUPER => true]);
        $store = new SecurityIntegrationStore($this->h->module->sql(), $this->env, new \RivetCore\Security\SecurityAudit(), $policy);
        $this->expectException(SecurityIntegrationException::class);
        $store->save(self::SUPER, $this->a, 'wazuh', self::SETTINGS, self::SECRETS);
    }

    public function testAChangedAddressDropsTheStoredSecretsAndTheRestApiAsksForThemAgain(): void
    {
        $this->createOwn($this->a);
        $put = fn (array $body): array => $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a] + $body);

        // manager, indexer and CA changes each need the secrets again, and nothing is saved while they are missing
        foreach ([['manager_url' => 'https://other.example.test:55000'], ['indexer_url' => 'https://other.example.test:9200']] as $change) {
            [$s, $j] = $put(['settings' => $change + self::SETTINGS]);
            $this->assertSame([422, 'secrets_required'], [$s, $j['code']]);
            $this->assertSame(['api_password', 'indexer_password'], $j['required_secrets']);
        }
        [$s, $j] = $put(['settings' => ['manager_url' => 'https://other.example.test:55000'] + self::SETTINGS, 'secrets' => ['api_password' => 'new-pass']]);
        $this->assertSame([422, ['indexer_password']], [$s, $j['required_secrets'] ?? null], 'only the secrets that were stored and are not sent again are listed');
        $this->assertStringContainsString('wazuh.example.test', (string) $this->h->db->fetchOne('SELECT settings_json FROM security_integration WHERE client_id = ?', [$this->a])['settings_json']);
        $this->assertSame(['api_password' => 'api-pass', 'indexer_password' => 'idx-pass'], $this->rawStore()->withSecrets(null, $this->a, 'wazuh', static fn (array $s): array => $s));

        // sent again, the new address gets exactly the new secrets (the old ones are not merged in)
        [$s] = $put(['settings' => ['manager_url' => 'https://other.example.test:55000'] + self::SETTINGS, 'secrets' => ['api_password' => 'new-pass', 'indexer_password' => 'new-idx']]);
        $this->assertSame(200, $s);
        $this->assertSame(['api_password' => 'new-pass', 'indexer_password' => 'new-idx'], $this->rawStore()->withSecrets(null, $this->a, 'wazuh', static fn (array $s): array => $s));

        // a change that is not an address keeps the secrets, and so does a trailing slash or upper case
        $this->assertSame(200, $put(['settings' => ['api_user' => 'other-user', 'manager_url' => 'https://Other.Example.Test:55000/'] + self::SETTINGS])[0]);
        $this->assertSame(['api_password' => 'new-pass', 'indexer_password' => 'new-idx'], $this->rawStore()->withSecrets(null, $this->a, 'wazuh', static fn (array $s): array => $s));
    }

    public function testTheStoreDropsSecretsWhenTheAddressChangesAndNoneAreGiven(): void
    {
        $store = $this->h->module->securityIntegrations();
        $store->save(self::SUPER, $this->a, 'wazuh', self::SETTINGS, self::SECRETS);
        $i = $store->save(self::SUPER, $this->a, 'wazuh', ['manager_url' => 'https://other.example.test:55000'] + self::SETTINGS);
        $this->assertSame([], $i->secretNames);
        $this->assertSame([], $this->rawStore()->withSecrets(null, $this->a, 'wazuh', static fn (array $s): array => $s));
        // unchanged address, secrets null: kept (the old behaviour)
        $store->save(self::SUPER, $this->a, 'wazuh', self::SETTINGS, ['api_password' => 'x']);
        $store->save(self::SUPER, $this->a, 'wazuh', self::SETTINGS + ['api_user' => 'y']);
        $this->assertSame(['api_password' => 'x'], $this->rawStore()->withSecrets(null, $this->a, 'wazuh', static fn (array $s): array => $s));
    }
}
