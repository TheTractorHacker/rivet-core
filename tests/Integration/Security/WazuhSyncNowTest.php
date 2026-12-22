<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use RivetCore\Contracts\AccessDenied;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityHealthMonitor;
use RivetCore\Security\SecurityProviderHealthStore;
use RivetCore\Security\Wazuh\WazuhException;

/** "Sync this connection now": the one operation the scheduler and the editions use, and what it does when the manager is newer, down or unreadable. */
final class WazuhSyncNowTest extends WazuhHardeningTestCase
{
    protected function setUp(): void
    {
        $this->boot(['wazuh_auto_match_by_name' => true]);
    }

    private function sync(): \RivetCore\Security\Wazuh\WazuhScheduledSync
    {
        $s = $this->h->module->wazuhSync();
        $this->assertNotNull($s);

        return $s;
    }

    private function openFindings(int $client): int
    {
        return $this->rows("SELECT COUNT(*) c FROM security_finding WHERE client_id = ? AND provider = 'wazuh' AND status = 'open'", [$client]);
    }

    public function testAManagerNewerThanTheTestedVersionStillImportsFindings(): void
    {
        $this->wazuh->apiVersion = 'v5.0.1';
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->assertSame(HealthStatus::Degraded, $this->h->module->wazuhProvider()->health($this->a)->status, 'the manager is newer than the tested version');
        $r = $this->syncAll();
        $this->assertSame(1, $r['findings'], json_encode($r));
        $this->assertSame(1, $this->openFindings($this->a));
        // a manager that is only degraded may answer differently: what it does not report is kept, not resolved
        $f = new \ReflectionProperty($this->wazuh, 'vulns');
        $f->setValue($this->wazuh, []);
        $this->syncAll();
        $this->assertSame(1, $this->openFindings($this->a), 'nothing is resolved while the health is not ok');
        // healthy again and complete: it is resolved
        $this->wazuh->apiVersion = 'v5.0.0';
        $this->h->clock->advance(300);   // the provider remembers the manager's version for a minute
        $this->syncAll();
        $this->assertSame(0, $this->openFindings($this->a));
    }

    public function testADownOrUnreadableManagerNeverResolvesAnything(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a);
        $this->assertSame(1, $this->syncAll()['findings']);
        $this->assertSame(1, $this->openFindings($this->a));

        // the Indexer answers with part of the data (a shard failed): that is not "nothing is reported"
        $partial = new class($this->wazuh) implements \RivetCore\Security\Wazuh\WazuhTransport {
            public function __construct(private readonly \RivetCore\Testing\FakeWazuhServer $inner)
            {
            }

            public function send(\RivetCore\Security\Wazuh\WazuhRequest $request): \RivetCore\Security\Wazuh\WazuhResponse
            {
                $r = $this->inner->send($request);
                if (str_contains($request->url, ':9200')) {
                    return new \RivetCore\Security\Wazuh\WazuhResponse(200, (string) json_encode(['timed_out' => false, '_shards' => ['failed' => 1], 'aggregations' => ['by_agent' => ['buckets' => []]]]));
                }

                return $r;
            }
        };
        $sync = new \RivetCore\Security\Wazuh\WazuhScheduledSync(
            $this->h->module->sql(),
            new \RivetCore\Security\Wazuh\WazuhManagement(new \RivetCore\Security\Wazuh\StoreWazuhConnectionResolver($this->rawStore()), $partial, new \RivetCore\Security\Wazuh\SqlWazuhDeviceDirectory($this->h->module->sql()), new \RivetCore\Security\SecurityAudit(), null, static fn (string $f): bool => true, null, new \RivetCore\Security\Wazuh\WazuhLinkStore($this->h->module->sql())),
            new \RivetCore\Security\Wazuh\WazuhProvider(new \RivetCore\Security\Wazuh\StoreWazuhConnectionResolver($this->rawStore()), $partial, new \RivetCore\Security\Wazuh\SqlWazuhDeviceDirectory($this->h->module->sql()), null, null, new \RivetCore\Security\Wazuh\WazuhLinkStore($this->h->module->sql())),
            $this->h->module->securityFindings(),
            manualCooldownSeconds: 0,
        );
        $r = $sync->syncConnection(\RivetCore\Security\SecuritySystemActor::instance(), $this->a);
        $this->assertSame('indexer_unavailable', $r['reason']);
        $this->assertSame(1, $this->openFindings($this->a), 'an incomplete read resolves nothing');

        // the manager is down
        $this->wazuh->failWith = 'unreachable';
        try {
            $this->sync()->syncConnection(self::SUPER, $this->a);
            $this->fail('an unreachable manager is an error');
        } catch (WazuhException) {
        }
        $this->assertSame(1, $this->openFindings($this->a));
        $this->assertSame(1, $this->syncAll()['failed']);
        $this->assertSame(1, $this->openFindings($this->a));
    }

    public function testSyncConnectionReturnsASmallResultForAClientAndForTheCompanyWideConnection(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addAgent('003', 'ghost', '10.0.0.7')->addVulnerability('001', 'High')->addVulnerability('002', 'Low');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->device($this->b, 'web02', '10.0.0.6');
        $this->createGlobal();

        // a client sees its own numbers only, never the fleet
        $r = $this->sync()->syncConnection(self::TECH, $this->a);
        $this->assertSame(['agents' => 1, 'matched' => 1, 'findings' => 1, 'resolved' => 0], $r);
        $this->assertSame(0, $this->openFindings($this->b), 'client B was not synced by client A\'s call');

        $r = $this->sync()->syncConnection(self::SUPER, 0);
        $this->assertSame(['agents' => 3, 'matched' => 2, 'findings' => 2, 'resolved' => 0], $r);
        $this->assertSame(1, $this->openFindings($this->b));
        $st = $this->h->module->wazuhSyncState(self::SUPER, 0);
        $this->assertSame([3, 2], [$st['agents_total'], $st['agents_matched']]);

        // permissions: a technician restricted to one client cannot sync the whole company-wide connection, a viewer cannot sync at all
        foreach ([self::SCOPED, self::TECH, self::MANAGER] as $user) {
            try {
                $this->sync()->syncConnection($user, 0);
                $this->fail("user $user synced the company-wide connection");
            } catch (\RivetCore\Security\SecurityIntegrationException $e) {
                $this->assertSame('admin_required', $e->reason);
            }
        }
        $this->expectException(AccessDenied::class);
        $this->sync()->syncConnection(self::VIEWER, $this->a);
    }

    public function testTheRestRouteAndTheReasonWhenFindingsWereNotRead(): void
    {
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->createOwn($this->a, self::SUPER, ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui'], ['api_password' => 'api-pass']);   // no Indexer
        [$s, $j] = $this->call(self::TECH, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a]);
        $this->assertSame([200, 1, 1, 0], [$s, $j['agents'], $j['matched'], $j['findings']]);
        $this->assertSame('indexer_unavailable', $j['reason']);
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['wazuh', 'sync_now'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(403, $this->call(self::TECH, 'POST', ['wazuh', 'sync_now'], ['scope' => 'global'], [])[0], 'the company-wide connection is for the super admin');
    }

    public function testAClientDoesNotSeeTheSharedManagersVersionTotalsOrOtherClientsGroups(): void
    {
        $this->wazuh->apiVersion = 'v5.0.1';
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5', 'active', 'Wazuh v5.0.0', ['default', 'client-a'])->addAgent('002', 'web02', '10.0.0.6', 'active', 'Wazuh v5.0.0', ['default', 'secret-client-b']);
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->device($this->b, 'web02', '10.0.0.6');
        $this->createGlobal();
        $this->syncAll();
        (new SecurityHealthMonitor($this->h->module->sql(), $this->h->module->settings(), $this->h->module->securityProviders(), new SecurityProviderHealthStore($this->h->module->sql())))->run();

        $row = $this->h->db->fetchOne("SELECT status, message FROM security_provider_health WHERE client_id = ? AND provider = 'wazuh'", [$this->a]);
        $this->assertSame('degraded', $row['status']);
        $this->assertDoesNotMatchRegularExpression('/5\.0|agents active|\d+ of \d+/', (string) $row['message'], 'a client sees no version and no fleet totals');
        $full = $this->h->db->fetchOne("SELECT message FROM security_provider_health WHERE client_id = 0 AND provider = 'wazuh'");
        $this->assertStringContainsString('agents active', (string) $full['message'], 'the connection itself keeps the full answer');

        $test = $this->call(self::SUPER, 'POST', ['security_integrations', 'wazuh', 'test'], ['scope' => 'global'])[1];
        $this->assertStringContainsString('agents active', (string) $test['message'], 'the administrator sees the full answer');

        $groups = array_map(static fn ($g): array => [$g->name, $g->agentCount], $this->h->module->wazuhManagement()->groups(self::SUPER, $this->a));
        $this->assertSame([['client-a', 1], ['default', 1]], $groups, 'only groups of the client\'s own agents, counted over its own agents');
        $this->assertStringNotContainsString('secret-client-b', (string) json_encode($this->call(self::VIEWER, 'GET', ['wazuh', 'groups'], ['client_id' => (string) $this->a])[1]));
    }
}
