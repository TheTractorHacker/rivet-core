<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\RmmResponse;
use RivetCore\Security\Migration\Migration0073WazuhSyncState;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecuritySystemActor;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Security\Wazuh\WazuhScheduledSync;
use RivetCore\Security\Wazuh\WazuhSyncStateStore;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * The stored result of the last Wazuh sync (`security_wazuh_sync_state`, migration 0073): written by the scheduled run and the manual syncs, read through the module
 * facade and `GET security_integrations/wazuh`. Real scratch database (skipped without one).
 */
final class WazuhSyncStateTest extends TestCase
{
    private const SUPER = 1;
    private const TECH = 2;
    private const VIEWER = 4;
    private const SCOPED = 5;   // view + manage, restricted to client A
    private const NOBODY = 6;

    private const SETTINGS = ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'];
    private const SECRETS = ['api_password' => 'api-pass', 'indexer_password' => 'idx-pass'];

    private RmmHarness $h;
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
            self::VIEWER => $view,
            self::SCOPED => [...$view, SecurityAbility::MANAGE],
            self::NOBODY => [],
        ]);
        $this->wazuh = new FakeWazuhServer();
        $roles = new class implements SecurityRoleResolver {
            public function roleOf(int $userId, int $clientId): string
            {
                return $userId === 1 ? 'super_admin' : 'technician';
            }
        };
        $env = new Envelope(KeyRing::single(random_bytes(32), 'k1'));
        $this->h = new RmmHarness(options: ['security_envelope' => $env, 'security_roles' => $roles, 'wazuh_transport' => $this->wazuh, 'wazuh_auto_match_by_name' => true], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state', 'security_provider_health', 'security_alert_state', 'security_wazuh_link', 'security_job_run', 'security_wazuh_sync_state'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->module->settings()->set(['features_json' => json_encode(['security_config' => true, 'security_providers' => true, 'wazuh' => true, 'jobs' => true])]);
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

    private function device(int $client, string $host, string $ip): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, 'linux', ?, 'linked', ?, ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 9500), $host, $client, $ip, gmdate('Y-m-d H:i:s')]);

        return (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    private function ownConnection(int $client): void
    {
        $this->assertSame(201, $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $client, 'provider' => 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS])[0]);
    }

    private function globalConnection(): void
    {
        $this->assertSame(201, $this->call(self::SUPER, 'POST', ['security_integrations'], ['scope' => 'global'], ['provider' => 'wazuh', 'settings' => self::SETTINGS, 'secrets' => self::SECRETS])[0]);
    }

    private function sync(): array
    {
        $m = $this->h->module;

        return (new WazuhScheduledSync($m->sql(), $m->wazuhManagement(true), $m->wazuhProvider(), $m->securityFindings(), new WazuhSyncStateStore($m->sql())))->run();
    }

    /** @return array<string,mixed>|null */
    private function row(int $scope): ?array
    {
        return $this->h->db->fetchOne('SELECT * FROM security_wazuh_sync_state WHERE client_id = ?', [$scope]);
    }

    private function rowCount(): int
    {
        return (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_wazuh_sync_state')['c'];
    }

    /** the manager's own agent 000 is not counted; 004 fits no device; 001 and 002 match one client each; 003 fits a device of both clients */
    private function agentsOfTwoClients(): void
    {
        $this->device($this->a, 'web01', '10.0.0.5');
        $this->device($this->b, 'web02', '10.0.0.6');
        $this->device($this->a, 'shared', '10.0.1.1');
        $this->device($this->b, 'shared', '10.0.1.2');
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.6')->addAgent('003', 'shared', '10.0.9.9')->addAgent('004', 'nobody', '10.9.9.9')
            ->addVulnerability('001', 'High')->addVulnerability('002', 'Critical')->addVulnerability('002', 'Low');
    }

    // ------------------------------------------------------------------ the scheduled run

    public function testAScheduledRunStoresTheAgentCountsAndTheFindingsReadForTheClientsOwnConnection(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $r = $this->sync();
        $this->assertSame(0, $r['failed']);

        $row = $this->row($this->a);
        $this->assertNotNull($row);
        $this->assertSame([4, 2, 0, 2], [(int) $row['agents_total'], (int) $row['agents_matched'], (int) $row['agents_ambiguous'], (int) $row['agents_unmatched']], 'agents 001-004; web01 and shared link to client A\'s devices; web02 and 004 fit none of them');
        $this->assertSame(1, (int) $row['findings_read']);
        $this->assertNull($row['last_error']);
        $this->assertNotNull($row['last_success_at']);
        $this->assertSame(1, $this->rowCount(), 'one row per connection');

        // a second run changes nothing in the counts
        $this->sync();
        $this->assertSame(1, $this->rowCount());
        $this->assertSame(2, (int) $this->row($this->a)['agents_matched']);
    }

    public function testAFailedRunKeepsTheLastSuccessfulCounts(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->sync();
        $before = $this->row($this->a);
        $this->h->db->execute("UPDATE security_wazuh_sync_state SET last_attempt_at = '2020-01-01 00:00:00' WHERE client_id = ?", [$this->a]);

        $this->wazuh->failWith = 'unreachable';
        $r = $this->sync();
        $this->assertSame(1, $r['failed']);
        $after = $this->row($this->a);
        $this->assertSame('The Wazuh server could not be reached.', $after['last_error']);
        $this->assertGreaterThan('2020-01-01 00:00:00', $after['last_attempt_at'], 'the attempt is recorded');
        foreach (['last_success_at', 'agents_total', 'agents_matched', 'agents_ambiguous', 'agents_unmatched', 'findings_read'] as $k) {
            $this->assertSame($before[$k], $after[$k], $k);
        }

        // the next good run clears the error and moves the success time forward
        $this->wazuh->failWith = null;
        $this->sync();
        $this->assertNull($this->row($this->a)['last_error']);
    }

    public function testAFirstRunThatFailsHasNoCounts(): void
    {
        $this->ownConnection($this->a);
        $this->wazuh->failWith = 'tls';
        $this->sync();
        $state = $this->h->module->wazuhSyncState(self::VIEWER, $this->a);
        $this->assertNotNull($state);
        $this->assertNull($state['last_success_at']);
        $this->assertSame([null, null, null, null, null], [$state['agents_total'], $state['agents_matched'], $state['agents_ambiguous'], $state['agents_unmatched'], $state['findings_read']]);
        $this->assertStringContainsString('TLS verification failed', (string) $state['last_error']);
    }

    public function testAnUnhealthyManagerRecordsTheNoteButKeepsTheFreshAgentCounts(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->wazuh->apiVersion = 'v3.0.0';   // too old: health is not ok, so no findings are read
        $this->sync();
        $state = $this->h->module->wazuhSyncState(self::VIEWER, $this->a);
        $this->assertNotNull($state);
        $this->assertSame(2, $state['agents_matched']);
        $this->assertNotNull($state['last_error']);
        $this->assertDoesNotMatchRegularExpression('/\d+ of \d+ agents active/', (string) $state['last_error'], 'manager-wide numbers are not part of the note');
    }

    // ------------------------------------------------------------------ company-wide, counted once

    public function testACompanyWideConnectionIsOneRowAndEachAgentIsCountedOnce(): void
    {
        $this->agentsOfTwoClients();
        $this->globalConnection();
        $r = $this->sync();
        $this->assertSame(0, $r['failed']);

        $this->assertSame(1, $this->rowCount(), 'one row for the one connection, none per served client');
        $row = $this->row(0);
        $this->assertNotNull($row);
        $this->assertSame([4, 2, 1, 1], [(int) $row['agents_total'], (int) $row['agents_matched'], (int) $row['agents_ambiguous'], (int) $row['agents_unmatched']], 'web01 (A) and web02 (B) matched, "shared" ambiguous, 004 fits nothing: 4 agents, not 8');
        $this->assertSame(2, (int) $row['findings_read']);

        $this->sync();
        $this->assertSame([4, 2], [(int) $this->row(0)['agents_total'], (int) $this->row(0)['agents_matched']], 'a repeat run does not double the counts');
    }

    public function testACompanyWideFailureKeepsTheCountsAndIsRecordedUnderClientZero(): void
    {
        $this->agentsOfTwoClients();
        $this->globalConnection();
        $this->sync();
        $this->wazuh->failWith = 'unreachable';
        $this->sync();
        $row = $this->row(0);
        $this->assertSame([4, 2], [(int) $row['agents_total'], (int) $row['agents_matched']]);
        $this->assertSame('The Wazuh server could not be reached.', $row['last_error']);
        $this->assertSame(1, $this->rowCount());
    }

    // ------------------------------------------------------------------ separation and permissions

    public function testEachClientsOwnConnectionHasItsOwnRow(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->ownConnection($this->b);
        $this->sync();
        $this->assertSame(2, $this->rowCount());
        $a = $this->h->module->wazuhSyncState(self::SUPER, $this->a);
        $b = $this->h->module->wazuhSyncState(self::SUPER, $this->b);
        $this->assertSame(['client', $this->a, 2], [$a['scope'], $a['client_id'], $a['agents_matched']]);
        $this->assertSame(['client', $this->b, 2], [$b['scope'], $b['client_id'], $b['agents_matched']]);
        $this->wazuh->failWith = 'unreachable';
        $this->ownConnectionFailsOnlyOne();
    }

    private function ownConnectionFailsOnlyOne(): void
    {
        // a failure of client A's run does not touch client B's row
        $this->h->db->execute("UPDATE security_wazuh_sync_state SET last_error = NULL");
        $m = $this->h->module;
        try {
            $m->wazuhManagement(true)?->syncAgents(SecuritySystemActor::instance(), $this->a);
            $this->fail('expected the sync to fail');
        } catch (\Throwable) {
        }
        $this->assertNotNull($this->row($this->a)['last_error']);
        $this->assertNull($this->row($this->b)['last_error']);
    }

    public function testTheFacadeRefusesWhoCannotViewAndNeverCrossesClients(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->ownConnection($this->b);
        $this->sync();
        $this->assertNotNull($this->h->module->wazuhSyncState(self::VIEWER, $this->a));
        $this->expectException(AccessDenied::class);
        $this->h->module->wazuhSyncState(self::NOBODY, $this->a);
    }

    public function testTheRestReadChecksTheSameAsTheIntegrationRead(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->ownConnection($this->b);
        $this->sync();
        $q = static fn (int $c): array => ['client_id' => (string) $c];

        [$s, $j] = $this->call(self::VIEWER, 'GET', ['security_integrations', 'wazuh'], $q($this->a));
        $this->assertSame(200, $s);
        $this->assertSame(['client', $this->a, 4, 2, 0, 2, 1, null], [$j['sync_state']['scope'], $j['sync_state']['client_id'], $j['sync_state']['agents_total'], $j['sync_state']['agents_matched'], $j['sync_state']['agents_ambiguous'], $j['sync_state']['agents_unmatched'], $j['sync_state']['findings_read'], $j['sync_state']['last_error']]);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $j['sync_state']['last_success_at']);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $j['sync_state']['last_attempt_at']);

        $this->assertSame(403, $this->call(self::NOBODY, 'GET', ['security_integrations', 'wazuh'], $q($this->a))[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_integrations', 'wazuh'], $q($this->b))[0], 'a user restricted to client A cannot read client B');
        $this->assertSame(200, $this->call(self::SCOPED, 'GET', ['security_integrations', 'wazuh'], $q($this->a))[0]);

        // a client without a stored result: null
        $this->h->db->execute('DELETE FROM security_wazuh_sync_state');
        $this->assertNull($this->call(self::VIEWER, 'GET', ['security_integrations', 'wazuh'], $q($this->a))[1]['sync_state']);
    }

    public function testAClientUnderTheCompanyWideConnectionNeverSeesOtherClientsNumbers(): void
    {
        $this->agentsOfTwoClients();
        $this->globalConnection();
        $this->sync();

        // the global read: only with the view ability on client 0, and then the whole row
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['security_integrations', 'wazuh'], ['scope' => 'global']);
        $this->assertSame(200, $s);
        $this->assertSame(['global', 0, 4, 2, 1, 1, 2], [$j['sync_state']['scope'], $j['sync_state']['client_id'], $j['sync_state']['agents_total'], $j['sync_state']['agents_matched'], $j['sync_state']['agents_ambiguous'], $j['sync_state']['agents_unmatched'], $j['sync_state']['findings_read']]);
        $this->assertSame(403, $this->call(self::NOBODY, 'GET', ['security_integrations', 'wazuh'], ['scope' => 'global'])[0]);

        // a client that uses it: its own matched count, nothing about the others
        [$s, $j] = $this->call(self::SCOPED, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a, 'effective' => '1']);
        $this->assertSame(200, $s);
        $st = $j['sync_state'];
        $this->assertSame(['global', $this->a, 1], [$st['scope'], $st['client_id'], $st['agents_matched']]);
        foreach (['agents_total', 'agents_ambiguous', 'agents_unmatched', 'findings_read'] as $k) {
            $this->assertNull($st[$k], $k);
        }
        $this->assertNotNull($st['last_success_at']);
        $facade = $this->h->module->wazuhSyncState(self::VIEWER, $this->b);
        $this->assertSame([1, null], [$facade['agents_matched'], $facade['agents_total']]);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->b, 'effective' => '1'])[0]);
    }

    // ------------------------------------------------------------------ the manual paths

    public function testTheManualSyncOfAClientUpdatesTheRowAndAFailedOneKeepsTheCounts(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        [$s] = $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        $row = $this->row($this->a);
        $this->assertSame([4, 2, 0, 2], [(int) $row['agents_total'], (int) $row['agents_matched'], (int) $row['agents_ambiguous'], (int) $row['agents_unmatched']]);
        $this->assertSame(0, (int) $row['findings_read'], 'a manual sync reads no findings');

        $this->wazuh->failWith = 'unreachable';
        $this->assertSame(502, $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a])[0]);
        $after = $this->row($this->a);
        $this->assertSame('The Wazuh server could not be reached.', $after['last_error']);
        $this->assertSame([$row['last_success_at'], $row['agents_matched']], [$after['last_success_at'], $after['agents_matched']]);
    }

    public function testTheManualSyncOfAClientUnderTheCompanyWideConnectionWritesTheCompanyRow(): void
    {
        $this->agentsOfTwoClients();
        $this->globalConnection();
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(0, $this->rowCount(), 'a run for one client of the company-wide connection never writes the company-wide row');
        $this->assertNull($this->row(0));
    }

    public function testSyncGlobalAgentsWritesTheCompanyRowOnce(): void
    {
        $this->agentsOfTwoClients();
        $this->globalConnection();
        $results = $this->h->module->wazuhManagement(true)?->syncGlobalAgents(SecuritySystemActor::instance());
        $this->assertCount(2, $results ?? []);
        $this->assertSame(1, $this->rowCount());
        $this->assertSame([4, 2, 1, 1], [(int) $this->row(0)['agents_total'], (int) $this->row(0)['agents_matched'], (int) $this->row(0)['agents_ambiguous'], (int) $this->row(0)['agents_unmatched']]);
    }

    // ------------------------------------------------------------------ never breaks the sync, never leaks

    public function testAFailureToWriteTheRowNeverBreaksTheSync(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->h->db->execute('DROP TABLE security_wazuh_sync_state');
        try {
            $r = $this->sync();
            $this->assertSame(['clients' => 1, 'linked' => 2, 'findings' => 1, 'resolved' => 0, 'failed' => 0, 'skipped' => 0], $r);
            $this->assertSame(200, $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a])[0]);
            $this->wazuh->failWith = 'unreachable';
            $this->assertSame(502, $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a])[0], 'the original error, not a storage error');
        } finally {
            (new Migration0073WazuhSyncState())->up($this->h->db);
            (new \RivetCore\Security\Migration\Migration0075WazuhConnectionHardening())->up($this->h->db);   // the table has its later columns again
        }
    }

    public function testLastErrorHoldsNoCredentialUrlOrBody(): void
    {
        $store = new WazuhSyncStateStore($this->h->module->sql());
        $nasty = 'Could not reach https://admin' . ':hunter2@wazuh.internal:55000/security/user/authenticate?token=abc, got {"detail":"Invalid credentials for admin"} '
            . 'Bearer eyJhbGciOiJFUzUxMiJ9.' . str_repeat('A', 60) . '.' . str_repeat('b', 40) . ' user@host.example ' . str_repeat('x', 400);
        $store->recordFailure(7, $nasty);
        $e = (string) $this->row(7)['last_error'];
        foreach (['hunter2', 'admin:', 'wazuh.internal', 'https://', 'eyJ', 'token=abc', 'user@host'] as $bad) {
            $this->assertStringNotContainsString($bad, $e, $bad);
        }
        $this->assertLessThanOrEqual(WazuhSyncStateStore::MAX_ERROR_LENGTH, mb_strlen($e));
        $this->assertStringNotContainsString("\n", $e);

        $store->recordSuccess(7, 3, 1, 1, 1, 0, 'Wazuh 5.0 is supported. 3 of 9 agents active. See https://u' . ':p@x.test/a');
        $e = (string) $this->row(7)['last_error'];
        $this->assertStringNotContainsString('agents active', $e);
        $this->assertStringNotContainsString('u:p', $e);
    }

    public function testASecretNeverReachesTheStoredErrorThroughTheScheduler(): void
    {
        $this->agentsOfTwoClients();
        $this->ownConnection($this->a);
        $this->wazuh->failWith = 'tls';
        $this->sync();
        $all = json_encode($this->h->db->fetchAll('SELECT * FROM security_wazuh_sync_state'));
        foreach (['api-pass', 'idx-pass', 'wazuh-wui', 'wazuh.example.test'] as $secret) {
            $this->assertStringNotContainsString($secret, (string) $all, $secret);
        }
    }

    // ------------------------------------------------------------------ the migration

    public function testTheMigrationRunsTwiceAndAddsNoRow(): void
    {
        $runner = new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock);
        $this->assertSame([], $runner->run(), 'already applied: nothing pending');
        $this->h->db->execute('DROP TABLE security_wazuh_sync_state');
        $m = new Migration0073WazuhSyncState();
        $this->assertSame('0073_wazuh_sync_state', $m->id());
        $m->up($this->h->db);
        $m->up($this->h->db);   // idempotent
        $this->assertSame(0, $this->rowCount());
        $cols = array_column($this->h->db->fetchAll("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_wazuh_sync_state' ORDER BY ORDINAL_POSITION"), 'COLUMN_NAME');
        $this->assertSame(['client_id', 'last_attempt_at', 'last_success_at', 'agents_total', 'agents_matched', 'agents_ambiguous', 'agents_unmatched', 'findings_read', 'last_error'], $cols);
        (new \RivetCore\Security\Migration\Migration0075WazuhConnectionHardening())->up($this->h->db);   // and its later columns again, for the next test
    }
}
