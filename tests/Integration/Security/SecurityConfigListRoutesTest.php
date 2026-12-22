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
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * `GET security_config/deployments` and `GET security_config/revisions` (the approvals queue) through the real technician API against a scratch database
 * (skipped without one): switch off 404, tenant isolation, ability denial, paging, filters and 422 for a value that is not valid.
 */
final class SecurityConfigListRoutesTest extends TestCase
{
    private const SUPER = 1;
    private const TECH = 2;
    private const VIEWER = 4;
    private const SCOPED = 5;
    private const NOBODY = 6;
    private const NOVIEW = 7;

    private RmmHarness $h;
    private int $a;
    private int $b;
    private int $dev;

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $view = [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW];
        $policy = new AllowUsersPolicy([
            self::SUPER => true,
            self::TECH => [...$view, SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_DEPLOY],
            self::VIEWER => $view,
            self::SCOPED => $view,
            self::NOBODY => [],
            self::NOVIEW => [RmmAbility::DEVICE_VIEW],
        ]);
        $roles = new class implements SecurityRoleResolver {
            public function roleOf(int $userId, int $clientId): string
            {
                return $userId === 1 ? 'super_admin' : 'technician';
            }
        };
        $this->h = new RmmHarness(options: ['security_envelope' => new Envelope(KeyRing::single(random_bytes(32), 'k1')), 'security_roles' => $roles], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_config_job', 'security_config_profile', 'security_config_revision', 'security_config_approval', 'security_config_deployment', 'security_config_deployment_device',
            'security_config_applied', 'security_config_setting'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->a = $this->h->clientA;
        $this->b = $this->h->clientB;
        $this->h->tenancy->restrictUser(self::SCOPED, [$this->a]);
        $this->dev = $this->device($this->a, 'a1');
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    /** @param array<string,bool> $f */
    private function on(array $f): void
    {
        $this->h->module->settings()->set(['features_json' => json_encode($f)]);
    }

    private function all(): void
    {
        $this->on(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true, 'config_management' => true]);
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
        $res = $this->h->module->technicianApi()->handle(new RmmRequest($method, 'endpoint_devices', array_merge(['security_config'], $seg), $query, [], '127.0.0.1', null, true, null, $stream), new RmmPrincipal($user, 'u' . $user));
        $json = json_decode($res->body, true);

        return [$res->status, is_array($json) ? $json : []];
    }

    private function device(int $client, string $host): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, 'linux', ?, 'linked', '10.0.0.5', ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 9300), $host, $client, gmdate('Y-m-d H:i:s')]);
        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, 'linux', json_encode(['securitycfg:apply', 'securitycfg:hash', 'securitycfg:preserve'])]);

        return $id;
    }

    /** @return array<string,mixed> the published revision */
    private function revision(int $user, int $client, string $name, string $body = '{"clamd.MaxThreads": 8}'): array
    {
        [$s, $p] = $this->call($user, 'POST', ['profiles'], [], ['client_id' => $client, 'provider' => 'clamav', 'name' => $name, 'format' => 'json', 'layer' => 'client', 'body' => $body]);
        $this->assertSame(201, $s, json_encode($p));
        [$s, $rev] = $this->call($user, 'POST', ['profiles', (string) $p['id'], 'publish'], [], ['client_id' => $client]);
        $this->assertSame(201, $s, json_encode($rev));

        return $rev;
    }

    /** A draft deployment of a fresh revision (super admin's, so deployable) to $devices. */
    private function deployment(string $name, array $devices): int
    {
        $rev = $this->revision(self::SUPER, $this->a, $name);
        [$s, $d] = $this->call(self::SUPER, 'POST', ['deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => $devices]);
        $this->assertSame(201, $s, json_encode($d));

        return (int) $d['id'];
    }

    private function q(array $extra = []): array
    {
        return ['client_id' => (string) $this->a] + $extra;
    }

    public function testSwitchOffIs404ForBothRoutes(): void
    {
        $this->on([]);
        foreach ([['deployments'], ['revisions']] as $seg) {
            foreach ([self::SUPER, self::NOBODY] as $u) {
                [$s, $j] = $this->call($u, 'GET', $seg, $this->q());
                $this->assertSame([404, 'disabled'], [$s, $j['code'] ?? null], implode('/', $seg));
            }
        }
        $this->all();
        $this->assertSame(200, $this->call(self::SUPER, 'GET', ['deployments'], $this->q())[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'GET', ['revisions'], $this->q())[0]);
    }

    public function testTenantIsolationAndAbilityDenial(): void
    {
        $this->all();
        $devB = $this->device($this->b, 'b1');
        $rev = $this->revision(self::SUPER, $this->b, 'B only');
        $this->call(self::SUPER, 'POST', ['deployments'], [], ['client_id' => $this->b, 'revision_id' => $rev['id'], 'device_ids' => [$devB]]);
        $this->deployment('A one', [$this->dev]);
        $qb = ['client_id' => (string) $this->b];
        foreach (['deployments', 'revisions'] as $r) {
            // a user scoped to client A asking for client B: 404, same as an unknown client; nothing about B leaks
            $this->assertSame(404, $this->call(self::SCOPED, 'GET', [$r], $qb)[0], $r);
            $this->assertSame(404, $this->call(self::SCOPED, 'GET', [$r], ['client_id' => '999999'])[0], $r);
            // no device view: 403; no security.view: 403
            $this->assertSame(403, $this->call(self::NOBODY, 'GET', [$r], $this->q())[0], $r);
            $this->assertSame(403, $this->call(self::NOVIEW, 'GET', [$r], $this->q())[0], $r);
            $this->assertSame(200, $this->call(self::VIEWER, 'GET', [$r], $this->q())[0], $r);
        }
        [, $j] = $this->call(self::SUPER, 'GET', ['deployments'], $this->q());
        $this->assertSame(1, $j['total']);
        $this->assertSame($this->a, $j['items'][0]['client_id']);
        [, $j] = $this->call(self::SUPER, 'GET', ['revisions'], $this->q());
        $this->assertSame(1, $j['total']);
        $this->assertNotSame('B only', $j['items'][0]['profile_name']);
        [, $j] = $this->call(self::SUPER, 'GET', ['deployments'], $qb);
        $this->assertSame(1, $j['total'], 'the other client sees only its own');
    }

    public function testDeploymentsPagingShapeAndStateFilter(): void
    {
        $this->all();
        $ids = [];
        $devs = [$this->dev, $this->device($this->a, 'a2')];
        foreach (['p1', 'p2', 'p3', 'p4'] as $i => $n) {
            $ids[] = $this->deployment($n, $i === 0 ? $devs : [$this->dev]);
        }
        // spread created_at so "newest first" is not decided by the id tie-break alone
        foreach ($ids as $i => $id) {
            $this->h->db->execute('UPDATE security_config_deployment SET created_at = ? WHERE id = ?', [gmdate('Y-m-d H:i:s', 1700000000 + $i * 60), $id]);
        }
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q());
        $this->assertSame(200, $s);
        $this->assertSame(['client_id', 'total', 'limit', 'offset', 'items'], array_keys($j));
        $this->assertSame([4, 50, 0], [$j['total'], $j['limit'], $j['offset']]);
        $this->assertSame(array_reverse($ids), array_column($j['items'], 'id'));
        $row = $j['items'][3];
        $this->assertSame($ids[0], $row['id']);
        $this->assertSame(['id', 'client_id', 'revision_id', 'revision_hash', 'profile_id', 'state', 'rollback_of', 'created_by', 'created_at', 'scheduled_at', 'promoted_at', 'started_at', 'finished_at', 'updated_at', 'counts'], array_keys($row));
        $this->assertSame('draft', $row['state']);
        $this->assertSame(['draft' => 2], $row['counts']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $row['revision_hash']);
        $this->assertNull($row['started_at']);
        $this->assertNull($row['finished_at']);

        [, $p] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['limit' => '2', 'offset' => '1']));
        $this->assertSame([4, 2, 1], [$p['total'], $p['limit'], $p['offset']]);
        $this->assertSame([$ids[2], $ids[1]], array_column($p['items'], 'id'));
        [, $p] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['offset' => '10']));
        $this->assertSame([4, []], [$p['total'], $p['items']]);

        // start p2 (super admin: deployable): its device is queued; then settle p3's single device as successful
        [$s] = $this->call(self::SUPER, 'POST', ['deployments', (string) $ids[1], 'start'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        [$s] = $this->call(self::SUPER, 'POST', ['deployments', (string) $ids[2], 'start'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s);
        $this->h->db->execute("UPDATE security_config_deployment_device SET state = 'successful' WHERE deployment_id = ?", [$ids[2]]);

        [, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['state' => 'draft']));
        $this->assertSame([$ids[3], $ids[0]], array_column($j['items'], 'id'));
        $this->assertSame(2, $j['total']);
        [, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['state' => 'queued']));
        $this->assertSame([$ids[1]], array_column($j['items'], 'id'));
        $this->assertSame(['queued' => 1], $j['items'][0]['counts']);
        $this->assertNotNull($j['items'][0]['started_at']);
        $this->assertNull($j['items'][0]['finished_at']);
        [, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['state' => 'successful']));
        $this->assertSame([$ids[2]], array_column($j['items'], 'id'), 'the derived state is filtered, not the stored one');
        $this->assertSame('successful', $j['items'][0]['state']);
        $this->assertNotNull($j['items'][0]['finished_at']);
        [, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['state' => 'successful', 'limit' => '1', 'offset' => '1']));
        $this->assertSame([1, []], [$j['total'], $j['items']]);
        [, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q(['state' => 'failed']));
        $this->assertSame([0, []], [$j['total'], $j['items']]);
    }

    public function testDeploymentsInvalidValuesAre422(): void
    {
        $this->all();
        foreach ([['state' => 'bogus'], ['state' => 'DRAFT'], ['limit' => '0'], ['limit' => '201'], ['limit' => 'x'], ['offset' => '-1'], ['offset' => '1.5']] as $bad) {
            [$s, $j] = $this->call(self::VIEWER, 'GET', ['deployments'], $this->q($bad));
            $this->assertSame([422, 'invalid'], [$s, $j['code'] ?? null], json_encode($bad));
        }
        $this->assertSame(405, $this->call(self::VIEWER, 'DELETE', ['deployments'], $this->q())[0]);
    }

    public function testApprovalsQueueShapeFiltersAndPaging(): void
    {
        $this->all();
        $r1 = $this->revision(self::TECH, $this->a, 'Pending one');
        $r2 = $this->revision(self::TECH, $this->a, 'To approve');
        $r3 = $this->revision(self::TECH, $this->a, 'To reject');
        $r4 = $this->revision(self::SUPER, $this->a, 'Super own');
        foreach ([$r1, $r2, $r3, $r4] as $i => $r) {
            $this->h->db->execute('UPDATE security_config_revision SET created_at = ? WHERE id = ?', [gmdate('Y-m-d H:i:s', 1700000000 + $i * 60), $r['id']]);
        }
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['revisions', (string) $r2['id'], 'approve'], [], ['client_id' => $this->a, 'reason' => 'ok'])[0]);
        $this->assertSame(200, $this->call(self::SUPER, 'POST', ['revisions', (string) $r3['id'], 'reject'], [], ['client_id' => $this->a, 'reason' => 'no'])[0]);

        [$s, $j] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q());
        $this->assertSame(200, $s);
        $this->assertSame(['client_id', 'total', 'limit', 'offset', 'items'], array_keys($j));
        $this->assertSame([4, 50, 0], [$j['total'], $j['limit'], $j['offset']]);
        $this->assertSame([$r4['id'], $r3['id'], $r2['id'], $r1['id']], array_column($j['items'], 'id'));
        $row = $j['items'][3];
        $this->assertSame(['id', 'profile_id', 'profile_name', 'provider', 'number', 'content_hash', 'created_by', 'created_by_role', 'created_at', 'approval'], array_keys($row));
        $this->assertSame(['Pending one', 'clamav', 1, self::TECH, 'technician'], [$row['profile_name'], $row['provider'], $row['number'], $row['created_by'], $row['created_by_role']]);
        $this->assertSame($r1['content_hash'], $row['content_hash']);
        $this->assertArrayNotHasKey('body', $row);
        $this->assertSame('pending', $row['approval']['status']);
        $this->assertSame(['status', 'requested_by', 'requested_role', 'decided_by', 'decided_role', 'decided_at', 'reason'], array_keys($row['approval']));
        $this->assertNull($row['approval']['decided_by']);
        $this->assertSame('not_required', $j['items'][0]['approval']['status']);
        $this->assertSame([self::SUPER, 'super_admin', 'ok'], [$j['items'][2]['approval']['decided_by'], $j['items'][2]['approval']['decided_role'], $j['items'][2]['approval']['reason']]);

        foreach (['pending' => [$r1], 'approved' => [$r2], 'rejected' => [$r3]] as $f => $want) {
            [, $x] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q(['approval' => $f]));
            $this->assertSame(array_column($want, 'id'), array_column($x['items'], 'id'), $f);
            $this->assertSame(1, $x['total'], $f);
        }
        [, $x] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q(['approval' => 'all']));
        $this->assertSame(4, $x['total']);

        [, $x] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q(['limit' => '2', 'offset' => '2']));
        $this->assertSame([4, 2, 2], [$x['total'], $x['limit'], $x['offset']]);
        $this->assertSame([$r2['id'], $r1['id']], array_column($x['items'], 'id'));

        // a deleted profile leaves its revisions (the name is null), but nobody is asked to approve them any more
        $this->call(self::SUPER, 'DELETE', ['profiles', (string) $r1['profile_id']], $this->q());
        [, $x] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q(['approval' => 'all']));
        $this->assertSame(4, $x['total']);
        $this->assertNull(array_column($x['items'], null, 'id')[$r1['id']]['profile_name']);
        [, $x] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q(['approval' => 'pending']));
        $this->assertSame([], $x['items']);
    }

    public function testRevisionsInvalidValuesAre422(): void
    {
        $this->all();
        foreach ([['approval' => 'bogus'], ['approval' => 'not_required'], ['approval' => 'PENDING'], ['limit' => '0'], ['limit' => '1000'], ['offset' => 'x']] as $bad) {
            [$s, $j] = $this->call(self::VIEWER, 'GET', ['revisions'], $this->q($bad));
            $this->assertSame([422, 'invalid'], [$s, $j['code'] ?? null], json_encode($bad));
        }
        $this->assertSame(405, $this->call(self::VIEWER, 'POST', ['revisions'], [], ['client_id' => $this->a])[0]);
    }
}
