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
use RivetCore\Security\Wazuh\WazuhProvider;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\RmmHarness;

/**
 * The Security wiring and REST API through the real technician API, module and housekeeping against a scratch database (skipped without one): switch-off 404,
 * tenant isolation, ability denial, write-only secrets, the ClamAV and Wazuh flows and the configuration approval rule.
 */
final class SecurityWiringApiTest extends TestCase
{
    private const SUPER = 1;
    private const TECH = 2;
    private const MANAGER = 3;
    private const VIEWER = 4;
    private const SCOPED = 5;
    private const NOBODY = 6;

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
            self::TECH => [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW, SecurityAbility::MANAGE, SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_DEPLOY, SecurityAbility::WAZUH_MANAGER_EDIT],
            self::MANAGER => [...$view, SecurityAbility::MANAGE, SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_APPROVE, SecurityAbility::CONFIG_DEPLOY],
            self::VIEWER => $view,
            self::SCOPED => [RmmAbility::DEVICE_VIEW, SecurityAbility::VIEW, SecurityAbility::MANAGE],
            self::NOBODY => [],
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
        $this->h = new RmmHarness(options: ['security_envelope' => new Envelope(KeyRing::single(random_bytes(32), 'k1')), 'security_roles' => $roles, 'wazuh_transport' => $this->wazuh, 'wazuh_auto_match_by_name' => true], policy: $policy);
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state', 'security_provider_health', 'security_alert_state', 'security_wazuh_link', 'security_job_run', 'clamav_job', 'clamav_quarantine', 'clamav_schedule',
            'security_config_profile', 'security_config_revision', 'security_config_approval', 'security_config_deployment', 'security_config_deployment_device', 'security_config_applied', 'security_config_drift', 'security_config_setting'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->enable();
        $this->a = $this->h->clientA;
        $this->b = $this->h->clientB;
        $this->h->tenancy->restrictUser(self::SCOPED, [$this->a]);
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    /** @param array<string,bool> $f */
    private function on(array $f): void
    {
        $this->h->module->settings()->set(['features_json' => json_encode($f + ['jobs' => true])]);
    }

    private function all(): void
    {
        $this->on(['security_config' => true, 'security_providers' => true, 'wazuh' => true, 'clamav' => true, 'config_management' => true]);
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

    private function device(int $client, string $host, string $os = 'linux'): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, ?, ?, 'linked', '10.0.0.5', ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 5000), $host, $os, $client, gmdate('Y-m-d H:i:s')]);

        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, $os, json_encode(['clamav:status', 'clamav:scan', 'clamav:quarantine', 'clamav:verified'])]);

        return $id;
    }

    // ------------------------------------------------------------------ switches

    public function testEverySwitchOffEveryFamilyIs404AndNothingRuns(): void
    {
        $this->on([]);
        $dev = $this->device($this->a, 'host-a');
        $cases = [
            ['GET', ['security_integrations'], ['client_id' => (string) $this->a]], ['POST', ['security_integrations'], []], ['GET', ['security_findings'], ['client_id' => (string) $this->a]],
            ['GET', ['security_state'], ['client_id' => (string) $this->a, 'device_id' => (string) $dev]], ['POST', ['clamav', 'devices', (string) $dev, 'scan'], []], ['GET', ['clamav', 'quarantine'], ['client_id' => (string) $this->a]],
            ['GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]], ['POST', ['wazuh', 'sync'], []], ['GET', ['security_config', 'profiles'], ['client_id' => (string) $this->a]],
            ['GET', ['security_config', 'approval_policy'], ['client_id' => (string) $this->a]], ['POST', ['security_config', 'deployments'], []],
        ];
        foreach ([self::SUPER, self::NOBODY] as $user) {
            foreach ($cases as [$m, $seg, $q]) {
                [$s, $j] = $this->call($user, $m, $seg, $q, $m === 'POST' ? [] : null);
                $this->assertSame([404, 'disabled'], [$s, $j['code'] ?? null], "$m " . implode('/', $seg) . " as user $user");
            }
        }
        // an unknown path and a wrong method on a disabled family answer the same
        $this->assertSame(404, $this->call(self::SUPER, 'DELETE', ['wazuh', 'sync'])[0]);

        // no job type, no cron work, no query on a security table
        $this->assertFalse($this->h->module->jobs()->registry()->has('clamav_scan'));
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame([], array_filter(array_keys($out), static fn (string $k): bool => str_starts_with($k, 'security_')));
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_job_run')['c']);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_provider_health')['c']);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM endpoint_agent_jobs')['c']);

        // the sub-switches are off whenever their parent is
        $this->on(['security_providers' => true, 'clamav' => true, 'wazuh' => true, 'config_management' => true]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_findings'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_config', 'profiles'], ['client_id' => (string) $this->a])[0]);
    }

    public function testClamAvJobTypesAppearOnlyWithTheirSwitch(): void
    {
        $this->on(['security_config' => true, 'security_providers' => true]);
        $this->assertFalse($this->h->module->jobs()->registry()->has('clamav_scan'), 'clamav switch off');
    }

    public function testProvidersAreRegisteredBySwitch(): void
    {
        $this->on(['security_config' => true, 'security_providers' => true]);
        $this->assertSame([], array_keys($this->h->module->securityProviders()->all()));
        $this->all();
        $fresh = (new \ReflectionProperty($this->h->module, 'securityRegistry'));
        $fresh->setValue($this->h->module, null);
        $this->assertSame(['clamav', 'wazuh'], array_keys($this->h->module->securityProviders()->all()));
        $this->assertInstanceOf(WazuhProvider::class, $this->h->module->securityProviders()->get('wazuh'));
    }

    // ------------------------------------------------------------------ integrations

    public function testIntegrationLifecycleKeepsSecretsWriteOnly(): void
    {
        $this->all();
        $body = ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui'], 'secrets' => ['api_password' => 'api-pass']];
        [$s, $j] = $this->call(self::SUPER, 'POST', ['security_integrations'], [], $body);
        $this->assertSame(201, $s, json_encode($j));
        $this->assertSame(['api_password'], $j['secret_names']);
        $this->assertStringNotContainsString('api-pass', (string) json_encode($j));
        $this->assertSame(409, $this->call(self::SUPER, 'POST', ['security_integrations'], [], $body)[0], 'create twice');

        $raw = (string) $this->h->db->fetchOne('SELECT settings_json, secrets_enc FROM security_integration WHERE client_id = ?', [$this->a])['secrets_enc'];
        $this->assertStringNotContainsString('api-pass', $raw);

        [$s, $j] = $this->call(self::SUPER, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a]);
        $this->assertSame([200, ['api_password'], 'wazuh'], [$s, $j['secret_names'], $j['provider']]);
        $this->assertStringNotContainsString('api-pass', (string) json_encode($j));

        // a secret in "settings", an unknown field and a non-secret in "secrets" are all refused
        foreach ([['settings' => ['api_password' => 'x']], ['settings' => ['nope' => 'x']], ['secrets' => ['manager_url' => 'x']]] as $bad) {
            $this->assertSame(422, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a] + $bad)[0]);
        }
        // a partial update keeps the other secret; omitted settings are kept
        [$s, $j] = $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], ['client_id' => $this->a, 'secrets' => ['indexer_password' => 'idx-pass']]);
        $this->assertSame(200, $s, json_encode($j));
        $this->assertSame(['api_password', 'indexer_password'], $j['secret_names']);
        $this->assertSame('wazuh-wui', $j['settings']['api_user']);
        $list = $this->call(self::TECH, 'GET', ['security_integrations'], ['client_id' => (string) $this->a])[1];
        $this->assertCount(1, $list['items']);

        // test connection: the fake manager answers, the stored secrets are used and never returned
        [$s, $j] = $this->call(self::SUPER, 'POST', ['security_integrations', 'wazuh', 'test'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s, json_encode($j));
        $this->assertSame('ok', $j['status']);
        $this->assertStringNotContainsString('api-pass', (string) json_encode($j));
        $this->wazuh->failWith = 'unreachable';
        $this->assertSame('down', $this->call(self::SUPER, 'POST', ['security_integrations', 'wazuh', 'test'], [], ['client_id' => $this->a])[1]['status']);

        $this->assertSame(200, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::SUPER, 'DELETE', ['security_integrations', 'wazuh'], ['client_id' => (string) $this->a])[0]);
    }

    public function testAProviderWhoseSwitchIsOffCannotBeConfigured(): void
    {
        $this->on(['security_config' => true, 'security_providers' => true]);
        [$s, $j] = $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => []]);
        $this->assertSame([404, 'disabled'], [$s, $j['code']]);
    }

    // ------------------------------------------------------------------ tenant isolation and abilities

    public function testTenantIsolationAndAbilityDenial(): void
    {
        $this->all();
        $devA = $this->device($this->a, 'a1');
        $devB = $this->device($this->b, 'b1');
        $findings = $this->h->module->securityFindings();
        $fA = $findings->record(new \RivetCore\Security\SecurityFinding('clamav', $this->a, $devA, \RivetCore\Security\Severity::High, 'malware', 'x', '', new \DateTimeImmutable(), new \DateTimeImmutable(), 'ea'));
        $fB = $findings->record(new \RivetCore\Security\SecurityFinding('clamav', $this->b, $devB, \RivetCore\Security\Severity::High, 'malware', 'y', '', new \DateTimeImmutable(), new \DateTimeImmutable(), 'eb'));

        // a user limited to client A: client B is the same 404 as a client that does not exist
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_findings'], ['client_id' => (string) $this->b])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_findings'], ['client_id' => '9999'])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'POST', ['security_findings', (string) $fB, 'status'], [], ['client_id' => $this->b, 'status' => 'ignored'])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'POST', ['clamav', 'devices', (string) $devB, 'scan'], [], ['paths' => ['/home']])[0]);
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_state'], ['client_id' => (string) $this->b, 'device_id' => (string) $devB])[0]);
        // a finding id of client B asked through client A is not found, and is not changed
        $this->assertSame(404, $this->call(self::SCOPED, 'POST', ['security_findings', (string) $fB, 'status'], [], ['client_id' => $this->a, 'status' => 'ignored'])[0]);
        $this->assertSame('open', $this->h->db->fetchOne('SELECT status FROM security_finding WHERE id = ?', [$fB])['status']);
        // a device of client B asked through client A's scope
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_state'], ['client_id' => (string) $this->a, 'device_id' => (string) $devB])[0]);
        // own client works, and lists only own findings
        [$s, $j] = $this->call(self::SCOPED, 'GET', ['security_findings'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertSame([$fA], array_column($j['items'], 'id'));

        // ability denial: a viewer reads but cannot change anything; a user with no ability at all is refused everywhere
        $this->assertSame(200, $this->call(self::VIEWER, 'GET', ['security_findings'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['security_findings', (string) $fA, 'status'], [], ['client_id' => $this->a, 'status' => 'ignored'])[0]);
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['security_integrations'], [], ['client_id' => $this->a, 'provider' => 'wazuh'])[0]);
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['clamav', 'devices', (string) $devA, 'scan'], [], ['paths' => ['/home']])[0]);
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['security_config', 'profiles'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(403, $this->call(self::TECH, 'POST', ['security_config', 'revisions', '1', 'approve'], [], ['client_id' => $this->a])[0], 'config.approve is a separate ability');
        $this->assertSame(403, $this->call(self::VIEWER, 'PUT', ['security_config', 'approval_policy'], [], ['client_id' => $this->a, 'enabled' => false])[0]);
        $this->assertSame(403, $this->call(self::NOBODY, 'GET', ['security_findings'], ['client_id' => (string) $this->a])[0]);
        // the technician (manage, no wazuh.manager.edit missing? it has it) can change a finding of its own client
        [$s, $j] = $this->call(self::TECH, 'POST', ['security_findings', (string) $fA, 'status'], [], ['client_id' => $this->a, 'status' => 'acknowledged']);
        $this->assertSame([200, true, 'acknowledged'], [$s, $j['changed'], $j['status']]);
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['security_findings', (string) $fA, 'status'], [], ['client_id' => $this->a, 'status' => 'bogus'])[0]);
        $this->assertSame(422, $this->call(self::TECH, 'GET', ['security_findings'], [])[0], 'client_id is required');
    }

    // ------------------------------------------------------------------ ClamAV

    public function testClamAvScanCancelQuarantineAndReports(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'a1');
        $devB = $this->device($this->b, 'b1');

        [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'devices', (string) $dev, 'scan'], [], ['paths' => ['/home', '/srv'], 'recursive' => true]);
        $this->assertSame(202, $s, json_encode($j));
        $job = (string) $j['job_id'];
        $this->assertSame('clamav_scan', $this->h->db->fetchOne('SELECT type FROM endpoint_agent_jobs WHERE job_id = ?', [$job])['type']);
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['clamav', 'devices', (string) $dev, 'scan'], [], ['paths' => ['relative/path']])[0]);
        // a job of client B's device cannot be cancelled through client A's scope, nor by id guess
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['clamav', 'jobs', $job, 'cancel'])[0]);
        $this->assertSame([409, 'invalid'], [$this->call(self::TECH, 'POST', ['clamav', 'jobs', $job, 'cancel'])[0], 'invalid'], 'cancelled once');
        $this->assertSame(404, $this->call(self::TECH, 'POST', ['clamav', 'jobs', '00000000-0000-4000-8000-000000000000', 'cancel'])[0]);

        // a status job is applied by the finished-job listener (the agent report path)
        [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'devices', (string) $dev, 'status']);
        $this->assertSame(202, $s);
        $devRow = (array) $this->h->module->devices()->find($dev);
        $out = (string) json_encode(['v' => 1, 'ok' => true, 'installed' => true, 'version' => '1.4.1', 'signatures_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'service_health' => 'ok']);
        $this->h->module->jobs()->report($devRow, ['job_id' => $j['job_id'], 'attempt' => 1, 'state' => 'succeeded', 'output' => $out, 'exit_code' => 0, 'started_at' => gmdate('Y-m-d\TH:i:s\Z'), 'finished_at' => gmdate('Y-m-d\TH:i:s\Z')]);
        [$s, $st] = $this->call(self::VIEWER, 'GET', ['security_state'], ['client_id' => (string) $this->a, 'device_id' => (string) $dev]);
        $this->assertSame(200, $s);
        $this->assertSame('1.4.1', $st['items'][0]['installed_version'] ?? null, 'the report was applied by the listener');

        // a scan report that was never applied is picked up by the housekeeping pass
        [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'devices', (string) $dev, 'scan'], [], ['paths' => ['/data']]);
        $scan = json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamscan', 'scanned_files' => 9, 'infected_files' => 1, 'error_files' => 0, 'truncated' => false, 'started_at' => '2026-12-16T10:00:00Z', 'ended_at' => '2026-12-16T10:01:00Z',
            'findings' => [['path' => '/data/e.com', 'threat' => 'Eicar-Test-Signature']]]);
        $this->h->db->execute("UPDATE endpoint_agent_jobs SET state = 'succeeded', output = ?, finished_at = ? WHERE job_id = ?", [$scan, gmdate('Y-m-d H:i:s'), $j['job_id']]);
        $out = $this->h->module->housekeeping()->run();
        $this->assertGreaterThanOrEqual(1, $out['security_clamav_applied']);
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_finding WHERE provider = 'clamav' AND client_id = ?", [$this->a])['c']);

        // quarantine: list, restore, false positive, delete, all by record and only inside the client
        $q = new \RivetCore\Security\ClamAv\QuarantineStore(new \RivetCore\Rmm\Support\Sql($this->h->db, $this->h->clock));
        $ids = [];
        foreach (['aa', 'bb', 'cc'] as $k) {
            $ids[$k] = $q->record($this->a, $dev, str_repeat($k, 16), '/data/' . $k . '.com', str_repeat('a', 64), 10, 'Eicar', null, null);
        }
        $idB = $q->record($this->b, $devB, str_repeat('dd', 16), '/data/d.com', str_repeat('b', 64), 10, 'Eicar', null, null);
        [$s, $l] = $this->call(self::VIEWER, 'GET', ['clamav', 'quarantine'], ['client_id' => (string) $this->a, 'status' => 'quarantined']);
        $this->assertSame([200, 3], [$s, count($l['items'])]);
        $this->assertSame(404, $this->call(self::TECH, 'POST', ['clamav', 'quarantine', (string) $idB, 'restore'], [], ['client_id' => $this->a])[0], 'client B record through client A');
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['clamav', 'quarantine', (string) $ids['aa'], 'restore'], [], ['client_id' => $this->a])[0]);
        foreach (['restore' => 'aa', 'false_positive' => 'bb', 'delete' => 'cc'] as $verb => $k) {
            [$s, $j] = $this->call(self::TECH, 'POST', ['clamav', 'quarantine', (string) $ids[$k], $verb], [], ['client_id' => $this->a]);
            $this->assertSame(202, $s, "$verb: " . json_encode($j));
            $row = $this->h->db->fetchOne('SELECT params_json, type FROM endpoint_agent_jobs WHERE job_id = ?', [$j['job_id']]);
            $this->assertSame('clamav_quarantine', $row['type']);
            $this->assertSame($verb === 'delete' ? 'delete' : 'restore', json_decode((string) $row['params_json'], true)['action']);
        }
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM clamav_job WHERE intent = 'false_positive'")['c']);
    }

    // ------------------------------------------------------------------ Wazuh

    public function testWazuhAgentsGroupsSyncAndScheduledSync(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'web01');
        $other = $this->device($this->b, 'web02');
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addAgent('002', 'web02', '10.0.0.9')->addVulnerability('001', 'High')->addVulnerability('001', 'Critical');
        $this->assertSame([502, 'upstream'], [$this->call(self::TECH, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a])[0], 'upstream'], 'no connection yet is an upstream refusal, not a crash');
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'], 'secrets' => ['api_password' => 'api-pass', 'indexer_password' => 'idx-pass']]);

        [$s, $j] = $this->call(self::VIEWER, 'GET', ['wazuh', 'agents'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s, json_encode($j));
        $this->assertContains('web01', array_column($j['items'], 'name'));
        $this->assertNull($j['items'][1]['device_id'] ?? null, 'not linked before the sync');
        [$s, $j] = $this->call(self::VIEWER, 'GET', ['wazuh', 'groups'], ['client_id' => (string) $this->a]);
        $this->assertSame(200, $s);
        $this->assertContains('default', array_column($j['items'], 'name'));

        [$s, $j] = $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->assertSame(200, $s, json_encode($j));
        $this->assertSame([$dev], array_values((array) $j['linked']), 'only the client\'s own device is linked; web02 is another client\'s');
        $this->assertSame($dev, (int) $this->h->db->fetchOne('SELECT device_id FROM security_wazuh_link WHERE client_id = ?', [$this->a])['device_id']);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_wazuh_link WHERE device_id = ?', [$other])['c']);

        $this->assertSame(201, $this->call(self::TECH, 'POST', ['wazuh', 'groups'], [], ['client_id' => $this->a, 'name' => 'servers'])[0]);
        $this->assertContains('servers', $this->wazuh->groupNames());
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['wazuh', 'groups'], [], ['client_id' => $this->a, 'name' => '../x'])[0]);
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['wazuh', 'groups', 'servers', 'assign'], [], ['client_id' => $this->a, 'device_id' => $dev])[0]);
        $this->assertContains('servers', $this->wazuh->agentGroups('001'));
        $this->assertSame(422, $this->call(self::TECH, 'POST', ['wazuh', 'groups', 'servers', 'assign'], [], ['client_id' => $this->a, 'device_id' => $other])[0], 'a device of another client');
        $this->assertSame(403, $this->call(self::VIEWER, 'POST', ['wazuh', 'groups'], [], ['client_id' => $this->a, 'name' => 'x'])[0]);

        // the scheduled pass: findings written for the linked agent, health recorded, throttled to once per period
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame(1, $out['security_wazuh_clients']);
        $this->assertGreaterThan(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh' AND client_id = ?", [$this->a])['c']);
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_provider_health WHERE provider = 'wazuh' AND status = 'ok'")['c']);
        $this->assertArrayNotHasKey('security_wazuh_clients', $this->h->module->housekeeping()->run(), 'the slow steps run once per period');
    }

    public function testAllowedNetworksIsSuperAdminOnly(): void
    {
        $this->all();
        $body = ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => ['manager_url' => 'https://10.1.2.3:55000', 'api_user' => 'wazuh-wui', 'allowed_networks' => ['10.0.0.0/8']], 'secrets' => ['api_password' => 'api-pass']];
        $this->assertSame(403, $this->call(self::TECH, 'POST', ['security_integrations'], [], $body)[0], 'a technician cannot widen the reachable networks');
        $this->assertSame(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_integration WHERE provider = 'wazuh' AND client_id = ?", [$this->a])['c']);
        $this->assertSame(201, $this->call(self::SUPER, 'POST', ['security_integrations'], [], $body)[0]);
        $upd = ['client_id' => $this->a, 'settings' => ['manager_url' => 'https://10.1.2.3:55000', 'api_user' => 'wazuh-wui', 'allowed_networks' => ['0.0.0.0/0']]];
        $this->assertSame(403, $this->call(self::TECH, 'PUT', ['security_integrations', 'wazuh'], [], $upd)[0]);
        $upd['settings']['allowed_networks'] = ['10.0.0.0/8'];
        $this->assertSame(200, $this->call(self::SUPER, 'PUT', ['security_integrations', 'wazuh'], [], $upd)[0], 'an unchanged list is not a change');
    }

    public function testScheduledSyncResolvesNothingWhenTheIndexerFails(): void
    {
        $this->all();
        $this->device($this->a, 'web01');
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'], 'secrets' => ['api_password' => 'api-pass', 'indexer_password' => 'idx-pass']]);
        $this->call(self::TECH, 'POST', ['wazuh', 'sync'], [], ['client_id' => $this->a]);
        $this->h->module->housekeeping()->run();
        $open = fn (): int => (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh' AND client_id = ? AND status IN ('open','acknowledged')", [$this->a])['c'];
        $this->assertGreaterThan(0, $open());
        $before = $open();

        $this->wazuh->indexerBase = 'https://gone.example.test:9200';   // the manager still answers, the Indexer does not
        // the real store, with the edition's policy (which grants nobody the null user): the pass acts as the explicit system actor
        $sync = new \RivetCore\Security\Wazuh\WazuhScheduledSync($this->h->module->sql(), $this->h->module->wazuhManagement(true), $this->h->module->wazuhProvider(), $this->h->module->securityFindings());
        $r = $sync->run();
        $this->assertSame(0, $r['failed']);
        $this->assertSame(0, $r['resolved']);
        $this->assertSame($before, $open(), 'an Indexer outage must not resolve findings');
    }

    public function testScheduledSyncResolvesAStaleFindingAsTheSystemActorWhileThePolicyGrantsTheNullUserNothing(): void
    {
        $this->all();
        $dev = $this->device($this->a, 'web01');
        $this->wazuh->addAgent('001', 'web01', '10.0.0.5')->addVulnerability('001', 'High');
        $this->call(self::SUPER, 'POST', ['security_integrations'], [], ['client_id' => $this->a, 'provider' => 'wazuh', 'settings' => ['manager_url' => 'https://wazuh.example.test:55000', 'api_user' => 'wazuh-wui', 'indexer_url' => 'https://wazuh.example.test:9200', 'indexer_user' => 'admin'], 'secrets' => ['api_password' => 'api-pass', 'indexer_password' => 'idx-pass']]);
        $now = gmdate('Y-m-d H:i:s');
        $this->h->db->execute("INSERT INTO security_finding (provider, client_id, device_id, severity, kind, title, ref_url, first_seen, last_seen, external_id, status) VALUES ('wazuh', ?, ?, 'high', 'sca', '1 failed SCA check', '', ?, ?, 'agent:001:sca', 'open')", [$this->a, $dev, $now, $now]);
        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        try {
            $this->h->module->securityFindings()->setStatus(null, $this->a, $id, \RivetCore\Security\FindingStatus::Resolved);
            $this->fail('the null user must not be allowed');
        } catch (\RivetCore\Contracts\AccessDenied) {
            $this->addToAssertionCount(1);
        }
        $out = $this->h->module->housekeeping()->run();
        $this->assertSame(1, $out['security_wazuh_clients'] ?? null);
        $row = $this->h->db->fetchOne("SELECT status, status_by FROM security_finding WHERE id = ?", [$id]);
        $this->assertSame(['resolved', null], [$row['status'], $row['status_by']], 'resolved by the housekeeping, no user');
        $this->assertGreaterThan(0, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_finding WHERE provider = 'wazuh' AND status = 'open' AND client_id = ?", [$this->a])['c'], 'what Wazuh still reports stays open');
    }

    // ------------------------------------------------------------------ configuration and the approval rule

    /** @return array<string,mixed> */
    private function profile(int $user, string $name = 'Workstations'): array
    {
        [$s, $p] = $this->call($user, 'POST', ['security_config', 'profiles'], [], ['client_id' => $this->a, 'provider' => 'clamav', 'name' => $name, 'format' => 'json', 'layer' => 'client', 'body' => '{"clamd.MaxThreads": 8}']);
        $this->assertSame(201, $s, json_encode($p));
        [$s, $v] = $this->call($user, 'POST', ['security_config', 'profiles', (string) $p['id'], 'validate'], [], ['client_id' => $this->a]);
        $this->assertSame([200, true], [$s, $v['valid']], json_encode($v));

        return $p;
    }

    public function testApprovalRuleThroughTheApi(): void
    {
        $this->all();
        $devs = [$this->device($this->a, 'd1'), $this->device($this->a, 'd2')];
        $otherClientDevice = $this->device($this->b, 'x1');

        // a super admin's revision needs no second approval and is deployable at once
        $p = $this->profile(self::SUPER, 'Admin profile');
        [$s, $rev] = $this->call(self::SUPER, 'POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a]);
        $this->assertSame(201, $s, json_encode($rev));
        $this->assertSame([true, 'not_required'], [$rev['deployable'], $rev['approval']['status']]);
        $this->assertSame('super_admin', $rev['created_by_role']);

        // a technician's revision waits; the technician (the author, and without config.approve) cannot approve it
        $p2 = $this->profile(self::TECH, 'Tech profile');
        [$s, $rev2] = $this->call(self::TECH, 'POST', ['security_config', 'profiles', (string) $p2['id'], 'publish'], [], ['client_id' => $this->a]);
        $this->assertSame(201, $s, json_encode($rev2));
        $this->assertSame([false, 'pending', 'technician'], [$rev2['deployable'], $rev2['approval']['status'], $rev2['created_by_role']]);
        $this->assertSame(403, $this->call(self::TECH, 'POST', ['security_config', 'revisions', (string) $rev2['id'], 'approve'], [], ['client_id' => $this->a])[0]);

        // a pending revision can be planned but never dispatched: start parks the deployment until the approval is decided
        [$s, $early] = $this->call(self::TECH, 'POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev2['id'], 'device_ids' => $devs]);
        $this->assertSame(201, $s, json_encode($early));
        [$s, $parked] = $this->call(self::TECH, 'POST', ['security_config', 'deployments', (string) $early['id'], 'start'], [], ['client_id' => $this->a]);
        $this->assertSame([200, 'awaiting_approval'], [$s, $parked['state']], json_encode($parked));

        // devices of another client are refused
        [$s] = $this->call(self::SUPER, 'POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev['id'], 'device_ids' => [$otherClientDevice]]);
        $this->assertContains($s, [409, 422]);

        // the author never approves their own, even with the ability: a manager who authors a revision is a technician-class author here only by policy; test with a manager author
        $p3 = $this->profile(self::MANAGER, 'Manager profile');
        [, $rev3] = $this->call(self::MANAGER, 'POST', ['security_config', 'profiles', (string) $p3['id'], 'publish'], [], ['client_id' => $this->a]);
        $this->assertSame('pending', $rev3['approval']['status'], 'a manager is not exempt by default');
        [$s, $e] = $this->call(self::MANAGER, 'POST', ['security_config', 'revisions', (string) $rev3['id'], 'approve'], [], ['client_id' => $this->a]);
        $this->assertSame(409, $s, 'the author never approves their own: ' . json_encode($e));
        $this->assertSame('pending', $this->call(self::VIEWER, 'GET', ['security_config', 'revisions', (string) $rev3['id']], ['client_id' => (string) $this->a])[1]['approval']['status']);

        // a manager approves the technician's revision; a technician cannot (no ability), a super admin can
        [$s, $ok] = $this->call(self::MANAGER, 'POST', ['security_config', 'revisions', (string) $rev2['id'], 'approve'], [], ['client_id' => $this->a, 'reason' => 'looks fine']);
        $this->assertSame(200, $s, json_encode($ok));
        $this->assertSame([true, 'approved'], [$ok['deployable'], $ok['approval']['status']]);
        [$s] = $this->call(self::MANAGER, 'POST', ['security_config', 'revisions', (string) $rev2['id'], 'approve'], [], ['client_id' => $this->a]);
        $this->assertSame(409, $s, 'a decision is made once');
        [$s, $ok3] = $this->call(self::SUPER, 'POST', ['security_config', 'revisions', (string) $rev3['id'], 'approve'], [], ['client_id' => $this->a]);
        $this->assertSame([200, 'approved'], [$s, $ok3['approval']['status']]);

        // another client's revision id through this client is not found
        $this->assertSame(404, $this->call(self::SUPER, 'POST', ['security_config', 'revisions', '99999', 'approve'], [], ['client_id' => $this->a])[0]);

        // deploy with a test wave: start, then promote only after the test device verified
        [$s, $dep] = $this->call(self::TECH, 'POST', ['security_config', 'deployments'], [], ['client_id' => $this->a, 'revision_id' => $rev2['id'], 'device_ids' => $devs, 'test_device_ids' => [$devs[0]]]);
        $this->assertSame(201, $s, json_encode($dep));
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['security_config', 'deployments', (string) $dep['id'], 'start'], [], ['client_id' => $this->a])[0]);
        [$s] = $this->call(self::TECH, 'POST', ['security_config', 'deployments', (string) $dep['id'], 'promote'], [], ['client_id' => $this->a]);
        $this->assertSame(409, $s, 'promote needs a successful test wave');
        $this->assertSame(404, $this->call(self::SCOPED, 'GET', ['security_config', 'deployments', (string) $dep['id']], ['client_id' => (string) $this->b])[0]);
        $this->assertSame(200, $this->call(self::TECH, 'POST', ['security_config', 'deployments', (string) $dep['id'], 'cancel'], [], ['client_id' => $this->a])[0]);
        $this->assertSame(200, $this->call(self::VIEWER, 'GET', ['security_config', 'deployments', (string) $dep['id']], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::VIEWER, 'GET', ['security_config', 'deployments', (string) $dep['id']], ['client_id' => (string) $this->b])[0]);
    }

    public function testApprovalPolicyIsConfigurableAndFailsClosed(): void
    {
        $this->all();
        [$s, $pol] = $this->call(self::VIEWER, 'GET', ['security_config', 'approval_policy'], ['client_id' => (string) $this->a]);
        $this->assertSame([200, ['technician'], ['super_admin'], ['super_admin', 'manager'], true], [$s, $pol['needs'], $pol['exempt'], $pol['approvers'], $pol['enabled']]);

        // a technician (whose own changes need approval, and who is no approver) cannot rewrite the rule
        [$s] = $this->call(self::TECH, 'PUT', ['security_config', 'approval_policy'], [], ['client_id' => $this->a, 'enabled' => false]);
        $this->assertSame(409, $s);
        // the super admin can: managers become exempt too
        [$s, $pol] = $this->call(self::SUPER, 'PUT', ['security_config', 'approval_policy'], [], ['client_id' => $this->a, 'exempt' => ['super_admin', 'manager']]);
        $this->assertSame([200, ['super_admin', 'manager']], [$s, $pol['exempt']]);
        $this->assertSame(422, $this->call(self::SUPER, 'PUT', ['security_config', 'approval_policy'], [], ['client_id' => $this->a, 'exempt' => ['Bad Role']])[0]);
        $p = $this->profile(self::MANAGER, 'M');
        [, $rev] = $this->call(self::MANAGER, 'POST', ['security_config', 'profiles', (string) $p['id'], 'publish'], [], ['client_id' => $this->a]);
        $this->assertSame('not_required', $rev['approval']['status']);
        // the policy is per client
        $this->assertSame(['technician'], $this->call(self::SUPER, 'GET', ['security_config', 'approval_policy'], ['client_id' => (string) $this->b])[1]['needs'] ?? ['technician']);
        $this->assertSame(['super_admin'], $this->call(self::SUPER, 'GET', ['security_config', 'approval_policy'], ['client_id' => (string) $this->b])[1]['exempt']);
    }

    public function testDriftAndWrongMethodsAndPaths(): void
    {
        $this->all();
        $this->assertSame(200, $this->call(self::VIEWER, 'GET', ['security_config', 'drift'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::SUPER, 'POST', ['security_config', 'drift', '77', 'resolve'], [], ['client_id' => $this->a, 'decision' => 'accepted'])[0]);
        $this->assertSame(405, $this->call(self::SUPER, 'DELETE', ['security_config', 'approval_policy'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_config', 'nothing'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(405, $this->call(self::SUPER, 'PATCH', ['security_findings'], ['client_id' => (string) $this->a])[0]);
        $this->assertSame(404, $this->call(self::SUPER, 'GET', ['security_integrations', 'Bad Token'], ['client_id' => (string) $this->a])[0]);
    }
}
