<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditChainWriter;
use RivetCore\Audit\AuditService;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\RmmResponse;
use RivetCore\Security\Config\ConfigActor;
use RivetCore\Security\Config\ConfigCompanyScope;
use RivetCore\Security\Config\ConfigConflict;
use RivetCore\Security\Config\ConfigFormat;
use RivetCore\Security\Config\ConfigInheritance;
use RivetCore\Security\Config\ConfigLayer;
use RivetCore\Security\Config\ConfigRevision;
use RivetCore\Security\Config\Migration0079ConfigRollouts;
use RivetCore\Security\SecurityRoleResolver;
use RivetCore\Testing\FakeWazuhServer;
use RivetCore\Support\NullRequestContext;
use RivetCore\Tests\Support\AuditInterference;
use RivetCore\Tests\Support\RmmHarness;

/**
 * Company-wide configuration profiles (one configuration for the whole company, owned by client 0) against a scratch database (skipped without one): the
 * switch, the layer order, who may act, one deployment per department with the real department on every device row, the canary across departments, the more
 * specific layer winning at deployment, a device that moves, and the "0" / "-1" department lists that mean no department.
 */
final class CompanyConfigTest extends TestCase
{
    public const SUPER = 1;
    public const MANAGER = 2;
    public const LIM_A = 3;
    public const LIM_B = 4;
    public const ZERO = 5;
    public const MINUS = 6;
    public const NONE = 7;
    public const TECH = 8;
    private const BODY = '{"clamd.MaxThreads": 8, "freshclam.Checks": 12}';

    private RmmHarness $h;
    private int $a;
    private int $b;
    private DeptPolicy $policy;
    private DbCompanyScope $scope;
    /** @var array<string,true> */
    private array $reported = [];

    private AuditInterference $auditDb;
    /** @var list<string> what the audit service handed to webhooks and rules */
    private array $announced = [];

    protected function setUp(): void
    {
        if (!getenv('RIVETCORE_TEST_DB_NAME') || !str_contains((string) getenv('RIVETCORE_TEST_DB_NAME'), 'scratch')) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME (a scratch database) not set.');
        }
        $this->policy = new DeptPolicy();
        $roles = new class implements SecurityRoleResolver {
            public function roleOf(int $userId, int $clientId): string
            {
                return match ($userId) {
                    CompanyConfigTest::SUPER => 'super_admin',
                    CompanyConfigTest::MANAGER => 'manager',
                    default => 'technician',
                };
            }
        };
        $this->auditDb = new AuditInterference();
        $this->announced = [];
        $audit = new AuditService($this->auditDb, new NullRequestContext(), function (string $type, ?int $by, ?string $entity, ?string $id, string $action, ?string $summary): void {
            $this->announced[] = $type . ' ' . $entity . '#' . $id . ' ' . $summary;
        }, new AuditChainWriter($this->auditDb));
        $this->h = new RmmHarness(options: ['audit_service' => $audit, 'security_envelope' => new Envelope(KeyRing::single(random_bytes(32), 'k1')), 'security_roles' => $roles, 'wazuh_transport' => new FakeWazuhServer(),
            'config_company_scope' => $this->scope = new DbCompanyScope()], policy: $this->policy);
        $this->auditDb->connect($this->h->mysqli, $this->h->db);
        $this->scope->db = $this->h->db;
        (new MigrationRunner($this->h->db, CoreMigrations::all(), $this->h->clock))->run();
        foreach (['security_job_run', 'security_config_job', 'security_config_profile', 'security_config_revision', 'security_config_approval', 'security_config_deployment', 'security_config_deployment_device', 'security_config_applied',
            'security_config_drift', 'security_config_setting', 'security_config_editor', 'security_config_rollout', 'endpoint_agent_jobs'] as $t) {
            $this->h->mysqli->query("DELETE FROM `$t`");
        }
        $this->h->module->settings()->set(['features_json' => json_encode(['jobs' => true, 'security_config' => true, 'security_providers' => true, 'clamav' => true, 'config_management' => true])]);
        $this->h->enable();
        $this->a = $this->h->clientA;
        $this->b = $this->h->clientB;
        $this->policy->visible = fn (int $u): ?array => $this->h->tenancy->visibleClientIds($u);
        $this->h->tenancy->restrictUser(self::LIM_A, [$this->a]);
        $this->h->tenancy->restrictUser(self::LIM_B, [$this->b]);
        $this->h->tenancy->restrictUser(self::ZERO, [0]);
        $this->h->tenancy->restrictUser(self::MINUS, [-1]);
        $this->h->tenancy->restrictUser(self::NONE, []);
        $this->policy->only[self::TECH] = ['rmm.device.view', 'security.view', 'config.edit'];
        $this->reported = [];
    }

    protected function tearDown(): void
    {
        RmmHarness::closeAll();
    }

    private function actor(int $uid): ConfigActor
    {
        return new ConfigActor($uid, match ($uid) {
            self::SUPER => 'super_admin',
            self::MANAGER => 'manager',
            default => 'technician',
        });
    }

    private function device(int $client, string $host, string $os = 'linux'): int
    {
        static $n = 0;
        ++$n;
        $this->h->db->execute("INSERT INTO endpoint_agent_devices (install_id, hostname, os, client_id, link_state, last_ip, first_seen_at) VALUES (?, ?, ?, ?, 'linked', '10.0.0.5', ?)", [sprintf('00000000-0000-4000-8000-%012d', $n + 7000), $host, $os, $client, gmdate('Y-m-d H:i:s')]);
        $id = (int) $this->h->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, platform, capabilities_json) VALUES (?, ?, ?)', [$id, $os, json_encode(['securitycfg:apply', 'securitycfg:hash', 'securitycfg:preserve'])]);

        return $id;
    }

    /** A published company-wide revision made by the super admin (needs no approval). */
    private function companyRevision(string $name = 'Company', string $body = self::BODY): ConfigRevision
    {
        $p = $this->h->module->configProfiles()->create($this->actor(self::SUPER), 0, 'clamav', $name, ConfigFormat::Json, ConfigLayer::COMPANY, '', $body);

        return $this->h->module->configProfiles()->publish($this->actor(self::SUPER), 0, $p->id);
    }

    /** A published department revision (client layer) of a department. */
    private function deptRevision(int $client, string $name, string $body = '{"clamd.MaxThreads": 4}'): ConfigRevision
    {
        $p = $this->h->module->configProfiles()->create($this->actor(self::SUPER), $client, 'clamav', $name, ConfigFormat::Json, ConfigLayer::CLIENT, '', $body);

        return $this->h->module->configProfiles()->publish($this->actor(self::SUPER), $client, $p->id);
    }

    /**
     * @param array<string,mixed>|null $body
     * @return array{0:int,1:array<string,mixed>}
     */
    private function call(string $method, array $seg, array $query = [], ?array $body = null, int $as = self::SUPER): array
    {
        $stream = null;
        if ($body !== null) {
            $stream = fopen('php://memory', 'w+');
            fwrite($stream, (string) json_encode($body));
            rewind($stream);
        }
        $res = $this->h->module->technicianApi()->handle(new RmmRequest($method, 'endpoint_devices', $seg, $query, [], '127.0.0.1', null, true, null, $stream), new RmmPrincipal($as, 'u' . $as));
        $this->assertInstanceOf(RmmResponse::class, $res);
        $json = json_decode($res->body, true);

        return [$res->status, is_array($json) ? $json : []];
    }

    /** @return list<array<string,mixed>> */
    private function jobs(?int $device = null): array
    {
        return $this->h->db->fetchAll("SELECT * FROM endpoint_agent_jobs WHERE type = 'sec_config_apply'" . ($device === null ? '' : ' AND device_id = ' . $device) . ' ORDER BY created_at, job_id');
    }

    private function state(int $dep, int $device): string
    {
        return (string) $this->h->db->fetchOne('SELECT state FROM security_config_deployment_device WHERE deployment_id = ? AND device_id = ?', [$dep, $device])['state'];
    }

    /** The agent of a device reports every apply job it was sent (once) as successful. */
    private function agentSucceeds(int $device, string $hash): void
    {
        foreach ($this->jobs($device) as $j) {
            if (isset($this->reported[(string) $j['job_id']])) {
                continue;
            }
            $this->reported[(string) $j['job_id']] = true;
            $file = (string) json_decode((string) $j['params_json'], true)['file'];
            $now = gmdate('Y-m-d\TH:i:s\Z');
            $out = (string) json_encode(['v' => 1, 'ok' => true, 'file' => $file, 'states' => ['downloading', 'validating', 'applying', 'verifying', 'successful'], 'effective_hash' => $hash, 'present' => true, 'healthy' => true, 'rolled_back' => false]);
            $this->h->module->jobs()->report((array) $this->h->module->devices()->find($device), ['job_id' => $j['job_id'], 'attempt' => 1, 'state' => 'succeeded', 'output' => $out, 'exit_code' => 0, 'started_at' => $now, 'finished_at' => $now]);
        }
    }

    /** The agent of a device reports every apply job it was sent (once) as failed, with the backup restored (the hash it now runs). */
    private function agentFails(int $device, string $restoredHash): void
    {
        foreach ($this->jobs($device) as $j) {
            if (isset($this->reported[(string) $j['job_id']])) {
                continue;
            }
            $this->reported[(string) $j['job_id']] = true;
            $file = (string) json_decode((string) $j['params_json'], true)['file'];
            $now = gmdate('Y-m-d\TH:i:s\Z');
            $out = (string) json_encode(['v' => 1, 'ok' => false, 'file' => $file, 'states' => ['downloading', 'validating', 'applying', 'failed', 'rolled_back'], 'restored_hash' => $restoredHash, 'present' => true, 'healthy' => false, 'rolled_back' => true, 'detail' => 'the service did not start']);
            $this->h->module->jobs()->report((array) $this->h->module->devices()->find($device), ['job_id' => $j['job_id'], 'attempt' => 1, 'state' => 'failed', 'output' => $out, 'exit_code' => 1, 'started_at' => $now, 'finished_at' => $now]);
        }
    }

    /** A department deployment of a revision to one device, started and sent. */
    private function deployDept(int $client, ConfigRevision $rev, int $device): int
    {
        $svc = $this->h->module->configDeployments();
        $dep = $svc->create($this->actor(self::SUPER), $client, $rev->id, [$device]);
        $svc->start($this->actor(self::SUPER), $client, $dep);
        $this->h->module->configAgent()->dispatchDeployment($client, $dep);

        return $dep;
    }

    private function newCompanyRevision(ConfigRevision $of, string $body): ConfigRevision
    {
        return $this->newDeptRevision($of, $body);
    }

    private function newDeptRevision(ConfigRevision $of, string $body): ConfigRevision
    {
        $profiles = $this->h->module->configProfiles();
        $profiles->updateBody($this->actor(self::SUPER), $of->clientId, $of->profileId, $body);

        return $profiles->publish($this->actor(self::SUPER), $of->clientId, $of->profileId);
    }

    /** Starts a rollout and lets the host send the jobs of what is queued. */
    private function go(int $rollout): void
    {
        $this->h->module->configDeployments()->startRollout($this->actor(self::SUPER), $rollout);
        $this->h->module->configAgent()->dispatchQueued();
    }

    // ------------------------------------------------------------------ an audit write finds that the transaction is gone

    /** @return iterable<string,array{string}> */
    public static function lostTransactions(): iterable
    {
        yield 'another connection wrote an audit row' => [AuditInterference::MODE_OTHER];
        yield 'deadlock victim' => [AuditInterference::MODE_DEADLOCK];
    }

    private function interfere(string $mode, int $times = 1): void
    {
        $this->auditDb->mode = $mode;
        $this->auditDb->times = $times;
        $this->announced = [];
        $this->marker = (int) $this->h->db->fetchOne('SELECT COALESCE(MAX(audit_id), 0) AS id FROM audit_events')['id'];
    }

    private int $marker = 0;

    /** Webhooks and rules heard of every event that is in the trail, once, and of nothing else. */
    private function assertAnnouncedOnce(): void
    {
        $this->assertGreaterThan(0, $this->auditDb->hits, 'the interference happened');
        $stored = array_map(static fn (array $r): string => $r['event_type'] . ' ' . $r['entity_type'] . '#' . $r['entity_id'] . ' ' . $r['summary'],
            $this->h->db->fetchAll("SELECT event_type, entity_type, entity_id, summary FROM audit_events WHERE audit_id > ? AND event_type <> 'test.other' ORDER BY audit_id", [$this->marker]));
        $this->assertSame($stored, $this->announced);
        $this->assertSame([], $this->h->db->fetchAll('SELECT audit_id FROM audit_events WHERE audit_id > ? AND row_hash IS NULL', [$this->marker]), 'every row is in the chain');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lostTransactions')]
    public function testARolloutKeepsItsRecordAndItsTestWaveWhenTheAuditWriteLosesTheTransaction(string $mode): void
    {
        $rev = $this->companyRevision();
        [$a1, $a2, $b1, $b2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1'), $this->device($this->b, 'b2')];
        $svc = $this->h->module->configDeployments();
        $this->interfere($mode);
        $made = $svc->createRollout($this->actor(self::SUPER), $rev->id, [$a1, $a2, $b1, $b2], [$a1]);
        $this->assertAnnouncedOnce();
        $this->assertSame(['canary' => 1], array_map(intval(...), $this->h->db->fetchOne('SELECT canary FROM security_config_rollout WHERE id = ?', [$made['rollout_id']]) ?? []));
        $this->assertCount(2, $this->h->db->fetchAll('SELECT id FROM security_config_deployment WHERE rollout_id = ?', [$made['rollout_id']]));
        $this->assertCount(2, $this->h->db->fetchAll('SELECT id FROM security_config_deployment'), 'nothing of the first attempt is left');
        $this->interfere($mode);
        $svc->startRollout($this->actor(self::SUPER), $made['rollout_id']);
        $this->assertAnnouncedOnce();
        $this->interfere($mode);
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertSame([$a1], array_values(array_unique(array_map(static fn (array $j): int => (int) $j['device_id'], $this->jobs()))), 'only the test device is sent anything');
        $this->assertCount(2, $this->jobs(), 'one job per file, once');
        $this->assertAnnouncedOnce();
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lostTransactions')]
    public function testCancellingARolloutCancelsEverythingWhenTheAuditWriteLosesTheTransaction(string $mode): void
    {
        $rev = $this->companyRevision();
        $devices = [$this->device($this->a, 'a1'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $made = $svc->createRollout($this->actor(self::SUPER), $rev->id, $devices);
        $svc->startRollout($this->actor(self::SUPER), $made['rollout_id']);
        $this->interfere($mode);
        $svc->cancelRollout($this->actor(self::SUPER), $made['rollout_id']);
        $this->assertAnnouncedOnce();
        $this->assertSame(['canceled', 'canceled'], array_column($this->h->db->fetchAll('SELECT state FROM security_config_deployment ORDER BY id'), 'state'));
        $this->assertSame(['canceled', 'canceled'], array_column($this->h->db->fetchAll('SELECT state FROM security_config_deployment_device ORDER BY device_id'), 'state'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lostTransactions')]
    public function testAnAgentReportIsRecordedAndNothingIsSentTwiceWhenTheAuditWriteLosesTheTransaction(string $mode): void
    {
        $rev = $this->companyRevision();
        $dev = $this->device($this->a, 'a1');
        $svc = $this->h->module->configDeployments();
        $made = $svc->createRollout($this->actor(self::SUPER), $rev->id, [$dev]);
        $dep = $made['deployments'][0]['deployment_id'];
        $this->go($made['rollout_id']);
        $this->interfere($mode);
        $this->agentSucceeds($dev, $rev->contentHash);
        $this->assertAnnouncedOnce();
        $this->assertSame('successful', $this->state($dep, $dev));
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertCount(2, $this->jobs());
    }

    public function testAReportTheDatabaseNeverTookIsRecordedByTheNextPass(): void
    {
        $rev = $this->companyRevision();
        $dev = $this->device($this->a, 'a1');
        $svc = $this->h->module->configDeployments();
        $made = $svc->createRollout($this->actor(self::SUPER), $rev->id, [$dev]);
        $dep = $made['deployments'][0]['deployment_id'];
        $this->go($made['rollout_id']);
        $this->interfere(AuditInterference::MODE_DEADLOCK, 4);   // every attempt of the first step
        $log = ini_set('error_log', '/dev/null');
        try {
            $this->agentSucceeds($dev, $rev->contentHash);
        } finally {
            ini_set('error_log', (string) $log);
        }
        $this->assertSame(4, $this->auditDb->hits);
        $this->assertSame('queued', $this->state($dep, $dev));
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertCount(2, $this->jobs(), 'the jobs are out: nothing is sent again');
        $this->assertSame(1, $this->h->module->configAgent()->sweep());
        $this->assertSame('successful', $this->state($dep, $dev));
        $this->assertAnnouncedOnce();
    }

    public function testInsideACallersTransactionALostAuditWriteGoesUpAndNothingIsWritten(): void
    {
        $rev = $this->companyRevision();
        $dev = $this->device($this->a, 'a1');
        $this->interfere(AuditInterference::MODE_DEADLOCK);
        try {
            $this->h->db->transaction(function () use ($rev, $dev): void {
                $this->h->db->execute("INSERT INTO rmm_tags (name) VALUES ('caller')");
                $this->h->module->configDeployments()->createRollout($this->actor(self::SUPER), $rev->id, [$dev]);
            });
            $this->fail('the caller went on although its transaction was gone');
        } catch (\RivetCore\Database\TransactionLostException $e) {
            $this->assertSame(1213, $e->getCode());
        }
        $this->assertSame([], $this->h->db->fetchAll('SELECT id FROM security_config_deployment'));
        $this->assertSame([], $this->h->db->fetchAll("SELECT tag_id FROM rmm_tags WHERE name = 'caller'"));
        $this->assertSame([], $this->announced);
    }

    public function testAProfileIsPublishedOnceWhenTheAuditWriteLosesTheTransaction(): void
    {
        $this->companyRevision();   // the chain is in use
        $profiles = $this->h->module->configProfiles();
        $p = $profiles->create($this->actor(self::SUPER), 0, 'clamav', 'Second', ConfigFormat::Json, ConfigLayer::COMPANY, '', self::BODY);
        $this->interfere(AuditInterference::MODE_DEADLOCK, 2);
        $rev = $profiles->publish($this->actor(self::SUPER), 0, $p->id);
        $this->assertAnnouncedOnce();
        $this->assertSame(1, $rev->number);
        $this->assertCount(1, $this->h->db->fetchAll('SELECT id FROM security_config_revision WHERE profile_id = ?', [$rev->profileId]));
    }

    public function testADeploymentWhoseRolloutRecordIsMissingIsNotTreatedAsOneWithoutTestDevices(): void
    {
        $rev = $this->companyRevision();
        $svc = $this->h->module->configDeployments();
        $made = $svc->createRollout($this->actor(self::SUPER), $rev->id, [$this->device($this->a, 'a1'), $dev = $this->device($this->b, 'b1')], [$dev]);
        $this->h->db->execute('DELETE FROM security_config_rollout');
        try {
            $svc->startRollout($this->actor(self::SUPER), $made['rollout_id']);
            $this->fail('started without knowing about the test wave');
        } catch (\RivetCore\Security\Config\ConfigConflict $e) {
            $this->assertStringContainsString('missing', $e->getMessage());
        }
        $svc->cancelRollout($this->actor(self::SUPER), $made['rollout_id']);
        $this->assertSame(['canceled'], array_column($this->h->db->fetchAll('SELECT DISTINCT state FROM security_config_deployment'), 'state'));
    }

    // ------------------------------------------------------------------ the switch

    public function testWithTheSwitchOffNothingChangesAndNothingCompanyWideIsReachable(): void
    {
        $rev = $this->companyRevision();   // made while the switch was on
        $dev = $this->device($this->a, 'a1');
        $this->scope->on = false;
        $profiles = $this->h->module->configProfiles();
        foreach ([fn () => $profiles->create($this->actor(self::SUPER), 0, 'clamav', 'X', ConfigFormat::Json, ConfigLayer::COMPANY, '', self::BODY),
            fn () => $profiles->get(self::SUPER, 0, $rev->profileId),
            fn () => $this->h->module->configDeployments()->createRollout($this->actor(self::SUPER), $rev->id, [$dev])] as $f) {
            try {
                $f();
                $this->fail('a company-wide action worked with the switch off');
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame([], $profiles->companyApplies(self::LIM_A, $this->a));
        $this->assertNull($profiles->revision($this->a, $rev->id), 'a department\'s own lookup never finds a company revision');
        [$s, $j] = $this->call('GET', ['security_config', 'company', 'profiles']);
        $this->assertSame([404, 'disabled'], [$s, $j['code'] ?? null]);
        // a department works as before
        $d = $this->deptRevision($this->a, 'Dept');
        $dep = $this->h->module->configDeployments()->create($this->actor(self::SUPER), $this->a, $d->id, [$dev]);
        $this->assertGreaterThan(0, $dep);
        // and a client profile cannot be created with the owner id 0, nor a company layer under a department
        $this->scope->on = true;
        $this->expectException(\InvalidArgumentException::class);
        $profiles->create($this->actor(self::SUPER), $this->a, 'clamav', 'Bad', ConfigFormat::Json, ConfigLayer::COMPANY, '', self::BODY);
    }

    public function testTheCompanyLayerIsTheLeastSpecificOne(): void
    {
        $this->assertSame(0, ConfigLayer::ORDER[ConfigLayer::COMPANY]);
        $mk = static fn (int $id, string $layer, string $ref, string $body): ConfigRevision => new ConfigRevision($id, $layer === 'company' ? 0 : 5, $id, 1, 'clamav', 1, ConfigFormat::Json, $layer, $ref, $body, ConfigRevision::hashOf('clamav', 1, ConfigFormat::Json, $body), 1, 'super_admin', '2026-01-01 00:00:00');
        // the order of the input does not matter: company, then client, then device, the most specific last
        $all = [$mk(3, 'device', '9', '{"a":3}'), $mk(1, 'company', '', '{"a":1,"b":1,"c":1}'), $mk(2, 'client', '', '{"a":2,"b":2}')];
        $r = ConfigInheritance::resolve($all, ['device_id' => 9]);
        $this->assertSame('{"a":3,"b":2,"c":1}', $r['body']);
        $this->assertSame('company', $r['sources']['c']['layer']);
        $this->assertSame('client', $r['sources']['b']['layer']);
        $this->assertSame('device', $r['sources']['a']['layer']);
        // a device that is not the one named is only reached by the company and the client layers
        $r2 = ConfigInheritance::resolve($all, ['device_id' => 8]);
        $this->assertSame('{"a":2,"b":2,"c":1}', $r2['body']);
        $this->expectException(\InvalidArgumentException::class);
        ConfigLayer::checkRef(ConfigLayer::COMPANY, '5');
    }

    // ------------------------------------------------------------------ who may act, approval

    public function testOnlyAPersonWithAccessToAllDepartmentsActsOnTheCompanyAndTheApprovalRulesStay(): void
    {
        $profiles = $this->h->module->configProfiles();
        // a department-limited person is refused even though the policy answers by role only (it says yes to the company subject)
        foreach ([self::LIM_A, self::LIM_B] as $u) {
            try {
                $profiles->create($this->actor($u), 0, 'clamav', 'No', ConfigFormat::Json, ConfigLayer::COMPANY, '', self::BODY);
                $this->fail('a limited person created a company profile');
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        // a manager (all departments) may write; the manager's own change needs a second approval from somebody else
        $p = $profiles->create($this->actor(self::MANAGER), 0, 'clamav', 'Co', ConfigFormat::Json, ConfigLayer::COMPANY, '', self::BODY);
        $rev = $profiles->publish($this->actor(self::MANAGER), 0, $p->id);
        $approvals = $this->h->module->configApprovals();
        $this->assertSame('pending', $approvals->record(0, $rev->id)['status']);
        $this->assertFalse($approvals->isDeployable(0, $rev->id));
        try {
            $approvals->approve($this->actor(self::MANAGER), 0, $rev->id);
            $this->fail('an author approved their own change');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        try {
            $approvals->approve($this->actor(self::LIM_A), 0, $rev->id);
            $this->fail('a limited person approved a company revision');
        } catch (AccessDenied) {
            $this->addToAssertionCount(1);
        }
        $approvals->approve($this->actor(self::SUPER), 0, $rev->id);
        $this->assertTrue($approvals->isDeployable(0, $rev->id));
        // a super admin's own revision needs none
        $this->assertSame('not_required', $this->h->module->configApprovals()->record(0, $this->companyRevision('Own')->id)['status']);
    }

    public function testALimitedPersonSeesAtMostThatACompanyProfileAppliesToTheirDepartment(): void
    {
        $rev = $this->companyRevision('Antivirus');
        $profiles = $this->h->module->configProfiles();
        $items = $profiles->companyApplies(self::LIM_A, $this->a);
        $this->assertCount(1, $items);
        $this->assertSame(['profile_id', 'name', 'provider', 'revision', 'published_at'], array_keys($items[0]), 'name, provider and revision: no body, no hash, nothing of other departments');
        $this->assertSame('Antivirus', $items[0]['name']);
        $this->assertStringNotContainsString('MaxThreads', json_encode($items));
        try {
            $profiles->companyApplies(self::LIM_A, $this->b);
            $this->fail('a department read another department');
        } catch (AccessDenied) {
            $this->addToAssertionCount(1);
        }
        try {
            $profiles->get(self::LIM_A, 0, $rev->profileId);
            $this->fail('the company profile text was read by a limited person');
        } catch (AccessDenied) {
            $this->addToAssertionCount(1);
        }
        $this->assertNull($profiles->revision($this->a, $rev->id), 'the strict lookup of a department route never finds a company revision');
        [$s] = $this->call('GET', ['security_config', 'revisions', (string) $rev->id], ['client_id' => (string) $this->a], null, self::LIM_A);
        $this->assertSame(404, $s);
        [$s, $j] = $this->call('GET', ['security_config', 'company_applies'], ['client_id' => (string) $this->a], null, self::LIM_A);
        $this->assertSame(200, $s);
        $this->assertSame(['Antivirus'], array_column($j['items'], 'name'));
        [$s] = $this->call('GET', ['security_config', 'company', 'profiles'], [], null, self::LIM_A);
        $this->assertSame(403, $s);
        [$s] = $this->call('POST', ['security_config', 'company', 'profiles'], [], ['provider' => 'clamav', 'name' => 'Z', 'format' => 'json', 'body' => self::BODY], self::LIM_A);
        $this->assertSame(403, $s);
        [$s] = $this->call('POST', ['security_config', 'company', 'profiles'], [], ['provider' => 'clamav', 'name' => 'Z', 'format' => 'json', 'body' => self::BODY], self::SUPER);
        $this->assertSame(201, $s, 'the REST route and the store agree: all departments and a role may');
    }

    public function testListsHoldingOnlyZeroOrMinusOneAreNoDepartmentAndNeverTheCompany(): void
    {
        $rev = $this->companyRevision();
        $dev = $this->device($this->a, 'a1');
        $profiles = $this->h->module->configProfiles();
        foreach ([self::ZERO, self::MINUS, self::NONE] as $u) {
            foreach ([
                fn () => $profiles->create($this->actor($u), 0, 'clamav', 'X' . $u, ConfigFormat::Json, ConfigLayer::COMPANY, '', self::BODY),
                fn () => $this->h->module->configDeployments()->createRollout($this->actor($u), $rev->id, [$dev]),
                fn () => $this->h->module->configApprovals()->approve($this->actor($u), 0, $rev->id),
                fn () => $profiles->create($this->actor($u), $this->a, 'clamav', 'D' . $u, ConfigFormat::Json, ConfigLayer::CLIENT, '', self::BODY),
                fn () => $profiles->companyApplies($u, $this->a),
            ] as $i => $f) {
                try {
                    $f();
                    $this->fail("user $u action $i worked");
                } catch (AccessDenied) {
                    $this->addToAssertionCount(1);
                }
            }
            [$s] = $this->call('POST', ['security_config', 'company', 'profiles'], [], ['provider' => 'clamav', 'name' => 'Q' . $u, 'format' => 'json', 'body' => self::BODY], $u);
            $this->assertSame(403, $s);
        }
        // Core never put the owner id to the policy as a client for a configuration ability
        foreach ($this->policy->asked as [$user, $ability, $type, $id]) {
            if ($type === 'client' && (int) $id === 0 && (str_starts_with($ability, 'config.') || str_starts_with($ability, 'security.'))) {
                $this->fail("the policy was asked $ability on client 0 for user $user");
            }
        }
        // a host that wrongly answers yes for everybody does not open it: Core also looks at its own tenancy
        $this->assertTrue($this->scope->holdsAllDepartments(self::ZERO));
    }

    // ------------------------------------------------------------------ rollouts

    public function testARolloutMakesOneDeploymentPerDepartmentWithTheRealDepartmentOnEveryRowAndACanaryAcrossThem(): void
    {
        $rev = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        [$b1, $b2] = [$this->device($this->b, 'b1'), $this->device($this->b, 'b2')];
        [$s, $made] = $this->call('POST', ['security_config', 'company', 'rollouts'], [], ['revision_id' => $rev->id, 'device_ids' => [$a1, $a2, $b1, $b2], 'test_device_ids' => [$a1]]);
        $this->assertSame(201, $s, json_encode($made));
        $this->assertCount(2, $made['deployments']);
        $this->assertSame([], $made['skipped']);
        $rollout = (int) $made['rollout_id'];
        $depOf = [];
        foreach ($made['deployments'] as $d) {
            $depOf[$d['client_id']] = (int) $d['deployment_id'];
            $this->assertSame($rollout, (int) $this->h->db->fetchOne('SELECT rollout_id FROM security_config_deployment WHERE id = ?', [$d['deployment_id']])['rollout_id']);
        }
        $this->assertSame([$this->a, $this->b], array_keys($depOf));
        foreach ([[$a1, $this->a], [$a2, $this->a], [$b1, $this->b], [$b2, $this->b]] as [$dev, $client]) {
            $row = $this->h->db->fetchOne('SELECT client_id, deployment_id FROM security_config_deployment_device WHERE device_id = ?', [$dev]);
            $this->assertSame([$client, $depOf[$client]], [(int) $row['client_id'], (int) $row['deployment_id']], 'a device row carries its own department');
        }

        // a department person sees only their own part, their own devices and counts, and may not change it
        $svc = $this->h->module->configDeployments();
        $page = $svc->page(self::LIM_A, $this->a, null, 50, 0);
        $this->assertSame(1, $page['total']);
        $this->assertSame(['draft' => 2], $page['rows'][0]['counts']);
        $this->assertSame(['draft' => 2], $svc->status(self::LIM_A, $this->a, $depOf[$this->a])['counts']);
        foreach ([fn () => $svc->page(self::LIM_A, $this->b, null, 50, 0), fn () => $svc->status(self::LIM_A, $this->b, $depOf[$this->b]), fn () => $svc->devices(self::LIM_A, $this->b, $depOf[$this->b])] as $f) {
            try {
                $f();
                $this->fail('another department was readable');
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        $lim = $this->actor(self::LIM_A);
        $dep = $depOf[$this->a];
        $msgs = [];
        foreach ([fn () => $svc->start($lim, $this->a, $dep), fn () => $svc->promote($lim, $this->a, $dep), fn () => $svc->cancel($lim, $this->a, $dep),
            fn () => $svc->retry($lim, $this->a, $dep, $a1), fn () => $svc->requestRollback($lim, $this->a, $dep, $a1)] as $f) {
            try {
                $f();
                $this->fail('a department person changed their part of a company rollout');
            } catch (ConfigConflict $e) {
                $msgs[] = $e->getMessage();
            }
        }
        $this->assertSame(1, count(array_unique($msgs)));
        $this->assertDoesNotMatchRegularExpression('/\d/', $msgs[0], 'nothing about how many departments or devices there are');
        [$s] = $this->call('POST', ['security_config', 'deployments', (string) $dep, 'start'], ['client_id' => (string) $this->a], ['client_id' => $this->a], self::LIM_A);
        $this->assertSame(409, $s);

        // start: only the company-wide test device moves; the departments without one wait for the promote
        [$s, $j] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $rollout, 'start'], [], []);
        $this->assertSame(200, $s, json_encode($j));
        $this->assertSame('queued', $this->state($depOf[$this->a], $a1));
        $this->assertSame(['draft', 'draft', 'draft'], [$this->state($depOf[$this->a], $a2), $this->state($depOf[$this->b], $b1), $this->state($depOf[$this->b], $b2)]);
        $this->assertCount(2, $this->jobs($a1));
        $this->assertSame([], $this->jobs($b1));
        [$s] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $rollout, 'promote'], [], []);
        $this->assertSame(409, $s, 'the test device has not succeeded');
        $this->agentSucceeds($a1, $rev->contentHash);
        $this->assertSame('successful', $this->state($depOf[$this->a], $a1));
        [$s, $j] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $rollout, 'promote'], [], []);
        $this->assertSame(200, $s, json_encode($j));
        foreach ([$a2, $b1, $b2] as $d) {
            $this->assertCount(2, $this->jobs($d));
            $this->agentSucceeds($d, $rev->contentHash);
        }
        foreach ($this->jobs($b1) as $job) {
            $this->assertSame($this->b, (int) $job['client_id'], 'the job of a device carries its own department');
        }
        foreach ([[$a1, $this->a], [$a2, $this->a], [$b1, $this->b], [$b2, $this->b]] as [$dev, $client]) {
            $this->assertSame($rev->id, (int) $this->h->db->fetchOne('SELECT revision_id FROM security_config_applied WHERE device_id = ? AND client_id = ?', [$dev, $client])['revision_id']);
        }
        $this->assertSame('successful', $this->state($depOf[$this->b], $b2));
        // drift is per device in its own department
        $this->assertSame(1, $this->h->module->configAgent()->checkDrift($this->b, $b1)['queued'] > 0 ? 1 : 0);
        // the limited person's drift list is their department's only
        $this->assertSame([], $this->h->module->configDrift()->list(self::LIM_A, $this->a));
    }

    public function testATestDeviceThatCannotReportCanBeTakenOutWithAReasonButOneRealSuccessIsNeeded(): void
    {
        $rev = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $b1 = $this->device($this->b, 'b1');
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $rev->id, [$a1, $a2, $b1], [$a1, $b1]);
        $ro = $made['rollout_id'];
        $this->go($ro);
        $this->agentSucceeds($a1, $rev->contentHash);
        try {
            $svc->promoteRollout($su, $ro);
            $this->fail('promoted with a test device that never answered');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
        try {
            $svc->removeTestDevice($su, $ro, $b1, 'x');
            $this->fail('a reason is required');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $svc->removeTestDevice($this->actor(self::LIM_B), $ro, $b1, 'device is switched off');
            $this->fail('a department person took a test device out');
        } catch (AccessDenied) {
            $this->addToAssertionCount(1);
        }
        try {
            $svc->removeTestDevice($su, $ro, $a1, 'it is fine');
            $this->fail('a successful test device must stay');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
        $svc->removeTestDevice($su, $ro, $b1, 'The device is switched off for the holidays');
        $logged = $this->h->db->fetchOne("SELECT metadata_json FROM audit_events WHERE event_type = 'security.config.rollout_test_device_removed' ORDER BY audit_id DESC LIMIT 1");
        $this->assertStringContainsString('switched off for the holidays', (string) ($logged['metadata_json'] ?? $logged['metadata'] ?? json_encode($logged)));
        $svc->promoteRollout($su, $ro);
        $this->assertSame('queued', $this->state((int) $this->h->db->fetchOne('SELECT deployment_id FROM security_config_deployment_device WHERE device_id = ?', [$a2])['deployment_id'], $a2));

        // the last test device cannot be taken out (that would turn the test into a full rollout), and nothing real succeeded, so no promote
        $rev2 = $this->companyRevision('Second');
        [$c1, $c2] = [$this->device($this->a, 'c1'), $this->device($this->a, 'c2')];
        $m2 = $svc->createRollout($su, $rev2->id, [$c1, $c2], [$c1]);
        $this->go($m2['rollout_id']);
        try {
            $svc->removeTestDevice($su, $m2['rollout_id'], $c1, 'No answer from this device');
            $this->fail('the last test device was taken out');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(ConfigConflict::class);
        $svc->promoteRollout($su, $m2['rollout_id']);
    }

    public function testTheSameDeviceNeverGetsTwoDeploymentsOfOneProfileAtOnce(): void
    {
        $rev = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $first = $svc->createRollout($su, $rev->id, [$a1]);
        $this->assertCount(1, $first['deployments']);
        // a double click: nothing is left to deploy, nothing is created
        try {
            $svc->createRollout($su, $rev->id, [$a1]);
            $this->fail('the same device was deployed twice');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
        $second = $svc->createRollout($su, $rev->id, [$a1, $a2]);
        $this->assertSame([$a1], array_column($second['skipped'], 'device_id'));
        $this->assertStringContainsString('unfinished deployment', $second['skipped'][0]['reason']);
        $this->assertSame(2, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_deployment_device')['c']);
        $this->assertSame(2, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_rollout')['c']);
    }

    public function testAMoreSpecificProfileWinsAtDeploymentInBothOrders(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $b1 = $this->device($this->b, 'b1');
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);

        // order 1: the department profile is already on a1 when the company rolls out: a1 is left alone, with a reason
        $dept = $this->deptRevision($this->a, 'Dept A');
        $depA = $svc->create($su, $this->a, $dept->id, [$a1]);
        $svc->start($su, $this->a, $depA);
        $this->h->module->configAgent()->dispatchDeployment($this->a, $depA);
        $this->agentSucceeds($a1, $dept->contentHash);
        $this->assertSame('successful', $this->state($depA, $a1));
        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $b1]);
        $this->assertSame([$a1], array_column($made['skipped'], 'device_id'));
        $this->assertStringContainsString('client', $made['skipped'][0]['reason']);
        $this->assertSame(2, array_sum(array_column($made['deployments'], 'devices')));
        $this->assertSame([$a1], array_column(array_filter($svc->uncovered($su, $co->profileId), static fn (array $r): bool => $r['reason'] === 'more_specific'), 'device_id'));

        // order 2: the company is on b1 first; a department profile may then be deployed to it (the most specific wins), and a later company revision leaves it alone
        $svc->startRollout($su, $made['rollout_id']);
        $svc->cancelRollout($su, $made['rollout_id']);
        $c2 = $svc->createRollout($su, $co->id, [$b1]);
        $this->go($c2['rollout_id']);
        $this->agentSucceeds($b1, $co->contentHash);
        $deptB = $this->deptRevision($this->b, 'Dept B');
        $depB = $svc->create($su, $this->b, $deptB->id, [$b1]);
        $svc->start($su, $this->b, $depB);
        $this->h->module->configAgent()->dispatchDeployment($this->b, $depB);
        $this->agentSucceeds($b1, $deptB->contentHash);
        $this->assertSame('successful', $this->state($depB, $b1));
        $v2 = $this->h->module->configProfiles();
        $v2->updateBody($su, 0, $co->profileId, '{"clamd.MaxThreads": 16}');
        $rev2 = $v2->publish($su, 0, $co->profileId);
        $again = $svc->createRollout($su, $rev2->id, [$b1, $a2]);
        $this->assertSame([$b1], array_column($again['skipped'], 'device_id'));
    }

    public function testADeviceThatMovesDepartmentIsNotSentTheOldDepartmentsPartAndShowsAsNotCoveredYet(): void
    {
        $rev = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $rev->id, [$a1, $a2]);
        $svc->startRollout($su, $made['rollout_id']);
        // a2 moves to the other department before the jobs go out
        $this->h->db->execute('UPDATE endpoint_agent_devices SET client_id = ? WHERE device_id = ?', [$this->b, $a2]);
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertCount(2, $this->jobs($a1));
        $this->assertSame([], $this->jobs($a2), 'nothing was sent from the old department');
        $dep = (int) $made['deployments'][0]['deployment_id'];
        $this->assertSame('failed', $this->state($dep, $a2));
        $this->assertStringContainsString('no longer in this department', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE device_id = ?', [$a2])['error']);
        // it is listed under its new department as not covered yet, and a new rollout gives it a deployment of that department
        $this->agentSucceeds($a1, $rev->contentHash);
        $gaps = $svc->uncovered($su, $rev->profileId);
        $this->assertSame([[$a2, $this->b, 'not_deployed']], array_map(static fn (array $r): array => [$r['device_id'], $r['client_id'], $r['reason']], $gaps));
        $fresh = $this->device($this->a, 'a3');   // a device added later shows up the same way
        $this->assertContains($fresh, array_column($svc->uncovered($su, $rev->profileId), 'device_id'));
        $new = $svc->createRollout($su, $rev->id, [$a2, $fresh]);
        $this->assertEqualsCanonicalizing([$this->a, $this->b], array_column($new['deployments'], 'client_id'));
    }

    public function testARollbackOfARolloutDeviceBelongsToTheCompanyToo(): void
    {
        $co = $this->companyRevision();
        $a1 = $this->device($this->a, 'a1');
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $m1 = $svc->createRollout($su, $co->id, [$a1]);
        $this->go($m1['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $profiles = $this->h->module->configProfiles();
        $profiles->updateBody($su, 0, $co->profileId, '{"clamd.MaxThreads": 32}');
        $rev2 = $profiles->publish($su, 0, $co->profileId);
        $m2 = $svc->createRollout($su, $rev2->id, [$a1]);
        $this->go($m2['rollout_id']);
        $this->agentSucceeds($a1, $rev2->contentHash);
        $back = $svc->rollbackRolloutDevice($su, $m2['rollout_id'], $a1);
        $this->assertSame($this->a, $back['client_id']);
        $this->assertSame($co->id, (int) $this->h->db->fetchOne('SELECT revision_id FROM security_config_deployment WHERE id = ?', [$back['deployment_id']])['revision_id']);
        try {
            $svc->cancel($this->actor(self::LIM_A), $this->a, $back['deployment_id']);
            $this->fail('a department person cancelled a company rollback');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
    }

    public function testCancellingARolloutSaysWhichRollbacksGoOnAndACompanyPersonCanCancelThoseWithTheirJobs(): void
    {
        $co = $this->companyRevision();
        $a1 = $this->device($this->a, 'a1');
        $su = $this->actor(self::SUPER);
        $svc = $this->h->module->configDeployments();
        $this->go($svc->createRollout($su, $co->id, [$a1])['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $rev2 = $this->newCompanyRevision($co, '{"clamd.MaxThreads": 32}');
        $rollout = $svc->createRollout($su, $rev2->id, [$a1])['rollout_id'];
        $this->go($rollout);
        $this->agentSucceeds($a1, $rev2->contentHash);
        [$s, $j] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $rollout, 'rollback'], [], ['device_id' => $a1]);
        $this->assertSame(201, $s);
        $back = (int) $j['rollback_deployment_id'];
        $waiting = fn (): int => count(array_filter($this->jobs($a1), static fn (array $x): bool => $x['state'] === 'queued'));
        $this->assertSame(2, $waiting());

        [$s, $j] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $rollout, 'cancel']);
        $this->assertSame([200, [['client_id' => $this->a, 'deployment_id' => $back, 'device_id' => $a1, 'state' => 'queued']]], [$s, $j['open_rollbacks']]);
        $this->assertSame(2, $waiting(), 'the rollback undoes the rollout: it goes on');

        $cancel = fn (int $as): array => $this->call('POST', ['security_config', 'deployments', (string) $back, 'cancel'], ['client_id' => (string) $this->a], [], $as);
        $this->assertSame(409, $cancel(self::LIM_A)[0], 'a person of the department only');
        $this->assertSame(2, $waiting());
        $this->scope->on = false;   // the host switch does not lock anybody out of ending what runs
        $this->assertSame(200, $cancel(self::SUPER)[0]);
        $this->assertSame([0, 'canceled'], [$waiting(), $this->state($back, $a1)]);
        $this->scope->on = true;
        $this->assertSame([], $this->call('GET', ['security_config', 'company', 'rollouts', (string) $rollout])[1]['open_rollbacks']);
        // a department's part of a running rollout is still not cancelled on its own
        $b1 = $this->device($this->b, 'b1');
        $part = $svc->createRollout($su, $rev2->id, [$b1])['deployments'][0]['deployment_id'];
        $this->assertSame(409, $this->call('POST', ['security_config', 'deployments', (string) $part, 'cancel'], ['client_id' => (string) $this->b], [])[0]);
    }

    public function testMigration0079IsRepeatableAndLeavesExistingDeploymentsOutsideARollout(): void
    {
        $dev = $this->device($this->a, 'a1');
        $d = $this->deptRevision($this->a, 'Plain');
        $dep = $this->h->module->configDeployments()->create($this->actor(self::SUPER), $this->a, $d->id, [$dev]);
        $m = new Migration0079ConfigRollouts();
        $m->up($this->h->db);
        $m->up($this->h->db);
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_config_deployment' AND COLUMN_NAME = 'rollout_id'")['c']);
        $this->assertNull($this->h->db->fetchOne('SELECT rollout_id FROM security_config_deployment WHERE id = ?', [$dep])['rollout_id']);
    }
    public function testAMoreSpecificProfileThatIsStartedButNotVerifiedYetIsNotOverwrittenNowOrAtDispatch(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        // at creation: the department profile is started (queued, not verified) on a2
        $dept = $this->deptRevision($this->a, 'Dept A');
        $dep = $svc->create($su, $this->a, $dept->id, [$a2]);
        $svc->start($su, $this->a, $dep);
        $made = $svc->createRollout($su, $co->id, [$a1, $a2]);
        $this->assertSame([$a2], array_column($made['skipped'], 'device_id'));
        $this->assertStringContainsString('client', $made['skipped'][0]['reason']);

        // at dispatch: the rollout was made first, the department deployment started after it and before the jobs went out
        $svc->startRollout($su, $made['rollout_id']);
        $dept2 = $this->deptRevision($this->a, 'Dept A2', '{"clamd.MaxThreads": 2}');
        $dep2 = $svc->create($su, $this->a, $dept2->id, [$a1]);
        $svc->start($su, $this->a, $dep2);
        $this->h->module->configAgent()->dispatchQueued();
        $companyDep = (int) $made['deployments'][0]['deployment_id'];
        $this->assertSame('failed', $this->state($companyDep, $a1), 'the company part gives way');
        $this->assertStringContainsString('more specific', (string) $this->h->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ? AND device_id = ?', [$companyDep, $a1])['error']);
        $jobs = $this->jobs($a1);
        $this->assertCount(1, $jobs, 'one file: the department revision only sets clamd');
        foreach ($jobs as $j) {
            $this->assertSame($dept2->contentHash, json_decode((string) $j['params_json'], true)['revision'], 'only the department revision was sent');
        }
    }

    public function testADeviceLeftAloneForAMoreSpecificProfileShowsAsNotCoveredWhenThatProfileIsGoneOrRolledBack(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $d1 = $this->deptRevision($this->a, 'Dept One');
        $d2 = $this->deptRevision($this->a, 'Dept Two', '{"clamd.MaxThreads": 3}');
        foreach ([[$d1, $a1], [$d2, $a2]] as [$rev, $dev]) {
            $dep = $svc->create($su, $this->a, $rev->id, [$dev]);
            $svc->start($su, $this->a, $dep);
            $this->h->module->configAgent()->dispatchDeployment($this->a, $dep);
            $this->agentSucceeds($dev, $rev->contentHash);
        }
        try {
            $svc->createRollout($su, $co->id, [$a1, $a2]);
            $this->fail('everything was left alone, so there is nothing to deploy');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
        $why = static fn (array $r): array => array_column($r, 'reason', 'device_id');
        $this->assertSame([$a1 => 'more_specific', $a2 => 'more_specific'], $why($svc->uncovered($su, $co->profileId)), 'covered on purpose while the profiles apply');

        // one profile is removed, the other one is rolled back on its device: both devices now show as not covered, with that reason
        $this->h->module->configProfiles()->delete($su, $this->a, $d2->profileId);
        $row = $this->h->db->fetchOne('SELECT dd.deployment_id FROM security_config_deployment_device dd WHERE dd.device_id = ?', [$a1]);
        $this->h->db->execute("UPDATE security_config_deployment_device SET state = 'rolled_back', updated_at = ? WHERE deployment_id = ? AND device_id = ?", [gmdate('Y-m-d H:i:s', time() + 60), $row['deployment_id'], $a1]);
        $this->assertSame([$a1 => 'more_specific_gone', $a2 => 'more_specific_gone'], $why($svc->uncovered($su, $co->profileId)));
        // and a new rollout takes them
        $made = $svc->createRollout($su, $co->id, [$a1, $a2]);
        $this->assertSame([], $made['skipped']);
        $this->assertSame([], $svc->uncovered($su, $co->profileId) === [] ? [] : array_diff_key($why($svc->uncovered($su, $co->profileId)), [$a1 => 1, $a2 => 1]));
    }

    // ------------------------------------------------------------------ code review round: more specific wins after a rollback

    public function testAMoreSpecificProfileStillWinsAfterAFailedNewerRevisionWasRestoredAfterARollbackAndNotWhenNothingWasBefore(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $a3, $a4] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->a, 'a3'), $this->device($this->a, 'a4')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);

        // A: revision 1 verified on a1, revision 2 fails and the agent restores the backup: the device runs revision 1 again
        $v1 = $this->deptRevision($this->a, 'Dept A');
        $this->deployDept($this->a, $v1, $a1);
        $this->agentSucceeds($a1, $v1->contentHash);
        $v2 = $this->newDeptRevision($v1, '{"clamd.MaxThreads": 6}');
        $dep2 = $this->deployDept($this->a, $v2, $a1);
        $this->agentFails($a1, $v1->contentHash);
        $this->assertSame('rolled_back', $this->state($dep2, $a1));

        // B: revision 1 and then 2 verified on a2, a person rolls the device back to revision 1
        $w1 = $this->deptRevision($this->a, 'Dept A B');
        $this->deployDept($this->a, $w1, $a2);
        $this->agentSucceeds($a2, $w1->contentHash);
        $w2 = $this->newDeptRevision($w1, '{"clamd.MaxThreads": 7}');
        $depW2 = $this->deployDept($this->a, $w2, $a2);
        $this->agentSucceeds($a2, $w2->contentHash);
        $back = $svc->requestRollback($su, $this->a, $depW2, $a2);
        $this->h->module->configAgent()->dispatchDeployment($this->a, $back);
        $this->agentSucceeds($a2, $w1->contentHash);
        $this->assertSame('rolled_back', $this->state($depW2, $a2));

        // nothing before: the first revision of a4 fails and is restored (the device has nothing of the profile), and a3's first revision is fine and cannot be rolled back to nothing
        $x1 = $this->deptRevision($this->a, 'Dept A X');
        $depX = $this->deployDept($this->a, $x1, $a4);
        $this->agentFails($a4, \RivetCore\Security\Config\ConfigAgentJobs::ABSENT_HASH);
        $this->assertSame('rolled_back', $this->state($depX, $a4));
        $y1 = $this->deptRevision($this->a, 'Dept A Y');
        $depY = $this->deployDept($this->a, $y1, $a3);
        $this->agentSucceeds($a3, $y1->contentHash);
        try {
            $svc->requestRollback($su, $this->a, $depY, $a3);
            $this->fail('a device that ran nothing before was rolled back');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }

        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $a3, $a4]);
        $skipped = array_column($made['skipped'], 'device_id');
        sort($skipped);
        $this->assertSame([$a1, $a2, $a3], $skipped, 'the three devices that still run a department profile are left alone');
        $this->assertSame(1, array_sum(array_column($made['deployments'], 'devices')));
        $this->assertSame($a4, (int) $this->h->db->fetchOne('SELECT device_id FROM security_config_deployment_device WHERE deployment_id = ?', [$made['deployments'][0]['deployment_id']])['device_id'], 'the device with nothing of the department profile is deployed');
    }

    // ------------------------------------------------------------------ code review round: the test group

    public function testTheLastTestDeviceStaysAndAnotherCanBeAddedBeforeTheFirstIsTakenOut(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $b1] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $b1], [$a1, $b1]);
        $ro = $made['rollout_id'];
        $this->go($ro);
        $svc->removeTestDevice($su, $ro, $b1, 'This device is switched off');
        try {
            $svc->removeTestDevice($su, $ro, $a1, 'This one is slow too');
            $this->fail('the last test device was taken out');
        } catch (ConfigConflict $e) {
            $this->assertStringContainsString('Add another test device', $e->getMessage());
        }
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_config_deployment_device WHERE wave = 'test'")['c']);
        // a device that waits for the release can be added, and is sent at once
        $svc->addTestDevice($su, $ro, $a2);
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertNotSame([], $this->jobs($a2), 'the added test device was sent its jobs');
        $svc->removeTestDevice($su, $ro, $a1, 'This one is slow too');
        $this->agentSucceeds($a2, $co->contentHash);
        $svc->promoteRollout($su, $ro);   // the one real success is a2
        $this->assertSame(['test'], array_values(array_unique(array_column($this->h->db->fetchAll("SELECT wave FROM security_config_deployment_device WHERE device_id = $a2"), 'wave'))));
    }

    public function testATestRolloutNeverTurnsIntoAFullOneWhateverHappensToItsGroup(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $b1] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        // started: even with the group emptied behind the service's back, the main wave stays where it is
        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $b1], [$a1]);
        $this->h->db->execute("UPDATE security_config_deployment_device SET wave = 'main' WHERE wave = 'test'");
        $svc->startRollout($su, $made['rollout_id']);
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertSame([], $this->jobs(), 'nothing was sent: no test device, no real success');
        $this->assertSame(['draft'], array_values(array_unique(array_column($this->h->db->fetchAll('SELECT state FROM security_config_deployment_device WHERE deployment_id IN (' . implode(',', array_column($made['deployments'], 'deployment_id')) . ')'), 'state'))));
        try {
            $svc->promoteRollout($su, $made['rollout_id']);
            $this->fail('promoted without a test device');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }

        // scheduled: the same through the scheduled release
        $c1 = $this->device($this->a, 'c1');
        $c2 = $this->device($this->a, 'c2');
        $second = $this->companyRevision('Second');
        $m2 = $svc->createRollout($su, $second->id, [$c1, $c2], [$c1], new \DateTimeImmutable('+1 hour'));
        $this->h->db->execute("UPDATE security_config_deployment_device SET wave = 'main' WHERE wave = 'test'");
        $svc->startRollout($su, $m2['rollout_id']);
        $this->h->db->execute("UPDATE security_config_deployment SET scheduled_at = ? WHERE rollout_id = ?", [gmdate('Y-m-d H:i:s', time() - 5), $m2['rollout_id']]);
        $this->assertSame(1, $svc->releaseDue($this->a));
        $this->assertSame(['draft'], array_values(array_unique(array_column($this->h->db->fetchAll('SELECT state FROM security_config_deployment_device WHERE deployment_id = ' . (int) $m2['deployments'][0]['deployment_id']), 'state'))), 'the main wave did not go with the scheduled release');
    }

    public function testARetryOfADeviceTakenOutOfTheGroupWaitsForTheRelease(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $a3] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->a, 'a3')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $a3], [$a1, $a2]);
        $this->go($made['rollout_id']);
        $svc->removeTestDevice($su, $made['rollout_id'], $a2, 'No answer from this device');
        $this->agentFails($a2, \RivetCore\Security\Config\ConfigAgentJobs::ABSENT_HASH);
        $dep = (int) $made['deployments'][0]['deployment_id'];
        $this->assertSame('rolled_back', $this->state($dep, $a2), 'its report was recorded');
        // a failed (not restored) device taken out of the group cannot be sent again before the release either
        $this->h->db->execute("UPDATE security_config_deployment_device SET state = 'failed' WHERE deployment_id = ? AND device_id = ?", [$dep, $a2]);
        $this->expectException(ConfigConflict::class);
        $svc->retryRolloutDevice($su, $made['rollout_id'], $a2);
    }

    public function testATestDeviceTakenOutWhileItsJobIsOnItsWayStillReportsAndTheResultCounts(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $b1] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $b1], [$a1, $b1]);
        $ro = $made['rollout_id'];
        $this->go($ro);   // the jobs of both test devices are sent
        $svc->removeTestDevice($su, $ro, $b1, 'It is on a slow link; the job is already sent');
        $this->agentSucceeds($b1, $co->contentHash);   // the report of a job that was sent is always recorded
        $depB = (int) $this->h->db->fetchOne('SELECT deployment_id FROM security_config_deployment_device WHERE device_id = ?', [$b1])['deployment_id'];
        $this->assertSame('successful', $this->state($depB, $b1));
        $this->assertSame($co->id, (int) $this->h->db->fetchOne('SELECT revision_id FROM security_config_applied WHERE device_id = ?', [$b1])['revision_id'], 'and the result counts for that device');
        // the other test device decides the promote
        $this->agentSucceeds($a1, $co->contentHash);
        $svc->promoteRollout($su, $ro);

        // a device that was queued but not sent anything yet goes back to waiting for the release
        $second = $this->companyRevision('Second');
        [$c1, $c2, $c3] = [$this->device($this->a, 'c1'), $this->device($this->a, 'c2'), $this->device($this->a, 'c3')];
        $m2 = $svc->createRollout($su, $second->id, [$c1, $c2, $c3], [$c1, $c2]);
        $svc->startRollout($su, $m2['rollout_id']);   // queued, but the host has not sent anything yet
        $svc->removeTestDevice($su, $m2['rollout_id'], $c2, 'Not needed for the test');
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertSame([], $this->jobs($c2), 'the device taken out was not sent the configuration before the release');
        $this->assertNotSame([], $this->jobs($c1));
        $dep = (int) $m2['deployments'][0]['deployment_id'];
        $this->assertSame('draft', $this->state($dep, $c2));
        $this->agentSucceeds($c1, $second->contentHash);
        $svc->promoteRollout($su, $m2['rollout_id']);
        $this->h->module->configAgent()->dispatchQueued();
        $this->assertNotSame([], $this->jobs($c2), 'it is sent with the main wave');
    }

    // ------------------------------------------------------------------ code review round: the lows

    public function testWithTheSwitchOffARunningRolloutCanStillBeCancelledAndADeviceRolledBackButNothingNewStarts(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $b1] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $m1 = $svc->createRollout($su, $co->id, [$a1]);
        $this->go($m1['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $co2 = $this->newCompanyRevision($co, '{"clamd.MaxThreads": 40}');
        $m2 = $svc->createRollout($su, $co2->id, [$a1, $a2, $b1]);
        $this->go($m2['rollout_id']);
        $this->agentSucceeds($a1, $co2->contentHash);

        $sentBefore = count($this->jobs($a2));
        $this->scope->on = false;
        // nothing new
        foreach ([fn () => $svc->createRollout($su, $co2->id, [$a2]), fn () => $svc->startRollout($su, $m2['rollout_id']), fn () => $svc->promoteRollout($su, $m2['rollout_id']), fn () => $svc->rolloutStatus($su, $m2['rollout_id'])] as $call) {
            try {
                $call();
                $this->fail('a company action went through with the switch off');
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        // a person without the company right still cannot end it
        foreach ([self::LIM_A, self::ZERO, self::TECH] as $user) {
            try {
                $svc->cancelRollout($this->actor($user), $m2['rollout_id']);
                $this->fail("user $user cancelled a company rollout");
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        // the rollback of a device is possible and is sent; its result is recorded
        $back = $svc->rollbackRolloutDevice($su, $m2['rollout_id'], $a1);
        $this->h->module->configAgent()->dispatchQueued();
        $this->agentSucceeds($a1, $co->contentHash);
        $this->assertSame('successful', $this->state($back['deployment_id'], $a1));
        // the still queued devices were not sent anything while it is off, and the cancel works
        $this->assertCount($sentBefore, $this->jobs($a2), 'nothing new was sent to the company rollout while the switch is off');
        $svc->cancelRollout($su, $m2['rollout_id']);
        $this->assertSame(['canceled'], array_values(array_unique(array_column($this->h->db->fetchAll('SELECT dd.state FROM security_config_deployment_device dd JOIN security_config_deployment d ON d.id = dd.deployment_id WHERE d.rollout_id = ' . (int) $m2['rollout_id'] . ' AND dd.device_id <> ' . $a1), 'state'))));

        // through REST: cancel and rollback answer the person with the right, everything else 404
        [$s] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $m1['rollout_id'], 'cancel'], [], [], self::LIM_A);
        $this->assertSame(403, $s);
        [$s, $j] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $m1['rollout_id'], 'start'], [], [], self::SUPER);
        $this->assertSame([404, 'disabled'], [$s, $j['code'] ?? null]);
        [$s] = $this->call('POST', ['security_config', 'company', 'rollouts', (string) $m1['rollout_id'], 'cancel'], [], [], self::SUPER);
        $this->assertSame(200, $s);
    }

    public function testADepartmentCannotTellACompanyRevisionIdFromOneThatDoesNotExistAndDoesNotSeeItsHashOrProfile(): void
    {
        $co = $this->companyRevision();
        [$a1, $b1] = [$this->device($this->a, 'a1'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1, $b1]);
        $this->go($made['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $real = $co->id;
        $missing = 987654;
        $routes = static fn (int $id): array => [
            ['GET', ['revisions', (string) $id], []],
            ['POST', ['revisions', (string) $id, 'approve'], []],
            ['POST', ['revisions', (string) $id, 'reject'], []],
            ['POST', ['deployments'], ['revision_id' => $id, 'device_ids' => [$a1], 'client_id' => 1]],
        ];
        foreach ([self::LIM_A, self::SUPER] as $user) {
            $x = [];
            $y = [];
            foreach ($routes($real) as [$m, $path, $body]) {
                $x[] = $this->call($m, array_merge(['security_config'], $path), ['client_id' => (string) $this->a], $m === 'GET' ? null : $body + ['client_id' => $this->a], $user);
            }
            foreach ($routes($missing) as [$m, $path, $body]) {
                $y[] = $this->call($m, array_merge(['security_config'], $path), ['client_id' => (string) $this->a], $m === 'GET' ? null : $body + ['client_id' => $this->a], $user);
            }
            $this->assertSame($y, $x, "user $user: a company revision id answers differently from one that does not exist");
        }
        // the department's own list of deployments: the company deployment is there, without the company revision's hash or profile
        [$s, $j] = $this->call('GET', ['security_config', 'deployments'], ['client_id' => (string) $this->a], null, self::LIM_A);
        $this->assertSame(200, $s);
        $rows = $j['items'] ?? $j['rows'] ?? [];
        $this->assertNotSame([], $rows);
        $text = (string) json_encode($j);
        $this->assertStringNotContainsString($co->contentHash, $text);
        $this->assertStringNotContainsString('"profile_id":' . $co->profileId, $text);
        $dep = (int) $made['deployments'][0]['deployment_id'];
        $own = $made['deployments'][0]['client_id'] === $this->a ? $dep : (int) $made['deployments'][1]['deployment_id'];
        [$s, $j] = $this->call('GET', ['security_config', 'deployments', (string) $own], ['client_id' => (string) $this->a], null, self::LIM_A);
        $this->assertSame(200, $s);
        $this->assertStringNotContainsString($co->contentHash, (string) json_encode($j), 'the hash the device verified is the company revision\'s');
    }

    public function testRetryAndRollbackOfARolloutDeviceDoTheBusyCheckToo(): void
    {
        $co = $this->companyRevision();
        [$a1] = [$this->device($this->a, 'a1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $m1 = $svc->createRollout($su, $co->id, [$a1]);
        $this->go($m1['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $co2 = $this->newCompanyRevision($co, '{"clamd.MaxThreads": 50}');
        $m2 = $svc->createRollout($su, $co2->id, [$a1]);
        $this->go($m2['rollout_id']);
        $this->agentSucceeds($a1, $co2->contentHash);
        // a third, unfinished deployment of the profile puts the device in the way
        $co3 = $this->newCompanyRevision($co, '{"clamd.MaxThreads": 60}');
        $m3 = $svc->createRollout($su, $co3->id, [$a1]);
        $this->assertCount(1, $m3['deployments']);
        try {
            $svc->rollbackRolloutDevice($su, $m2['rollout_id'], $a1);
            $this->fail('rolled back a device that is in an unfinished deployment of the profile');
        } catch (ConfigConflict) {
            $this->addToAssertionCount(1);
        }
        // retry: the same device failed in the first rollout's second deployment while another is open
        $dep2 = (int) $m2['deployments'][0]['deployment_id'];
        $this->h->db->execute("UPDATE security_config_deployment_device SET state = 'failed' WHERE deployment_id = ?", [$dep2]);
        $this->expectException(ConfigConflict::class);
        $svc->retryRolloutDevice($su, $m2['rollout_id'], $a1);
    }

    // ------------------------------------------------------------------ code review round 2: the four lows

    public function testRetryOfADeviceThatIsOfflineInItsOwnDeploymentIsNotBlockedByThatSameDeployment(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1, $a2]);
        $this->go($made['rollout_id']);
        $dep = (int) $this->h->db->fetchOne('SELECT deployment_id FROM security_config_deployment_device WHERE device_id = ?', [$a1])['deployment_id'];
        $this->h->db->execute("UPDATE security_config_deployment_device SET state = 'offline' WHERE deployment_id = ? AND device_id = ?", [$dep, $a1]);
        $svc->retryRolloutDevice($su, $made['rollout_id'], $a1);
        $this->assertSame('queued', $this->state($dep, $a1), 'the device\'s own unfinished row is the deployment being retried, not another one');
        // another unfinished deployment of the profile still blocks it
        $this->agentSucceeds($a1, $co->contentHash);
        $co2 = $this->newCompanyRevision($co, '{"clamd.MaxThreads": 70}');
        $other = $svc->createRollout($su, $co2->id, [$a1]);
        $this->assertCount(1, $other['deployments']);
        $this->h->db->execute("UPDATE security_config_deployment_device SET state = 'offline' WHERE deployment_id = ? AND device_id = ?", [$dep, $a1]);
        $this->expectException(ConfigConflict::class);
        $svc->retryRolloutDevice($su, $made['rollout_id'], $a1);
    }

    public function testATestDeviceTakenOutWhileTheHostIsSendingItsJobKeepsItsQueuedStateAndTheJob(): void
    {
        $co = $this->companyRevision();
        [$a1, $a2, $b1] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1, $a2, $b1], [$a1, $b1]);
        $ro = $made['rollout_id'];
        $svc->startRollout($su, $ro);   // queued; the host has not sent anything yet
        $dep = (int) $this->h->db->fetchOne('SELECT deployment_id FROM security_config_deployment_device WHERE device_id = ?', [$a1])['deployment_id'];
        $client = (int) $this->h->db->fetchOne('SELECT client_id FROM security_config_deployment_device WHERE device_id = ?', [$a1])['client_id'];

        // the host's connection: it holds the device's row (as the dispatcher does) and has written the job rows, but has not committed yet
        $host = \RivetCore\Tests\Support\ScratchDb::connect();
        $this->assertNotNull($host);
        $host->begin_transaction();
        $host->query("SELECT state FROM security_config_deployment_device WHERE deployment_id = $dep AND device_id = $a1 FOR UPDATE");
        $job = \RivetCore\Rmm\Job\JobService::uuid();
        $host->query("INSERT INTO security_config_job (job_id, batch, client_id, device_id, kind, deployment_id, profile_id, file, requested_by, created_at) VALUES ('$job', '" . \RivetCore\Rmm\Job\JobService::uuid() . "', $client, $a1, 'apply', $dep, 0, 'f', 1, '" . gmdate('Y-m-d H:i:s') . "')");

        // a second process takes the device out of the group; it must wait for the host, then see the job
        $pipes = [];
        $ini = php_ini_loaded_file();
        $p = proc_open(array_merge([PHP_BINARY], $ini === false ? [] : ['-c', $ini], [dirname(__DIR__, 2) . '/Support/company_rollout_child.php', (string) $co->id, (string) $a1, '0', 'remove', (string) $ro, (string) $a1]),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null);
        $this->assertIsResource($p);
        usleep(1500000);   // long enough for a read that does not lock to have finished
        $this->assertSame('queued', $this->state($dep, $a1));
        $host->commit();
        $out = trim((string) stream_get_contents($pipes[1])) . '|' . trim((string) stream_get_contents($pipes[2]));
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($p);
        $host->close();
        $this->assertStringStartsWith('removed', $out, $out);
        $this->assertSame('queued', $this->state($dep, $a1), 'the job was sent: the device stays queued and its report is recorded');
        $this->assertSame(1, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_job WHERE deployment_id = ? AND device_id = ?', [$dep, $a1])['c']);
        $this->assertSame('main', $this->h->db->fetchOne('SELECT wave FROM security_config_deployment_device WHERE deployment_id = ? AND device_id = ?', [$dep, $a1])['wave']);
    }

    public function testWithTheSwitchOffNoCheckIsQueuedForACompanyBaselineAndAPlanOfACompanyBodyNeedsTheCompanyRight(): void
    {
        $co = $this->companyRevision();
        [$a1] = [$this->device($this->a, 'a1')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1]);
        $this->go($made['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $hashJobs = fn (): int => (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM security_config_job WHERE kind = 'hash'")['c'];

        $this->scope->on = false;
        $this->assertSame(0, $this->h->module->configAgent()->checkAllDrift(), 'nothing is queued for a company baseline while the switch is off');
        $this->assertSame(0, $this->h->module->configAgent()->checkDrift($this->a)['queued']);
        $this->assertSame(0, $hashJobs());
        $this->scope->on = true;
        $this->assertGreaterThan(0, $this->h->module->configAgent()->checkAllDrift(), 'and with it on the same baseline is checked');
        $this->assertGreaterThan(0, $hashJobs());

        // the plan of a company body: only a person with the company right
        $dep = (int) $this->h->db->fetchOne('SELECT deployment_id FROM security_config_deployment_device WHERE device_id = ?', [$a1])['deployment_id'];
        foreach ([null, self::LIM_A, self::ZERO] as $who) {
            try {
                $svc->plan($this->a, $dep, $a1, $who);
                $this->fail('the plan of a company body was given to ' . json_encode($who));
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertNotSame([], $svc->plan($this->a, $dep, $a1, self::SUPER));
        // a department's own body is not the company's
        $own = $this->deptRevision($this->a, 'Own');
        $d2 = $svc->create($su, $this->a, $own->id, [$this->device($this->a, 'a9')]);
        $dev = (int) $this->h->db->fetchOne('SELECT device_id FROM security_config_deployment_device WHERE deployment_id = ?', [$d2])['device_id'];
        $this->assertNotSame([], $svc->plan($this->a, $d2, $dev));
    }

    public function testTheDepartmentsDriftListDoesNotShowTheHashProfileOrRevisionOfACompanyRevision(): void
    {
        $co = $this->companyRevision();
        $own = $this->deptRevision($this->a, 'Own');
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $made = $svc->createRollout($su, $co->id, [$a1]);
        $this->go($made['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $this->deployDept($this->a, $own, $a2);
        $this->agentSucceeds($a2, $own->contentHash);
        $drift = $this->h->module->configDrift();
        $this->assertNotNull($drift->report($this->a, $a1, $co->profileId, str_repeat('a', 64)));
        $this->assertNotNull($drift->report($this->a, $a2, $own->profileId, str_repeat('b', 64)));
        $rows = $drift->list(self::LIM_A, $this->a);
        $this->assertCount(2, $rows);
        $byDevice = array_column($rows, null, 'device_id');
        $c = $byDevice[$a1];
        $this->assertTrue($c['company']);
        $this->assertNull($c['expected_hash']);
        $this->assertNull($c['profile_id']);
        $this->assertNull($c['revision_id']);
        $this->assertSame(str_repeat('a', 64), $c['reported_hash'], 'what the device reported is the department\'s own device');
        $d = $byDevice[$a2];
        $this->assertFalse($d['company']);
        $this->assertSame($own->contentHash, $d['expected_hash']);
        $this->assertSame($own->profileId, (int) $d['profile_id']);
        $this->assertSame($own->id, (int) $d['revision_id']);
        [$s, $j] = $this->call('GET', ['security_config', 'drift'], ['client_id' => (string) $this->a, 'status' => 'all'], null, self::LIM_A);
        $this->assertSame(200, $s);
        $this->assertStringNotContainsString($co->contentHash, (string) json_encode($j));
        $this->assertStringNotContainsString('"profile_id":' . $co->profileId . ',', (string) json_encode($j));
    }

    public function testTheDepartmentsDriftListKeepsHidingACompanyBaselineAfterItsProfileIsDeletedAndShowsNothingWhenTheOwnerCannotBeTold(): void
    {
        $co = $this->companyRevision();
        $own = $this->deptRevision($this->a, 'Own');
        [$a1, $a2] = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2')];
        $svc = $this->h->module->configDeployments();
        $made = $svc->createRollout($this->actor(self::SUPER), $co->id, [$a1]);
        $this->go($made['rollout_id']);
        $this->agentSucceeds($a1, $co->contentHash);
        $this->deployDept($this->a, $own, $a2);
        $this->agentSucceeds($a2, $own->contentHash);
        $drift = $this->h->module->configDrift();
        $this->assertNotNull($drift->report($this->a, $a1, $co->profileId, str_repeat('a', 64)));
        $this->assertNotNull($drift->report($this->a, $a2, $own->profileId, str_repeat('b', 64)));

        // the company's profile is deleted for good (the revisions stay): the row must not turn into one that shows the hash and the ids
        $this->h->db->execute('DELETE FROM security_config_profile WHERE id = ?', [$co->profileId]);
        $by = array_column($drift->list(self::LIM_A, $this->a), null, 'device_id');
        $this->assertTrue($by[$a1]['company']);
        $this->assertNull($by[$a1]['expected_hash']);
        $this->assertNull($by[$a1]['profile_id']);
        $this->assertNull($by[$a1]['revision_id']);
        $this->assertSame($own->contentHash, $by[$a2]['expected_hash'], 'the department\'s own baseline is still shown');

        // and a row whose revision is gone too: the owner cannot be told, so nothing of the baseline is shown
        $this->h->db->execute('DELETE FROM security_config_revision WHERE id = ?', [$own->id]);
        $by = array_column($drift->list(self::LIM_A, $this->a), null, 'device_id');
        $this->assertNull($by[$a2]['expected_hash']);
        $this->assertNull($by[$a2]['profile_id']);
        $this->assertNull($by[$a2]['revision_id']);
        $this->assertFalse($by[$a2]['company']);
        $this->assertSame(str_repeat('b', 64), $by[$a2]['reported_hash']);
        [$s, $j] = $this->call('GET', ['security_config', 'drift'], ['client_id' => (string) $this->a, 'status' => 'all'], null, self::LIM_A);
        $this->assertSame(200, $s);
        $this->assertStringNotContainsString($co->contentHash, (string) json_encode($j));
        $this->assertStringNotContainsString($own->contentHash, (string) json_encode($j));
    }

    public function testDispatchingRemovingATestDeviceAdvancingAndCancellingAtOnceNeverEndInADeadlock(): void
    {
        $co = $this->companyRevision();
        $script = dirname(__DIR__, 2) . '/Support/company_rollout_child.php';
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $bad = [];
        $rounds = 12;
        for ($i = 0; $i < $rounds; ++$i) {
            $d = [$this->device($this->a, 'a' . $i), $this->device($this->a, 'x' . $i), $this->device($this->b, 'b' . $i), $this->device($this->b, 'y' . $i)];
            $ro = $svc->createRollout($su, $co->id, $d, [$d[0], $d[2]])['rollout_id'];
            $svc->startRollout($su, $ro);
            $go = microtime(true) + 1.5;
            $procs = [];
            $ini = php_ini_loaded_file();
            foreach ([['dispatch', $d[0]], ['remove', $d[0]], ['advance', $d[0]], ['advance', $d[2]], ['cancel', $d[0]], ['remove', $d[2]]] as [$op, $dev]) {
                $args = $op === 'remove' ? ['remove', (string) $ro, (string) $dev] : [$op, (string) $ro, (string) $dev];
                $pipes = [];
                $p = proc_open(array_merge([PHP_BINARY], $ini === false ? [] : ['-c', $ini], [$script, (string) $co->id, implode(',', $d), sprintf('%.3f', $go)], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null);
                $this->assertIsResource($p);
                $procs[] = [$p, $pipes, $op];
            }
            foreach ($procs as [$p, $pipes, $op]) {
                $out = trim((string) stream_get_contents($pipes[1])) . '|' . trim((string) stream_get_contents($pipes[2]));
                fclose($pipes[1]);
                fclose($pipes[2]);
                proc_close($p);
                if (!preg_match('/^(done|removed|refused|conflict)/', $out)) {
                    $bad[] = $op . ': ' . $out;
                }
            }
        }
        $this->assertSame([], $bad, 'every answer is a clean one, no connection was chosen as the victim of a deadlock and left with an error');
    }

    public function testADeadlockIsRepeatedOnlyWhereTheServiceOpenedTheTransactionAndGoesUpInsideACallersOwn(): void
    {
        $svc = $this->h->module->configDeployments();
        $atomically = new \ReflectionMethod($svc, 'atomically');
        $victim = static function (int &$tries): \Closure {
            return static function () use (&$tries): string {
                if (++$tries === 1) {
                    throw new \RuntimeException('Deadlock found when trying to get lock; try restarting transaction', 1213);
                }

                return 'done';
            };
        };
        $tries = 0;
        $this->assertSame('done', $atomically->invoke($svc, $victim($tries)));
        $this->assertSame(2, $tries, 'a transaction the service opened is done again');
        // the caller already has a transaction open: the database rolled all of it back, so a second try would run outside it and report success for lost writes
        $tries = 0;
        try {
            $this->h->db->transaction(function () use ($atomically, $svc, $victim, &$tries): void {
                $atomically->invoke($svc, $victim($tries));
            });
            $this->fail('the deadlock must reach the caller');
        } catch (\RuntimeException $e) {
            $this->assertSame(1213, $e->getCode());
        }
        $this->assertSame(1, $tries, 'and nothing was repeated');
        $this->assertFalse((new \ReflectionMethod($this->h->module->sql(), 'inTransaction'))->invoke($this->h->module->sql()), 'the probe leaves nothing open');
    }

    public function testADeadlockIsRecognisedByCodeStateOrWording(): void
    {
        $this->assertTrue(\RivetCore\Security\Config\ConfigDeadlock::is(new \RuntimeException('x', 1213)));
        $this->assertTrue(\RivetCore\Security\Config\ConfigDeadlock::is(new \RuntimeException('wrapped', 0, new \RuntimeException('Deadlock found when trying to get lock; try restarting transaction'))));
        $this->assertTrue(\RivetCore\Security\Config\ConfigDeadlock::is(new class ('x') extends \RuntimeException {
            public function getSqlState(): string
            {
                return '40001';
            }
        }));
        $this->assertFalse(\RivetCore\Security\Config\ConfigDeadlock::is(new \RuntimeException('Duplicate entry', 1062)));
    }

    public function testMigration0079UpgradesADatabaseWithTheOlderShapeAndTheTablesAreEmptyAfterwards(): void
    {
        $m = new Migration0079ConfigRollouts();
        $this->h->db->execute('ALTER TABLE security_config_rollout DROP COLUMN canary');
        $m->up($this->h->db);   // an older shape gets the column, nothing else is touched
        $m->up($this->h->db);
        $this->assertSame(1, (int) $this->h->db->fetchOne("SELECT COUNT(*) c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_config_rollout' AND COLUMN_NAME = 'canary'")['c']);
        $this->assertSame(0, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_rollout')['c']);
    }

    public function testTwoProcessesCreatingTheSameRolloutAtOnceMakeOneRollout(): void
    {
        $co = $this->companyRevision();
        $devices = [$this->device($this->a, 'a1'), $this->device($this->a, 'a2'), $this->device($this->b, 'b1')];
        $script = dirname(__DIR__, 2) . '/Support/company_rollout_child.php';
        $go = microtime(true) + 3.0;
        $procs = [];
        for ($i = 0; $i < 2; ++$i) {
            $pipes = [];
            $ini = php_ini_loaded_file();
            $p = proc_open(array_merge([PHP_BINARY], $ini === false ? [] : ['-c', $ini], [$script, (string) $co->id, implode(',', $devices), sprintf('%.3f', $go)]), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null);
            $this->assertIsResource($p);
            $procs[] = [$p, $pipes];
        }
        $out = [];
        foreach ($procs as [$p, $pipes]) {
            $out[] = trim((string) stream_get_contents($pipes[1])) . '|' . trim((string) stream_get_contents($pipes[2]));
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($p);
        }
        $made = array_values(array_filter($out, static fn (string $o): bool => str_starts_with($o, 'made ')));
        $refused = array_values(array_filter($out, static fn (string $o): bool => str_starts_with($o, 'conflict')));
        $this->assertCount(1, $made, 'exactly one process made the rollout: ' . json_encode($out));
        $this->assertCount(1, $refused, 'the other found nothing left to deploy: ' . json_encode($out));
        $this->assertSame(1, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_rollout')['c']);
        $this->assertSame(3, (int) $this->h->db->fetchOne('SELECT COUNT(*) c FROM security_config_deployment_device')['c'], 'every device is in exactly one deployment');
    }

    /** @return list<string> the public methods of the deployment service that take an id (the same test the tenant matrix guard uses) */
    private static function idBearingMethods(): array
    {
        $out = [];
        foreach ((new \ReflectionClass(\RivetCore\Security\Config\ConfigDeploymentService::class))->getMethods(\ReflectionMethod::IS_PUBLIC) as $m) {
            if ($m->isConstructor() || $m->getDeclaringClass()->getName() !== \RivetCore\Security\Config\ConfigDeploymentService::class) {
                continue;
            }
            foreach ($m->getParameters() as $p) {
                if (!in_array($p->getName(), ['userId', 'userIds'], true) && preg_match('/^(id|tid)$|Ids?$|_ids?$/', $p->getName()) === 1) {
                    $out[] = $m->getName();
                    break;
                }
            }
        }
        sort($out);

        return $out;
    }

    public function testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment(): void
    {
        $svc = $this->h->module->configDeployments();
        $su = $this->actor(self::SUPER);
        $co = $this->companyRevision();
        [$a1, $b1] = [$this->device($this->a, 'a1'), $this->device($this->b, 'b1')];
        $made = $svc->createRollout($su, $co->id, [$a1, $b1], [$a1]);
        $depA = 0;
        $depB = 0;
        foreach ($made['deployments'] as $d) {
            $d['client_id'] === $this->a ? $depA = $d['deployment_id'] : $depB = $d['deployment_id'];
        }
        $ro = $made['rollout_id'];
        $deptB = $this->deptRevision($this->b, 'Dept B');
        $ownB = $svc->create($su, $this->b, $deptB->id, [$b1]);
        $before = $this->h->db->fetchAll('SELECT d.id, d.state, (SELECT GROUP_CONCAT(dd.device_id, dd.state, dd.wave) FROM security_config_deployment_device dd WHERE dd.deployment_id = d.id) devs FROM security_config_deployment d ORDER BY d.id');

        $departmentCalls = [
            'create' => fn (ConfigActor $x, int $c) => $svc->create($x, $c, $deptB->id, [$b1]),
            'start' => fn (ConfigActor $x, int $c) => $svc->start($x, $c, $ownB),
            'promote' => fn (ConfigActor $x, int $c) => $svc->promote($x, $c, $ownB),
            'cancel' => fn (ConfigActor $x, int $c) => $svc->cancel($x, $c, $ownB),
            'retry' => fn (ConfigActor $x, int $c) => $svc->retry($x, $c, $ownB, $b1),
            'requestRollback' => fn (ConfigActor $x, int $c) => $svc->requestRollback($x, $c, $ownB, $b1),
            'status' => fn (ConfigActor $x, int $c) => $svc->status($x->userId, $c, $ownB),
            'devices' => fn (ConfigActor $x, int $c) => $svc->devices($x->userId, $c, $ownB),
            'page' => fn (ConfigActor $x, int $c) => $svc->page($x->userId, $c, null, 10, 0),
        ];
        // the person of department A, naming department B: refused. Naming A with B's id: not found, and nothing changes.
        foreach ($departmentCalls as $name => $call) {
            try {
                $call($this->actor(self::LIM_A), $this->b);
                $this->fail("$name: a person of another department got through");
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
            if (in_array($name, ['create', 'page'], true)) {
                continue;
            }
            if ($name === 'devices') {
                $this->assertSame([], $call($this->actor(self::LIM_A), $this->a), 'the rows of B\'s deployment are not listed under department A');
                continue;
            }
            try {
                $call($this->actor(self::LIM_A), $this->a);
                $this->fail("$name: B's deployment answered for department A");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $companyCalls = [
            'createRollout' => fn (ConfigActor $x) => $svc->createRollout($x, $co->id, [$a1]),
            'rolloutStatus' => fn (ConfigActor $x) => $svc->rolloutStatus($x, $ro),
            'openRollbacks' => fn (ConfigActor $x) => $svc->openRollbacks($x, $ro),
            'startRollout' => fn (ConfigActor $x) => $svc->startRollout($x, $ro),
            'promoteRollout' => fn (ConfigActor $x) => $svc->promoteRollout($x, $ro),
            'removeTestDevice' => fn (ConfigActor $x) => $svc->removeTestDevice($x, $ro, $a1, 'not for you to decide'),
            'addTestDevice' => fn (ConfigActor $x) => $svc->addTestDevice($x, $ro, $b1),
            'cancelRollout' => fn (ConfigActor $x) => $svc->cancelRollout($x, $ro),
            'retryRolloutDevice' => fn (ConfigActor $x) => $svc->retryRolloutDevice($x, $ro, $a1),
            'rollbackRolloutDevice' => fn (ConfigActor $x) => $svc->rollbackRolloutDevice($x, $ro, $a1),
            'uncovered' => fn (ConfigActor $x) => $svc->uncovered($x, $co->profileId),
        ];
        foreach ($companyCalls as $name => $call) {
            foreach ([self::LIM_A, self::LIM_B, self::ZERO, self::MINUS, self::NONE, self::TECH] as $user) {
                if ($user === self::TECH && in_array($name, ['rolloutStatus', 'openRollbacks', 'uncovered'], true)) {
                    continue;   // the technician role may VIEW (it holds security.view and all departments); every other call needs deploy
                }
                try {
                    $call($this->actor($user));
                    $this->fail("$name: user $user acted on the company");
                } catch (AccessDenied) {
                    $this->addToAssertionCount(1);
                }
            }
        }
        $this->assertEquals($before, $this->h->db->fetchAll('SELECT d.id, d.state, (SELECT GROUP_CONCAT(dd.device_id, dd.state, dd.wave) FROM security_config_deployment_device dd WHERE dd.deployment_id = d.id) devs FROM security_config_deployment d ORDER BY d.id'), 'nothing changed');

        // the guard of the tenant matrix: every id-bearing public method is one of these, or one of the system calls (never a person's)
        $system = ['releaseDue', 'advance', 'recordVerification', 'recordRollback', 'recordAgentReports', 'plan', 'unreachedDevices', 'overriddenLayer'];
        $known = array_merge(array_keys($departmentCalls), array_keys($companyCalls), $system);
        sort($known);
        $this->assertSame($known, self::idBearingMethods(), 'a new id-bearing method of the deployment service needs a case here (or a place among the system calls) and an entry in the tenant matrix');
        unset($depA, $depB);
    }

    public function testEveryCompanyRouteRefusesTheSameWayForAnIdThatExistsAndOneThatDoesNot(): void
    {
        $rev = $this->companyRevision('Routes');
        $dev = $this->device($this->a, 'a1');
        $ro = $this->h->module->configDeployments()->createRollout($this->actor(self::SUPER), $rev->id, [$dev], [$dev])['rollout_id'];
        $real = ['profile' => $rev->profileId, 'revision' => $rev->id, 'rollout' => $ro];
        $missing = ['profile' => 999991, 'revision' => 999992, 'rollout' => 999993];
        $body = ['provider' => 'clamav', 'name' => 'N', 'format' => 'json', 'body' => self::BODY, 'revision_id' => 1, 'device_ids' => [1], 'device_id' => 1, 'reason' => 'abc', 'enabled' => true];
        $routes = static function (array $id): array {
            $p = (string) $id['profile'];
            $r = (string) $id['revision'];
            $o = (string) $id['rollout'];

            return [
                ['GET', ['profiles'], 'edit'], ['POST', ['profiles'], 'edit'], ['GET', ['profiles', $p], 'view'], ['PUT', ['profiles', $p], 'edit'], ['DELETE', ['profiles', $p], 'edit'],
                ['POST', ['profiles', $p, 'validate'], 'edit'], ['POST', ['profiles', $p, 'publish'], 'edit'], ['GET', ['profiles', $p, 'publish_outcome'], 'edit'], ['GET', ['profiles', $p, 'revisions'], 'view'],
                ['GET', ['revisions'], 'view'], ['GET', ['revisions', $r], 'view'], ['POST', ['revisions', $r, 'approve'], 'approve'], ['POST', ['revisions', $r, 'reject'], 'approve'],
                ['POST', ['rollouts'], 'deploy'], ['GET', ['rollouts', $o], 'view'], ['POST', ['rollouts', $o, 'start'], 'deploy'], ['POST', ['rollouts', $o, 'promote'], 'deploy'],
                ['POST', ['rollouts', $o, 'cancel'], 'deploy'], ['POST', ['rollouts', $o, 'retry'], 'deploy'], ['POST', ['rollouts', $o, 'rollback'], 'deploy'], ['POST', ['rollouts', $o, 'remove_test'], 'deploy'], ['POST', ['rollouts', $o, 'add_test'], 'deploy'],
                ['GET', ['coverage'], 'view'], ['GET', ['approval_policy'], 'view'], ['PUT', ['approval_policy'], 'manage'],
            ];
        };
        $run = function (int $user, array $ids) use ($routes, $body): array {
            $out = [];
            foreach ($routes($ids) as [$m, $path, $need]) {
                if ($user === self::TECH && ($need === 'view' || $need === 'edit')) {
                    continue;   // not called: the role may write a company draft, and a second create of the same name is not what this test is about
                }
                $out[] = [$m . ' ' . implode('/', $path), $need] + [2 => $this->call($m, array_merge(['security_config', 'company'], $path), ['profile_id' => (string) $ids['profile']], in_array($m, ['GET', 'DELETE'], true) ? null : $body, $user)];
            }

            return $out;
        };
        // a person limited to departments, to nothing, to "0" or to "-1", and the technician role without the deploy/approve/manage abilities
        foreach ([self::LIM_A, self::LIM_B, self::ZERO, self::MINUS, self::NONE, self::TECH] as $user) {
            $a = $run($user, $real);
            $b = $run($user, $missing);
            foreach ($a as $i => [$label, $need, $res]) {
                $this->assertSame(403, $res[0], "user $user $label");
                $this->assertSame($res, $b[$i][2], "user $user $label answers an existing and a missing id differently");
            }
        }
        // the switch off: the same 404 for everybody, whatever the id; only ending what runs (cancel, rollback) answers a person with the company-wide right
        $this->scope->on = false;
        foreach ([$real, $missing] as $ids) {
            foreach ($run(self::SUPER, $ids) as [$label, , $res]) {
                if (str_ends_with($label, '/cancel') || str_ends_with($label, '/rollback')) {
                    $this->assertNotSame('disabled', $res[1]['code'] ?? null, $label);
                    continue;
                }
                $this->assertSame([404, 'disabled'], [$res[0], $res[1]['code'] ?? null], $label);
            }
        }
        foreach ([self::LIM_A, self::ZERO, self::TECH] as $user) {
            foreach (array_merge($run($user, $real), $run($user, $missing)) as [$label, , $res]) {
                if (str_ends_with($label, '/cancel') || str_ends_with($label, '/rollback')) {
                    $this->assertSame(403, $res[0], "user $user $label with the switch off");
                }
            }
        }
    }
}

/** A policy that answers by ability and role only for the company subject (as an edition's endpoint policy does), and by department for a client. */
final class DeptPolicy implements AccessPolicyInterface
{
    /** @var list<array{0:?int,1:string,2:?string,3:string|int|null}> */
    public array $asked = [];
    /** @var \Closure(int):?list<int> */
    public \Closure $visible;
    /** @var array<int,list<string>> user => the only abilities the role holds (a user not listed holds all) */
    public array $only = [];

    public function can(?int $userId, string $ability, ?string $subjectType = null, string|int|null $subjectId = null, array $context = []): bool
    {
        $this->asked[] = [$userId, $ability, $subjectType, $subjectId];
        if ($userId === null || $userId <= 0) {
            return false;
        }
        if (isset($this->only[$userId]) && !in_array($ability, $this->only[$userId], true)) {
            return false;
        }
        if ($subjectType !== 'client' || (int) $subjectId === 0) {
            return true;   // the role is all that is asked (and the RMM gate's "any device" question)
        }
        $v = ($this->visible)($userId);

        return $v === null || in_array((int) $subjectId, $v, true);
    }
}

/** The host's company scope on the harness's device table. It wrongly says "all departments" for everybody: Core's own look at the tenancy must still refuse. */
final class DbCompanyScope implements ConfigCompanyScope
{
    public bool $on = true;
    public DatabaseInterface $db;

    public function enabled(): bool
    {
        return $this->on;
    }

    public function holdsAllDepartments(int $userId): bool
    {
        return true;
    }

    public function departmentsOf(array $deviceIds): array
    {
        $out = [];
        if ($deviceIds === []) {
            return $out;
        }
        foreach ($this->db->fetchAll('SELECT device_id, client_id FROM endpoint_agent_devices WHERE client_id > 0 AND device_id IN (' . implode(',', array_fill(0, count($deviceIds), '?')) . ')', array_map('intval', $deviceIds)) as $r) {
            $out[(int) $r['device_id']] = (int) $r['client_id'];
        }

        return $out;
    }

    public function devices(int $limit): array
    {
        $out = [];
        foreach ($this->db->fetchAll('SELECT device_id, client_id FROM endpoint_agent_devices WHERE client_id > 0 ORDER BY device_id LIMIT ' . $limit) as $r) {
            $out[(int) $r['device_id']] = (int) $r['client_id'];
        }

        return $out;
    }
}
