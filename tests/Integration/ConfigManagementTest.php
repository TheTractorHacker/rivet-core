<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditService;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Support\NullRequestContext;
use RivetCore\Security\Config\ApprovalPolicy;
use RivetCore\Security\Config\ConfigActor;
use RivetCore\Security\Config\ConfigApprovalService;
use RivetCore\Security\Config\ConfigAudit;
use RivetCore\Security\Config\ConfigDeploymentService;
use RivetCore\Security\Config\ConfigDisabled;
use RivetCore\Security\Config\ConfigDriftDetector;
use RivetCore\Security\Config\ConfigFormat;
use RivetCore\Security\Config\ConfigGate;
use RivetCore\Security\Config\ConfigLayer;
use RivetCore\Security\Config\ConfigProfileStore;
use RivetCore\Security\Config\DeploymentState;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAudit;
use RivetCore\Testing\InMemorySecurityProvider;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** Configuration management (profiles, revisions, approval, deployment, drift) against a real scratch database (skipped without one). */
final class ConfigManagementTest extends TestCase
{
    private const TABLES = ['security_config_profile', 'security_config_revision', 'security_config_approval', 'security_config_deployment', 'security_config_deployment_device', 'security_config_applied', 'security_config_drift', 'security_config_setting'];

    private MysqliDatabase $db;
    private Sql $sql;
    private ConfigActor $tech;
    private ConfigActor $admin;
    private ConfigActor $manager;
    private ConfigProfileStore $profiles;
    private ConfigApprovalService $approvals;
    private ConfigDeploymentService $deploy;
    private ConfigDriftDetector $drift;
    private AllowUsersPolicy $policy;
    private int $now;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $this->now = 1_800_000_000;
        $clock = new class ($this->now) implements ClockInterface {
            public function __construct(private int &$t)
            {
            }

            public function now(): \DateTimeImmutable
            {
                return new \DateTimeImmutable('@' . $this->t);
            }
        };
        (new MigrationRunner($this->db, CoreMigrations::all(), $clock))->run();
        foreach (array_merge(self::TABLES, ['audit_events']) as $t) {
            try {
                $this->db->execute("DELETE FROM `$t`");
            } catch (\Throwable) {
                // a table this edition of the schema does not have
            }
        }
        $this->sql = new Sql($this->db, $clock);
        $this->tech = new ConfigActor(11, 'technician');
        $this->admin = new ConfigActor(12, 'super_admin');
        $this->manager = new ConfigActor(13, 'manager');
        $this->policy = new AllowUsersPolicy([11 => [SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_DEPLOY, SecurityAbility::VIEW], 12 => true, 13 => [SecurityAbility::CONFIG_APPROVE, SecurityAbility::VIEW], 14 => [SecurityAbility::CONFIG_APPROVE]]);
        $this->build(ConfigGate::open());
    }

    private function build(ConfigGate $gate): void
    {
        $provider = new class ('wazuh') extends InMemorySecurityProvider {
            public function configSchema(): array
            {
                return ['api_password' => ['type' => 'string', 'secret' => true], 'interval' => ['type' => 'int']];
            }

            public function validate(array $config): array
            {
                return isset($config['bad']) ? ['bad is not allowed'] : [];
            }
        };
        $reg = new ProviderRegistry();
        $reg->register($provider);
        $audit = new SecurityAudit(new AuditService($this->db, new NullRequestContext()));
        $this->approvals = new ConfigApprovalService($this->sql, $gate, $audit, $this->policy);
        $this->profiles = new ConfigProfileStore($this->sql, $reg, $this->approvals, $gate, $audit, $this->policy);
        $scope = static fn (int $client, array $ids): array => $client === 5 ? array_values(array_filter($ids, static fn (int $i): bool => $i < 100)) : [];
        $this->deploy = new ConfigDeploymentService($this->sql, $this->profiles, $this->approvals, $reg, $scope, $gate, $audit, $this->policy);
        $this->drift = new ConfigDriftDetector($this->sql, $gate, $audit, $this->policy);
    }

    private function publish(ConfigActor $by, string $body = '{"interval":5}', string $name = 'p'): \RivetCore\Security\Config\ConfigRevision
    {
        $p = $this->profiles->create($by, 5, 'wazuh', $name, ConfigFormat::Json, ConfigLayer::CLIENT, '', $body);

        return $this->profiles->publish($by, 5, $p->id);
    }

    /** Takes a device of a started deployment through the agent's steps up to verifying. */
    private function toVerifying(int $dep, int $device): void
    {
        foreach ([DeploymentState::Downloading, DeploymentState::Validating, DeploymentState::Applying, DeploymentState::Verifying] as $s) {
            $this->deploy->advance(5, $dep, $device, $s);
        }
    }

    public function testMigrationIsIdempotentAndEveryTableIsTenantScoped(): void
    {
        (new \RivetCore\Security\Config\Migration0069ConfigManagement())->up($this->db);
        foreach (self::TABLES as $t) {
            $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$t, 'client_id'])['c'], $t);
        }
    }

    public function testSwitchOffRefusesEverythingAndWritesNothing(): void
    {
        $this->build(ConfigGate::closed());
        $this->expectException(ConfigDisabled::class);
        try {
            $this->profiles->create($this->admin, 5, 'wazuh', 'p', ConfigFormat::Json, ConfigLayer::CLIENT, '', '{}');
        } finally {
            $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_profile')['c']);
        }
    }

    public function testRevisionsAreImmutableHashedAndNumbered(): void
    {
        $r1 = $this->publish($this->admin);
        $this->assertSame(1, $r1->number);
        $this->assertTrue($r1->intact());
        $same = $this->profiles->publish($this->admin, 5, $r1->profileId);
        $this->assertSame($r1->id, $same->id, 'an unchanged body publishes nothing new');
        $this->assertTrue($same->unchanged);
        $this->assertFalse($r1->unchanged);
        $this->profiles->updateBody($this->admin, 5, $r1->profileId, '{"interval":9}');
        $r2 = $this->profiles->publish($this->admin, 5, $r1->profileId);
        $this->assertSame(2, $r2->number);
        $this->assertNotSame($r1->contentHash, $r2->contentHash);
        $this->assertSame('{"interval":5}', $this->profiles->revision(5, $r1->id)?->body, 'revision 1 still holds the old body');
        $this->assertNull($this->profiles->revision(6, $r1->id), 'another client sees nothing');
    }

    public function testValidationRefusesBadSecretsAndBrokenBodies(): void
    {
        $p = $this->profiles->create($this->tech, 5, 'wazuh', 'v', ConfigFormat::Json, ConfigLayer::CLIENT, '', '{"bad":1}');
        $this->assertSame(['bad is not allowed'], $this->profiles->validate($this->tech, 5, $p->id));
        $this->profiles->updateBody($this->tech, 5, $p->id, '{"api_password":"x"}');
        $this->assertStringContainsString('secret', $this->profiles->validate($this->tech, 5, $p->id)[0]);
        $this->profiles->updateBody($this->tech, 5, $p->id, '[1,2]');
        $this->assertNotSame([], $this->profiles->validate($this->tech, 5, $p->id));
        $this->expectException(\InvalidArgumentException::class);
        $this->profiles->publish($this->tech, 5, $p->id);
    }

    public function testSuperAdminNeedsNoApprovalTechnicianDoes(): void
    {
        $a = $this->publish($this->admin, '{"interval":1}', 'a');
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvals->record(5, $a->id)['status']);
        $this->assertTrue($this->approvals->isDeployable(5, $a->id));
        $t = $this->publish($this->tech, '{"interval":2}', 't');
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvals->record(5, $t->id)['status']);
        $this->assertFalse($this->approvals->isDeployable(5, $t->id));
    }

    public function testApprovalRules(): void
    {
        $t = $this->publish($this->tech);
        try {
            $this->approvals->approve($this->tech, 5, $t->id);   // own revision (and no ability)
            $this->fail('the author approved');
        } catch (AccessDenied) {
            $this->addToAssertionCount(1);
        }
        $this->policy->grant(11, true);
        try {
            $this->approvals->approve($this->tech, 5, $t->id);
            $this->fail('the author approved their own revision');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('they wrote', $e->getMessage());
        }
        $other = new ConfigActor(14, 'technician');   // has the ability, not an approving role
        try {
            $this->approvals->approve($other, 5, $t->id);
            $this->fail('a technician approved');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('may not', $e->getMessage());
        }
        $this->approvals->approve($this->manager, 5, $t->id, 'ok');
        $this->assertTrue($this->approvals->isDeployable(5, $t->id));
        $this->expectException(\LogicException::class);
        $this->approvals->reject($this->admin, 5, $t->id);   // already decided
    }

    public function testApprovalPolicyIsConfigurable(): void
    {
        $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(false));
        $t = $this->publish($this->tech);
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvals->record(5, $t->id)['status'], 'approval switched off');
        $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(true, ['technician'], ['super_admin'], ['super_admin']));
        $t2 = $this->publish($this->tech, '{"interval":7}', 'x');
        $this->expectException(\LogicException::class);
        $this->approvals->approve($this->manager, 5, $t2->id);   // managers no longer approve
    }

    public function testARoleThatNeedsApprovalCannotWeakenTheApprovalPolicy(): void
    {
        $mgrTech = new ConfigActor(15, 'technician');
        $this->policy->grant(15, [SecurityAbility::MANAGE]);
        try {
            $this->approvals->setPolicy($mgrTech, 5, new ApprovalPolicy(false));
            $this->fail('a technician switched approval off');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('approval policy', $e->getMessage());
        }
        $this->assertTrue($this->approvals->policy(5)->enabled);
    }

    public function testDeploymentHappyPathNeedsVerificationAndRecordsEveryTransition(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1, 2]);
        $this->assertSame(DeploymentState::Queued, $this->deploy->start($this->admin, 5, $dep));
        $this->toVerifying($dep, 1);
        try {
            $this->deploy->advance(5, $dep, 1, DeploymentState::Successful);
            $this->fail('advance reached successful');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordVerification(5, $dep, 1, str_repeat('a', 64), true), 'wrong hash');
        $this->deploy->retry($this->admin, 5, $dep, 1);
        $this->toVerifying($dep, 1);
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordVerification(5, $dep, 1, $rev->contentHash, false), 'unhealthy');
        $this->deploy->retry($this->admin, 5, $dep, 1);
        $this->toVerifying($dep, 1);
        $this->assertSame(DeploymentState::Successful, $this->deploy->recordVerification(5, $dep, 1, $rev->contentHash, true));
        $this->assertSame(DeploymentState::Queued, $this->deploy->status(12, 5, $dep)['state'], 'device 2 has not moved');
        $this->toVerifying($dep, 2);
        $this->deploy->recordVerification(5, $dep, 2, $rev->contentHash, true);
        $this->assertSame(DeploymentState::Successful, $this->deploy->status(12, 5, $dep)['state']);
        $n = (int) $this->db->fetchOne("SELECT COUNT(*) c FROM audit_events WHERE event_type = ?", [ConfigAudit::DEVICE_STATE_CHANGED])['c'];
        $this->assertGreaterThan(10, $n);
        $this->expectException(\LogicException::class);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Queued);   // successful is settled
    }

    public function testIllegalTransitionsThrow(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1]);
        $this->deploy->start($this->admin, 5, $dep);
        $this->expectException(\LogicException::class);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Applying);   // queued cannot jump to applying
    }

    public function testUnapprovedRevisionWaitsThenQueuesAfterApproval(): void
    {
        $rev = $this->publish($this->tech);
        $dep = $this->deploy->create($this->tech, 5, $rev->id, [1]);
        $this->assertSame(DeploymentState::AwaitingApproval, $this->deploy->start($this->tech, 5, $dep));
        $this->approvals->approve($this->manager, 5, $rev->id);
        $this->assertSame(DeploymentState::Queued, $this->deploy->start($this->tech, 5, $dep));
        $this->assertSame('queued', $this->deploy->devices(12, 5, $dep)[0]['state']);
    }

    public function testRejectedRevisionCannotBeDeployed(): void
    {
        $rev = $this->publish($this->tech);
        $dep = $this->deploy->create($this->tech, 5, $rev->id, [1]);
        $this->approvals->reject($this->admin, 5, $rev->id);
        $this->expectException(\LogicException::class);
        $this->deploy->start($this->tech, 5, $dep);
    }

    public function testScheduleHoldsUntilDue(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1], [], new \DateTimeImmutable('@' . ($this->now + 3600)));
        $this->assertSame(DeploymentState::Scheduled, $this->deploy->start($this->admin, 5, $dep));
        $this->assertSame(0, $this->deploy->releaseDue(5));
        $this->now += 7200;
        $this->assertSame(1, $this->deploy->releaseDue(5));
        $this->assertSame('queued', $this->deploy->devices(12, 5, $dep)[0]['state']);
        $this->expectException(\InvalidArgumentException::class);
        $this->deploy->create($this->admin, 5, $rev->id, [1], [], new \DateTimeImmutable('@' . ($this->now - 10)));
    }

    public function testStagingTestGroupFirst(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1, 2, 3], [1]);
        $this->deploy->start($this->admin, 5, $dep);
        $states = array_column($this->deploy->devices(12, 5, $dep), 'state', 'device_id');
        $this->assertSame(['queued', 'draft', 'draft'], [$states[1], $states[2], $states[3]]);
        try {
            $this->deploy->promote($this->admin, 5, $dep);
            $this->fail('promoted before the test group succeeded');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        $this->toVerifying($dep, 1);
        $this->deploy->recordVerification(5, $dep, 1, $rev->contentHash, true);
        $this->deploy->promote($this->admin, 5, $dep);
        $states = array_column($this->deploy->devices(12, 5, $dep), 'state', 'device_id');
        $this->assertSame(['successful', 'queued', 'queued'], [$states[1], $states[2], $states[3]]);
    }

    public function testUnpromotedMainWaveDeviceCannotBeQueuedByRetryOrAgent(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1, 2], [1]);
        $this->deploy->start($this->admin, 5, $dep);
        foreach ([
            fn () => $this->deploy->retry($this->admin, 5, $dep, 2),
            fn () => $this->deploy->advance(5, $dep, 2, DeploymentState::Queued),
            fn () => $this->deploy->advance(5, $dep, 2, DeploymentState::Downloading),
            fn () => $this->deploy->advance(5, $dep, 1, DeploymentState::Queued),   // queued test device: not offline
        ] as $call) {
            try {
                $call();
                $this->fail('the staging was bypassed');
            } catch (\LogicException) {
                $this->addToAssertionCount(1);
            }
        }
        $states = array_column($this->deploy->devices(12, 5, $dep), 'state', 'device_id');
        $this->assertSame(['queued', 'draft'], [$states[1], $states[2]]);
    }

    public function testCancelLeavesAWorkingDeviceAlone(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1, 2]);
        $this->deploy->start($this->admin, 5, $dep);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Downloading);
        $this->deploy->cancel($this->admin, 5, $dep);
        $states = array_column($this->deploy->devices(12, 5, $dep), 'state', 'device_id');
        $this->assertSame(['downloading', 'canceled'], [$states[1], $states[2]]);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Validating);   // it may finish and report
        $this->expectException(\LogicException::class);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Queued);
    }

    public function testRollbackDeploysThePreviousRevisionAndMarksOriginalOnlyAfterVerification(): void
    {
        $r1 = $this->publish($this->admin, '{"interval":1}', 'rb');
        $d1 = $this->deploy->create($this->admin, 5, $r1->id, [1]);
        $this->deploy->start($this->admin, 5, $d1);
        $this->toVerifying($d1, 1);
        $this->deploy->recordVerification(5, $d1, 1, $r1->contentHash, true);
        $this->profiles->updateBody($this->admin, 5, $r1->profileId, '{"interval":2}');
        $r2 = $this->profiles->publish($this->admin, 5, $r1->profileId);
        $d2 = $this->deploy->create($this->admin, 5, $r2->id, [1]);
        $this->deploy->start($this->admin, 5, $d2);
        $this->toVerifying($d2, 1);
        $this->deploy->recordVerification(5, $d2, 1, $r2->contentHash, true);
        $rb = $this->deploy->requestRollback($this->admin, 5, $d2, 1);
        $this->assertSame('successful', $this->deploy->devices(12, 5, $d2)[0]['state'], 'not rolled back until the agent verifies');
        $this->toVerifying($rb, 1);
        $this->deploy->recordVerification(5, $rb, 1, $r1->contentHash, true);
        $this->assertSame('rolled_back', $this->deploy->devices(12, 5, $d2)[0]['state']);
        $this->assertSame($r1->contentHash, $this->db->fetchOne('SELECT content_hash h FROM security_config_applied WHERE client_id = 5 AND device_id = 1')['h']);
    }

    public function testAgentRollbackAfterFailure(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1]);
        $this->deploy->start($this->admin, 5, $dep);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Downloading);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Validating);
        $this->deploy->advance(5, $dep, 1, DeploymentState::Failed, 'config test failed');
        $this->deploy->recordRollback(5, $dep, 1, str_repeat('0', 64));
        $row = $this->deploy->devices(12, 5, $dep)[0];
        $this->assertSame('rolled_back', $row['state']);
        $this->assertNotSame('', $row['error'], 'unverifiable restore is noted, not hidden');
    }

    public function testDriftIsRecordedNeverOverwrittenAndClosedWhenItMatches(): void
    {
        $rev = $this->publish($this->admin);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1]);
        $this->deploy->start($this->admin, 5, $dep);
        $this->toVerifying($dep, 1);
        $this->deploy->recordVerification(5, $dep, 1, $rev->contentHash, true);
        $this->assertNull($this->drift->report(5, 1, $rev->profileId, $rev->contentHash));
        $other = hash('sha256', 'changed locally');
        $id = $this->drift->report(5, 1, $rev->profileId, $other);
        $this->assertIsInt($id);
        $this->assertSame($id, $this->drift->report(5, 1, $rev->profileId, $other), 'same drift, one record');
        $this->assertCount(1, $this->drift->list(12, 5));
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_deployment')['c'], 'drift never creates a deployment');
        $this->drift->resolve($this->admin, 5, $id, 'accepted');
        $this->assertNull($this->drift->report(5, 1, $rev->profileId, $other), 'accepted stays accepted for the same hash');
        $this->assertNotNull($this->drift->report(5, 1, $rev->profileId, hash('sha256', 'again')), 'a different hash reopens it');
        $this->assertNull($this->drift->report(5, 1, $rev->profileId, $rev->contentHash));
        $this->assertSame('resolved', $this->db->fetchOne('SELECT status FROM security_config_drift WHERE id = ?', [$id])['status']);
        $this->assertNull($this->drift->report(5, 2, $rev->profileId, $other), 'no verified baseline, nothing to drift from');
    }

    public function testTenantIsolationAndDeviceScope(): void
    {
        $rev = $this->publish($this->admin);
        $this->assertNull($this->profiles->get(12, 6, $rev->profileId));
        try {
            $this->deploy->create($this->admin, 5, $rev->id, [1, 500]);   // 500 is not this client's
            $this->fail('foreign device accepted');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        $this->expectException(\InvalidArgumentException::class);
        $this->deploy->create($this->admin, 6, $rev->id, [1]);   // revision of client 5 asked as client 6
    }

    public function testAbilitiesAreAsked(): void
    {
        $this->expectException(AccessDenied::class);
        $this->profiles->create(new ConfigActor(99, 'technician'), 5, 'wazuh', 'p', ConfigFormat::Json, ConfigLayer::CLIENT, '', '{}');
    }
}
