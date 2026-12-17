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

/** The agent's reports applied to deployments and drift (sec_config_apply / sec_config_hash outputs) against a real scratch database (skipped without one). */
final class ConfigAgentReportsTest extends TestCase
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

    private function report(array $o): string
    {
        return (string) json_encode(['v' => 1] + $o);
    }

    private function okApply(string $file, string $hash): string
    {
        return $this->report(['ok' => true, 'file' => $file, 'states' => ['downloading', 'validating', 'applying', 'verifying', 'successful'], 'effective_hash' => $hash, 'present' => true, 'healthy' => true, 'rolled_back' => false]);
    }

    /** @return array{0:\RivetCore\Security\Config\ConfigRevision,1:int} a started deployment of a fresh revision to device 1 */
    private function deployment(string $body = '{"interval":5}', ?int $profile = null): array
    {
        if ($profile === null) {
            $p = $this->profiles->create($this->admin, 5, 'wazuh', 'p' . random_int(1, 1_000_000), ConfigFormat::Json, ConfigLayer::CLIENT, '', $body);
            $profile = $p->id;
        } else {
            $this->profiles->updateBody($this->admin, 5, $profile, $body);
        }
        $rev = $this->profiles->publish($this->admin, 5, $profile);
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1]);
        $this->deploy->start($this->admin, 5, $dep);

        return [$rev, $dep];
    }

    private function state(int $dep): string
    {
        return (string) $this->db->fetchOne('SELECT state FROM security_config_deployment_device WHERE deployment_id = ? AND device_id = 1', [$dep])['state'];
    }

    public function testEveryFileMatchingTheRevisionMakesTheDeviceSuccessfulAndDriftWorks(): void
    {
        [$rev, $dep] = $this->deployment();
        $st = $this->deploy->recordAgentReports(5, $dep, 1, [$this->okApply('clamd.conf', $rev->contentHash), $this->okApply('freshclam.conf', $rev->contentHash)]);
        $this->assertSame(DeploymentState::Successful, $st);
        $this->assertSame('successful', $this->state($dep));
        $this->assertSame($rev->contentHash, $this->db->fetchOne('SELECT content_hash FROM security_config_applied WHERE device_id = 1')['content_hash']);
        // the same report again changes nothing and is refused (the device is settled)
        try {
            $this->deploy->recordAgentReports(5, $dep, 1, [$this->okApply('clamd.conf', $rev->contentHash)]);
            $this->fail('a settled device accepted a report');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        // drift: both files still match, then one is edited by hand (the agent reports the file's own hash)
        $hash = static fn (string $f, string $h, bool $present = true): string => (string) json_encode(['v' => 1, 'ok' => true, 'file' => $f, 'present' => $present, 'effective_hash' => $h]);
        $this->assertNull($this->drift->reportAgentFiles(5, 1, $rev->profileId, [$hash('clamd.conf', $rev->contentHash), $hash('freshclam.conf', $rev->contentHash)]));
        $id = $this->drift->reportAgentFiles(5, 1, $rev->profileId, [$hash('clamd.conf', $rev->contentHash), $hash('freshclam.conf', str_repeat('c', 64))]);
        $this->assertNotNull($id);
        $this->assertSame(str_repeat('c', 64), $this->db->fetchOne('SELECT reported_hash FROM security_config_drift WHERE id = ?', [$id])['reported_hash']);
        $this->assertNull($this->drift->reportAgentFiles(5, 1, $rev->profileId, [$hash('clamd.conf', $rev->contentHash), $hash('freshclam.conf', $rev->contentHash)]), 'back to the baseline closes the drift');
        // a missing file is a drift too, never a match
        $this->assertNotNull($this->drift->reportAgentFiles(5, 1, $rev->profileId, [$hash('clamd.conf', $rev->contentHash), $hash('freshclam.conf', '', false)]));
    }

    public function testOneFileOffTheRevisionFailsTheDeviceAndAnUnhealthyServiceToo(): void
    {
        [$rev, $dep] = $this->deployment();
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordAgentReports(5, $dep, 1, [$this->okApply('clamd.conf', $rev->contentHash), $this->okApply('freshclam.conf', str_repeat('d', 64))]));
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_applied')['c'], 'no baseline is recorded for a failure');
        [$rev, $dep] = $this->deployment('{"interval":6}');
        $sick = $this->report(['ok' => true, 'file' => 'clamd.conf', 'states' => ['downloading', 'validating', 'applying', 'verifying', 'successful'], 'effective_hash' => $rev->contentHash, 'present' => true, 'healthy' => false]);
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordAgentReports(5, $dep, 1, [$sick]));
    }

    public function testFailureWithRestoreIsRolledBackAndNamesWhatTheDeviceRunsNow(): void
    {
        [$a, $depA] = $this->deployment();
        $this->deploy->recordAgentReports(5, $depA, 1, [$this->okApply('clamd.conf', $a->contentHash)]);
        [$b, $depB] = $this->deployment('{"interval":9}', $a->profileId);
        $failed = $this->report(['ok' => false, 'file' => 'clamd.conf', 'states' => ['downloading', 'validating', 'applying', 'failed', 'rolled_back'], 'rolled_back' => true, 'restored_hash' => $a->contentHash, 'healthy' => true, 'detail' => 'unhealthy_after_apply']);
        $this->assertSame(DeploymentState::RolledBack, $this->deploy->recordAgentReports(5, $depB, 1, [$failed]));
        $row = $this->db->fetchOne('SELECT state, error FROM security_config_deployment_device WHERE deployment_id = ? AND device_id = 1', [$depB]);
        $this->assertSame('rolled_back', $row['state']);
        $this->assertSame('', $row['error'], 'the restored hash is the previous revision, so there is nothing to note');
        $this->assertSame($a->contentHash, $this->db->fetchOne('SELECT content_hash FROM security_config_applied WHERE device_id = 1')['content_hash'], 'the baseline is still the previous revision');
    }

    public function testFailureWithoutRestoreStaysFailedWithTheAgentsReason(): void
    {
        [, $dep] = $this->deployment();
        $failed = $this->report(['ok' => false, 'file' => 'clamd.conf', 'states' => ['downloading', 'validating', 'failed'], 'detail' => 'invalid_config']);
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordAgentReports(5, $dep, 1, [$failed]));
        $this->assertSame('failed', $this->state($dep));
        $this->assertStringContainsString('invalid_config', (string) $this->db->fetchOne('SELECT error FROM security_config_deployment_device WHERE deployment_id = ?', [$dep])['error']);
        [, $dep] = $this->deployment('{"interval":7}');
        $cant = $this->report(['ok' => false, 'file' => 'clamd.conf', 'states' => ['downloading', 'validating', 'applying', 'failed'], 'rolled_back' => false, 'detail' => 'rollback_failed']);
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordAgentReports(5, $dep, 1, [$cant]));
        // a refusal before any state (wrong OS, bad parameters) fails the queued device through downloading
        [, $dep] = $this->deployment('{"interval":8}');
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordAgentReports(5, $dep, 1, [$this->report(['ok' => false, 'detail' => 'os_mismatch'])]));
    }

    public function testIncompleteReportFailsAndReportsAreTenantScopedAndGated(): void
    {
        [, $dep] = $this->deployment();
        $partial = $this->report(['ok' => true, 'file' => 'clamd.conf', 'states' => ['downloading', 'validating', 'applying', 'verifying'], 'healthy' => true]);
        $this->assertSame(DeploymentState::Failed, $this->deploy->recordAgentReports(5, $dep, 1, [$partial]));
        try {
            $this->deploy->recordAgentReports(6, $dep, 1, [$partial]);
            $this->fail('another client reached the deployment');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $this->deploy->recordAgentReports(5, $dep, 1, ['not json']);
            $this->fail('garbage accepted');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        $this->build(ConfigGate::closed());
        $this->expectException(ConfigDisabled::class);
        $this->deploy->recordAgentReports(5, $dep, 1, [$partial]);
    }

    public function testDriftFromAgentFilesIsGatedAndHasNoBaselineNoRecord(): void
    {
        $this->assertNull($this->drift->reportAgentFiles(5, 1, 99, [(string) json_encode(['v' => 1, 'ok' => true, 'present' => true, 'effective_hash' => str_repeat('e', 64)])]));
        $this->build(ConfigGate::closed());
        $this->expectException(ConfigDisabled::class);
        $this->drift->reportAgentFiles(5, 1, 99, ['{}']);
    }
}
