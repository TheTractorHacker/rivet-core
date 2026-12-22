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
use RivetCore\Security\Config\ApprovalPolicy;
use RivetCore\Security\Config\ConfigActor;
use RivetCore\Security\Config\ConfigApprovalService;
use RivetCore\Security\Config\ConfigConflict;
use RivetCore\Security\Config\ConfigDeploymentService;
use RivetCore\Security\Config\ConfigFormat;
use RivetCore\Security\Config\ConfigGate;
use RivetCore\Security\Config\ConfigLayer;
use RivetCore\Security\Config\ConfigProfileStore;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAudit;
use RivetCore\Support\NullRequestContext;
use RivetCore\Testing\InMemorySecurityProvider;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/**
 * Publishing is bound to the body the publisher saw and to everybody who wrote it; only a super admin changes the approval policy; a deployment only
 * targets devices the revision's layer reaches. Real scratch database (skipped without one).
 */
final class ConfigApprovalBindingTest extends TestCase
{
    private const TABLES = ['security_config_profile', 'security_config_revision', 'security_config_approval', 'security_config_deployment', 'security_config_deployment_device', 'security_config_applied', 'security_config_drift', 'security_config_setting', 'security_config_editor'];

    private MysqliDatabase $db;
    private Sql $sql;
    private ConfigActor $tech;
    private ConfigActor $admin;
    private ConfigActor $manager;
    private ConfigActor $manager2;
    private ConfigProfileStore $profiles;
    private ConfigApprovalService $approvals;
    private ConfigDeploymentService $deploy;
    private AllowUsersPolicy $policy;
    private ProviderRegistry $reg;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $clock = new class () implements ClockInterface {
            public function now(): \DateTimeImmutable
            {
                return new \DateTimeImmutable('@1800000000');
            }
        };
        (new MigrationRunner($this->db, CoreMigrations::all(), $clock))->run();
        foreach (array_merge(self::TABLES, ['audit_events']) as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
        $this->sql = new Sql($this->db, $clock);
        $this->tech = new ConfigActor(11, 'technician');
        $this->admin = new ConfigActor(12, 'super_admin');
        $this->manager = new ConfigActor(13, 'manager');
        $this->manager2 = new ConfigActor(16, 'manager');
        $edit = [SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_DEPLOY, SecurityAbility::VIEW];
        $this->policy = new AllowUsersPolicy([
            11 => $edit, 12 => true,
            13 => [SecurityAbility::CONFIG_APPROVE, SecurityAbility::CONFIG_EDIT, SecurityAbility::CONFIG_DEPLOY, SecurityAbility::VIEW, SecurityAbility::MANAGE],
            16 => [SecurityAbility::CONFIG_APPROVE, SecurityAbility::CONFIG_EDIT, SecurityAbility::VIEW],
        ]);
        $this->reg = new ProviderRegistry();
        $this->reg->register(new class ('wazuh') extends InMemorySecurityProvider {
            public function configSchema(): array
            {
                return ['interval' => ['type' => 'int']];
            }

            public function validate(array $config): array
            {
                return [];
            }
        });
        $this->build();
    }

    /** @param (\Closure(int,list<int>):array<int,array<string,mixed>>)|null $context */
    private function build(?\Closure $context = null): void
    {
        $gate = ConfigGate::open();
        $audit = new SecurityAudit(new AuditService($this->db, new NullRequestContext()));
        $this->approvals = new ConfigApprovalService($this->sql, $gate, $audit, $this->policy);
        $this->profiles = new ConfigProfileStore($this->sql, $this->reg, $this->approvals, $gate, $audit, $this->policy);
        $scope = static fn (int $client, array $ids): array => $client === 5 ? array_values(array_filter($ids, static fn (int $i): bool => $i < 100)) : [];
        $this->deploy = new ConfigDeploymentService($this->sql, $this->profiles, $this->approvals, $this->reg, $scope, $gate, $audit, $this->policy, $context);
    }

    private function draft(ConfigActor $by, string $body = '{"interval":5}', string $name = 'p', string $layer = ConfigLayer::CLIENT, string $ref = ''): int
    {
        return $this->profiles->create($by, 5, 'wazuh', $name, ConfigFormat::Json, $layer, $ref, $body)->id;
    }

    private function approvalStatus(int $revisionId): string
    {
        return (string) $this->approvals->record(5, $revisionId)['status'];
    }

    // ---------------------------------------------------------------- H4

    public function testPublishWithTheHashOfAnotherBodyIsAConflictAndPublishesNothing(): void
    {
        $id = $this->draft($this->admin);
        $seen = $this->profiles->get(12, 5, $id)->contentHash();
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval":99}');   // changed after the admin looked
        try {
            $this->profiles->publish($this->admin, 5, $id, $seen);
            $this->fail('published a body the publisher did not see');
        } catch (ConfigConflict $e) {
            $this->assertInstanceOf(\LogicException::class, $e);   // REST: 409
            $this->assertStringContainsString('changed', $e->getMessage());
        }
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_revision')['c']);
    }

    public function testAnotherEditorsChangeNeedsApprovalEvenWhenASuperAdminPublishesIt(): void
    {
        $id = $this->draft($this->admin);
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval":99}');
        // without the hash of what was reviewed the technician's change waits
        $rev = $this->profiles->publish($this->admin, 5, $id);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id), 'the technician wrote it');
        $this->assertFalse($this->approvals->isDeployable(5, $rev->id));
        // the publisher wrote none of it (the technician's change is the only content that is not theirs): they may decide, a writer may not
        try {
            $this->approvals->approve($this->tech, 5, $rev->id);
            $this->fail('a writer approved');
        } catch (\LogicException | AccessDenied) {
            $this->addToAssertionCount(1);
        }
        $this->approvals->approve($this->manager, 5, $rev->id);
        $this->assertTrue($this->approvals->isDeployable(5, $rev->id));
    }

    public function testNoEditorMayApproveEvenWhenTheyDidNotPublish(): void
    {
        $id = $this->draft($this->manager);                 // the manager writes the body
        $rev = $this->profiles->publish($this->tech, 5, $id, $this->profiles->get(11, 5, $id)->contentHash());   // a technician publishes it
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id));
        try {
            $this->approvals->approve($this->manager, 5, $rev->id);
            $this->fail('an editor approved their own change');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('wrote', $e->getMessage());
        }
        try {
            $this->approvals->reject($this->manager, 5, $rev->id);
            $this->fail('an editor decided on their own change');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
        $this->approvals->approve($this->manager2, 5, $rev->id);
        $this->assertTrue($this->approvals->isDeployable(5, $rev->id));
    }

    public function testASoleSuperAdminEditorNeedsNoApprovalWithOrWithoutHash(): void
    {
        $a = $this->draft($this->admin, '{"interval":1}', 'a');
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvalStatus($this->profiles->publish($this->admin, 5, $a)->id), 'an edition that sends no hash keeps working for a sole author');
        $b = $this->draft($this->admin, '{"interval":2}', 'b');
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvalStatus($this->profiles->publish($this->admin, 5, $b, $this->profiles->get(12, 5, $b)->contentHash())->id));
    }

    public function testWithoutAHashAnotherEditorForcesApproval(): void
    {
        $id = $this->draft($this->manager);
        $this->profiles->updateBody($this->admin, 5, $id, '{"interval":7}');
        // the policy would let a manager's change through when managers are exempt: another editor without a hash must still wait
        $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(true, ['technician'], ['super_admin', 'manager'], ['super_admin', 'manager']));
        $rev = $this->profiles->publish($this->admin, 5, $id);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id));
    }

    public function testEditorsAreRecordedSinceTheLastRevisionOnly(): void
    {
        $id = $this->draft($this->tech);
        $r1 = $this->profiles->publish($this->tech, 5, $id);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($r1->id));
        $this->approvals->approve($this->manager, 5, $r1->id);
        $this->profiles->updateBody($this->admin, 5, $id, '{"interval":8}');
        $r2 = $this->profiles->publish($this->admin, 5, $id);
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvalStatus($r2->id), 'the technician wrote revision 1 (approved), not revision 2');
        $this->assertSame([11], array_map('intval', array_column($this->db->fetchAll('SELECT user_id FROM security_config_editor WHERE revision_id = ?', [$r1->id]), 'user_id')));
        $this->assertSame([12], array_map('intval', array_column($this->db->fetchAll('SELECT user_id FROM security_config_editor WHERE revision_id = ?', [$r2->id]), 'user_id')));
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_editor WHERE revision_id = 0')['c']);
    }

    public function testADisabledPolicyStillBindsTheHashButNeedsNoApproval(): void
    {
        $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(false));
        $id = $this->draft($this->tech);
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvalStatus($this->profiles->publish($this->tech, 5, $id)->id));
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval":2}');
        $this->expectException(ConfigConflict::class);
        $this->profiles->publish($this->tech, 5, $id, str_repeat('0', 64));
    }

    // ---------------------------------------------------------------- upgrade: rows written before the editor record existed

    private function legacyProfile(?int $createdBy, ?int $updatedBy, string $name = 'old'): int
    {
        $body = '{"interval":3}';
        $this->db->execute(
            "INSERT INTO security_config_profile (client_id, provider, name, schema_version, format, layer, layer_ref, body, status, created_by, updated_by, created_at, updated_at) VALUES (5, 'wazuh', ?, 1, 'json', 'client', '', ?, 'draft', ?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
            [$name, $body, $createdBy, $updatedBy]
        );

        return (int) $this->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    public function testALegacyDraftWithoutEditorRowsIsTreatedByItsRecordedCreatorAndUpdater(): void
    {
        $viaTech = $this->legacyProfile(11, 11, 'a');
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($this->profiles->publish($this->admin, 5, $viaTech)->id), 'a technician wrote it');
        $own = $this->legacyProfile(12, 12, 'b');
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->approvalStatus($this->profiles->publish($this->admin, 5, $own)->id), 'the publisher is the recorded creator and updater');
    }

    public function testALegacyDraftWithAnUnknownUpdaterNeedsApproval(): void
    {
        $id = $this->legacyProfile(12, null, 'c');
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($this->profiles->publish($this->admin, 5, $id, $this->profiles->get(12, 5, $id)->contentHash())->id));
        $id2 = $this->legacyProfile(null, null, 'd');
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($this->profiles->publish($this->admin, 5, $id2)->id));
    }

    public function testALegacyPendingApprovalCannotBeDecidedByTheRecordedWriters(): void
    {
        $id = $this->legacyProfile(13, 13, 'e');   // a manager wrote it, a technician published it (before the upgrade)
        $this->db->execute("INSERT INTO security_config_revision (client_id, profile_id, number, provider, schema_version, format, layer, layer_ref, body, content_hash, created_by, created_by_role, created_at) VALUES (5, ?, 1, 'wazuh', 1, 'json', 'client', '', '{\"interval\":3}', ?, 11, 'technician', '2026-01-01 00:00:00')",
            [$id, \RivetCore\Security\Config\ConfigRevision::hashOf('wazuh', 1, ConfigFormat::Json, '{"interval":3}')]);
        $rev = (int) $this->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->db->execute("INSERT INTO security_config_approval (client_id, revision_id, status, requested_by, requested_role, created_at) VALUES (5, ?, 'pending', 11, 'technician', '2026-01-01 00:00:00')", [$rev]);
        try {
            $this->approvals->approve($this->manager, 5, $rev);
            $this->fail('the recorded writer approved');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('wrote', $e->getMessage());
        }
        $this->approvals->approve($this->manager2, 5, $rev);
        $this->assertSame(ConfigApprovalService::APPROVED, $this->approvalStatus($rev));
    }

    // ---------------------------------------------------------------- a deleted profile leaves nothing to approve or deploy

    public function testDeletingAProfileClosesItsPendingApprovalAndNothingCanUseTheRevision(): void
    {
        $id = $this->draft($this->tech);
        $rev = $this->profiles->publish($this->tech, 5, $id);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id));
        $this->assertTrue($this->profiles->delete($this->tech, 5, $id));
        $this->assertSame(ConfigApprovalService::REJECTED, $this->approvalStatus($rev->id), 'closed, not left offering a decision');
        $this->assertSame([], $this->profiles->approvalQueue(12, 5, ConfigApprovalService::PENDING, 50, 0)['rows']);
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM audit_events WHERE event_type = 'security.config.approval_rejected'")['c']);
        try {
            $this->approvals->approve($this->manager, 5, $rev->id);
            $this->fail('approved a revision whose profile was deleted');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('deleted', $e->getMessage());
            $this->assertStringStartsNotWith('No such', $e->getMessage(), 'REST answers 409, not 404');
        }
        $this->assertFalse($this->approvals->isDeployable(5, $rev->id));
        $this->expectException(\LogicException::class);
        $this->deploy->create($this->admin, 5, $rev->id, [1]);
    }

    public function testAnApprovedButUndeployedRevisionOfADeletedProfileCannotBeDeployed(): void
    {
        $rev = $this->profiles->publish($this->admin, 5, $id = $this->draft($this->admin));
        $this->assertTrue($this->approvals->isDeployable(5, $rev->id));
        $dep = $this->deploy->create($this->admin, 5, $rev->id, [1]);   // a draft deployment made before the delete
        $this->profiles->delete($this->admin, 5, $id);
        $this->assertFalse($this->approvals->isDeployable(5, $rev->id));
        try {
            $this->deploy->create($this->admin, 5, $rev->id, [2]);
            $this->fail('a new deployment of a deleted profile');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('deleted', $e->getMessage());
        }
        try {
            $this->deploy->start($this->admin, 5, $dep);
            $this->fail('started a deployment of a deleted profile');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('deleted', $e->getMessage());
        }
    }

    public function testALegacyPendingApprovalOfADeletedProfileIsNotListedOrDecidable(): void
    {
        $id = $this->legacyProfile(11, 11, 'gone');
        $rev = $this->profiles->publish($this->tech, 5, $id);
        // a profile deleted before this fix left its approval pending
        $this->db->execute('DELETE FROM security_config_profile WHERE id = ?', [$id]);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id));
        $this->assertSame([], $this->profiles->approvalQueue(12, 5, ConfigApprovalService::PENDING, 50, 0)['rows']);
        $this->expectException(\LogicException::class);
        $this->approvals->approve($this->manager, 5, $rev->id);
    }

    // ---------------------------------------------------------------- content carried over from earlier unapproved revisions

    public function testAWriterCannotApproveAfterAnotherPublishWithAWhitespaceChange(): void
    {
        $id = $this->draft($this->manager);                                   // the manager writes the body
        $r1 = $this->profiles->publish($this->tech, 5, $id);                  // a technician publishes revision 1
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval": 5}');  // a whitespace change
        $r2 = $this->profiles->publish($this->tech, 5, $id);
        $this->assertGreaterThan($r1->number, $r2->number);
        try {
            $this->approvals->approve($this->manager, 5, $r2->id);
            $this->fail('the writer approved their content after one more publish');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('wrote', $e->getMessage());
        }
        $this->approvals->approve($this->manager2, 5, $r2->id);
        $this->assertTrue($this->approvals->isDeployable(5, $r2->id));
    }

    public function testAWriterCannotApproveAfterTheEarlierRevisionWasRejected(): void
    {
        $id = $this->draft($this->manager);
        $r1 = $this->profiles->publish($this->tech, 5, $id);
        $this->approvals->reject($this->manager2, 5, $r1->id);
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval": 5}');
        $r2 = $this->profiles->publish($this->tech, 5, $id);
        $this->expectException(\LogicException::class);
        $this->approvals->approve($this->manager, 5, $r2->id);
    }

    public function testAnApprovedRevisionEndsTheCarryOver(): void
    {
        $id = $this->draft($this->manager);
        $r1 = $this->profiles->publish($this->tech, 5, $id);
        $this->approvals->approve($this->manager2, 5, $r1->id);
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval":9}');
        $r2 = $this->profiles->publish($this->tech, 5, $id);
        $this->approvals->approve($this->manager, 5, $r2->id);   // the manager wrote nothing since revision 1 was approved
        $this->assertTrue($this->approvals->isDeployable(5, $r2->id));
    }

    public function testALegacyPendingRevisionKeepsItsWritersWhenTheProfileIsSavedAgain(): void
    {
        $id = $this->legacyProfile(13, 13, 'carry');   // a manager wrote it, a technician published it, before the upgrade
        $this->db->execute("INSERT INTO security_config_revision (client_id, profile_id, number, provider, schema_version, format, layer, layer_ref, body, content_hash, created_by, created_by_role, created_at) VALUES (5, ?, 1, 'wazuh', 1, 'json', 'client', '', '{\"interval\":3}', ?, 11, 'technician', '2026-01-01 00:00:00')",
            [$id, \RivetCore\Security\Config\ConfigRevision::hashOf('wazuh', 1, ConfigFormat::Json, '{"interval":3}')]);
        $rev = (int) $this->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
        $this->db->execute("INSERT INTO security_config_approval (client_id, revision_id, status, requested_by, requested_role, created_at) VALUES (5, ?, 'pending', 11, 'technician', '2026-01-01 00:00:00')", [$rev]);
        $this->profiles->updateBody($this->admin, 5, $id, '{"interval":4}');   // overwrites updated_by
        $this->assertGreaterThan(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_editor WHERE revision_id = ? AND user_id = 13', [$rev])['c']);
        $this->expectException(\LogicException::class);
        $this->approvals->approve($this->manager, 5, $rev);
    }

    // ---------------------------------------------------------------- publishing as approval

    /** @return array<string,array{0:int,1:string}> */
    private function people(): array
    {
        return ['technician' => [19, 'technician'], 'manager' => [16, 'manager'], 'super_admin' => [18, 'super_admin']];
    }

    private function resetState(): void
    {
        foreach (array_merge(self::TABLES, ['audit_events']) as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
    }

    public function testPublishingCountsAsApprovalTableOfWritersPublishersAndHashes(): void
    {
        $this->policy->grant(19, [SecurityAbility::CONFIG_EDIT, SecurityAbility::VIEW]);
        $this->policy->grant(18, true);
        $this->policy->grant(16, [SecurityAbility::CONFIG_APPROVE, SecurityAbility::CONFIG_EDIT, SecurityAbility::VIEW]);
        $writers = ['technician' => $this->tech, 'manager' => $this->manager, 'super_admin' => $this->admin, 'unknown' => null, 'unknown_unrecorded' => null];
        $P = ConfigApprovalService::PENDING;
        $N = ConfigApprovalService::NOT_REQUIRED;
        $A = ConfigApprovalService::APPROVED;
        // writer => publisher => status with the matching hash
        $matching = [
            'technician' => ['technician' => $P, 'manager' => $A, 'super_admin' => $A],
            'manager' => ['technician' => $P, 'manager' => $A, 'super_admin' => $A],
            'super_admin' => ['technician' => $P, 'manager' => $A, 'super_admin' => $N],
            'unknown' => ['technician' => $P, 'manager' => $P, 'super_admin' => $P],   // the writer is known, their role is not: wait for a decision
            'unknown_unrecorded' => ['technician' => $P, 'manager' => $P, 'super_admin' => $P],
        ];
        foreach ($writers as $wName => $w) {
            foreach ($this->people() as $pName => [$uid, $role]) {
                $pub = new ConfigActor($uid, $role);
                foreach (['matching', 'stale', 'missing'] as $hashKind) {
                    $this->resetState();
                    if ($w !== null) {
                        $id = $this->draft($w);
                    } else {
                        $id = $this->legacyProfile($wName === 'unknown' ? 17 : null, $wName === 'unknown' ? 17 : null, 'tbl');
                    }
                    $hash = match ($hashKind) {
                        'matching' => $this->profiles->get(12, 5, $id)->contentHash(),
                        'stale' => str_repeat('0', 64),
                        default => null,
                    };
                    $label = "writer=$wName publisher=$pName hash=$hashKind";
                    $planned = $this->profiles->publishOutcome($pub, 5, $id, $hashKind === 'matching');
                    if ($hashKind === 'stale') {
                        try {
                            $this->profiles->publish($pub, 5, $id, $hash);
                            $this->fail("published on a stale hash ($label)");
                        } catch (ConfigConflict) {
                            $this->addToAssertionCount(1);
                        }
                        continue;
                    }
                    $rev = $this->profiles->publish($pub, 5, $id, $hash);
                    $want = $hashKind === 'matching' ? $matching[$wName][$pName] : $P;
                    $this->assertSame($want, $this->approvalStatus($rev->id), $label);
                    $this->assertSame($want, $planned, "the preview agrees ($label)");
                    if ($want === $A) {
                        $rec = $this->approvals->record(5, $rev->id);
                        $this->assertSame([$uid, $role, 'Approved by publishing.'], [$rec['decided_by'], $rec['decided_role'], $rec['reason']], $label);
                        $this->assertTrue($this->approvals->isDeployable(5, $rev->id), $label);
                        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM audit_events WHERE event_type = 'security.config.approval_approved'")['c'], $label);
                    }
                }
            }
        }
    }

    public function testNobodyApprovesTheirOwnWorkByPublishing(): void
    {
        // the same person wrote and publishes: a technician and a manager wait (the policy), a super admin needs nothing
        foreach ([[$this->tech, ConfigApprovalService::PENDING], [$this->manager, ConfigApprovalService::PENDING], [$this->admin, ConfigApprovalService::NOT_REQUIRED]] as [$who, $want]) {
            $this->resetState();
            $id = $this->draft($who);
            $rev = $this->profiles->publish($who, 5, $id, $this->profiles->get($who->userId, 5, $id)->contentHash());
            $this->assertSame($want, $this->approvalStatus($rev->id), $who->role);
        }
        // a manager who only touched the draft (whitespace) cannot approve a technician's change by publishing it
        $this->resetState();
        $id = $this->draft($this->tech);
        $this->profiles->updateBody($this->manager, 5, $id, '{"interval": 5}');
        $rev = $this->profiles->publish($this->manager, 5, $id, $this->profiles->get(13, 5, $id)->contentHash());
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id));
        $this->assertSame('pending', $this->profiles->publishOutcome($this->manager, 5, $id));
    }

    public function testApprovalByPublishingNeedsTheApproveAbilityAndAnApprovingRole(): void
    {
        $this->policy->grant(16, [SecurityAbility::CONFIG_EDIT, SecurityAbility::VIEW]);   // a manager without config.approve
        $id = $this->draft($this->tech);
        $rev = $this->profiles->publish($this->manager2, 5, $id, $this->profiles->get(11, 5, $id)->contentHash());
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id));
        $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(true, ['technician'], ['super_admin'], ['super_admin']));   // managers no longer approve
        $this->policy->grant(16, [SecurityAbility::CONFIG_APPROVE, SecurityAbility::CONFIG_EDIT, SecurityAbility::VIEW]);
        $id2 = $this->draft($this->tech, '{"interval":6}', 'q');
        $rev2 = $this->profiles->publish($this->manager2, 5, $id2, $this->profiles->get(11, 5, $id2)->contentHash());
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev2->id));
    }

    // ---------------------------------------------------------------- M1

    // ---------------------------------------------------------------- review round 3

    public function testASuperAdminWhoPublishesATechniciansDraftWithoutAHashCanApproveItAndTheNextRevisionToo(): void
    {
        $id = $this->draft($this->tech);
        $r1 = $this->profiles->publish($this->admin, 5, $id);                 // no hash, as both editions do today
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($r1->id));
        $this->approvals->approve($this->admin, 5, $r1->id);                  // the publisher did not write it
        $this->assertTrue($this->approvals->isDeployable(5, $r1->id));
        $this->profiles->updateBody($this->tech, 5, $id, '{"interval":6}');
        $r2 = $this->profiles->publish($this->admin, 5, $id);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($r2->id));
        $this->approvals->approve($this->admin, 5, $r2->id);
        $this->assertTrue($this->approvals->isDeployable(5, $r2->id));
        // and the carry-over still holds for somebody who really edited it
        $this->profiles->updateBody($this->manager, 5, $id, '{"interval":7}');
        $r3 = $this->profiles->publish($this->admin, 5, $id);
        $this->expectException(\LogicException::class);
        $this->approvals->approve($this->manager, 5, $r3->id);
    }

    public function testAWriterWhoseRoleIsUnknownMeansPublishingNeverCountsAsApproval(): void
    {
        $id = $this->legacyProfile(13, 11, 'u');   // before the upgrade: a manager wrote, then a technician saved
        $hash = $this->profiles->get(16, 5, $id)->contentHash();
        $this->assertSame(ConfigApprovalService::PENDING, $this->profiles->publishOutcome($this->manager2, 5, $id, true));
        $rev = $this->profiles->publish($this->manager2, 5, $id, $hash);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($rev->id), 'a writer of unknown role: the revision waits for a decision');
        $this->approvals->approve($this->manager2, 5, $rev->id);               // a decision by somebody who wrote none of it
        $this->assertTrue($this->approvals->isDeployable(5, $rev->id));
    }

    public function testPublishingTheIdenticalBodyApprovesTheWaitingRevisionExactlyWhenTheOutcomeSaysSo(): void
    {
        $id = $this->draft($this->tech);
        $r1 = $this->profiles->publish($this->tech, 5, $id);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($r1->id));
        $hash = $this->profiles->get(16, 5, $id)->contentHash();
        // without the hash, or by the writer, the outcome says pending and nothing changes
        $this->assertSame(ConfigApprovalService::PENDING, $this->profiles->publishOutcome($this->manager2, 5, $id, false));
        $this->assertTrue($this->profiles->publish($this->manager2, 5, $id)->unchanged);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($r1->id));
        $this->assertSame(ConfigApprovalService::PENDING, $this->profiles->publishOutcome($this->tech, 5, $id, true));
        $this->assertTrue($this->profiles->publish($this->tech, 5, $id, $hash)->unchanged);
        $this->assertSame(ConfigApprovalService::PENDING, $this->approvalStatus($r1->id));
        // a publisher who qualifies approves it
        $this->assertSame(ConfigApprovalService::APPROVED, $this->profiles->publishOutcome($this->manager2, 5, $id, true));
        $same = $this->profiles->publish($this->manager2, 5, $id, $hash);
        $this->assertTrue($same->unchanged);
        $this->assertSame($r1->id, $same->id);
        $rec = $this->approvals->record(5, $r1->id);
        $this->assertSame(ConfigApprovalService::APPROVED, $rec['status']);
        $this->assertSame(16, $rec['decided_by']);
        $this->assertTrue($this->approvals->isDeployable(5, $r1->id));
        // nothing is left to approve: the outcome no longer says approved
        $this->assertSame(ConfigApprovalService::NOT_REQUIRED, $this->profiles->publishOutcome($this->manager2, 5, $id, true));
    }

    public function testOnlyASuperAdminChangesTheApprovalPolicy(): void
    {
        foreach ([new ApprovalPolicy(false), new ApprovalPolicy(true, ['technician'], ['super_admin', 'manager'], ['super_admin', 'manager'])] as $p) {
            try {
                $this->approvals->setPolicy($this->manager, 5, $p);   // has security.manage and may approve, but is not a super admin
                $this->fail('a manager changed the policy');
            } catch (\LogicException $e) {
                $this->assertStringContainsString('super admin', $e->getMessage());
            }
        }
        $this->assertTrue($this->approvals->policy(5)->enabled);
        $this->assertSame(['super_admin'], $this->approvals->policy(5)->exempt);
        $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(true, ['technician'], ['super_admin', 'manager'], ['super_admin', 'manager']));
        $this->assertSame(['super_admin', 'manager'], $this->approvals->policy(5)->exempt);
    }

    public function testThePolicyStillNeedsTheManageAbilityAndNoPolicyLocksTheSuperAdminOut(): void
    {
        $this->policy->grant(12, [SecurityAbility::CONFIG_EDIT]);
        $this->expectException(AccessDenied::class);
        try {
            $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy());
        } finally {
            $this->policy->grant(12, true);
            // the harshest policy: nobody is exempt, nobody may approve, and a layer override of the same
            $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy(true, ['super_admin', 'manager', 'technician'], [], [], ['device' => ['approvers' => []]]));
            $this->approvals->setPolicy($this->admin, 5, new ApprovalPolicy());
            $this->assertSame(['super_admin'], $this->approvals->policy(5)->exempt);
        }
    }

    // ---------------------------------------------------------------- M5

    public function testADeploymentRefusesDevicesTheRevisionsLayerDoesNotReach(): void
    {
        $dev = $this->profiles->publish($this->admin, 5, $this->draft($this->admin, '{"interval":1}', 'dev', ConfigLayer::DEVICE, '1'));
        $this->assertGreaterThan(0, $this->deploy->create($this->admin, 5, $dev->id, [1]));
        try {
            $this->deploy->create($this->admin, 5, $dev->id, [1, 2]);
            $this->fail('deployed a device-layer revision to a device it does not reach');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('does not reach', $e->getMessage());
            $this->assertStringContainsString('2', $e->getMessage());
        }
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_config_deployment')['c'], 'the refused one left nothing behind');
    }

    public function testAClientLayerRevisionReachesEveryDevice(): void
    {
        $rev = $this->profiles->publish($this->admin, 5, $this->draft($this->admin));
        $this->assertGreaterThan(0, $this->deploy->create($this->admin, 5, $rev->id, [1, 2, 3]));
    }

    public function testSiteGroupAndOsLayersUseTheEditionsDeviceContextAndFailClosedWithout(): void
    {
        $ctx = static fn (int $client, array $ids): array => [1 => ['site_id' => 7, 'group_ids' => [3], 'os' => 'linux'], 2 => ['site_id' => 8, 'group_ids' => [], 'os' => 'windows']];
        foreach ([[ConfigLayer::SITE, '7'], [ConfigLayer::GROUP, '3'], [ConfigLayer::OS, 'linux']] as [$layer, $ref]) {
            $this->build(null);
            $rev = $this->profiles->publish($this->admin, 5, $this->draft($this->admin, '{"interval":1}', "p-$layer", $layer, $ref));
            try {
                $this->deploy->create($this->admin, 5, $rev->id, [1]);
                $this->fail("$layer without a device context");
            } catch (\LogicException $e) {
                $this->assertStringContainsString('device context', $e->getMessage());
            }
            $this->build($ctx);
            $this->assertGreaterThan(0, $this->deploy->create($this->admin, 5, $rev->id, [1]));
            try {
                $this->deploy->create($this->admin, 5, $rev->id, [1, 2]);
                $this->fail("$layer reached an unrelated device");
            } catch (\InvalidArgumentException $e) {
                $this->assertStringContainsString('does not reach', $e->getMessage());
            }
        }
    }

    public function testMigration0074IsIdempotent(): void
    {
        (new \RivetCore\Security\Config\Migration0074ConfigEditors())->up($this->db);
        (new \RivetCore\Security\Config\Migration0074ConfigEditors())->up($this->db);
        $this->assertSame(1, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_config_editor' AND COLUMN_NAME = 'client_id'")['c']);
    }
}
