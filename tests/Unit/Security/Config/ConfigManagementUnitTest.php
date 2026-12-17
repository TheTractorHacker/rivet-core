<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Config;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\Config\ApprovalPolicy;
use RivetCore\Security\Config\ConfigActor;
use RivetCore\Security\Config\ConfigApprovalService;
use RivetCore\Security\Config\ConfigDeploymentService;
use RivetCore\Security\Config\ConfigDisabled;
use RivetCore\Security\Config\ConfigDriftDetector;
use RivetCore\Security\Config\ConfigFormat;
use RivetCore\Security\Config\ConfigGate;
use RivetCore\Security\Config\ConfigInheritance;
use RivetCore\Security\Config\ConfigLayer;
use RivetCore\Security\Config\ConfigProfileStore;
use RivetCore\Security\Config\ConfigRevision;
use RivetCore\Security\Config\ConfigValidator;
use RivetCore\Security\Config\DeploymentState;
use RivetCore\Security\Config\Migration0069ConfigManagement;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Testing\InMemorySecurityProvider;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;

/** The parts of configuration management that need no database; the stateful flows are in tests/Integration/ConfigManagementTest.php. */
final class ConfigManagementUnitTest extends TestCase
{
    public function testTheStatesAreExactlyTheThirteenOfTheDesign(): void
    {
        $this->assertSame(['draft', 'awaiting_approval', 'scheduled', 'queued', 'offline', 'downloading', 'validating', 'applying', 'verifying', 'successful', 'failed', 'rolled_back', 'canceled'],
            array_map(static fn (DeploymentState $s): string => $s->value, DeploymentState::cases()));
    }

    public function testEveryPairIsCheckedAgainstTheTable(): void
    {
        $legal = 0;
        foreach (DeploymentState::cases() as $from) {
            foreach (DeploymentState::cases() as $to) {
                if ($from->canGoTo($to)) {
                    $legal++;
                    $from->assertCanGoTo($to);
                } else {
                    try {
                        $from->assertCanGoTo($to);
                        $this->fail("$from->value to $to->value");
                    } catch (\LogicException) {
                        $this->addToAssertionCount(1);
                    }
                }
            }
        }
        $this->assertSame(27, $legal);
        $this->assertFalse(DeploymentState::Queued->canGoTo(DeploymentState::Successful));
        $this->assertFalse(DeploymentState::Applying->canGoTo(DeploymentState::Successful), 'only verifying may');
        $this->assertTrue(DeploymentState::Verifying->canGoTo(DeploymentState::Successful));
        $this->assertSame([], DeploymentState::Canceled->next());
        $this->assertSame([], DeploymentState::RolledBack->next());
    }

    public function testDefaultApprovalRuleIsTheDecidedOne(): void
    {
        $p = new ApprovalPolicy();
        $this->assertFalse($p->needsApproval('super_admin'));
        $this->assertTrue($p->needsApproval('technician'));
        $this->assertTrue($p->needsApproval('some_edition_role'), 'an unknown role fails closed');
        $this->assertTrue($p->mayApprove('super_admin'));
        $this->assertTrue($p->mayApprove('manager'));
        $this->assertFalse($p->mayApprove('technician'));
    }

    public function testApprovalPolicyIsConfigurableAlsoPerLayer(): void
    {
        $p = new ApprovalPolicy(true, ['technician'], ['super_admin'], ['super_admin', 'manager'], [ConfigLayer::DEVICE => ['enabled' => false], ConfigLayer::CLIENT => ['approvers' => ['super_admin']]]);
        $this->assertFalse($p->needsApproval('technician', ConfigLayer::DEVICE));
        $this->assertTrue($p->needsApproval('technician', ConfigLayer::CLIENT));
        $this->assertFalse($p->mayApprove('manager', ConfigLayer::CLIENT));
        $this->assertTrue($p->mayApprove('manager', ConfigLayer::SITE));
        $this->assertFalse((new ApprovalPolicy(false))->needsApproval('technician'));
        $this->assertEquals($p, ApprovalPolicy::fromArray($p->toArray()));
        $this->expectException(\InvalidArgumentException::class);
        new ApprovalPolicy(true, ['Bad Role']);
    }

    public function testRevisionHashDetectsAChangedBody(): void
    {
        $h = ConfigRevision::hashOf('wazuh', 1, ConfigFormat::Json, '{"a":1}');
        $r = new ConfigRevision(1, 5, 1, 1, 'wazuh', 1, ConfigFormat::Json, 'client', '', '{"a":1}', $h, 1, 'technician', '2026-01-01 00:00:00');
        $this->assertTrue($r->intact());
        $t = new ConfigRevision(1, 5, 1, 1, 'wazuh', 1, ConfigFormat::Json, 'client', '', '{"a":2}', $h, 1, 'technician', '2026-01-01 00:00:00');
        $this->assertFalse($t->intact());
        $this->assertNotSame($h, ConfigRevision::hashOf('wazuh', 2, ConfigFormat::Json, '{"a":1}'));
    }

    public function testValidatorChecksSyntaxSecretsAndTheProvider(): void
    {
        $p = new class ('w') extends InMemorySecurityProvider {
            public function configSchema(): array
            {
                return ['pw' => ['type' => 'string', 'secret' => true]];
            }

            public function validate(array $config): array
            {
                return ($config['format'] ?? '') === 'native' && str_contains((string) $config['body'], 'BAD') ? ['native says no'] : [];
            }
        };
        $this->assertSame([], ConfigValidator::validate($p, ConfigFormat::Json, '{"a":1}'));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Json, '[1]'));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Json, 'nope'));
        $this->assertStringContainsString('secret', ConfigValidator::validate($p, ConfigFormat::Json, '{"pw":"x"}')[0]);
        $this->assertSame([], ConfigValidator::validate($p, ConfigFormat::Xml, '<a><b/></a>'));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Xml, '<a>'));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Xml, '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'));
        $this->assertSame(['native says no'], ConfigValidator::validate($p, ConfigFormat::Native, 'BAD = 1'));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Native, ''));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Native, str_repeat('a', ConfigValidator::MAX_BYTES + 1)));
        $this->assertNotSame([], ConfigValidator::validate($p, ConfigFormat::Native, "a\0b"));
    }

    private function rev(int $id, string $layer, string $ref, string $body, ConfigFormat $f = ConfigFormat::Json): ConfigRevision
    {
        return new ConfigRevision($id, 5, $id, 1, 'w', 1, $f, $layer, $ref, $body, ConfigRevision::hashOf('w', 1, $f, $body), 1, 'super_admin', '2026-01-01 00:00:00');
    }

    public function testInheritanceMostSpecificLayerWinsPerKeyAndExplainsWhy(): void
    {
        $revs = [
            $this->rev(4, ConfigLayer::DEVICE, '9', '{"log":{"level":"debug"}}'),
            $this->rev(1, ConfigLayer::CLIENT, '', '{"log":{"level":"info","file":"/x"},"interval":5,"list":[1,2]}'),
            $this->rev(2, ConfigLayer::GROUP, '3', '{"interval":10,"list":[3]}'),
            $this->rev(3, ConfigLayer::SITE, '77', '{"interval":99}'),   // another site: does not reach
        ];
        $dev = ['device_id' => 9, 'site_id' => 1, 'group_ids' => [3], 'os' => 'linux'];
        $r = ConfigInheritance::resolve($revs, $dev);
        $this->assertSame('{"interval":10,"list":[3],"log":{"file":"/x","level":"debug"}}', $r['body']);
        $this->assertSame(ConfigLayer::DEVICE, $r['sources']['log.level']['layer']);
        $this->assertSame(ConfigLayer::CLIENT, $r['sources']['log.file']['layer']);
        $this->assertSame(ConfigLayer::GROUP, $r['sources']['interval']['layer']);
        $this->assertSame(ConfigLayer::CLIENT, $r['overridden']['interval'][0]['layer']);
        $shuffled = $revs;
        shuffle($shuffled);
        $this->assertSame($r, ConfigInheritance::resolve($shuffled, $dev), 'the input order does not matter');
        $this->assertSame(ConfigRevision::hashOf('w', 1, ConfigFormat::Json, $r['body']), $r['hash']);
    }

    public function testInheritanceOfNonJsonTakesTheMostSpecificWhole(): void
    {
        $revs = [$this->rev(1, ConfigLayer::CLIENT, '', 'a=1', ConfigFormat::Native), $this->rev(2, ConfigLayer::OS, 'linux', 'a=2', ConfigFormat::Native), $this->rev(3, ConfigLayer::CLIENT, '', '{"x":1}')];
        $r = ConfigInheritance::resolve($revs, ['device_id' => 1, 'os' => 'linux']);
        $this->assertSame('a=2', $r['body']);
        $this->assertSame(['*'], array_keys($r['sources']));
        $this->assertCount(1, $r['ignored']);
        $this->assertNull(ConfigInheritance::resolve([$revs[1]], ['device_id' => 1, 'os' => 'windows']));
    }

    public function testAggregateOfDeviceStates(): void
    {
        $agg = static fn (DeploymentState $s, array $c): DeploymentState => ConfigDeploymentService::aggregate($s, $c);
        $this->assertSame(DeploymentState::AwaitingApproval, $agg(DeploymentState::AwaitingApproval, ['draft' => 2]));
        $this->assertSame(DeploymentState::Applying, $agg(DeploymentState::Queued, ['applying' => 1, 'queued' => 3]));
        $this->assertSame(DeploymentState::Queued, $agg(DeploymentState::Queued, ['successful' => 1, 'draft' => 2]));
        $this->assertSame(DeploymentState::Successful, $agg(DeploymentState::Queued, ['successful' => 3]));
        $this->assertSame(DeploymentState::Failed, $agg(DeploymentState::Queued, ['successful' => 2, 'failed' => 1]));
        $this->assertSame(DeploymentState::RolledBack, $agg(DeploymentState::Queued, ['successful' => 2, 'rolled_back' => 1]));
        $this->assertSame(DeploymentState::Offline, $agg(DeploymentState::Queued, ['offline' => 1, 'successful' => 1]));
    }

    public function testEverythingRefusesWhileTheSwitchIsOffAndTouchesNothing(): void
    {
        $db = new FakeDatabase();
        $sql = new Sql($db, new FixedClock());
        $reg = new ProviderRegistry();
        $approvals = new ConfigApprovalService($sql);
        $profiles = new ConfigProfileStore($sql, $reg, $approvals);
        $deploy = new ConfigDeploymentService($sql, $profiles, $approvals, $reg, static fn (int $c, array $d): array => $d);
        $drift = new ConfigDriftDetector($sql);
        $a = new ConfigActor(1, 'super_admin');
        $calls = [
            fn () => $profiles->create($a, 1, 'w', 'n', ConfigFormat::Json, ConfigLayer::CLIENT, '', '{}'),
            fn () => $profiles->publish($a, 1, 1),
            fn () => $profiles->list(1, 1),
            fn () => $approvals->approve($a, 1, 1),
            fn () => $approvals->setPolicy($a, 1, new ApprovalPolicy()),
            fn () => $deploy->create($a, 1, 1, [1]),
            fn () => $deploy->start($a, 1, 1),
            fn () => $deploy->advance(1, 1, 1, DeploymentState::Downloading),
            fn () => $deploy->recordVerification(1, 1, 1, str_repeat('a', 64), true),
            fn () => $deploy->releaseDue(1),
            fn () => $drift->report(1, 1, 1, str_repeat('a', 64)),
        ];
        foreach ($calls as $c) {
            try {
                $c();
                $this->fail('a call went through');
            } catch (ConfigDisabled) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame([], $db->calls, 'no statement ran');
    }

    public function testMigrationIsRegisteredIdempotentAndCreatesOnlyTenantScopedTables(): void
    {
        $ids = array_map(static fn ($m): string => $m->id(), CoreMigrations::all());
        $this->assertContains('0069_config_management', $ids);
        $db = new FakeDatabase();
        (new Migration0069ConfigManagement())->up($db);
        $this->assertCount(8, $db->calls);
        foreach ($db->calls as $c) {
            $this->assertMatchesRegularExpression('/^CREATE TABLE IF NOT EXISTS `security_config_[a-z_]+`/', $c['sql']);
            $this->assertStringContainsString('`client_id`', $c['sql']);
            $this->assertStringNotContainsString('$tail', $c['sql']);
        }
    }

    public function testLayerReferencesAreChecked(): void
    {
        ConfigLayer::checkRef(ConfigLayer::CLIENT, '');
        ConfigLayer::checkRef(ConfigLayer::OS, 'linux');
        ConfigLayer::checkRef(ConfigLayer::DEVICE, '12');
        foreach ([[ConfigLayer::CLIENT, '1'], [ConfigLayer::OS, 'beos'], [ConfigLayer::SITE, '0'], [ConfigLayer::GROUP, 'x'], ['global', '']] as [$l, $r]) {
            try {
                ConfigLayer::checkRef($l, $r);
                $this->fail("$l $r");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
