<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\ClamAv;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\ClamAv\ClamAvProvider;
use RivetCore\Security\DeployStep;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityProvider;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;

final class ClamAvProviderTest extends TestCase
{
    private function provider(?FakeDatabase $db = null): ClamAvProvider
    {
        $sql = new Sql($db ?? new FakeDatabase(), new FixedClock());

        return new ClamAvProvider($sql, new SecurityDeviceStateStore($sql));
    }

    private static function state(?string $version, HealthStatus $h, ?\DateTimeImmutable $sig): SecurityDeviceState
    {
        return new SecurityDeviceState('clamav', 1, 2, $version, $h, $sig, null, null);
    }

    public function testIsAProviderWithAValidTokenThatRegisters(): void
    {
        $p = $this->provider();
        $this->assertInstanceOf(SecurityProvider::class, $p);
        $this->assertMatchesRegularExpression(ProviderRegistry::TOKEN_RE, $p->id());
        $reg = new ProviderRegistry();
        $reg->register($p);
        $this->assertSame([], $reg->enabled(['clamav' => true]), 'switches off: nothing is enabled');
        $this->assertSame(['clamav'], array_keys($reg->enabled(['security_config' => true, 'security_providers' => true, 'clamav' => true])));
        $this->assertSame([], $reg->enabled(['security_config' => true, 'security_providers' => true]));
    }

    public function testDeviceHealthRules(): void
    {
        $now = new \DateTimeImmutable('2026-12-16T12:00:00Z');
        $fresh = $now->modify('-1 day');
        $stale = $now->modify('-5 days');
        $this->assertSame(HealthStatus::Down, ClamAvProvider::deviceHealth(self::state(null, HealthStatus::Unknown, null), $now)->status);
        $this->assertSame(HealthStatus::Degraded, ClamAvProvider::deviceHealth(self::state('1.4.0', HealthStatus::Degraded, $fresh), $now)->status);
        $this->assertSame(HealthStatus::Degraded, ClamAvProvider::deviceHealth(self::state('1.4.0', HealthStatus::Ok, $stale), $now)->status);
        $this->assertStringContainsString('5 days', ClamAvProvider::deviceHealth(self::state('1.4.0', HealthStatus::Ok, $stale), $now)->message);
        $this->assertTrue(ClamAvProvider::deviceHealth(self::state('1.4.0', HealthStatus::Ok, $fresh), $now)->isOk());
        $this->assertTrue(ClamAvProvider::deviceHealth(self::state('1.4.0', HealthStatus::Ok, null), $now)->isOk(), 'an unknown signature age is not a failure');
    }

    public function testNoReportIsUnknownNotAnException(): void
    {
        $p = $this->provider();
        $this->assertNull($p->discover(1, 2));
        $this->assertNull($p->version(1, 2));
        $this->assertNull($p->version(1));
        $this->assertSame(HealthStatus::Unknown, $p->health(1, 2)->status);
        $this->assertSame(HealthStatus::Unknown, $p->health(1)->status);
    }

    public function testRenderBothFilesWithoutTheSecret(): void
    {
        $text = $this->provider()->render(['clamd.MaxThreads' => 8, 'freshclam.Checks' => 12, 'freshclam.HTTPProxyPassword' => 'topsecret'], 'linux');
        $this->assertStringContainsString("# clamd.conf", $text);
        $this->assertStringContainsString("# freshclam.conf", $text);
        $this->assertStringContainsString('MaxThreads 8', $text);
        $this->assertStringNotContainsString('topsecret', $text);
        $this->assertSame([], $this->provider()->validate(['clamd.MaxThreads' => 8]));
        $this->assertNotSame([], $this->provider()->validate(['clamd.Evil' => 1]));
    }

    public function testDeployPlanIsAPlanNotACommand(): void
    {
        $steps = $this->provider()->deployPlan(str_repeat('a', 64), ['clamd.MaxThreads' => 8], 5);
        $this->assertContainsOnlyInstancesOf(DeployStep::class, $steps);
        $actions = array_map(static fn (DeployStep $s): string => $s->action, $steps);
        $this->assertSame(['backup', 'write', 'validate', 'backup', 'write', 'validate', 'reload', 'verify'], $actions);
        $this->assertSame('clamav_status', end($steps)->params['job']);
        $this->expectException(\InvalidArgumentException::class);
        $this->provider()->deployPlan('x', ['clamd.Bad' => 1], 5);
    }

    public function testActionsAndUpgradeInfo(): void
    {
        $p = $this->provider();
        $this->assertSame(['scan', 'status', 'quarantine', 'restore', 'delete'], array_keys($p->actions()));
        $this->assertSame('supported', $p->upgradeInfo()->classify('1.0.5'));
        $this->assertSame('unsupported_old', $p->upgradeInfo()->classify('0.99.4'));
        $this->assertSame('eol', $p->upgradeInfo()->classify('0.101'));
    }

    public function testNothingClaimsToBeAnEdr(): void
    {
        $p = $this->provider();
        $all = strtolower($p->label() . json_encode($p->actions()) . json_encode($p->configSchema()));
        foreach (['edr', 'real-time', 'realtime', 'on-access', 'onaccess', 'block'] as $word) {
            $this->assertStringNotContainsString($word, $all);
        }
    }
}
