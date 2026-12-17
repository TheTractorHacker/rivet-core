<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Testing\InMemorySecurityProvider;

final class ProviderRegistryTest extends TestCase
{
    private function registry(): ProviderRegistry
    {
        $r = new ProviderRegistry();
        foreach (['inmemory', 'wazuh', 'clamav'] as $id) {
            $r->register(new InMemorySecurityProvider($id));
        }

        return $r;
    }

    public function testRegisterGetAll(): void
    {
        $r = $this->registry();
        $this->assertTrue($r->has('wazuh'));
        $this->assertNull($r->get('nope'));
        $this->assertSame(['inmemory', 'wazuh', 'clamav'], array_keys($r->all()));
    }

    public function testDuplicateAndBadIdsThrow(): void
    {
        $r = $this->registry();
        $this->expectException(\LogicException::class);
        $r->register(new InMemorySecurityProvider('wazuh'));
    }

    public function testBadIdThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new ProviderRegistry())->register(new InMemorySecurityProvider('Bad Id'));
    }

    public function testNothingIsEnabledWithoutTheParentAndProvidersSwitch(): void
    {
        $r = $this->registry();
        $this->assertSame([], $r->enabled([]));
        $this->assertSame([], $r->enabled(['security_providers' => true, 'wazuh' => true]));
        $this->assertSame([], $r->enabled(['security_config' => true, 'wazuh' => true]));
    }

    public function testProvidersWithOwnSwitchesNeedThem(): void
    {
        $r = $this->registry();
        $this->assertSame(['inmemory'], array_keys($r->enabled(['security_config' => true, 'security_providers' => true])));
        $this->assertSame(['inmemory', 'wazuh'], array_keys($r->enabled(['security_config' => true, 'security_providers' => true, 'wazuh' => true])));
        $this->assertSame(['inmemory', 'wazuh', 'clamav'], array_keys($r->enabled(['security_config' => true, 'security_providers' => true, 'wazuh' => true, 'clamav' => true])));
    }
}
