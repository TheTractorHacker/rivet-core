<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\SecurityAbility;
use RivetCore\Tests\Support\AllowUsersPolicy;

final class SecurityAbilityTest extends TestCase
{
    public function testTheAbilityNames(): void
    {
        $this->assertSame(['security.view', 'security.manage', 'config.edit', 'config.approve', 'config.deploy', 'wazuh.manager.edit'], SecurityAbility::all());
    }

    public function testEveryAbilityHasADenialText(): void
    {
        foreach (SecurityAbility::all() as $a) {
            $this->assertNotSame(SecurityAbility::denial('unknown.ability'), SecurityAbility::denial($a), $a);
        }
    }

    public function testNoAbilityClashesWithRmm(): void
    {
        $this->assertSame([], array_intersect(SecurityAbility::all(), \RivetCore\Rmm\Authz\RmmAbility::all()));
    }

    public function testAPolicyThatKnowsNothingDeniesAll(): void
    {
        $p = new AllowUsersPolicy();
        foreach (SecurityAbility::all() as $a) {
            $this->assertFalse($p->can(1, $a, 'client', 1));
        }
    }
}
