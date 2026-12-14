<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit;

use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\TestCase;
use RivetCore\Tests\Support\RequiredServices;

final class RequiredServicesTest extends TestCase
{
    /** @var array<string,string|false> */
    private array $saved = [];

    protected function setUp(): void
    {
        foreach (['CI', 'RIVETCORE_TEST_REQUIRE_SERVICES'] as $k) {
            $this->saved[$k] = getenv($k);
            putenv($k);
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->saved as $k => $v) {
            putenv($v === false ? $k : "$k=$v");
        }
    }

    public function testLenientByDefault(): void
    {
        $this->assertFalse(RequiredServices::strict());
    }

    public function testStrictInCiOrWhenAsked(): void
    {
        putenv('CI=true');
        $this->assertTrue(RequiredServices::strict());
        putenv('CI');
        putenv('RIVETCORE_TEST_REQUIRE_SERVICES=1');
        $this->assertTrue(RequiredServices::strict());
    }

    public function testExplicitZeroOverridesCi(): void
    {
        putenv('CI=true');
        putenv('RIVETCORE_TEST_REQUIRE_SERVICES=0');
        $this->assertFalse(RequiredServices::strict());
    }

    public function testStrictModeFailsInsteadOfSkipping(): void
    {
        putenv('RIVETCORE_TEST_REQUIRE_SERVICES=1');
        $this->expectException(AssertionFailedError::class);
        RequiredServices::unavailable($this, 'no redis');
    }
}
