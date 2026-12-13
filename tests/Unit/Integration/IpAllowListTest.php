<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Integration\IpAllowList;

final class IpAllowListTest extends TestCase
{
    public function testEmptyListAllowsAnything(): void
    {
        $this->assertTrue(IpAllowList::allowed('', '203.0.113.9'));
        $this->assertTrue(IpAllowList::allowed("  \n", '203.0.113.9'));
    }

    public function testExactAndCidr(): void
    {
        $this->assertTrue(IpAllowList::allowed('10.0.0.0/8, 192.0.2.5', '10.9.8.7'));
        $this->assertTrue(IpAllowList::allowed('10.0.0.0/8, 192.0.2.5', '192.0.2.5'));
        $this->assertFalse(IpAllowList::allowed('10.0.0.0/8, 192.0.2.5', '192.0.2.6'));
        $this->assertTrue(IpAllowList::allowed('10.1.2.0/23', '10.1.3.200'));
        $this->assertFalse(IpAllowList::allowed('10.1.2.0/23', '10.1.4.1'));
        $this->assertTrue(IpAllowList::allowed('2001:db8:1::/64', '2001:db8:1::42'));
        $this->assertFalse(IpAllowList::allowed('2001:db8:1::/64', '2001:db8:2::42'));
    }

    public function testFamilyMismatchAndGarbageFailClosed(): void
    {
        $this->assertFalse(IpAllowList::allowed('10.0.0.0/8', '::1'));
        $this->assertFalse(IpAllowList::allowed('10.0.0.0/8', 'not-an-ip'));
        $this->assertFalse(IpAllowList::allowed('10.0.0.0/8, bogus', '10.0.0.1'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider("badLists")]
    public function testParseRejects(string $list): void
    {
        $this->expectException(\InvalidArgumentException::class);
        IpAllowList::parse($list);
    }

    public static function badLists(): array
    {
        return [['999.1.1.1'], ['10.0.0.0/33'], ['10.0.0.0/8/9'], ['::1/129'], ['10.0.0.0/x'], [str_repeat('1', 8193)],
            [implode(' ', array_map(fn($i) => "10.0.$i.1", range(1, 101)))]];
    }

    public function testListedAddressOnlyForSingleHosts(): void
    {
        $this->assertTrue(IpAllowList::listedAddress('192.0.2.5, 10.0.0.0/8', '192.0.2.5'));
        $this->assertTrue(IpAllowList::listedAddress('192.0.2.5/32', '192.0.2.5'));
        $this->assertFalse(IpAllowList::listedAddress('10.0.0.0/8', '10.1.1.1'));
        $this->assertFalse(IpAllowList::listedAddress('2001:db8:1::/64', '2001:db8:1::1'));
        $this->assertFalse(IpAllowList::listedAddress(null, '192.0.2.5'));
        $this->assertFalse(IpAllowList::listedAddress('', '192.0.2.5'));
    }
}
