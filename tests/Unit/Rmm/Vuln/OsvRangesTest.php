<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\Vuln;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Vuln\OsvRanges;
use RivetCore\Rmm\Vuln\Version\Versions;

/** The OSV event model: introduced / fixed / last_affected / limit, several ranges, explicit versions, no fix. */
final class OsvRangesTest extends TestCase
{
    /** @param list<array<string,string>> $events */
    private static function spec(array $events, array $versions = []): array
    {
        return ['ranges' => [['events' => $events]], 'versions' => $versions];
    }

    public function testIntroducedZeroAndFixed(): void
    {
        $c = Versions::for('dpkg');
        $s = self::spec([['introduced' => '0'], ['fixed' => '1:9.2p1-2+deb12u3']]);
        $this->assertSame(['affected' => true, 'fixed' => '1:9.2p1-2+deb12u3'], OsvRanges::evaluate($s, '1:9.2p1-2+deb12u2', $c));
        $this->assertSame(['affected' => false, 'fixed' => null], OsvRanges::evaluate($s, '1:9.2p1-2+deb12u3', $c), 'the fixed version itself is not affected');
        $this->assertSame(['affected' => false, 'fixed' => null], OsvRanges::evaluate($s, '1:9.9-1', $c));
    }

    public function testAnIntroducedVersionAboveZeroLeavesEarlierVersionsAlone(): void
    {
        $c = Versions::for('semver');
        $s = self::spec([['introduced' => '1.2.0'], ['fixed' => '1.4.2']]);
        $this->assertFalse(OsvRanges::evaluate($s, '1.1.9', $c)['affected']);
        $this->assertTrue(OsvRanges::evaluate($s, '1.2.0', $c)['affected'], 'introduced is inclusive');
        $this->assertTrue(OsvRanges::evaluate($s, '1.4.1', $c)['affected']);
        $this->assertFalse(OsvRanges::evaluate($s, '1.4.2', $c)['affected']);
    }

    public function testLastAffectedIsInclusiveAndHasNoFixedVersion(): void
    {
        $c = Versions::for('dpkg');
        $s = self::spec([['introduced' => '1.2'], ['last_affected' => '1.4']]);
        $this->assertSame(['affected' => true, 'fixed' => null], OsvRanges::evaluate($s, '1.4', $c));
        $this->assertFalse(OsvRanges::evaluate($s, '1.4.1', $c)['affected']);
        $this->assertFalse(OsvRanges::evaluate($s, '1.1', $c)['affected']);
    }

    public function testAnUnfixedAdvisoryAffectsEverythingFromItsIntroduction(): void
    {
        $r = OsvRanges::evaluate(self::spec([['introduced' => '0']]), '99.0', Versions::for('dpkg'));
        $this->assertSame(['affected' => true, 'fixed' => null], $r);
    }

    public function testSeveralIntroducedAndFixedPairsInOneRangeAndUnorderedEvents(): void
    {
        $c = Versions::for('semver');
        // events deliberately out of order: the evaluator sorts them
        $s = self::spec([['fixed' => '2.1.0'], ['introduced' => '2.0.0'], ['fixed' => '1.5.0'], ['introduced' => '0']]);
        $this->assertTrue(OsvRanges::evaluate($s, '1.4.0', $c)['affected']);
        $this->assertSame('1.5.0', OsvRanges::evaluate($s, '1.4.0', $c)['fixed']);
        $this->assertFalse(OsvRanges::evaluate($s, '1.8.0', $c)['affected'], 'between the two ranges');
        $this->assertTrue(OsvRanges::evaluate($s, '2.0.5', $c)['affected']);
        $this->assertSame('2.1.0', OsvRanges::evaluate($s, '2.0.5', $c)['fixed']);
        $this->assertFalse(OsvRanges::evaluate($s, '2.1.0', $c)['affected']);
    }

    public function testLimitEndsTheRangeLikeAFix(): void
    {
        $s = self::spec([['introduced' => '0'], ['limit' => '3.0.0']]);
        $this->assertTrue(OsvRanges::evaluate($s, '2.9.9', Versions::for('semver'))['affected']);
        $this->assertFalse(OsvRanges::evaluate($s, '3.0.0', Versions::for('semver'))['affected']);
    }

    public function testAnExplicitVersionListMatchesByComparisonNotByString(): void
    {
        $c = Versions::for('dpkg');
        $s = ['ranges' => [], 'versions' => ['1.0-1', '2.0-1']];
        $this->assertTrue(OsvRanges::evaluate($s, '1.0-01', $c)['affected'], '1.0-01 equals 1.0-1 in dpkg');
        $this->assertFalse(OsvRanges::evaluate($s, '1.5-1', $c)['affected']);
        $this->assertSame('2.0-1', OsvRanges::evaluate(['ranges' => [['events' => [['introduced' => '0'], ['fixed' => '2.0-1']]]], 'versions' => ['1.0-1']], '1.0-1', $c)['fixed']);
    }

    public function testRpmEpochsAndReleasesInRanges(): void
    {
        $c = Versions::for('rpm');
        $s = self::spec([['introduced' => '0'], ['fixed' => '0:8.7p1-38.el9_4.1']]);
        $this->assertTrue(OsvRanges::evaluate($s, '8.7p1-38.el9', $c)['affected'], 'no epoch means epoch 0');
        $this->assertFalse(OsvRanges::evaluate($s, '0:8.7p1-38.el9_4.1', $c)['affected']);
        $this->assertFalse(OsvRanges::evaluate($s, '1:1.0-1.el9', $c)['affected']);
    }

    public function testGarbageInTheSpecIsIgnored(): void
    {
        $this->assertSame(['affected' => false, 'fixed' => null], OsvRanges::evaluate(['ranges' => [['events' => [['bogus' => 'x'], 'junk']]], 'versions' => [5, null]], '1.0', Versions::for('dpkg')));
        $this->assertSame(['affected' => false, 'fixed' => null], OsvRanges::evaluate([], '1.0', Versions::for('dpkg')));
    }
}
