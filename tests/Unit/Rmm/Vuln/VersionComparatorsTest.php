<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\Vuln;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Vuln\Version\Versions;

/**
 * Table-driven: tests/Fixtures/vuln/version-vectors.json lists, per scheme, strictly increasing chains and groups of equal versions. Each pair of a chain is compared
 * both ways, so the comparators are also checked for antisymmetry and (through the chain) transitivity.
 */
final class VersionComparatorsTest extends TestCase
{
    /** @return array<string,array{0:string,1:string,2:string}> */
    public static function pairs(): array
    {
        $d = json_decode((string) file_get_contents(dirname(__DIR__, 3) . '/Fixtures/vuln/version-vectors.json'), true, 16, JSON_THROW_ON_ERROR);
        $out = [];
        foreach ($d as $scheme => $v) {
            foreach ($v['chains'] as $ci => $chain) {
                for ($i = 0; $i < count($chain); ++$i) {
                    for ($j = $i + 1; $j < count($chain); ++$j) {
                        $out["$scheme chain $ci: {$chain[$i]} < {$chain[$j]}"] = [$scheme, $chain[$i], $chain[$j]];
                    }
                }
            }
        }

        return $out;
    }

    #[DataProvider('pairs')]
    public function testAChainIsStrictlyIncreasingInBothDirections(string $scheme, string $lo, string $hi): void
    {
        $c = Versions::for($scheme);
        $this->assertLessThan(0, $c->compare($lo, $hi), "$lo must sort before $hi");
        $this->assertGreaterThan(0, $c->compare($hi, $lo), "$hi must sort after $lo");
        $this->assertSame(0, $c->compare($lo, $lo));
        $this->assertSame(0, $c->compare($hi, $hi));
    }

    /** @return array<string,array{0:string,1:string,2:string}> */
    public static function equals(): array
    {
        $d = json_decode((string) file_get_contents(dirname(__DIR__, 3) . '/Fixtures/vuln/version-vectors.json'), true, 16, JSON_THROW_ON_ERROR);
        $out = [];
        foreach ($d as $scheme => $v) {
            foreach ($v['equal'] as $pair) {
                $out["$scheme: {$pair[0]} == {$pair[1]}"] = [$scheme, $pair[0], $pair[1]];
            }
        }

        return $out;
    }

    #[DataProvider('equals')]
    public function testEqualVersions(string $scheme, string $a, string $b): void
    {
        $c = Versions::for($scheme);
        $this->assertSame(0, $c->compare($a, $b));
        $this->assertSame(0, $c->compare($b, $a));
    }

    public function testExactnessIsReportedSoTheMatcherCanLowerTheConfidence(): void
    {
        $this->assertTrue(Versions::for('dpkg')->isExact('1:9.2p1-2+deb12u3'));
        $this->assertFalse(Versions::for('dpkg')->isExact('not a version'));
        $this->assertTrue(Versions::for('rpm')->isExact('0:8.7p1-38.el9_4.1'));
        $this->assertTrue(Versions::for('apk')->isExact('3.0.12-r1'));
        $this->assertFalse(Versions::for('apk')->isExact('3.0.12-extra'));
        $this->assertTrue(Versions::for('windows')->isExact('10.0.19045.3693'));
        $this->assertFalse(Versions::for('windows')->isExact('23.01 (x64)'), 'a suffix was stripped to compare it');
        $this->assertTrue(Versions::for('semver')->isExact('1.0.0-rc.1+build'));
        $this->assertSame(['dpkg', 'rpm', 'apk', 'semver', 'windows'], Versions::SCHEMES);
    }

    public function testAnUnparsableStringNeverThrowsAndStillOrders(): void
    {
        foreach (['apk', 'semver'] as $s) {
            $c = Versions::for($s);
            $this->assertNotSame(0, $c->compare('zzz', '1.0'));
            $this->assertSame(0, $c->compare('zzz', 'zzz'));
        }
        $this->expectException(\InvalidArgumentException::class);
        Versions::for('nope');
    }
}
