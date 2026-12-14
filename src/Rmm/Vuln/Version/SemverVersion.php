<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/** SemVer 2.0 precedence (prerelease identifiers included, build metadata ignored). A missing minor or patch counts as 0 and a leading `v` is ignored. @internal */
final class SemverVersion implements VersionComparator
{
    private const RE = '/^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/D';

    public function scheme(): string
    {
        return 'semver';
    }

    public function isExact(string $version): bool
    {
        return preg_match(self::RE, trim($version)) === 1;
    }

    public function compare(string $a, string $b): int
    {
        $pa = self::parse($a);
        $pb = self::parse($b);
        if ($pa === null || $pb === null) {
            return strcmp($a, $b) <=> 0;
        }
        for ($i = 0; $i < 3; ++$i) {
            if ($pa[$i] !== $pb[$i]) {
                return $pa[$i] <=> $pb[$i];
            }
        }
        $x = $pa[3];
        $y = $pb[3];
        if ($x === null || $y === null) {
            return $x === $y ? 0 : ($x === null ? 1 : -1);   // a release is newer than its own prerelease
        }
        $ix = explode('.', $x);
        $iy = explode('.', $y);
        for ($i = 0; $i < min(count($ix), count($iy)); ++$i) {
            $nx = ctype_digit($ix[$i]);
            $ny = ctype_digit($iy[$i]);
            if ($nx && $ny) {
                $c = (int) $ix[$i] <=> (int) $iy[$i];
            } elseif ($nx !== $ny) {
                $c = $nx ? -1 : 1;   // numeric identifiers sort before alphanumeric ones
            } else {
                $c = strcmp($ix[$i], $iy[$i]) <=> 0;
            }
            if ($c !== 0) {
                return $c;
            }
        }

        return count($ix) <=> count($iy);
    }

    /** @return array{0:int,1:int,2:int,3:?string}|null */
    private static function parse(string $v): ?array
    {
        if (preg_match(self::RE, trim($v), $m) !== 1) {
            return null;
        }

        return [(int) $m[1], (int) ($m[2] ?? 0), (int) ($m[3] ?? 0), ($m[4] ?? '') === '' ? null : $m[4]];
    }
}
