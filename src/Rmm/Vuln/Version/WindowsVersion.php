<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/**
 * Windows and desktop application versions: the first dotted numeric tuple (`10.0.19045.3693`, `23.01 (x64)` reads as 23.01), compared part by part, a missing part is 0.
 * Anything after the tuple (a suffix, a build tag) is dropped, and {@see isExact()} then says false so the matcher labels the finding low confidence.
 *
 * @internal
 */
final class WindowsVersion implements VersionComparator
{
    public function scheme(): string
    {
        return 'windows';
    }

    public function isExact(string $version): bool
    {
        return preg_match('/^\d+(?:\.\d+)*$/D', trim($version)) === 1;
    }

    public function compare(string $a, string $b): int
    {
        $pa = self::tuple($a);
        $pb = self::tuple($b);
        for ($i = 0; $i < max(count($pa), count($pb)); ++$i) {
            $c = ($pa[$i] ?? 0) <=> ($pb[$i] ?? 0);
            if ($c !== 0) {
                return $c;
            }
        }

        return 0;
    }

    /** @return list<int> */
    private static function tuple(string $v): array
    {
        if (preg_match('/\d+(?:\.\d+)*/', $v, $m) !== 1) {
            return [];
        }

        return array_map('intval', explode('.', $m[0]));
    }
}
