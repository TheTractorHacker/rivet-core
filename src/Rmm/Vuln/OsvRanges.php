<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

use RivetCore\Rmm\Vuln\Version\VersionComparator;

/**
 * Is a version inside the ranges of an OSV `affected` entry, and what is the first fixed version above it? Implements the OSV schema's event model
 * (`introduced`, `fixed`, `last_affected`, `limit`) plus the explicit `versions` list. Pure.
 *
 * @internal
 */
final class OsvRanges
{
    private const TIE = ['introduced' => 0, 'last_affected' => 1, 'fixed' => 2, 'limit' => 3];

    /**
     * @param array<string,mixed> $spec the normalised `affected` entry: `ranges` (each with `events`) and `versions`
     * @return array{affected:bool,fixed:?string}  `fixed` is the smallest fixed version above $installed in the range that matched; null for an unfixed advisory
     */
    public static function evaluate(array $spec, string $installed, VersionComparator $cmp): array
    {
        foreach ($spec['versions'] ?? [] as $v) {
            if (is_string($v) && $cmp->compare($installed, $v) === 0) {
                return ['affected' => true, 'fixed' => self::firstFixedAbove($spec, $installed, $cmp)];
            }
        }
        foreach ($spec['ranges'] ?? [] as $range) {
            $events = [];
            foreach ($range['events'] ?? [] as $e) {
                foreach (array_keys(self::TIE) as $kind) {
                    if (isset($e[$kind]) && is_string($e[$kind])) {
                        $events[] = [$kind, $e[$kind]];
                    }
                }
            }
            usort($events, static function (array $x, array $y) use ($cmp): int {
                $xz = $x[0] === 'introduced' && $x[1] === '0';
                $yz = $y[0] === 'introduced' && $y[1] === '0';
                if ($xz || $yz) {
                    return $xz === $yz ? 0 : ($xz ? -1 : 1);
                }
                $c = $cmp->compare($x[1], $y[1]);

                return $c !== 0 ? $c : self::TIE[$x[0]] <=> self::TIE[$y[0]];
            });
            $in = false;
            foreach ($events as [$kind, $v]) {
                $c = $v === '0' && $kind === 'introduced' ? 1 : $cmp->compare($installed, $v);
                switch ($kind) {
                    case 'introduced':
                        if ($c >= 0) {
                            $in = true;
                        }
                        break;
                    case 'fixed':
                    case 'limit':
                        if ($c >= 0) {
                            $in = false;
                        }
                        break;
                    case 'last_affected':
                        if ($c > 0) {
                            $in = false;
                        }
                        break;
                }
            }
            if ($in) {
                return ['affected' => true, 'fixed' => self::fixedAbove($events, $installed, $cmp)];
            }
        }

        return ['affected' => false, 'fixed' => null];
    }

    /** @param list<array{0:string,1:string}> $events sorted */
    private static function fixedAbove(array $events, string $installed, VersionComparator $cmp): ?string
    {
        foreach ($events as [$kind, $v]) {
            if ($kind === 'fixed' && $cmp->compare($v, $installed) > 0) {
                return $v;
            }
        }

        return null;
    }

    /** @param array<string,mixed> $spec */
    private static function firstFixedAbove(array $spec, string $installed, VersionComparator $cmp): ?string
    {
        $best = null;
        foreach ($spec['ranges'] ?? [] as $range) {
            foreach ($range['events'] ?? [] as $e) {
                if (isset($e['fixed']) && is_string($e['fixed']) && $cmp->compare($e['fixed'], $installed) > 0 && ($best === null || $cmp->compare($e['fixed'], $best) < 0)) {
                    $best = $e['fixed'];
                }
            }
        }

        return $best;
    }
}
