<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/** `[epoch:]version[-release]` ordered by rpm's rpmvercmp (digit and letter runs, `~` before anything, `^` after the end but before any further text). @internal */
final class RpmVersion implements VersionComparator
{
    public function scheme(): string
    {
        return 'rpm';
    }

    public function isExact(string $version): bool
    {
        return preg_match('/^(?:\d+:)?[A-Za-z0-9][A-Za-z0-9._+~^-]*$/D', $version) === 1;
    }

    public function compare(string $a, string $b): int
    {
        [$ea, $va, $ra] = self::split($a);
        [$eb, $vb, $rb] = self::split($b);
        if ($ea !== $eb) {
            return $ea <=> $eb;
        }
        $c = self::vercmp($va, $vb);
        if ($c !== 0 || $ra === null || $rb === null) {
            return $c;
        }

        return self::vercmp($ra, $rb);
    }

    /** @return array{0:int,1:string,2:?string} */
    private static function split(string $v): array
    {
        $v = trim($v);
        $epoch = 0;
        if (preg_match('/^(\d+):(.*)$/Ds', $v, $m) === 1) {
            $epoch = (int) $m[1];
            $v = $m[2];
        }
        $dash = strrpos($v, '-');

        return $dash === false ? [$epoch, $v, null] : [$epoch, substr($v, 0, $dash), substr($v, $dash + 1)];
    }

    public static function vercmp(string $a, string $b): int
    {
        if ($a === $b) {
            return 0;
        }
        $i = 0;
        $j = 0;
        $la = strlen($a);
        $lb = strlen($b);
        while ($i < $la || $j < $lb) {
            while ($i < $la && !ctype_alnum($a[$i]) && $a[$i] !== '~' && $a[$i] !== '^') {
                ++$i;
            }
            while ($j < $lb && !ctype_alnum($b[$j]) && $b[$j] !== '~' && $b[$j] !== '^') {
                ++$j;
            }
            $ca = $i < $la ? $a[$i] : '';
            $cb = $j < $lb ? $b[$j] : '';
            if ($ca === '~' || $cb === '~') {
                if ($ca !== '~') {
                    return 1;
                }
                if ($cb !== '~') {
                    return -1;
                }
                ++$i;
                ++$j;
                continue;
            }
            if ($ca === '^' || $cb === '^') {
                if ($ca === '') {
                    return -1;
                }
                if ($cb === '') {
                    return 1;
                }
                if ($ca !== '^') {
                    return 1;
                }
                if ($cb !== '^') {
                    return -1;
                }
                ++$i;
                ++$j;
                continue;
            }
            if ($ca === '' || $cb === '') {
                break;
            }
            $numeric = ctype_digit($ca);
            $si = $i;
            $sj = $j;
            if ($numeric) {
                while ($i < $la && ctype_digit($a[$i])) {
                    ++$i;
                }
                while ($j < $lb && ctype_digit($b[$j])) {
                    ++$j;
                }
            } else {
                while ($i < $la && ctype_alpha($a[$i])) {
                    ++$i;
                }
                while ($j < $lb && ctype_alpha($b[$j])) {
                    ++$j;
                }
            }
            $sa = substr($a, $si, $i - $si);
            $sb = substr($b, $sj, $j - $sj);
            if ($sb === '') {
                return $numeric ? 1 : -1;   // a numeric segment is newer than an alphabetic one
            }
            if ($numeric) {
                $sa = ltrim($sa, '0');
                $sb = ltrim($sb, '0');
                if (strlen($sa) !== strlen($sb)) {
                    return strlen($sa) <=> strlen($sb);
                }
            }
            $c = strcmp($sa, $sb);
            if ($c !== 0) {
                return $c <=> 0;
            }
        }
        if ($i >= $la && $j >= $lb) {
            return 0;
        }

        return $i < $la ? 1 : -1;
    }
}
