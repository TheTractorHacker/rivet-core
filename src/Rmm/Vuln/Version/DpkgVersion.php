<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/** The Debian version ordering (`[epoch:]upstream[-revision]`, Debian Policy 5.6.12; the algorithm of dpkg's verrevcmp). `~` sorts before everything, even the end. @internal */
final class DpkgVersion implements VersionComparator
{
    public function scheme(): string
    {
        return 'dpkg';
    }

    public function isExact(string $version): bool
    {
        return preg_match('/^(?:\d+:)?[0-9][A-Za-z0-9.+~:-]*$/D', $version) === 1;
    }

    public function compare(string $a, string $b): int
    {
        [$ea, $ua, $ra] = self::split($a);
        [$eb, $ub, $rb] = self::split($b);
        if ($ea !== $eb) {
            return $ea <=> $eb;
        }
        $c = self::verrevcmp($ua, $ub);

        return $c !== 0 ? $c : self::verrevcmp($ra, $rb);
    }

    /** @return array{0:int,1:string,2:string} */
    private static function split(string $v): array
    {
        $v = trim($v);
        $epoch = 0;
        if (preg_match('/^(\d+):(.*)$/Ds', $v, $m) === 1) {
            $epoch = (int) $m[1];
            $v = $m[2];
        }
        $dash = strrpos($v, '-');
        if ($dash === false) {
            return [$epoch, $v, ''];
        }

        return [$epoch, substr($v, 0, $dash), substr($v, $dash + 1)];
    }

    private static function order(string $c): int
    {
        if ($c === '') {
            return 0;
        }
        if (ctype_digit($c)) {
            return 0;
        }
        if (ctype_alpha($c)) {
            return ord($c);
        }
        if ($c === '~') {
            return -1;
        }

        return ord($c) + 256;
    }

    private static function verrevcmp(string $a, string $b): int
    {
        $la = strlen($a);
        $lb = strlen($b);
        $i = 0;
        $j = 0;
        while ($i < $la || $j < $lb) {
            while (($i < $la && !ctype_digit($a[$i])) || ($j < $lb && !ctype_digit($b[$j]))) {
                $ac = self::order($i < $la ? $a[$i] : '');
                $bc = self::order($j < $lb ? $b[$j] : '');
                if ($ac !== $bc) {
                    return $ac <=> $bc;
                }
                ++$i;
                ++$j;
            }
            while ($i < $la && $a[$i] === '0') {
                ++$i;
            }
            while ($j < $lb && $b[$j] === '0') {
                ++$j;
            }
            $first = 0;
            while ($i < $la && ctype_digit($a[$i]) && $j < $lb && ctype_digit($b[$j])) {
                if ($first === 0) {
                    $first = ord($a[$i]) - ord($b[$j]);
                }
                ++$i;
                ++$j;
            }
            if ($i < $la && ctype_digit($a[$i])) {
                return 1;
            }
            if ($j < $lb && ctype_digit($b[$j])) {
                return -1;
            }
            if ($first !== 0) {
                return $first <=> 0;
            }
        }

        return 0;
    }
}
