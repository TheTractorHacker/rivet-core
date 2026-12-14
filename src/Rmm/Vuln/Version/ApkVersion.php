<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/** Alpine `apk` versions: `1.2.3a_rc1-r4`. Numeric parts, an optional letter, `_alpha/_beta/_pre/_rc` before the release, `_cvs/_svn/_git/_hg/_p` after it, then `-rN`. @internal */
final class ApkVersion implements VersionComparator
{
    private const RE = '/^(\d+(?:\.\d+)*)([a-z])?((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$/D';
    private const RANK = ['alpha' => -4, 'beta' => -3, 'pre' => -2, 'rc' => -1, 'cvs' => 1, 'svn' => 2, 'git' => 3, 'hg' => 4, 'p' => 5];

    public function scheme(): string
    {
        return 'apk';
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
        $na = count($pa['nums']);
        $nb = count($pb['nums']);
        for ($i = 0; $i < max($na, $nb); ++$i) {
            if (!isset($pa['nums'][$i])) {
                return -1;
            }
            if (!isset($pb['nums'][$i])) {
                return 1;
            }
            $x = $pa['nums'][$i];
            $y = $pb['nums'][$i];
            if ($i > 0 && (($x[0] === '0' && strlen($x) > 1) || ($y[0] === '0' && strlen($y) > 1))) {
                $c = strcmp(rtrim($x, '0'), rtrim($y, '0'));   // a leading zero makes the part a fraction: 1.01 < 1.1
            } else {
                $c = (int) $x <=> (int) $y;
            }
            if ($c !== 0) {
                return $c <=> 0;
            }
        }
        if ($pa['letter'] !== $pb['letter']) {
            return strcmp($pa['letter'], $pb['letter']) <=> 0;
        }
        $sa = $pa['suffixes'];
        $sb = $pb['suffixes'];
        for ($i = 0; $i < max(count($sa), count($sb)); ++$i) {
            $x = $sa[$i] ?? [0, 0];
            $y = $sb[$i] ?? [0, 0];
            if ($x !== $y) {
                return $x[0] !== $y[0] ? $x[0] <=> $y[0] : $x[1] <=> $y[1];
            }
        }

        return $pa['rev'] <=> $pb['rev'];
    }

    /** @return array{nums:list<string>,letter:string,suffixes:list<array{0:int,1:int}>,rev:int}|null */
    private static function parse(string $v): ?array
    {
        if (preg_match(self::RE, trim($v), $m) !== 1) {
            return null;
        }
        $suffixes = [];
        if ($m[3] !== '') {
            preg_match_all('/_([a-z]+)(\d*)/', $m[3], $all, PREG_SET_ORDER);
            foreach ($all as $s) {
                $suffixes[] = [self::RANK[$s[1]], $s[2] === '' ? 0 : (int) $s[2]];
            }
        }

        return ['nums' => explode('.', $m[1]), 'letter' => $m[2], 'suffixes' => $suffixes, 'rev' => isset($m[4]) ? (int) $m[4] : 0];
    }
}
