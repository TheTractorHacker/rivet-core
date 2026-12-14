<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

/** Severity words, their order and a CVSS v3 base score from a vector. @internal */
final class Severity
{
    public const LEVELS = ['unknown', 'low', 'medium', 'high', 'critical'];

    public static function rank(string $severity): int
    {
        $i = array_search($severity, self::LEVELS, true);

        return $i === false ? 0 : (int) $i;
    }

    public static function fromScore(?float $score): string
    {
        return match (true) {
            $score === null => 'unknown',
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            $score > 0.0 => 'low',
            default => 'unknown',
        };
    }

    public static function fromWord(string $word): ?string
    {
        return match (strtolower(trim($word))) {
            'critical' => 'critical',
            'high', 'important' => 'high',
            'medium', 'moderate' => 'medium',
            'low', 'negligible' => 'low',
            default => null,
        };
    }

    /** CVSS v3.0/v3.1 base score of a vector string such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`; null when it is not a v3 vector. */
    public static function cvss3(string $vector): ?float
    {
        if (preg_match('/^CVSS:3\.[01]\//', $vector) !== 1) {
            return null;
        }
        $m = [];
        foreach (explode('/', $vector) as $part) {
            $kv = explode(':', $part, 2);
            if (count($kv) === 2) {
                $m[$kv[0]] = $kv[1];
            }
        }
        $av = ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2][$m['AV'] ?? ''] ?? null;
        $ac = ['L' => 0.77, 'H' => 0.44][$m['AC'] ?? ''] ?? null;
        $ui = ['N' => 0.85, 'R' => 0.62][$m['UI'] ?? ''] ?? null;
        $scope = $m['S'] ?? '';
        $pr = $scope === 'C' ? ['N' => 0.85, 'L' => 0.68, 'H' => 0.5][$m['PR'] ?? ''] ?? null : ['N' => 0.85, 'L' => 0.62, 'H' => 0.27][$m['PR'] ?? ''] ?? null;
        $cia = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0];
        $c = $cia[$m['C'] ?? ''] ?? null;
        $i = $cia[$m['I'] ?? ''] ?? null;
        $a = $cia[$m['A'] ?? ''] ?? null;
        if ($av === null || $ac === null || $ui === null || $pr === null || $c === null || $i === null || $a === null || !in_array($scope, ['U', 'C'], true)) {
            return null;
        }
        $iss = 1 - (1 - $c) * (1 - $i) * (1 - $a);
        $impact = $scope === 'U' ? 6.42 * $iss : 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15);
        if ($impact <= 0) {
            return 0.0;
        }
        $expl = 8.22 * $av * $ac * $pr * $ui;
        $base = $scope === 'U' ? min($impact + $expl, 10) : min(1.08 * ($impact + $expl), 10);

        return self::roundUp($base);
    }

    private static function roundUp(float $v): float
    {
        $i = (int) round($v * 100000);

        return $i % 10000 === 0 ? $i / 100000 : (floor($i / 10000) + 1) / 10;
    }
}
