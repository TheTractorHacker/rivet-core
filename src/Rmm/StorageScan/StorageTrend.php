<?php

declare(strict_types=1);

namespace RivetCore\Rmm\StorageScan;

/**
 * The usage trend of one volume from its hourly `disk.utilization` points: a least-squares line through the daily means, the growth in percentage points per day and the
 * projected days until the volume is full. Pure.
 *
 * @api
 */
final class StorageTrend
{
    /** A slope below this many points per day is "flat": no projection is given (a few hundredths of a point is noise). */
    public const FLAT = 0.02;
    /** Days until full are reported up to this and then as null ("not in the next two years"). */
    public const HORIZON_DAYS = 730;

    /**
     * @param list<array{at:\DateTimeImmutable, avg:float}> $points oldest first
     * @return array{points:list<array{at:string,used_pct:float}>,slope_pct_per_day:?float,days_until_full:?int,samples:int}
     */
    public static function build(array $points, ?float $currentPct): array
    {
        $byDay = [];
        foreach ($points as $p) {
            $d = $p['at']->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d');
            $byDay[$d][] = $p['avg'];
        }
        $days = [];
        foreach ($byDay as $d => $vals) {
            $days[] = [(int) (strtotime($d . ' 12:00:00 UTC') / 86400), array_sum($vals) / count($vals), $d];
        }
        $series = [];
        $step = max(1, (int) ceil(count($days) / StorageScanProtocol::TREND_POINTS));
        foreach ($days as $i => $row) {
            if ($i % $step === 0 || $i === count($days) - 1) {
                $series[] = ['at' => $row[2] . 'T00:00:00Z', 'used_pct' => round($row[1], 1)];
            }
        }
        $slope = null;
        $full = null;
        $n = count($days);
        if ($n >= 3) {
            $mx = array_sum(array_column($days, 0)) / $n;
            $my = array_sum(array_column($days, 1)) / $n;
            $sxx = 0.0;
            $sxy = 0.0;
            foreach ($days as $row) {
                $sxx += ($row[0] - $mx) ** 2;
                $sxy += ($row[0] - $mx) * ($row[1] - $my);
            }
            if ($sxx > 0.0) {
                $slope = round($sxy / $sxx, 3);
                $now = $currentPct ?? $days[$n - 1][1];
                if ($slope > self::FLAT && $now < 100.0) {
                    $d = (100.0 - $now) / $slope;
                    $full = $d <= self::HORIZON_DAYS ? (int) ceil($d) : null;
                } elseif ($now >= 100.0) {
                    $full = 0;
                }
            }
        }

        return ['points' => $series, 'slope_pct_per_day' => $slope, 'days_until_full' => $full, 'samples' => $n];
    }
}
