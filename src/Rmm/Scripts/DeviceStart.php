<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

use RivetCore\Rmm\Support\Sql;

/**
 * Tells from a check-in that a computer has started since the last one, and notes it for {@see ScheduleRunner}. The agent sends nothing new for this: Core compares
 * the sample times and the uptime of this check-in with what the device row holds from the previous one, so no extra read is needed.
 *
 *  - `boot`: the boot time (sample time minus uptime) moved forward by more than {@see TOLERANCE_S}. It is computed on the server's clock AND on the device's clock
 *    and both must have moved: a late delivery moves only the first, a corrected device clock only the second.
 *  - `gap`: the device has no sample at all for a real while and is back. Windows Fast Startup keeps the uptime running through a shutdown, so the uptime alone
 *    would miss it. An agent that only lost its connection keeps sampling and sends those samples later, which proves that the computer was on.
 *
 * What a computer reports can only ever say something about itself; how often a start may queue work is limited by the runner.
 *
 * @internal
 */
final class DeviceStart
{
    public const BOOT = 'boot';
    public const GAP = 'gap';
    /** A boot time has to be this much newer to count: delivery delays, rounding and small clock corrections stay below it. */
    public const TOLERANCE_S = 120;
    /** The shortest silence that can be a start (three check-in or collect intervals when those are longer). */
    public const GAP_MIN_S = 900;

    /** The silence that counts as "was off" for a device with these intervals. */
    public static function gapMin(int $checkInS, int $collectS): int
    {
        return max(self::GAP_MIN_S, 3 * $checkInS, 3 * $collectS);
    }

    /**
     * @param array{last_checkin:int,last_collected:int,uptime:?int} $prev the previous check-in (0 = none)
     * @param int $collected the time of the newest sample of this check-in
     * @param \Closure():list<int> $buffered the times of its older samples; asked only when there was a silence
     * @param int $bufferMax the most older samples a check-in carries: a full list may have dropped the oldest ones
     * @return array{kind:string,since:int,silent_from:int,silent_until:int}|null null = no start. `since`: the computer has been on since then
     */
    public static function detect(array $prev, int $now, int $collected, ?int $uptime, \Closure $buffered, int $bufferMax, int $gapMin): ?array
    {
        if ($prev['last_checkin'] <= 0 || $prev['last_collected'] <= 0) {
            return null;   // the first check-in after the enrollment: the computer was on already when the agent was installed
        }
        if ($uptime !== null && $prev['uptime'] !== null) {
            $server = ($now - $uptime) - ($prev['last_checkin'] - $prev['uptime']);
            $device = ($collected - $uptime) - ($prev['last_collected'] - $prev['uptime']);
            if (min($server, $device) > self::TOLERANCE_S || $uptime + self::TOLERANCE_S < $prev['uptime']) {
                return ['kind' => self::BOOT, 'since' => min($now, $collected) - $uptime, 'silent_from' => $prev['last_checkin'], 'silent_until' => $now];
            }
        }
        // The server itself must have seen a silence: before this check-in, or before the previous one when that one only delivered an old sample (or was a repeat).
        if (max($now - $prev['last_checkin'], $prev['last_checkin'] - $prev['last_collected']) < $gapMin) {
            return null;
        }
        $older = array_values(array_filter($buffered(), static fn (int $t): bool => $t > $prev['last_collected'] && $t < $collected));
        sort($older);
        $times = [$prev['last_collected'], ...$older, $collected];
        for ($i = count($times) - 1; $i > 0; --$i) {
            if ($times[$i] - $times[$i - 1] < $gapMin) {
                continue;
            }
            if ($i === 1 && count($older) >= $bufferMax) {
                return null;   // the oldest samples of a long connection loss were dropped: this hole proves nothing
            }

            return ['kind' => self::GAP, 'since' => max($times[$i - 1], $times[$i] - self::TOLERANCE_S), 'silent_from' => $times[$i - 1], 'silent_until' => $times[$i]];
        }

        return null;
    }

    /**
     * One row per device: a newer start replaces one that still waits (a waiting boot stays a boot, which needs no proof that the server was there).
     *
     * @param array{kind:string,since:int,silent_from:int,silent_until:int} $start
     */
    public static function record(Sql $sql, int $deviceId, array $start, int $gapMin): void
    {
        $at = static fn (int $t): string => gmdate('Y-m-d H:i:s', max(1, $t));
        $sql->run("INSERT INTO rmm_device_starts (device_id, kind, detected_at, since_at, silent_from, silent_until, gap_min_s) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE kind = IF(kind = 'boot', 'boot', VALUES(kind)), detected_at = VALUES(detected_at), since_at = VALUES(since_at), silent_from = VALUES(silent_from),
            silent_until = VALUES(silent_until), gap_min_s = VALUES(gap_min_s), checked_at = NULL",
            [$deviceId, $start['kind'], $sql->utcNow(), $at($start['since']), $at($start['silent_from']), $at($start['silent_until']), $gapMin]);
    }
}
