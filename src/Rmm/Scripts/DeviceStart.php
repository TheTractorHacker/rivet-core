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
 *    would miss it. An agent that only lost its connection keeps sampling and sends its newest samples later (at most 99 older ones, fewer when they are
 *    large), so it comes back with a backlog without a hole that is longer than a computer that has just started can have: {@see freshMax()}. A backlog from
 *    before the shutdown, which the agent keeps on disk, lies on the other side of the hole and does not count.
 *
 * What a computer reports can only ever say something about itself; how often a start may queue work is limited by the runner.
 *
 * @internal
 */
final class DeviceStart
{
    public const BOOT = 'boot';
    public const GAP = 'gap';
    /** Not a start: the computer was running during the silence, its backlog shows it. Noted as evidence for {@see FleetSilence}, never run. */
    public const UP = 'up';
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
     * The longest unbroken row of samples a computer that has just started can bring. Its first check-in may still be the undelivered one from before the shutdown,
     * so the row can span a check-in interval; two of them and a sample leave room for a slow network at the start, and 15 minutes is the least. Never more than three
     * quarters of what the agent's buffer holds, or a long connection loss could not be told apart.
     */
    public static function freshMax(int $checkInS, int $collectS): int
    {
        return min(max(self::GAP_MIN_S, 2 * $checkInS + $collectS), 75 * $collectS);
    }

    /**
     * @param array{last_checkin:int,last_collected:int,uptime:?int} $prev the previous check-in (0 = none)
     * @param int $collected the time of the newest sample of this check-in
     * @param \Closure():list<int> $buffered the times of its older samples; asked only when there was a silence
     * @param int $freshMax see {@see freshMax()}
     * @return array{kind:string,since:int,silent_from:int,silent_until:int}|null null = no start. `since`: the computer has been on since then
     */
    public static function detect(array $prev, int $now, int $collected, ?int $uptime, \Closure $buffered, int $freshMax, int $gapMin): ?array
    {
        $seen = self::look($prev, $now, $collected, $uptime, $buffered, $freshMax, $gapMin);

        return $seen === null || $seen['kind'] === self::UP ? null : $seen;
    }

    /**
     * {@see detect()}, and {@see UP} for a computer that comes back after a silence with the proof that it was running.
     *
     * @param array{last_checkin:int,last_collected:int,uptime:?int} $prev
     * @param \Closure():list<int> $buffered
     * @return array{kind:string,since:int,silent_from:int,silent_until:int}|null
     */
    public static function look(array $prev, int $now, int $collected, ?int $uptime, \Closure $buffered, int $freshMax, int $gapMin): ?array
    {
        if ($prev['last_checkin'] <= 0 || $prev['last_collected'] <= 0) {
            return null;   // the first check-in after the enrollment: the computer was on already when the agent was installed
        }
        if ($uptime !== null && $prev['uptime'] !== null) {
            // When the previous check-in delivered an old sample, its arrival says nothing about the uptime in it.
            $taken = $prev['last_checkin'] - $prev['last_collected'] >= $gapMin ? $prev['last_collected'] : $prev['last_checkin'];
            $server = ($now - $uptime) - ($taken - $prev['uptime']);
            $device = ($collected - $uptime) - ($prev['last_collected'] - $prev['uptime']);
            if (min($server, $device) > self::TOLERANCE_S || $uptime + self::TOLERANCE_S < $prev['uptime']) {
                return ['kind' => self::BOOT, 'since' => min($now, $collected) - $uptime, 'silent_from' => $prev['last_checkin'], 'silent_until' => $now];
            }
        }
        // The server itself must have seen a silence: before this check-in, or before the previous one when that one only delivered an old sample (or was a repeat).
        if (max($now - $prev['last_checkin'], $prev['last_checkin'] - $prev['last_collected']) < $gapMin) {
            return null;
        }
        // Told by the device's own clock, so one that is always behind does not look like a late delivery: at least one of the two has to have passed the silence.
        if (max($now - $prev['last_checkin'], $collected - $prev['last_collected']) < $gapMin) {
            return null;
        }
        $older = array_values(array_filter($buffered(), static fn (int $t): bool => $t > $prev['last_collected'] && $t < $collected));
        sort($older);
        $times = [$prev['last_collected'], ...$older, $collected];
        $up = ['kind' => self::UP, 'since' => $prev['last_collected'], 'silent_from' => $prev['last_collected'], 'silent_until' => $now];
        for ($i = count($times) - 1; $i > 0; --$i) {
            if ($times[$i] - $times[$i - 1] < $gapMin) {
                continue;
            }
            if ($collected - $times[$i] > $freshMax) {
                return $up;   // it has been running for a while: the hole is where the agent dropped its oldest samples
            }

            return ['kind' => self::GAP, 'since' => max($times[$i - 1], $times[$i] - self::TOLERANCE_S), 'silent_from' => $times[$i - 1], 'silent_until' => $times[$i]];
        }

        // The samples prove it only when they reach over the silence. A check-in that could not be delivered before a shutdown arrives first and ends where the silence began: the next one tells.
        // A clock that is always behind is no late delivery: then the samples moved on as far as the server's time did.
        $late = min($now - $collected, ($now - $prev['last_checkin']) - ($collected - $prev['last_collected']));

        return $older === [] || $late >= $gapMin ? null : $up;
    }

    /**
     * One row per device and kind: a newer start replaces a waiting one of the same kind. A proven restart and a silence are kept apart, so neither lends the other its proof.
     *
     * @param array{kind:string,since:int,silent_from:int,silent_until:int} $start
     */
    public static function record(Sql $sql, int $deviceId, array $start, int $gapMin): void
    {
        $at = static fn (int $t): string => gmdate('Y-m-d H:i:s', max(1, $t));
        $sql->run("INSERT INTO rmm_device_starts (device_id, kind, detected_at, since_at, silent_from, silent_until, gap_min_s) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE detected_at = VALUES(detected_at), since_at = VALUES(since_at), silent_from = VALUES(silent_from),
            silent_until = VALUES(silent_until), gap_min_s = VALUES(gap_min_s), cleared = 0, checked_at = NULL",
            [$deviceId, $start['kind'], $sql->utcNow(), $at($start['since']), $at($start['silent_from']), $at($start['silent_until']), $gapMin]);
    }
}
