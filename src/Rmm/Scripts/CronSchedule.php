<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Scripts;

/**
 * A five-field cron expression in UTC: `minute hour day-of-month month day-of-week`. Each field takes `*`, a number, a range `a-b`, a list
 * `a,b,c`, and a step `/n` after `*` or a range. Day-of-week is 0 to 7 (0 and 7 are Sunday). When both day fields are restricted a day
 * matches if EITHER does (the classic cron rule). Names, `@daily` shorthands and seconds are not supported.
 *
 * With a time zone ({@see nextIn()}) the fields are read on that zone's wall clock. When the clocks change, an expression with fixed hours (`0 5 * * *`) keeps
 * running once per local day: a time that happens twice runs the first time, a time that does not exist runs as much later as the clocks jumped (02:30 at
 * 03:30), or, when that would be the next day, in the last minute before the jump. An expression for every hour (`*` as the hour) follows real time and runs in the repeated hour too.
 *
 * @api
 */
final class CronSchedule
{
    /** @param array{0:list<int>,1:list<int>,2:list<int>,3:list<int>,4:list<int>} $f */
    private function __construct(private readonly array $f, private readonly bool $domStar, private readonly bool $dowStar, public readonly string $expression)
    {
    }

    /** @throws \InvalidArgumentException */
    public static function parse(string $expr): self
    {
        $expr = trim(preg_replace('/\s+/', ' ', $expr) ?? '');
        $parts = explode(' ', $expr);
        if (count($parts) !== 5 || strlen($expr) > 100) {
            throw new \InvalidArgumentException('A cron expression has five fields: minute hour day-of-month month day-of-week.');
        }
        $ranges = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
        $f = [];
        foreach ($parts as $i => $p) {
            $f[$i] = self::field($p, $ranges[$i][0], $ranges[$i][1], ['minute', 'hour', 'day-of-month', 'month', 'day-of-week'][$i]);
        }
        $f[4] = array_unique(array_map(static fn (int $d): int => $d === 7 ? 0 : $d, $f[4]));
        sort($f[4]);

        /** @var array{0:list<int>,1:list<int>,2:list<int>,3:list<int>,4:list<int>} $f */
        return new self($f, $parts[2] === '*', $parts[4] === '*', $expr);
    }

    /** @return list<int> */
    private static function field(string $p, int $min, int $max, string $label): array
    {
        $out = [];
        foreach (explode(',', $p) as $item) {
            if ($item === '') {
                throw new \InvalidArgumentException("Cron $label: empty item.");
            }
            $step = 1;
            if (str_contains($item, '/')) {
                [$item, $st] = explode('/', $item, 2);
                if (preg_match('/^\d{1,3}$/D', $st) !== 1 || (int) $st < 1) {
                    throw new \InvalidArgumentException("Cron $label: the step must be a positive number.");
                }
                $step = (int) $st;
            }
            if ($item === '*') {
                [$a, $b] = [$min, $max];
                if ($max === 7) {
                    $b = 6;
                }
            } elseif (preg_match('/^(\d{1,2})-(\d{1,2})$/D', $item, $m) === 1) {
                [$a, $b] = [(int) $m[1], (int) $m[2]];
            } elseif (preg_match('/^\d{1,2}$/D', $item) === 1) {
                $a = (int) $item;
                $b = $step > 1 ? $max : $a;
            } else {
                throw new \InvalidArgumentException("Cron $label: unsupported value.");
            }
            if ($a < $min || $b > $max || $a > $b) {
                throw new \InvalidArgumentException("Cron $label: $min to $max.");
            }
            for ($v = $a; $v <= $b; $v += $step) {
                $out[$v] = $v;
            }
        }
        sort($out);

        return $out;
    }

    /**
     * The zone of an IANA name, or null when this PHP does not know it. Offsets (`+02:00`) are not accepted: they do not follow the clock changes.
     */
    public static function zone(string $name): ?\DateTimeZone
    {
        if ($name === 'UTC') {
            return new \DateTimeZone('UTC');
        }

        return strlen($name) <= 64 && in_array($name, \DateTimeZone::listIdentifiers(\DateTimeZone::ALL_WITH_BC), true) ? new \DateTimeZone($name) : null;
    }

    /** {@see next()} with the fields read on the wall clock of a zone; the answer is in UTC too. */
    public function nextIn(\DateTimeImmutable $after, \DateTimeZone $zone): ?\DateTimeImmutable
    {
        if ($zone->getName() === 'UTC') {
            return $this->next($after);
        }
        $n = count($this->f[1]) === 24 ? $this->nextEveryHour($after->getTimestamp(), $zone) : $this->nextLocal($after->getTimestamp(), $zone);

        return $n === null ? null : (new \DateTimeImmutable('@' . $n))->setTimezone(new \DateTimeZone('UTC'));
    }

    /** The first matching minute strictly after `$after`, or null when none exists within about five years. */
    public function next(\DateTimeImmutable $after): ?\DateTimeImmutable
    {
        $t = $after->setTimezone(new \DateTimeZone('UTC'))->setTime((int) $after->format('H'), (int) $after->format('i'), 0)->modify('+1 minute');
        [$mins, $hours, $doms, $months, $dows] = $this->f;
        $limit = $t->modify('+5 years');
        while ($t < $limit) {
            if (!in_array((int) $t->format('n'), $months, true)) {
                $t = $t->modify('first day of next month')->setTime(0, 0);
                continue;
            }
            $domOk = in_array((int) $t->format('j'), $doms, true);
            $dowOk = in_array((int) $t->format('w'), $dows, true);
            $dayOk = $this->domStar || $this->dowStar ? ($domOk && $dowOk) : ($domOk || $dowOk);
            if (!$dayOk) {
                $t = $t->modify('+1 day')->setTime(0, 0);
                continue;
            }
            foreach ($hours as $h) {
                if ($h < (int) $t->format('G')) {
                    continue;
                }
                foreach ($mins as $m) {
                    if ($h === (int) $t->format('G') && $m < (int) $t->format('i')) {
                        continue;
                    }

                    return $t->setTime($h, $m);
                }
            }
            $t = $t->modify('+1 day')->setTime(0, 0);
        }

        return null;
    }

    /** Fixed hours: the wall-clock times of each local day, turned into instants, each exactly once. `$wall` values are local readings written as if they were UTC. */
    private function nextLocal(int $after, \DateTimeZone $zone): ?int
    {
        $offset = static fn (int $t): int => $zone->getOffset(new \DateTimeImmutable('@' . $t));
        $day = intdiv($after + $offset($after), 86400) - 1;   // one day back: a time that does not exist may move past midnight
        for ($end = $day + 1830; $day < $end; ++$day) {
            if (!$this->dayMatches($day * 86400)) {
                continue;
            }
            $best = null;
            foreach ($this->f[1] as $h) {
                foreach ($this->f[0] as $m) {
                    $wall = $day * 86400 + $h * 3600 + $m * 60;
                    $before = $offset($wall - 86400);
                    $valid = array_filter([$wall - $before, $wall - $offset($wall + 86400)], static fn (int $t): bool => $t + $offset($t) === $wall);
                    $at = $valid === [] ? $this->missing($wall, $before, $zone) : min($valid);
                    if ($at > $after && ($best === null || $at < $best)) {
                        $best = $at;
                    }
                }
            }
            if ($best !== null) {
                return $best;
            }
        }

        return null;
    }

    /** A reading the clocks jump over: the offset of before the jump moves it on by the length of the jump, but never into the next local day (that day has its own run). */
    private function missing(int $wall, int $before, \DateTimeZone $zone): int
    {
        $at = $wall - $before;
        if (intdiv($at + $zone->getOffset(new \DateTimeImmutable('@' . $at)), 86400) === intdiv($wall, 86400)) {
            return $at;
        }
        // The last minute with the old offset, found by halving. Not with getTransitions(): PHP builds differ in whether its end is included.
        for ($old = intdiv($at, 60) - 1440, $new = intdiv($at, 60); $new - $old > 1;) {
            $mid = intdiv($old + $new, 2);
            if ($zone->getOffset(new \DateTimeImmutable('@' . $mid * 60)) === $before) {
                $old = $mid;
            } else {
                $new = $mid;
            }
        }

        return $old * 60;
    }

    /** Every hour: real minutes whose local reading matches, so the repeated hour runs too and the missing one simply does not happen. */
    private function nextEveryHour(int $after, \DateTimeZone $zone): ?int
    {
        $t = intdiv($after, 60) * 60 + 60;
        for ($end = $t + 1830 * 86400; $t < $end;) {
            $wall = $t + $zone->getOffset(new \DateTimeImmutable('@' . $t));
            if (!$this->dayMatches($wall)) {
                $left = 86400 - $wall % 86400;
                $t += $left > 14400 ? $left - 10800 : 60;   // stop well before midnight: the clocks may change on the way
                continue;
            }
            if (in_array(intdiv($wall % 3600, 60), $this->f[0], true)) {
                return $t;
            }
            $t += 60;
        }

        return null;
    }

    private function dayMatches(int $wall): bool
    {
        [$dom, $month, $dow] = array_map('intval', explode(' ', gmdate('j n w', $wall)));
        $domOk = in_array($dom, $this->f[2], true);
        $dowOk = in_array($dow, $this->f[4], true);

        return in_array($month, $this->f[3], true) && ($this->domStar || $this->dowStar ? $domOk && $dowOk : $domOk || $dowOk);
    }
}
