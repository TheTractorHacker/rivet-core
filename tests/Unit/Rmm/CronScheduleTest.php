<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Scripts\CronSchedule;

final class CronScheduleTest extends TestCase
{
    private static function next(string $expr, string $after): ?string
    {
        return CronSchedule::parse($expr)->next(new \DateTimeImmutable($after . ' UTC'))?->format('Y-m-d H:i');
    }

    /** @return iterable<string,array{0:string,1:string,2:string}> */
    public static function cases(): iterable
    {
        yield 'every minute' => ['* * * * *', '2026-10-10 12:00:30', '2026-10-10 12:01'];
        yield 'strictly after, never the same minute' => ['0 12 * * *', '2026-10-10 12:00:00', '2026-10-11 12:00'];
        yield 'later today' => ['30 14 * * *', '2026-10-10 12:00:00', '2026-10-10 14:30'];
        yield 'steps' => ['*/15 * * * *', '2026-10-10 12:07:00', '2026-10-10 12:15'];
        yield 'range with a step' => ['0 8-18/5 * * *', '2026-10-10 09:00:00', '2026-10-10 13:00'];
        yield 'a list' => ['5,35 * * * *', '2026-10-10 12:06:00', '2026-10-10 12:35'];
        yield 'start with a step' => ['10/20 * * * *', '2026-10-10 12:11:00', '2026-10-10 12:30'];
        yield 'day of week (Monday)' => ['0 3 * * 1', '2026-10-10 12:00:00', '2026-10-12 03:00'];
        yield 'sunday as 7' => ['0 3 * * 7', '2026-10-10 12:00:00', '2026-10-11 03:00'];
        yield 'sunday as 0' => ['0 3 * * 0', '2026-10-10 12:00:00', '2026-10-11 03:00'];
        yield 'day of month' => ['0 0 1 * *', '2026-10-10 12:00:00', '2026-11-01 00:00'];
        yield 'both day fields restricted: either matches (the 13th or a Friday)' => ['0 0 13 * 5', '2026-10-10 12:00:00', '2026-10-13 00:00'];
        yield 'month' => ['0 0 1 3 *', '2026-10-10 12:00:00', '2027-03-01 00:00'];
        yield 'leap day' => ['0 0 29 2 *', '2026-10-10 12:00:00', '2028-02-29 00:00'];
        yield 'year end' => ['59 23 31 12 *', '2026-12-31 23:59:00', '2027-12-31 23:59'];
    }

    #[DataProvider('cases')]
    public function testNext(string $expr, string $after, string $expected): void
    {
        $this->assertSame($expected, self::next($expr, $after));
    }

    /** @return iterable<string,array{0:string}> */
    public static function bad(): iterable
    {
        foreach (['', '* * * *', '* * * * * *', '60 * * * *', '* 24 * * *', '* * 0 * *', '* * 32 * *', '* * * 13 *', '* * * * 8', '5-1 * * * *', '*/0 * * * *', 'a * * * *', '@daily', '1,,2 * * * *', '*/x * * * *', 'MON * * * *'] as $b) {
            yield $b === '' ? 'empty' : $b => [$b];
        }
    }

    #[DataProvider('bad')]
    public function testRejects(string $expr): void
    {
        $this->expectException(\InvalidArgumentException::class);
        CronSchedule::parse($expr);
    }

    public function testNormalisesWhitespace(): void
    {
        $this->assertSame('0 3 * * 1', CronSchedule::parse("  0   3 *\t* 1 ")->expression);
    }

    public function testNeverMatchingExpressionGivesNull(): void
    {
        $this->assertNull(self::next('0 0 31 2 *', '2026-10-10 12:00:00'), 'February 31st never comes');
    }

    /** @return list<string> the next runs, in UTC */
    private function runs(string $expr, string $zone, string $after, int $n): array
    {
        $c = CronSchedule::parse($expr);
        $t = new \DateTimeImmutable($after, new \DateTimeZone('UTC'));
        $out = [];
        for ($i = 0; $i < $n; ++$i) {
            $t = $c->nextIn($t, new \DateTimeZone($zone));
            $this->assertNotNull($t);
            $out[] = $t->format('Y-m-d H:i');
        }

        return $out;
    }

    public function testADailyTimeInAZoneFollowsTheClockChanges(): void
    {
        // New York: clocks go forward on 2027-03-14, back on 2026-11-01
        $this->assertSame(['2027-03-13 10:00', '2027-03-14 09:00', '2027-03-15 09:00'], $this->runs('0 5 * * *', 'America/New_York', '2027-03-13 00:00', 3));
        $this->assertSame(['2026-10-31 09:00', '2026-11-01 10:00', '2026-11-02 10:00'], $this->runs('0 5 * * *', 'America/New_York', '2026-10-31 00:00', 3));
    }

    public function testATimeThatDoesNotExistRunsOnceLater(): void
    {
        // 02:30 on 2027-03-14 does not exist: it runs at 03:30 EDT, once
        $this->assertSame(['2027-03-13 07:30', '2027-03-14 07:30', '2027-03-15 06:30'], $this->runs('30 2 * * *', 'America/New_York', '2027-03-13 00:00', 3));
        // a zone that jumps at midnight (Cairo, 2027-04-30 00:00 to 01:00)
        $days = array_map(static fn (string $r): string => (new \DateTimeImmutable($r . ' UTC'))->setTimezone(new \DateTimeZone('Africa/Cairo'))->format('m-d H:i'), $this->runs('0 0 * * *', 'Africa/Cairo', '2027-04-28 12:00', 4));
        $this->assertSame(['04-29 00:00', '04-30 01:00', '05-01 00:00', '05-02 00:00'], $days);
    }

    public function testATimeThatOccursTwiceRunsOnceTheFirstTime(): void
    {
        $this->assertSame(['2026-10-31 05:30', '2026-11-01 05:30', '2026-11-02 06:30'], $this->runs('30 1 * * *', 'America/New_York', '2026-10-31 00:00', 3));
        // asked between the two occurrences: not again on this day
        $this->assertSame(['2026-11-02 06:30'], $this->runs('30 1 * * *', 'America/New_York', '2026-11-01 05:45', 1));
        // Dublin calls its winter time the "daylight" one
        $this->assertSame(['2026-10-25 00:30', '2026-10-26 01:30'], $this->runs('30 1 * * *', 'Europe/Dublin', '2026-10-24 12:00', 2));
    }

    public function testEveryLocalDayOfTwoYearsHasExactlyOneRun(): void
    {
        foreach (['America/New_York', 'Europe/Berlin', 'Australia/Lord_Howe', 'America/Havana', 'Asia/Kolkata', 'Pacific/Auckland'] as $zone) {
            $tz = new \DateTimeZone($zone);
            foreach (['0 0', '30 1', '15 2', '45 2', '0 5', '45 23'] as $time) {
                $c = CronSchedule::parse("$time * * *");
                $t = new \DateTimeImmutable('2026-01-01 12:00', $tz);
                for ($day = new \DateTimeImmutable('2026-01-02', new \DateTimeZone('UTC')); $day->format('Y') < 2028; $day = $day->modify('+1 day')) {
                    $t = $c->nextIn($t, $tz);
                    // 45 23 of 1 January comes first; keep the two calendars in step
                    if ($time === '45 23' && $t?->setTimezone($tz)->format('Y-m-d') === '2026-01-01') {
                        $t = $c->nextIn($t, $tz);
                    }
                    if ($t?->setTimezone($tz)->format('Y-m-d') !== $day->format('Y-m-d')) {
                        $this->fail("$zone $time: " . $day->format('Y-m-d') . ' got ' . $t?->setTimezone($tz)->format('c'));
                    }
                }
            }
        }
        $this->addToAssertionCount(1);
    }

    public function testAnHourlyExpressionFollowsRealTime(): void
    {
        $this->assertSame(['2026-11-01 04:00', '2026-11-01 05:00', '2026-11-01 06:00', '2026-11-01 07:00'], $this->runs('0 * * * *', 'America/New_York', '2026-11-01 03:30', 4));
        $this->assertSame(['2027-03-14 06:00', '2027-03-14 07:00', '2027-03-14 08:00'], $this->runs('0 * * * *', 'America/New_York', '2027-03-14 05:30', 3));
        // half-hour zones, a day field and a rare expression
        $this->assertSame(['2026-12-31 18:40', '2026-12-31 19:40'], $this->runs('10 * 1 1 *', 'Asia/Kolkata', '2026-06-01 00:00', 2));
        $this->assertNull(CronSchedule::parse('0 5 31 2 *')->nextIn(new \DateTimeImmutable('2026-01-01 UTC'), new \DateTimeZone('Europe/Berlin')));
        $this->assertNull(CronSchedule::parse('0 * 31 2 *')->nextIn(new \DateTimeImmutable('2026-01-01 UTC'), new \DateTimeZone('Europe/Berlin')));
    }

    public function testUtcIsTheSameWithAndWithoutAZone(): void
    {
        foreach (['*/7 3-9 * * 1-5', '0 5 * * *', '59 23 31 * *', '0 0 1,15 * 1'] as $e) {
            $a = $b = new \DateTimeImmutable('2026-10-20 11:22:33 UTC');
            for ($i = 0; $i < 50; ++$i) {
                $a = CronSchedule::parse($e)->next($a);
                $b = CronSchedule::parse($e)->nextIn($b, new \DateTimeZone('UTC'));
                $this->assertEquals($a, $b);
            }
        }
    }

    public function testZones(): void
    {
        $this->assertSame('America/New_York', CronSchedule::zone('America/New_York')?->getName());
        foreach (['', 'Mars/Olympus', '+02:00', 'america/new_york', 'Eastern Standard Time'] as $bad) {
            $this->assertNull(CronSchedule::zone($bad), $bad);
        }
    }

    /** Zones whose clocks change around midnight, among others, compared with a plain minute-by-minute reading of the wall clock. */
    public function testADailyTimeAroundEveryClockChangeMatchesAPlainCalculation(): void
    {
        $changes = 0;
        foreach (['America/Nuuk', 'America/Scoresbysund', 'Africa/Cairo', 'Asia/Beirut', 'Asia/Gaza', 'America/Havana', 'America/Santiago', 'America/Asuncion', 'Atlantic/Azores', 'Asia/Amman', 'Asia/Tehran', 'America/Sao_Paulo',
            'America/St_Johns', 'Australia/Lord_Howe', 'Europe/Dublin', 'Africa/Casablanca', 'America/New_York', 'Pacific/Auckland'] as $zone) {
            $tz = new \DateTimeZone($zone);
            foreach (array_slice($tz->getTransitions(gmmktime(0, 0, 0, 1, 1, 2008), gmmktime(0, 0, 0, 1, 1, 2032)) ?: [], 1) as $change) {
                ++$changes;
                $first = intdiv($change['ts'] + $change['offset'], 86400) - 2;   // local days, counted from 1970
                // the first instant of each local reading, minute by minute
                $at = [];
                for ($t = ($first - 1) * 86400; $t < ($first + 6) * 86400; $t += 60) {
                    $at[$t + ($t < $change['ts'] ? $tz->getOffset(new \DateTimeImmutable('@' . $t)) : $change['offset'])] ??= $t;
                }
                foreach ([[0, 0], [0, 30], [1, 30], [2, 30], [5, 0], [23, 0], [23, 30], [23, 59]] as [$h, $m]) {
                    $expected = [];
                    for ($day = $first; $day < $first + 5; ++$day) {
                        $wall = $day * 86400 + $h * 3600 + $m * 60;
                        $run = $at[$wall] ?? null;
                        if ($run === null) {
                            // jumped over: as many minutes after the jump as it is after the last reading before it, on the same day; else the last minute of the day
                            $run = $change['ts'] - 60;
                            for ($back = $wall; !isset($at[$back]); $back -= 60);
                            $later = $at[$back] + $wall - $back;
                            $reading = array_search($later, $at, true);
                            $run = $reading !== false && intdiv($reading, 86400) === $day ? $later : $run;
                        }
                        $expected[] = $run;
                    }
                    $got = [];
                    $c = CronSchedule::parse("$m $h * * *");
                    $t = new \DateTimeImmutable('@' . ($expected[0] - 60));
                    for ($i = 0; $i < 5; ++$i) {
                        $t = $c->nextIn($t, $tz);
                        $got[] = $t?->getTimestamp();
                    }
                    if ($got !== $expected) {
                        $show = static fn (array $l): string => implode(', ', array_map(static fn (?int $x): string => (new \DateTimeImmutable('@' . $x))->setTimezone($tz)->format('m-d H:i'), $l));
                        $this->fail("$zone {$change['time']} $h:$m: expected " . $show($expected) . '; got ' . $show($got));
                    }
                }
            }
        }
        $this->assertGreaterThan(400, $changes);
        $this->assertSame(['2027-03-27 01:30', '2027-03-28 00:59', '2027-03-29 00:30'], $this->runs('30 23 * * *', 'America/Nuuk', '2027-03-26 12:00', 3));
    }
}
