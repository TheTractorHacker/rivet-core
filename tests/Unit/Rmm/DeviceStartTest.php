<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Scripts\DeviceStart;

/** What counts as "this computer has started since its previous check-in". Times are seconds; the previous check-in is at 100000 with 8 hours of uptime. */
final class DeviceStartTest extends TestCase
{
    private const T0 = 100000;

    /**
     * @param list<int> $buffered
     * @param array<string,?int> $prev
     * @return array{kind:string,since:int,silent_from:int,silent_until:int}|null
     */
    private function detect(int $now, ?int $uptime, ?int $collected = null, array $buffered = [], array $prev = [], int $gapMin = 900): ?array
    {
        return DeviceStart::detect($prev + ['last_checkin' => self::T0, 'last_collected' => self::T0, 'uptime' => 28800], $now, $collected ?? $now, $uptime, static fn (): array => $buffered, 900, $gapMin);
    }

    public function testARunningComputerNeverStarts(): void
    {
        $this->assertNull($this->detect(self::T0 + 60, 28860));
        $this->assertNull($this->detect(self::T0 + 60, 28860 - 100), 'jitter below the tolerance');
        $this->assertNull($this->detect(self::T0 + 60, null), 'no uptime, no silence');
        $this->assertNull($this->detect(self::T0 + 60, 28860, prev: ['uptime' => null]));
    }

    public function testARebootIsSeenByTheBootTime(): void
    {
        $s = $this->detect(self::T0 + 180, 40);
        $this->assertSame([DeviceStart::BOOT, self::T0 + 140], [$s['kind'], $s['since']]);
        // off for a day and on for longer than before: the uptime is larger, the boot time still newer
        $s = $this->detect(self::T0 + 200000, 50000);
        $this->assertSame([DeviceStart::BOOT, self::T0 + 150000], [$s['kind'], $s['since']]);
    }

    public function testFastStartupIsSeenByTheSilence(): void
    {
        // the uptime ran on through the night
        $s = $this->detect(self::T0 + 36000, 28800 + 36000);
        $this->assertSame([DeviceStart::GAP, self::T0, self::T0 + 36000], [$s['kind'], $s['silent_from'], $s['silent_until']]);
    }

    public function testAShortSilenceIsNotAStart(): void
    {
        $this->assertNull($this->detect(self::T0 + 899, 28800 + 899));
        $this->assertNotNull($this->detect(self::T0 + 900, 28800 + 900));
        $this->assertNull($this->detect(self::T0 + 5000, 28800 + 5000, gapMin: DeviceStart::gapMin(3600, 60)), 'a device that checks in once an hour');
        $this->assertSame([900, 10800, 1800], [DeviceStart::gapMin(60, 60), DeviceStart::gapMin(3600, 60), DeviceStart::gapMin(60, 600)]);
    }

    public function testSamplesFromTheSilenceProveThatTheComputerWasOn(): void
    {
        // two hours without a connection (or without a server): the agent kept sampling every five minutes
        $samples = range(self::T0 + 300, self::T0 + 6900, 300);
        $this->assertNull($this->detect(self::T0 + 7200, 28800 + 7200, buffered: $samples));
        // the connection was lost and the computer was switched off after that
        $s = $this->detect(self::T0 + 40000, 28800 + 40000, buffered: $samples);
        $this->assertSame([self::T0 + 6900, self::T0 + 40000], [$s['silent_from'], $s['silent_until']]);
        // a loss so long that the oldest samples are gone (99 is the most an agent sends), and one whose samples are so large that only 20 fit
        foreach ([99, 20] as $n) {
            $this->assertNull($this->detect(self::T0 + 28800, 28800 + 28800, buffered: range(self::T0 + 28800 - 60 * $n, self::T0 + 28740, 60)), "$n samples");
        }
        // a computer that started a few minutes ago brings a few
        $this->assertNotNull($this->detect(self::T0 + 28800, 28800 + 28800, buffered: range(self::T0 + 28800 - 300, self::T0 + 28740, 60)));
    }

    public function testAnOldCheckinDeliveredLateDoesNotHideOrInventAStart(): void
    {
        // the request that was under way at shutdown arrives first, with the sample and the uptime of last night
        $this->assertNull($this->detect(self::T0 + 36000, 28860, collected: self::T0 + 60));
        // the next one has the real sample; the last contact is a minute ago, but its sample was ten hours old
        $prev = ['last_checkin' => self::T0 + 36000, 'last_collected' => self::T0 + 60, 'uptime' => 28860];
        $s = $this->detect(self::T0 + 36060, 28800 + 36060, prev: $prev);
        $this->assertSame([DeviceStart::GAP, self::T0 + 60], [$s['kind'], $s['silent_from']]);
        $this->assertSame(DeviceStart::BOOT, $this->detect(self::T0 + 36060, 90, prev: $prev)['kind'] ?? null);
        // the same first request after a mere connection loss: the samples of the loss follow
        $this->assertNull($this->detect(self::T0 + 36060, 28800 + 36060, buffered: range(self::T0 + 600, self::T0 + 36000, 600), prev: $prev));
    }

    /** Only samples that reach over the silence prove that the computer was running; the undelivered check-in of last night has older samples of its own. */
    public function testAnOldCheckinWithABacklogProvesNothing(): void
    {
        $look = static fn (array $prev, int $now, int $collected, array $older): ?string => DeviceStart::look($prev + ['uptime' => 28800], $now, $collected, 28800 + $collected - self::T0,
            static fn (): array => $older, 900, 900)['kind'] ?? null;
        $first = ['last_checkin' => self::T0, 'last_collected' => self::T0];
        $old = range(self::T0 + 60, self::T0 + 240, 60);
        $this->assertNull($look($first, self::T0 + 36000, self::T0 + 300, $old));
        $second = ['last_checkin' => self::T0 + 36000, 'last_collected' => self::T0 + 300];
        $this->assertSame(DeviceStart::GAP, $look($second, self::T0 + 36300, self::T0 + 36300, []), 'switched off: the next check-in shows the hole');
        $this->assertSame(DeviceStart::UP, $look($second, self::T0 + 36300, self::T0 + 36300, range(self::T0 + 360, self::T0 + 36240, 600)), 'an outage: the next check-in brings the proof');
        $this->assertSame(DeviceStart::UP, $look($first, self::T0 + 36000, self::T0 + 35990, range(self::T0 + 60, self::T0 + 35930, 600)), 'a backlog that reaches the present');
    }

    /** A device clock 20 minutes behind, never corrected. */
    public function testAClockThatIsAlwaysBehindChangesNothing(): void
    {
        $behind = 1200;
        $look = static fn (int $passed, array $older): ?string => DeviceStart::look(['last_checkin' => self::T0, 'last_collected' => self::T0 - $behind, 'uptime' => 28800], self::T0 + $passed, self::T0 + $passed - $behind,
            28800 + $passed, static fn (): array => array_map(static fn (int $t): int => $t - $behind, $older), 900, 900)['kind'] ?? null;
        $this->assertNull($look(300, range(self::T0 + 60, self::T0 + 240, 60)), 'an ordinary check-in is no sign of a silence');
        $this->assertSame(DeviceStart::UP, $look(7200, range(self::T0 + 300, self::T0 + 6900, 300)), 'an outage');
        $this->assertSame(DeviceStart::GAP, $look(36000, []), 'switched off');
        $this->assertSame(DeviceStart::GAP, $look(36000, [self::T0 + 35940]), 'switched off, the first sample is in the backlog');
    }

    public function testAChangedDeviceClockIsNotAStart(): void
    {
        $this->assertNull($this->detect(self::T0 + 60, 28860, collected: self::T0 + 60 + 800), 'the device clock jumped forward');
        $this->assertNull($this->detect(self::T0 + 60, 28860, collected: self::T0 + 60, prev: ['last_collected' => self::T0 - 600]), 'and a slow one was corrected');
    }

    public function testTheFirstCheckinIsNotAStart(): void
    {
        $this->assertNull($this->detect(self::T0, 30, prev: ['last_checkin' => 0, 'last_collected' => 0, 'uptime' => null]));
    }

    public function testTheLimitOfAFreshBacklog(): void
    {
        $this->assertSame([900, 900, 4500, 2250], [DeviceStart::freshMax(300, 60), DeviceStart::freshMax(60, 60), DeviceStart::freshMax(3600, 60), DeviceStart::freshMax(3600, 30)]);
    }

    /**
     * The agent's own loop (endpoint-agent internal/agent, internal/buffer, api/backoff.go): a sample every collect interval into a ring that keeps the newest ones on
     * disk, a check-in with the newest sample and the others as backlog, the SAME request again after a failure (also after a restart), a random backoff up to 15 minutes.
     *
     * @param \Closure(int):bool $on is the computer on
     * @param \Closure(int):bool $online does the server answer
     * @param \Closure(int):int $uptime
     * @return list<string> the kind of every start the server saw
     */
    private function simulate(int $end, \Closure $on, \Closure $online, \Closure $uptime, int $ring, int $ci, int $collect): array
    {
        $kinds = [];
        $samples = [];
        $inflight = null;
        $prev = ['last_checkin' => 0, 'last_collected' => 0, 'uptime' => null];
        $attempt = $nextSample = $nextCheckin = 0;
        $was = false;
        for ($t = 1000000; $t < 1000000 + $end; $t += 5) {
            $r = $t - 1000000;
            if (!$on($r)) {
                $was = false;
                continue;
            }
            if (!$was) {
                [$was, $attempt, $nextSample, $nextCheckin] = [true, 0, $t, $t];
            }
            if ($t >= $nextSample) {
                $samples[] = [$t, $uptime($r)];
                $samples = array_slice($samples, -$ring);
                $nextSample = $t + $collect;
            }
            if ($t < $nextCheckin) {
                continue;
            }
            if ($inflight === null && $samples === []) {
                $samples[] = [$t, $uptime($r)];
            }
            $inflight ??= $samples;
            if (!$online($r)) {
                $nextCheckin = $t + (int) (mt_rand() / mt_getrandmax() * min(900, 5 * 2 ** min($attempt++, 10)));
                continue;
            }
            [$collected, $up] = $inflight[count($inflight) - 1];
            $older = array_column(array_slice($inflight, 0, -1), 0);
            $s = DeviceStart::detect($prev, $t, $collected, $up, static fn (): array => $older, DeviceStart::freshMax($ci, $collect), DeviceStart::gapMin($ci, $collect));
            if ($s !== null) {
                $kinds[] = $s['kind'];
            }
            $prev = ['last_checkin' => $t, 'last_collected' => $collected, 'uptime' => $up];
            $samples = array_values(array_filter($samples, static fn (array $x): bool => $x[0] > $collected));
            $inflight = null;
            $attempt = 0;
            $nextCheckin = $t + (int) ($ci * (0.9 + 0.2 * mt_rand() / mt_getrandmax()));
        }

        return $kinds;
    }

    public function testWhatRealAgentsSendAfterOutagesAndShutdowns(): void
    {
        mt_srand(7);
        $yes = static fn (int $t): bool => true;
        $ran = static fn (int $t): int => 90000 + $t;
        foreach ([[300, 60], [60, 60], [3600, 60], [300, 30], [900, 300]] as [$ci, $collect]) {
            foreach ([100, 20] as $ring) {
                if (($ring - 2) * $collect <= DeviceStart::freshMax($ci, $collect)) {
                    continue;   // what fits is no longer than a fresh start can bring, so it proves nothing: the fleet rule covers it (ScheduleAtStartTest)
                }
                $n = "check-in $ci, collect $collect, ring $ring";
                foreach ([7200, 28800, 259200] as $long) {
                    $from = 20000;
                    $until = $from + $long;
                    $away = static fn (int $t): bool => $t < $from || $t >= $until;
                    for ($device = 0; $device < 40; ++$device) {
                        $this->assertSame([], $this->simulate($until + 20000, $yes, $away, $ran, $ring, $ci, $collect), "$n: an outage of $long seconds");
                    }
                    $off = $long >= DeviceStart::gapMin($ci, $collect) ? [DeviceStart::GAP] : [];   // two hours are too short for a computer that checks in every hour
                    // switched off with Fast Startup, with a working connection: one start
                    $this->assertSame($off, $this->simulate($until + 20000, $away, $yes, $ran, $ring, $ci, $collect), "$n: off for $long seconds");
                    // the connection went two hours before the shutdown, so the old backlog is sent after the start: still one start
                    $late = static fn (int $t): bool => $t < $from - 7200 || $t >= $until;
                    $this->assertSame($off, $this->simulate($until + 20000, $away, $late, $ran, $ring, $ci, $collect), "$n: an old backlog");
                    // a power cut: everything restarts
                    $boot = static fn (int $t): int => $t < $from ? 90000 + $t : $t - $until + 30;
                    $this->assertSame([DeviceStart::BOOT], $this->simulate($until + 20000, $away, $yes, $boot, $ring, $ci, $collect), "$n: a power cut");
                    // a restart in the middle of an outage
                    $mid = $from + intdiv($long, 2);
                    $boot = static fn (int $t): int => $t < $mid ? 90000 + $t : $t - $mid + 30;
                    $this->assertSame([DeviceStart::BOOT], $this->simulate($until + 20000, $yes, $away, $boot, $ring, $ci, $collect), "$n: a restart during an outage");
                }
            }
        }
    }
}
