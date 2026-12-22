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
        return DeviceStart::detect($prev + ['last_checkin' => self::T0, 'last_collected' => self::T0, 'uptime' => 28800], $now, $collected ?? $now, $uptime, static fn (): array => $buffered, 100, $gapMin);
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
        // a loss so long that the list is full: the hole before the oldest sample proves nothing
        $this->assertNull($this->detect(self::T0 + 20000, 28800 + 20000, buffered: range(self::T0 + 13960, self::T0 + 19900, 60)));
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

    public function testAChangedDeviceClockIsNotAStart(): void
    {
        $this->assertNull($this->detect(self::T0 + 60, 28860, collected: self::T0 + 60 + 800), 'the device clock jumped forward');
        $this->assertNull($this->detect(self::T0 + 60, 28860, collected: self::T0 + 60, prev: ['last_collected' => self::T0 - 600]), 'and a slow one was corrected');
    }

    public function testTheFirstCheckinIsNotAStart(): void
    {
        $this->assertNull($this->detect(self::T0, 30, prev: ['last_checkin' => 0, 'last_collected' => 0, 'uptime' => null]));
    }
}
