<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\Instant;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Instant\InstantHub;
use RivetCore\Rmm\Instant\InstantProtocol;
use RivetCore\Rmm\Instant\InstantTicket;

final class InstantTicketTest extends TestCase
{
    public function testRoundTripExpiryAndTampering(): void
    {
        $t = InstantTicket::mint('k1', 42, 1000, 900);
        self::assertSame(['device' => 42, 'iat' => 1000], InstantTicket::verify('k1', $t, 1899));
        self::assertNull(InstantTicket::verify('k1', $t, 1900), 'expired');
        self::assertNull(InstantTicket::verify('k2', $t, 1000), 'another server');
        self::assertNull(InstantTicket::verify('', $t, 1000), 'no key means nothing is accepted');
        self::assertNull(InstantTicket::verify('k1', str_replace('it1.42.', 'it1.43.', $t), 1000), 'another device');
        self::assertNull(InstantTicket::verify('k1', str_replace('.1900.', '.9900.', $t), 1000), 'a longer life');
        foreach (['', 'x', $t . "\n", $t . 'A', 'it1.0.1.2.' . str_repeat('A', 43), str_repeat('9', 5000)] as $bad) {
            self::assertNull(InstantTicket::verify('k1', $bad, 1000));
        }
    }

    public function testATicketOutlivesTheNextCheckIn(): void
    {
        foreach ([60, 300, 3600, 7200] as $interval) {
            $ttl = InstantTicket::ttl($interval);
            self::assertGreaterThan($interval * 1.1 + 60, $ttl);
            self::assertLessThanOrEqual(InstantProtocol::TICKET_MAX_S, $ttl);
        }
    }

    public function testThePlanCoversTheLimitAndStaysBelowTheDescriptorLimit(): void
    {
        foreach ([1, 190, 600, 601, 1500, 5000, 20000] as $max) {
            [$n, $each] = InstantHub::plan($max);
            self::assertGreaterThanOrEqual($max, $n * $each);
            self::assertLessThanOrEqual(InstantProtocol::PER_PROCESS_MAX, $each);
        }
    }
}
