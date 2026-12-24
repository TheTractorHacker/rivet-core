<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Instant;

/**
 * The connection ticket: `it1.<device id>.<issued at>.<expires at>.<HMAC-SHA256, base64url>`. The web request that answers a check-in makes it (the device was just
 * authenticated), the always-on process checks it without a database. It proves one thing, which device is connected, and is good for nothing else: the job path does not accept it.
 *
 * @internal
 */
final class InstantTicket
{
    private const RE = '/^it1\.([1-9][0-9]{0,18})\.([0-9]{1,12})\.([0-9]{1,12})\.([A-Za-z0-9_-]{43})$/D';

    public static function mint(string $key, int $deviceId, int $now, int $ttl): string
    {
        $body = 'it1.' . $deviceId . '.' . $now . '.' . ($now + $ttl);

        return $body . '.' . self::mac($key, $body);
    }

    /** @return array{device:int,iat:int}|null null when it is not ours, damaged or expired */
    public static function verify(string $key, string $ticket, int $now): ?array
    {
        if ($key === '' || strlen($ticket) > 120 || preg_match(self::RE, $ticket, $m) !== 1) {
            return null;
        }
        if (!hash_equals(self::mac($key, "it1.$m[1].$m[2].$m[3]"), $m[4]) || (int) $m[3] <= $now) {
            return null;
        }

        return ['device' => (int) $m[1], 'iat' => (int) $m[2]];
    }

    /** How long a ticket must live for an agent that checks in every `$interval` seconds. */
    public static function ttl(int $interval): int
    {
        return min(InstantProtocol::TICKET_MAX_S, max(InstantProtocol::TICKET_MIN_S, 2 * $interval + 300));
    }

    private static function mac(string $key, string $body): string
    {
        return rtrim(strtr(base64_encode(hash_hmac('sha256', "rivet-instant-ticket\n" . $body, $key, true)), '+/', '-_'), '=');
    }
}
