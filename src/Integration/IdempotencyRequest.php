<?php

declare(strict_types=1);

namespace RivetCore\Integration;

/** Pure parts of the Idempotency-Key handling for machine POSTs (the storage half stays with the edition until slice 4). @api */
final class IdempotencyRequest
{
    public static function keyValid(string $key): bool
    {
        return preg_match('/^[A-Za-z0-9._:~=-]{8,128}$/D', $key) === 1;
    }

    /** sha256 of the decoded body with object keys sorted recursively, so key order and whitespace do not matter. */
    public static function requestHash(string $method, string $path, mixed $body): string
    {
        return hash('sha256', $method . ' ' . $path . "\n" . json_encode(self::canonical($body), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    private static function canonical(mixed $v): mixed
    {
        if (!is_array($v)) {
            return $v;
        }
        if (array_is_list($v)) {
            return array_map([self::class, 'canonical'], $v);
        }
        ksort($v);
        return array_map([self::class, 'canonical'], $v);
    }
}
