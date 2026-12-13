<?php

declare(strict_types=1);

namespace RivetCore\Integration;

/**
 * IP allow-list for API clients and legacy keys: whitespace/comma separated IPv4/IPv6 addresses or CIDR networks.
 * An invalid entry never silently broadens access: parse() throws, and allowed() answers false for an unparsable list.
 * An empty list means "no restriction".
 *
 * @api
 */
final class IpAllowList
{
    public const MAX_LENGTH = 8192;
    public const MAX_ENTRIES = 100;

    /**
     * The one tokenizer: whitespace or commas (RivetIT's includes/api_key_security.php does the same). A semicolon is NOT a delimiter, so
     * parse(), allowed() and listedAddress() always agree on what an entry is.
     *
     * @return list<string>
     */
    private static function tokens(string $input): array
    {
        return preg_split('/[\s,]+/', trim($input), -1, PREG_SPLIT_NO_EMPTY) ?: [];
    }

    /**
     * @return list<string>
     * @throws \InvalidArgumentException
     */
    public static function parse(string $input): array
    {
        if (strlen($input) > self::MAX_LENGTH) {
            throw new \InvalidArgumentException('Keep the IP allowlist within 8192 characters.');
        }
        $networks = self::tokens($input);
        if (trim($input) !== '' && $networks === []) {
            throw new \InvalidArgumentException('Enter an IP address or CIDR network, or leave the field blank.');
        }
        if (count($networks) > self::MAX_ENTRIES) {
            throw new \InvalidArgumentException('Use at most 100 IP addresses or networks.');
        }
        foreach ($networks as $network) {
            $parts = explode('/', $network);
            $packed = @inet_pton($parts[0]);
            if ($packed === false || count($parts) > 2) {
                throw new \InvalidArgumentException('Enter valid IPv4 or IPv6 addresses or CIDR networks.');
            }
            if (isset($parts[1]) && (!ctype_digit($parts[1]) || (int) $parts[1] > strlen($packed) * 8)) {
                throw new \InvalidArgumentException('Enter a valid CIDR prefix length.');
            }
        }
        return array_values(array_unique($networks));
    }

    public static function allowed(string $allowlist, string $ip): bool
    {
        if (trim($allowlist) === '') {
            return true;
        }
        $candidate = @inet_pton($ip);
        if ($candidate === false) {
            return false;
        }
        try {
            $networks = self::parse($allowlist);
        } catch (\InvalidArgumentException) {
            return false;
        }
        foreach ($networks as $network) {
            $parts = explode('/', $network);
            $address = (string) inet_pton($parts[0]);
            if (strlen($address) !== strlen($candidate)) {
                continue;
            }
            $bits = isset($parts[1]) ? (int) $parts[1] : strlen($address) * 8;
            $bytes = intdiv($bits, 8);
            if (substr($candidate, 0, $bytes) !== substr($address, 0, $bytes)) {
                continue;
            }
            $remainder = $bits % 8;
            if ($remainder === 0 || ((ord($candidate[$bytes]) ^ ord($address[$bytes])) & (255 << (8 - $remainder))) === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when the list names this exact single address (not merely a range containing it). Used so a listed address is throttled on its
     * own counter and a stranger in the same range cannot spend its failure budget.
     */
    public static function listedAddress(?string $allowlist, string $ip): bool
    {
        if ($allowlist === null || trim($allowlist) === '' || !self::allowed($allowlist, $ip)) {
            return false;
        }
        $want = @inet_pton($ip);
        if ($want === false) {
            return false;
        }
        foreach (self::tokens($allowlist) as $entry) {
            $addr = $entry;
            if (str_contains($entry, '/')) {
                [$addr, $len] = explode('/', $entry, 2);
                $max = str_contains($addr, ':') ? 128 : 32;
                if (!ctype_digit($len) || (int) $len !== $max) {
                    continue;
                }
            }
            $bin = @inet_pton($addr);
            if ($bin !== false && $bin === $want) {
                return true;
            }
        }
        return false;
    }
}
