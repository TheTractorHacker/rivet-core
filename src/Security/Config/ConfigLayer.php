<?php

declare(strict_types=1);

namespace RivetCore\Security\Config;

/**
 * Where a profile applies, least to most specific. `company` (the least specific, rank 0, empty reference) is a company-wide profile owned by `client_id` 0 and exists only while the
 * host switch {@see ConfigCompanyScope} is on; every other layer belongs to a department. The order is the one of `Rmm\Policy\PolicyResolver::SCOPES` with the operating system added between
 * group and device. `client` means every device of the profile's client (the profile's own `client_id` is the tenant, so there is no cross-tenant layer).
 * `layerRef` names the target: empty for `client`, a site or group id, an OS token (`windows`, `linux`, `macos`) or a device id.
 *
 * @api
 */
final class ConfigLayer
{
    public const COMPANY = 'company';
    public const CLIENT = 'client';
    public const SITE = 'site';
    public const GROUP = 'group';
    public const OS = 'os';
    public const DEVICE = 'device';

    public const RANK = [self::COMPANY => 0, self::CLIENT => 1, self::SITE => 2, self::GROUP => 3, self::OS => 4, self::DEVICE => 5];

    public const OS_TOKENS = ['windows', 'linux', 'macos'];

    public static function valid(string $layer): bool
    {
        return isset(self::RANK[$layer]);
    }

    /** Checks the layer and its reference together. */
    public static function checkRef(string $layer, string $ref): void
    {
        $ok = match ($layer) {
            self::COMPANY, self::CLIENT => $ref === '',
            self::SITE, self::GROUP, self::DEVICE => preg_match('/^[1-9][0-9]{0,18}$/D', $ref) === 1,
            self::OS => in_array($ref, self::OS_TOKENS, true),
            default => false,
        };
        if (!$ok) {
            throw new \InvalidArgumentException('Unknown layer or a reference that does not fit it.');
        }
    }
}
