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

    /** The department layers, least to most specific (unchanged; the company layer is not in it, so an edition that lists these still lists only what it always did). */
    public const RANK = [self::CLIENT => 1, self::SITE => 2, self::GROUP => 3, self::OS => 4, self::DEVICE => 5];

    /** Every layer including `company`, least to most specific; this is the order {@see ConfigInheritance} sorts by. */
    public const ORDER = [self::COMPANY => 0, self::CLIENT => 1, self::SITE => 2, self::GROUP => 3, self::OS => 4, self::DEVICE => 5];

    public const OS_TOKENS = ['windows', 'linux', 'macos'];

    public static function valid(string $layer): bool
    {
        return isset(self::ORDER[$layer]);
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
