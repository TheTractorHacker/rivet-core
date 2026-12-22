<?php

declare(strict_types=1);

namespace RivetCore\Security\Wazuh\Packages;

use RivetCore\Rmm\Vuln\Version\Versions;

/**
 * What the Wazuh index says about a package, read strictly. Package names and versions come from the computers (and `scanner.condition` is free text of the
 * scanner): nothing here is trusted, everything is cut and cleaned, and the pages must still escape it (this class does not).
 *
 * @api
 */
final class PackageText
{
    public const MAX_NAME = 190;
    public const MAX_VERSION = 100;
    public const MAX_TYPE = 24;
    public const OS_NAME = 'Operating system updates';
    public const OS_TYPE = 'os';

    /** Wazuh `package.type` => the version scheme of `src/Rmm/Vuln/Version`; a type that is not listed has no known order. */
    private const SCHEMES = ['deb' => 'dpkg', 'dpkg' => 'dpkg', 'rpm' => 'rpm', 'apk' => 'apk', 'msi' => 'windows', 'exe' => 'windows', 'windows' => 'windows', 'win' => 'windows',
        'npm' => 'semver', 'pypi' => 'semver', 'python' => 'semver', 'gem' => 'semver', 'cargo' => 'semver', 'maven' => 'semver', 'nuget' => 'semver', 'go' => 'semver'];

    /** Control characters and invalid UTF-8 removed, cut to `$max` characters; '' for anything that is not text. */
    public static function clean(mixed $v, int $max): string
    {
        if (!is_string($v) && !is_int($v) && !is_float($v)) {
            return '';
        }
        $s = (string) $v;
        $s = mb_convert_encoding($s, 'UTF-8', 'UTF-8');
        $s = preg_replace('/[\x00-\x1F\x7F\x{80}-\x{9F}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]/u', '', $s) ?? '';

        return trim(mb_substr($s, 0, $max));
    }

    /**
     * The version of a `scanner.condition` of the form `Fixed in <version>` (Wazuh 5.0.0 `eventDetailsBuilder.hpp`); null for every other text, including the
     * "no fixed version yet" forms and anything longer or odder than a version.
     */
    public static function fixedIn(mixed $condition): ?string
    {
        if (!is_string($condition) || strlen($condition) > 130) {
            return null;
        }

        return preg_match('/^Fixed in ([A-Za-z0-9][A-Za-z0-9.+:~_\-]{0,99})$/D', $condition, $m) === 1 ? $m[1] : null;
    }

    /** The comparison scheme of a package type, or null when the order of its versions is not known. */
    public static function schemeOf(string $type): ?string
    {
        return self::SCHEMES[strtolower($type)] ?? null;
    }

    /**
     * The highest of the fixed versions, by the type's own ordering; null when the type has no known order or a value is not understood exactly by it (then the
     * values are listed, not compared).
     *
     * @param list<string> $versions
     */
    public static function highest(string $type, array $versions): ?string
    {
        $scheme = self::schemeOf($type);
        if ($scheme === null || $versions === []) {
            return null;
        }
        $cmp = Versions::for($scheme);
        $best = null;
        foreach ($versions as $v) {
            if (!$cmp->isExact($v)) {
                return null;
            }
            if ($best === null || $cmp->compare($v, $best) > 0) {
                $best = $v;
            }
        }

        return $best;
    }

    /** `critical`, `high`, `medium`, `low` or `unknown` (the index writes `-` when it does not know). */
    public static function severity(mixed $s): string
    {
        $s = is_string($s) ? strtolower(trim($s)) : '';

        return in_array($s, ['critical', 'high', 'medium', 'low'], true) ? $s : 'unknown';
    }

    public static function rank(string $severity): int
    {
        return match ($severity) {
            'critical' => 4,
            'high' => 3,
            'medium' => 2,
            'low' => 1,
            default => 0,
        };
    }

    /** CVE ids and advisory ids as the index holds them: short, printable, no markup characters. */
    public static function cveId(mixed $v): string
    {
        $s = self::clean($v, 40);

        return preg_match('/^[A-Za-z0-9][A-Za-z0-9._:\-]{0,39}$/D', $s) === 1 ? $s : '';
    }

    /**
     * The key of an app in the lists (`key` of every row of `security_apps`): 40 hex characters, stable, safe in a URL. The same for the same type and name on
     * every computer; it carries no version.
     */
    public static function appKey(string $type, string $name): string
    {
        return sha1($type . "\0" . $name);
    }
}
