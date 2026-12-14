<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/** The comparator of a scheme name. @api */
final class Versions
{
    public const SCHEMES = ['dpkg', 'rpm', 'apk', 'semver', 'windows'];

    public static function for(string $scheme): VersionComparator
    {
        return match ($scheme) {
            'dpkg' => new DpkgVersion(),
            'rpm' => new RpmVersion(),
            'apk' => new ApkVersion(),
            'semver' => new SemverVersion(),
            'windows' => new WindowsVersion(),
            default => throw new \InvalidArgumentException("Unknown version scheme $scheme."),
        };
    }
}
