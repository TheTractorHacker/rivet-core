<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln;

/**
 * Which advisory ecosystem a device's package belongs to. The inventory gives the package source (`dpkg`, `rpm`, ...) and the device's OS display name
 * (the agent's PRETTY_NAME, "Debian GNU/Linux 12 (bookworm)"). Anything this cannot place is "not covered", never "clean".
 *
 * @internal
 */
final class Ecosystem
{
    /** The pseudo ecosystem of CPE based (Windows application) advisories. */
    public const CPE = 'CPE';

    /**
     * @return array{ecosystem:string,scheme:string}|null OSV ecosystem string (`Debian:12`) and the version scheme, or null when the package is not covered
     */
    public static function resolve(string $source, string $osName): ?array
    {
        $os = trim($osName);
        if ($source === 'dpkg') {
            if (preg_match('/^Debian\b.*?\b(\d{1,2})(?:\.\d+)?\b/i', $os, $m) === 1) {
                return ['ecosystem' => 'Debian:' . $m[1], 'scheme' => 'dpkg'];
            }
            if (preg_match('/^Ubuntu\s+(\d{2})\.(\d{2})/i', $os, $m) === 1) {
                $lts = ((int) $m[1]) % 2 === 0 && $m[2] === '04';

                return ['ecosystem' => 'Ubuntu:' . $m[1] . '.' . $m[2] . ($lts ? ':LTS' : ''), 'scheme' => 'dpkg'];
            }

            return null;
        }
        if ($source === 'rpm') {
            if (preg_match('/^Rocky Linux\s+(\d{1,2})/i', $os, $m) === 1) {
                return ['ecosystem' => 'Rocky Linux:' . $m[1], 'scheme' => 'rpm'];
            }
            if (preg_match('/^AlmaLinux\s+(?:OS\s+)?(\d{1,2})/i', $os, $m) === 1) {
                return ['ecosystem' => 'AlmaLinux:' . $m[1], 'scheme' => 'rpm'];
            }

            return null;
        }
        if ($source === 'apk' && preg_match('/^Alpine\b.*?(\d+)\.(\d+)/i', $os, $m) === 1) {
            return ['ecosystem' => 'Alpine:v' . $m[1] . '.' . $m[2], 'scheme' => 'apk'];
        }

        return null;
    }

    /** The ecosystem names a stored advisory may use for a resolved device ecosystem (OSV writes `Ubuntu:22.04:LTS` and `Debian:12`; an advisory may name only the major). */
    public static function scheme(string $ecosystem): ?string
    {
        return match (true) {
            str_starts_with($ecosystem, 'Debian'), str_starts_with($ecosystem, 'Ubuntu') => 'dpkg',
            str_starts_with($ecosystem, 'Rocky Linux'), str_starts_with($ecosystem, 'AlmaLinux'), str_starts_with($ecosystem, 'Red Hat') => 'rpm',
            str_starts_with($ecosystem, 'Alpine') => 'apk',
            $ecosystem === self::CPE => 'windows',
            default => null,
        };
    }
}
