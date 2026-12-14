<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Vuln\Version;

/**
 * One version ordering (dpkg, rpm, apk, semver, windows). Pure: no database, no clock. A comparator never throws: a string it cannot parse
 * is ordered by a documented fallback and {@see isExact()} says false, which the matcher turns into a lower confidence.
 *
 * @api
 */
interface VersionComparator
{
    /** @return int negative when $a sorts before $b, 0 when equal, positive when after */
    public function compare(string $a, string $b): int;

    /** True when the whole string was understood by the scheme (nothing was stripped or guessed). */
    public function isExact(string $version): bool;

    public function scheme(): string;
}
