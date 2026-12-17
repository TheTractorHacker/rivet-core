<?php

declare(strict_types=1);

namespace RivetCore\Security;

/**
 * A provider's supported-version policy (the compatibility matrix row): `min` is the oldest version Rivet manages, `tested` the newest the conformance
 * suite passed against, `latestSeen` the newest upstream release noticed, `eol` the versions that are end of life (never installed by Rivet).
 *
 * @api
 */
final class UpgradeInfo
{
    /** @param list<string> $eol */
    public function __construct(
        public readonly string $min,
        public readonly string $tested,
        public readonly ?string $latestSeen = null,
        public readonly array $eol = [],
    ) {
    }

    /** supported, unsupported_old (below min), untested_new (above tested) or eol. */
    public function classify(string $version): string
    {
        if (in_array($version, $this->eol, true)) {
            return 'eol';
        }
        if (version_compare($version, $this->min, '<')) {
            return 'unsupported_old';
        }
        if (version_compare($version, $this->tested, '>')) {
            return 'untested_new';
        }

        return 'supported';
    }
}
