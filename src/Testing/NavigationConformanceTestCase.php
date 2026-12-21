<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use PHPUnit\Framework\TestCase;
use RivetCore\Navigation\ManifestContext;

/**
 * Conformance kit for an edition's use of {@see NavigationManifest}. Extend it and implement the three hooks; it checks that every entry the
 * edition can show maps to a URL, that nothing is drawn twice, and that the Security and Configuration entries stay hidden while their switches are off.
 *
 * @api
 */
abstract class NavigationConformanceTestCase extends TestCase
{
    /** The edition id: `msp` or `it`. */
    abstract protected function edition(): string;

    /** A context with every module switch on, every ability and gate true, and the edition's own labels as reserved labels. */
    abstract protected function fullContext(): ManifestContext;

    /** The URL the edition serves for an entry id, or null when it has none (a failure). */
    abstract protected function urlForEntry(string $entryId): ?string;

    public function testEveryVisibleEntryMapsToAUrl(): void
    {
        $this->assertSame([], NavigationChecks::missingUrls($this->fullContext(), $this->urlForEntry(...)));
    }

    public function testNoLabelIsDrawnTwice(): void
    {
        $this->assertSame([], NavigationChecks::duplicateLabels($this->fullContext()));
    }

    public function testHubWithNothingVisibleIsAbsent(): void
    {
        $this->assertSame([], NavigationChecks::emptyHubs($this->edition()));
    }

    public function testSecurityAndConfigurationAbsentWhenSwitchesOff(): void
    {
        $this->assertSame([], NavigationChecks::shownWhileSwitchedOff($this->edition()));
    }

    public function testOldPagesStillRedirectToAnExistingEntry(): void
    {
        $this->assertSame([], NavigationChecks::brokenRedirects());
    }
}
