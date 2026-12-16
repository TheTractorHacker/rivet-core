<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use PHPUnit\Framework\TestCase;
use RivetCore\Navigation\ManifestContext;
use RivetCore\Navigation\Navigation;
use RivetCore\Navigation\NavigationManifest;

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
        foreach (Navigation::visible($this->fullContext()) as $hub) {
            foreach ($hub['entries'] as $e) {
                $this->assertNotNull($this->urlForEntry($e['id']), 'no URL for entry ' . $e['id']);
            }
        }
    }

    public function testNoLabelIsDrawnTwice(): void
    {
        $this->assertSame([], Navigation::labelClashes($this->fullContext()));
    }

    public function testHubWithNothingVisibleIsAbsent(): void
    {
        $none = new ManifestContext($this->edition(), [], static fn (): bool => false, static fn (): bool => false);
        foreach (Navigation::visible($none) as $hub) {
            $this->assertNotSame([], $hub['entries'], 'empty hub ' . $hub['id']);
        }
    }

    public function testSecurityAndConfigurationAbsentWhenSwitchesOff(): void
    {
        $ctx = new ManifestContext($this->edition(), [], static fn (): bool => true, static fn (): bool => true);
        $ids = [];
        foreach (Navigation::visible($ctx) as $hub) {
            foreach ($hub['entries'] as $e) {
                $ids[] = $e['id'];
            }
        }
        $this->assertNotContains('security', $ids);
        $this->assertNotContains('configuration', $ids);
    }

    public function testOldPagesStillRedirectToAnExistingEntry(): void
    {
        $known = [];
        foreach (NavigationManifest::entries() as $e) {
            $known[$e->id] = true;
        }
        foreach (Navigation::redirects() as $old => [$entry]) {
            $this->assertArrayHasKey($entry, $known, 'redirect ' . $old . ' targets unknown entry');
        }
    }
}
