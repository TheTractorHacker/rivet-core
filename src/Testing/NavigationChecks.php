<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Navigation\ManifestContext;
use RivetCore\Navigation\Navigation;
use RivetCore\Navigation\NavigationManifest;

/**
 * The navigation conformance checks without a test framework, for an edition that does not run PHPUnit. {@see NavigationConformanceTestCase}
 * calls the same methods, so there is one implementation.
 *
 * `$full` is a context with every module switch on, every ability and gate true, and the edition's own labels as reserved labels.
 * `$urlForEntry` is `fn (string $entryId): ?string`: the URL the edition serves for the entry, or null when it has none.
 * Each method returns failure messages; an empty list is a pass.
 *
 * @api
 */
final class NavigationChecks
{
    /** @return list<string> */
    public static function run(ManifestContext $full, \Closure $urlForEntry): array
    {
        return array_merge(
            self::missingUrls($full, $urlForEntry),
            self::duplicateLabels($full),
            self::emptyHubs($full->edition),
            self::shownWhileSwitchedOff($full->edition),
            self::brokenRedirects(),
        );
    }

    /** @return list<string> every visible entry must map to a URL */
    public static function missingUrls(ManifestContext $full, \Closure $urlForEntry): array
    {
        $out = [];
        foreach (Navigation::visible($full) as $hub) {
            foreach ($hub['entries'] as $e) {
                if ($urlForEntry($e['id']) === null) {
                    $out[] = 'no URL for entry ' . $e['id'];
                }
            }
        }

        return $out;
    }

    /** @return list<string> nothing is drawn twice */
    public static function duplicateLabels(ManifestContext $full): array
    {
        return array_map(static fn (string $l): string => 'label drawn twice: ' . $l, Navigation::labelClashes($full));
    }

    /** @return list<string> a hub with nothing visible is absent */
    public static function emptyHubs(string $edition): array
    {
        $out = [];
        foreach (Navigation::visible(new ManifestContext($edition, [], static fn (): bool => false, static fn (): bool => false)) as $hub) {
            if ($hub['entries'] === []) {
                $out[] = 'empty hub ' . $hub['id'];
            }
        }

        return $out;
    }

    /** @return list<string> Security and Configuration stay hidden while their switches are off, whatever the abilities say */
    public static function shownWhileSwitchedOff(string $edition): array
    {
        $out = [];
        foreach (Navigation::visible(new ManifestContext($edition, [], static fn (): bool => true, static fn (): bool => true)) as $hub) {
            foreach ($hub['entries'] as $e) {
                if ($e['id'] === 'security' || $e['id'] === 'configuration') {
                    $out[] = 'entry shown with its switch off: ' . $e['id'];
                }
            }
        }

        return $out;
    }

    /** @return list<string> old pages still redirect to an existing entry and, when one is named, an existing tab of it */
    public static function brokenRedirects(): array
    {
        $tabs = [];
        foreach (NavigationManifest::entries() as $e) {
            $tabs[$e->id] = array_map(static fn ($t): string => $t->id, $e->tabs);
        }
        $out = [];
        foreach (Navigation::redirects() as $old => [$entry, $tab]) {
            if (!isset($tabs[$entry])) {
                $out[] = 'redirect ' . $old . ' targets unknown entry ' . $entry;
            } elseif ($tab !== null && !in_array($tab, $tabs[$entry], true)) {
                $out[] = 'redirect ' . $old . ' targets unknown tab ' . $entry . '/' . $tab;
            }
        }

        return $out;
    }
}
