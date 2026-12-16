<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * Resolves {@see NavigationManifest} for one viewer. A hub with no visible entry is absent; an entry with tabs is visible only if at least one tab
 * is, and links to its first visible tab; a disabled switch or missing ability or gate removes the entry or tab altogether (never drawn empty);
 * a hub with a single visible entry is a plain link.
 *
 * @api
 */
final class Navigation
{
    /**
     * @return list<array{id:string,label:string,order:int,plain_link:bool,entries:list<array{id:string,label:string,icon:string,order:int,pages:list<string>,first_tab:?string,tabs:list<array{id:string,label:string}>}>}>
     */
    public static function visible(ManifestContext $ctx): array
    {
        $byHub = [];
        foreach (NavigationManifest::entries() as $e) {
            if ($e->editions !== 'both' && $e->editions !== $ctx->edition) {
                continue;
            }
            if (!$ctx->passes($e->switch, $e->ability, $e->gate)) {
                continue;
            }
            $tabs = [];
            foreach (self::sorted($e->tabs) as $tab) {
                if ($ctx->passes($tab->switch, $tab->ability, $tab->gate)) {
                    $tabs[] = ['id' => $tab->id, 'label' => $tab->label];
                }
            }
            if ($e->tabs !== [] && $tabs === []) {
                continue;
            }
            $byHub[$e->hub][] = [
                'id' => $e->id, 'label' => $e->label, 'icon' => $e->icon, 'order' => $e->order, 'pages' => $e->pages,
                'first_tab' => $tabs[0]['id'] ?? null, 'tabs' => count($tabs) > 1 ? $tabs : [],
            ];
        }
        $out = [];
        foreach (NavigationManifest::hubs() as $id => $hub) {
            $entries = $byHub[$id] ?? [];
            if ($entries === []) {
                continue;
            }
            usort($entries, static fn (array $a, array $b): int => [$a['order'], $a['id']] <=> [$b['order'], $b['id']]);
            $out[] = ['id' => $id, 'label' => $hub['label'], 'order' => $hub['order'], 'plain_link' => count($entries) === 1, 'entries' => $entries];
        }

        return $out;
    }

    /**
     * The device tabs this viewer sees for a device of `$kind` (`agent`, `vendor`, `mobile`). `hypervisor_host` tabs need the `hypervisor_host`
     * device fact.
     *
     * @return list<DeviceTab>
     */
    public static function deviceTabs(ManifestContext $ctx, string $kind): array
    {
        $out = [];
        foreach (self::sorted(NavigationManifest::deviceTabs()) as $t) {
            $applies = $t->appliesTo === 'any' || $t->appliesTo === $kind
                || ($t->appliesTo === 'hypervisor_host' && ($ctx->deviceFacts['hypervisor_host'] ?? false));
            if ($applies && $ctx->passes($t->switch, $t->ability, $t->gate)) {
                $out[] = $t;
            }
        }

        return $out;
    }

    /**
     * Old page id => [entry id, tab id|null], for redirects both editions must keep.
     *
     * @return array<string,array{0:string,1:?string}>
     */
    public static function redirects(): array
    {
        $out = [];
        foreach (NavigationManifest::entries() as $e) {
            $out += $e->redirects;
        }

        return $out;
    }

    /**
     * Labels that would appear twice in the visible tree. A hub with one visible entry is a plain link and may share that entry's label; a tab may
     * share its entry's label. The edition's own labels (`reservedLabels`) count as already drawn.
     *
     * @return list<string>
     */
    public static function labelClashes(ManifestContext $ctx): array
    {
        $seen = [];
        foreach ($ctx->reservedLabels as $l) {
            $seen[strtolower($l)] = ($seen[strtolower($l)] ?? 0) + 1;
        }
        foreach (self::visible($ctx) as $hub) {
            if (!$hub['plain_link']) {
                $seen[strtolower($hub['label'])] = ($seen[strtolower($hub['label'])] ?? 0) + 1;
            }
            foreach ($hub['entries'] as $e) {
                $seen[strtolower($e['label'])] = ($seen[strtolower($e['label'])] ?? 0) + 1;
            }
        }
        $dups = [];
        foreach ($seen as $label => $n) {
            if ($n > 1) {
                $dups[] = $label;
            }
        }
        sort($dups);

        return $dups;
    }

    /**
     * @template T of NavTab|DeviceTab
     *
     * @param list<T> $items
     *
     * @return list<T>
     */
    private static function sorted(array $items): array
    {
        usort($items, static fn ($a, $b): int => [$a->order, $a->id] <=> [$b->order, $b->id]);

        return $items;
    }
}
