<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * One sidebar entry inside a hub. `pages` are page ids the edition maps to its own files (several per entry: a detail page highlights the
 * same entry). `redirects` maps an old page id to `[entry id, tab id|null]`, so both editions keep the same old URLs working.
 * `editions` is `both`, `rivetit` or `msp`. Counts and badges are data, not structure, and stay in the edition.
 *
 * @api
 */
final readonly class NavEntry
{
    /**
     * @param list<NavTab>                      $tabs
     * @param list<string>                      $pages
     * @param array<string,array{0:string,1:?string}> $redirects
     */
    public function __construct(
        public string $id,
        public string $hub,
        public string $label,
        public string $icon,
        public int $order = 0,
        public ?string $switch = null,
        public ?string $ability = null,
        public ?string $gate = null,
        public string $editions = 'both',
        public array $tabs = [],
        public array $pages = [],
        public array $redirects = [],
    ) {
    }
}
