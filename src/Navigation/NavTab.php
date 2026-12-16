<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * One tab of a navigation entry. `switch` is a module switch id (a Core RMM feature or an edition module key), `ability` an
 * ability string the context's ability callable understands, `gate` an opaque edition key answered by the context's gate callable
 * (for example `assets.level3`). All three are optional and all must pass.
 *
 * @api
 */
final readonly class NavTab
{
    public function __construct(
        public string $id,
        public string $label,
        public int $order = 0,
        public ?string $switch = null,
        public ?string $ability = null,
        public ?string $gate = null,
    ) {
    }
}
