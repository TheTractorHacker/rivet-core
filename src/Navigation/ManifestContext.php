<?php

declare(strict_types=1);

namespace RivetCore\Navigation;

/**
 * What the edition knows about the current viewer, handed to {@see Navigation}. The manifest mirrors permission checks for DRAWING; it never
 * replaces them: the edition still checks on every request.
 *
 * - `$switches`: the enabled module switch ids (Core RMM features and edition module keys).
 * - `$ability`: `fn(string $ability): bool`.
 * - `$gate`: `fn(string $key): bool` for edition-only conditions (module level, administrator, integration on).
 * - `$reservedLabels`: labels the edition draws itself (its own sections and sub-groups), so a clash is caught by {@see Navigation::labelClashes()}.
 * - `$deviceFacts`: facts about the current device for data-dependent tabs, for example `['hypervisor_host' => true]`.
 *
 * @api
 */
final class ManifestContext
{
    /** @var array<string,true> */
    private array $on;

    /**
     * @param list<string>                $switches
     * @param \Closure(string):bool       $ability
     * @param \Closure(string):bool       $gate
     * @param list<string>                $reservedLabels
     * @param array<string,bool>          $deviceFacts
     */
    public function __construct(
        public readonly string $edition,
        array $switches,
        private \Closure $ability,
        private \Closure $gate,
        public readonly array $reservedLabels = [],
        public readonly array $deviceFacts = [],
    ) {
        $this->on = array_fill_keys($switches, true);
    }

    public function passes(?string $switch, ?string $ability, ?string $gate): bool
    {
        return ($switch === null || isset($this->on[$switch]))
            && ($ability === null || ($this->ability)($ability))
            && ($gate === null || ($this->gate)($gate));
    }

    public function hasSwitch(string $switch): bool
    {
        return isset($this->on[$switch]);
    }
}
