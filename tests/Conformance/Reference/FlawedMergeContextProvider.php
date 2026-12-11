<?php

declare(strict_types=1);

namespace RivetCore\Tests\Conformance\Reference;

use RivetCore\Documents\MergeContextProviderInterface;
use RivetCore\Testing\InMemoryMergeContextProvider;

/**
 * The in-memory provider with one named flaw: object (a value that is not plain data), secret (a password key in the data),
 * throws_unknown, empty_unknown (an empty array instead of null), partial (null only when ALL refs are missing),
 * ignores_actor, unlisted_scope (adds a top-level key not in scopes()), unstable (key order changes between calls),
 * no_scopes, bad_scope_name.
 */
final class FlawedMergeContextProvider implements MergeContextProviderInterface
{
    private int $calls = 0;

    public function __construct(private InMemoryMergeContextProvider $inner, private ?string $flaw = null)
    {
    }

    public function scopes(): array
    {
        return match ($this->flaw) {
            'no_scopes' => [],
            'bad_scope_name' => ['Client', 'site'],
            default => $this->inner->scopes(),
        };
    }

    public function context(array $refs, ?int $actorUserId): ?array
    {
        $this->calls++;
        if ($this->flaw === 'ignores_actor') {
            $actorUserId = 5;
        }
        $ctx = $this->inner->context($refs, $actorUserId);
        if ($this->flaw === 'partial' && $ctx === null) {
            $good = [];
            foreach ($refs as $scope => $ref) {
                $one = $this->inner->context([$scope => $ref], $actorUserId);
                if ($one !== null) {
                    $good += $one;
                }
            }

            return $good === [] ? null : $good;
        }
        if ($ctx === null) {
            if ($this->flaw === 'throws_unknown') {
                throw new \RuntimeException('No such record');
            }

            return $this->flaw === 'empty_unknown' ? [] : null;
        }
        foreach ($ctx as $scope => $data) {
            if ($this->flaw === 'object') {
                $ctx[$scope]['created'] = new \DateTimeImmutable('2026-01-01');
            }
            if ($this->flaw === 'secret') {
                $ctx[$scope]['admin_password'] = 'hunter2';
            }
        }
        if ($this->flaw === 'unlisted_scope' && $ctx !== []) {
            $ctx['internal'] = ['x' => 1];
        }
        if ($this->flaw === 'unstable' && $ctx !== [] && $this->calls % 2 === 0) {
            $ctx = array_reverse($ctx, true);
            foreach ($ctx as $scope => $data) {
                $ctx[$scope] = array_reverse($data, true);
            }
        }

        return $ctx;
    }
}
