<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use RivetCore\Documents\MergeContextProviderInterface;

/**
 * A {@see MergeContextProviderInterface} over records held in memory, for tests of document code and as the reference adapter of
 * {@see MergeContextProviderConformanceTestCase}.
 *
 * Records are added per scope and id: `$p->add('client', 7, ['name' => 'Acme'])`. A record can be limited to some actors with
 * `$allowedActors`; null means everyone, an empty list means nobody.
 *
 * @api
 */
final class InMemoryMergeContextProvider implements MergeContextProviderInterface
{
    /** @var array<string,array<string,array{data:array<string,mixed>,actors:list<int>|null}>> */
    private array $records = [];

    /** @param list<string> $scopes */
    public function __construct(private array $scopes = ['client', 'site', 'asset', 'project', 'quote'])
    {
    }

    /**
     * @param array<string,mixed> $data
     * @param list<int>|null $allowedActors
     */
    public function add(string $scope, int|string $id, array $data, ?array $allowedActors = null): void
    {
        $this->records[$scope][(string) $id] = ['data' => $data, 'actors' => $allowedActors];
    }

    public function scopes(): array
    {
        return $this->scopes;
    }

    public function context(array $refs, ?int $actorUserId): ?array
    {
        $out = [];
        foreach ($this->scopes as $scope) {
            if (!array_key_exists($scope, $refs)) {
                continue;
            }
            $rec = $this->records[$scope][(string) $refs[$scope]] ?? null;
            if ($rec === null || ($rec['actors'] !== null && ($actorUserId === null || !in_array($actorUserId, $rec['actors'], true)))) {
                return null;
            }
            $out[$scope] = $rec['data'];
        }

        return $out;
    }
}
