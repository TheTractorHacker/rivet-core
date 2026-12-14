<?php

declare(strict_types=1);

namespace RivetCore\Tests\Conformance;

use RivetCore\Documents\MergeContextProviderInterface;
use RivetCore\Testing\InMemoryMergeContextProvider;
use RivetCore\Testing\MergeContextProviderConformanceTestCase;
use RivetCore\Tests\Conformance\Reference\FlawedMergeContextProvider;

/** The kit against the in-memory provider (and the harness target for the context-provider mutants). */
final class MergeContextProviderKitTest extends MergeContextProviderConformanceTestCase
{
    use Flaw;

    private ?InMemoryMergeContextProvider $inner = null;
    private ?FlawedMergeContextProvider $provider = null;
    private int $next = 100;

    protected function provider(): MergeContextProviderInterface
    {
        $this->inner ??= new InMemoryMergeContextProvider();

        return $this->provider ??= new FlawedMergeContextProvider($this->inner, self::$flaw);
    }

    protected function seed(string $scope): int|string
    {
        $this->provider();
        $id = $this->next++;
        $this->inner?->add($scope, $id, ['name' => ucfirst($scope) . ' ' . $id, 'lines' => [['n' => 'a'], ['n' => 'b']], 'active' => true, 'note' => null], [5]);

        return $id;
    }

    protected function actorUserId(): ?int
    {
        return 5;
    }

    protected function strangerActorId(): ?int
    {
        return 6;
    }
}
