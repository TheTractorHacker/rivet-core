<?php

declare(strict_types=1);

namespace RivetCore\Testing;

use PHPUnit\Framework\TestCase;
use RivetCore\Documents\Merge;
use RivetCore\Documents\MergeContextProviderInterface;

/**
 * Conformance kit for {@see MergeContextProviderInterface}. The edition seeds one record per scope it supplies
 * ({@see self::seed()}); the case then checks the contract the document engine relies on.
 *
 * Checks: scopes() is a non-empty list of unique lowercase names; no refs gives an empty array; a seeded record comes back as an
 * array under its scope name and only scopes the provider listed appear; the data is plain (scalars, null, arrays), JSON
 * encodable, with no key or value that looks like a secret; an unknown record is null (never an exception, never a partial
 * answer, whichever scope it is in); unknown scopes in the refs are ignored; the same call gives the same array twice; an
 * actor who may not see the record gets null, the same answer as for a missing one (when {@see self::strangerActorId()} gives one);
 * and the answer can be merged (every key is a valid path segment).
 *
 * It only reads. Seed through the edition's own tables in {@see self::seed()}.
 *
 * @api
 */
abstract class MergeContextProviderConformanceTestCase extends TestCase
{
    use UntypedValues;

    abstract protected function provider(): MergeContextProviderInterface;

    /**
     * Create one record in the edition for the scope and return its reference (the value the provider expects in refs). The
     * record must be visible to {@see self::actorUserId()}.
     */
    abstract protected function seed(string $scope): int|string;

    /** A reference of this scope that does not exist and never will. */
    protected function missingRef(string $scope): int|string
    {
        return 2147483000;
    }

    /** The person documents are made for in these tests (null = no user, if the edition allows records for that). */
    protected function actorUserId(): ?int
    {
        return null;
    }

    /** Someone who must NOT see seeded records, or null when the edition has no such notion (the test is skipped). */
    protected function strangerActorId(): ?int
    {
        return null;
    }

    public function testScopesAreAValidUniqueList(): void
    {
        $scopes = self::untyped($this->provider()->scopes());
        $this->assertIsArray($scopes);
        $this->assertNotSame([], $scopes, 'a provider supplies at least one scope');
        $this->assertTrue(array_is_list($scopes));
        $this->assertSame(array_values(array_unique($scopes)), $scopes, 'scope names are unique');
        foreach ($scopes as $s) {
            $this->assertIsString($s);
            $this->assertMatchesRegularExpression('/^[a-z][a-z0-9_]*$/D', $s);
        }
    }

    public function testNoRefsGivesAnEmptyArray(): void
    {
        $this->assertSame([], self::untyped($this->provider()->context([], $this->actorUserId())));
    }

    public function testASeededRecordComesBackUnderItsScope(): void
    {
        foreach ($this->provider()->scopes() as $scope) {
            $ref = $this->seed($scope);
            $ctx = self::untyped($this->provider()->context([$scope => $ref], $this->actorUserId()));
            $this->assertIsArray($ctx, "scope $scope");
            $this->assertArrayHasKey($scope, $ctx);
            $this->assertIsArray($ctx[$scope], "scope $scope is an array of fields");
            $this->assertEmpty(array_diff(array_keys($ctx), $this->provider()->scopes()), 'only listed scopes appear');
        }
    }

    public function testTheDataIsPlainAndHoldsNoSecret(): void
    {
        foreach ($this->provider()->scopes() as $scope) {
            $ctx = self::untyped($this->provider()->context([$scope => $this->seed($scope)], $this->actorUserId()));
            $this->assertIsArray($ctx);
            $this->assertPlain($ctx, $scope);
            $this->assertNotFalse(json_encode($ctx), "scope $scope is JSON encodable");
        }
    }

    public function testAnUnknownRecordIsNullNotAnException(): void
    {
        foreach ($this->provider()->scopes() as $scope) {
            $this->assertNull(self::untyped($this->provider()->context([$scope => $this->missingRef($scope)], $this->actorUserId())), "scope $scope");
        }
    }

    public function testOneMissingRecordMakesTheWholeAnswerNullEvenWhenAnotherExists(): void
    {
        $scopes = $this->provider()->scopes();
        $first = $this->firstScope();
        $second = $scopes[1] ?? $first;
        $refs = [$first => $this->seed($first), $second => $this->missingRef($second)];
        $this->assertNull(self::untyped($this->provider()->context($refs, $this->actorUserId())), 'no half-filled context');
    }

    public function testUnknownScopesInTheRefsAreIgnored(): void
    {
        $scope = $this->firstScope();
        $ref = $this->seed($scope);
        $with = self::untyped($this->provider()->context([$scope => $ref, 'no_such_scope' => 1], $this->actorUserId()));
        $without = self::untyped($this->provider()->context([$scope => $ref], $this->actorUserId()));
        $this->assertSame($without, $with);
        $this->assertArrayNotHasKey('no_such_scope', (array) $with);
    }

    public function testTheSameCallGivesTheSameAnswer(): void
    {
        $scope = $this->firstScope();
        $refs = [$scope => $this->seed($scope)];
        $this->assertSame(
            self::untyped($this->provider()->context($refs, $this->actorUserId())),
            self::untyped($this->provider()->context($refs, $this->actorUserId()))
        );
    }

    public function testAnActorWhoMayNotSeeTheRecordGetsTheSameAnswerAsForAMissingOne(): void
    {
        $stranger = $this->strangerActorId();
        if ($stranger === null) {
            $this->markTestSkipped('This edition has no actor that is refused seeded records.');
        }
        foreach ($this->provider()->scopes() as $scope) {
            $this->assertNull(self::untyped($this->provider()->context([$scope => $this->seed($scope)], $stranger)), "scope $scope");
        }
    }

    public function testTheAnswerCanBeMerged(): void
    {
        $scope = $this->firstScope();
        $ctx = $this->provider()->context([$scope => $this->seed($scope)], $this->actorUserId());
        $this->assertIsArray($ctx);
        $this->assertKeysMergeable($ctx);
        $r = Merge::render('{{#if ' . $scope . '}}ok{{/if}}', $ctx);
        $this->assertSame('ok', $r->output);
    }

    private function firstScope(): string
    {
        $scopes = $this->provider()->scopes();
        $this->assertNotSame([], $scopes, 'a provider supplies at least one scope');

        return (string) reset($scopes);
    }

    /** @param array<mixed> $data */
    private function assertPlain(array $data, string $path): void
    {
        foreach ($data as $k => $v) {
            $here = $path . '.' . $k;
            if (is_string($k) && preg_match('/password|passwd|secret|token|api_?key|private_?key|credential/i', $k) === 1) {
                $this->fail("$here looks like a secret field; documents carry references, never secret values");
            }
            if (is_array($v)) {
                $this->assertPlain($v, $here);
            } else {
                $this->assertTrue($v === null || is_scalar($v), "$here is not plain data (" . get_debug_type($v) . ')');
            }
        }
    }

    /** @param array<mixed> $data */
    private function assertKeysMergeable(array $data): void
    {
        foreach ($data as $k => $v) {
            $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/D', (string) $k, 'a key a template path can reach');
            if (is_array($v)) {
                $this->assertKeysMergeable($v);
            }
        }
    }
}
