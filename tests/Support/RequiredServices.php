<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use PHPUnit\Framework\Assert;
use PHPUnit\Framework\TestCase;

/**
 * Decides whether a missing test service (throwaway Redis, scratch database) skips a test or fails it.
 * Locally a missing service skips, so `vendor/bin/phpunit` still runs without docker. In CI (CI=true, which GitHub Actions sets) or with
 * RIVETCORE_TEST_REQUIRE_SERVICES=1, a missing service FAILS, so a whole transcript suite cannot go quiet and hide a regression (issue #133).
 * Set RIVETCORE_TEST_REQUIRE_SERVICES=0 to force skipping even in CI.
 */
final class RequiredServices
{
    public static function strict(): bool
    {
        $explicit = getenv('RIVETCORE_TEST_REQUIRE_SERVICES');
        if ($explicit !== false && $explicit !== '') {
            return $explicit === '1';
        }
        $ci = getenv('CI');

        return $ci !== false && in_array(strtolower($ci), ['1', 'true'], true);
    }

    /** Skip locally, fail in strict mode. */
    public static function unavailable(TestCase $test, string $why): void
    {
        if (self::strict()) {
            Assert::fail('Required test service is unavailable: ' . $why . ' (strict mode: CI or RIVETCORE_TEST_REQUIRE_SERVICES=1; see CONTRIBUTING.md)');
        }
        $test->markTestSkipped($why);
    }
}
