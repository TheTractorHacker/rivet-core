<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Job\JobService;

/** The bounds of the per-value job output redaction: many colliding keys, many values, deep nesting and long strings stay far under a second. */
final class SanitizeJsonOutputTest extends TestCase
{
    private const CAP = 262144;
    private const EXEMPT = ['path', 'original_path', 'sha256'];

    public function testKeysThatAllMaskToTheSameTextKeepTheFirstTwentyAndAMarker(): void
    {
        $doc = [];
        for ($i = 0; $i < 8000; $i++) {
            $doc[sprintf('AKIA%016d', $i)] = $i;
        }
        $t = microtime(true);
        [$out] = JobService::sanitizeJsonOutput((string) json_encode($doc), self::CAP, true, self::EXEMPT);
        $this->assertLessThan(0.5, microtime(true) - $t);
        $r = json_decode($out, true);
        $this->assertIsArray($r);
        $this->assertSame(21, count($r), '20 masked keys and the marker');
        $this->assertArrayHasKey('[REDACTED]', $r);
        $this->assertArrayHasKey('[REDACTED]_2', $r);
        $this->assertArrayHasKey('[REDACTED]_20', $r);
        $this->assertArrayNotHasKey('[REDACTED]_21', $r);
        $this->assertSame(7980, $r['_redaction_dropped']);
        $this->assertStringNotContainsString('AKIA', $out);
    }

    /** @return array<string,array{string}> */
    public static function heavy(): array
    {
        $strings = array_map(static fn (int $i): array => ['path' => '/a/' . $i, 'threat' => 'T' . $i, 'x' => 'v' . $i], range(1, 4000));

        return [
            'many small values' => [(string) json_encode(['findings' => $strings])],
            'deep' => [str_repeat('{"a":', 30) . '"password=x"' . str_repeat('}', 30)],
            'long strings' => [(string) json_encode(array_fill(0, 8, str_repeat('://a:', 4000)))],
            'one huge string' => [(string) json_encode(['x' => str_repeat('password=', 28000)])],
            'long keys' => ['{' . implode(',', array_map(static fn (int $i): string => '"' . str_repeat('k', 180) . $i . '":1', range(1, 1200))) . '}'],
            'secret words' => [(string) json_encode(array_map(static fn (int $i): string => 'password=x password=y password=z', range(1, 5500)))],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('heavy')]
    public function testTheLargestAcceptedOutputIsRedactedInWellUnderASecond(string $json): void
    {
        $this->assertLessThanOrEqual(self::CAP, strlen($json));
        $t = microtime(true);
        [$out] = JobService::sanitizeJsonOutput($json, self::CAP, true, self::EXEMPT);
        $this->assertLessThan(0.5, microtime(true) - $t);
        $this->assertStringNotContainsString('password=x', $out);
    }

    public function testAValueUnderASecretNamedKeyIsMaskedAndExemptFieldsStay(): void
    {
        [$out] = JobService::sanitizeJsonOutput('{"password":"x","n":{"token":[1,2]},"path":"/tmp/password=a"}', self::CAP, true, self::EXEMPT);
        $this->assertSame(['password' => '[REDACTED]', 'n' => ['token' => '[REDACTED]'], 'path' => '/tmp/password=a'], json_decode($out, true));
    }
}
