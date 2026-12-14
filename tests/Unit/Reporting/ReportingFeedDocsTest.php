<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Reporting;

use PHPUnit\Framework\TestCase;
use RivetCore\Reporting\Feed\ReportingFeed;
use RivetCore\Reporting\Feed\ReportingTokens;

/** Structural checks of docs/reporting/openapi-feed.yaml and FEED.md against the code (no YAML parser). */
final class ReportingFeedDocsTest extends TestCase
{
    private string $yaml = '';
    private string $md = '';
    private string $src = '';

    protected function setUp(): void
    {
        $root = dirname(__DIR__, 3);
        $this->yaml = (string) file_get_contents($root . '/docs/reporting/openapi-feed.yaml');
        $this->md = (string) file_get_contents($root . '/docs/reporting/FEED.md');
        foreach (glob($root . '/src/Reporting/Feed/*.php') ?: [] as $f) {
            $this->src .= (string) file_get_contents($f);
        }
    }

    public function testTheSpecIsOpenApi31WithBothPathsAndEveryReferenceResolves(): void
    {
        $this->assertStringStartsWith("openapi: 3.1.0\n", $this->yaml);
        $this->assertMatchesRegularExpression('#^  /:$#m', $this->yaml);
        $this->assertMatchesRegularExpression('#^  /\{view\}:$#m', $this->yaml);
        preg_match_all('~\#/components/(\w+)/(\w+)~', $this->yaml, $m, PREG_SET_ORDER);
        $this->assertNotEmpty($m);
        foreach ($m as [, $kind, $name]) {
            $this->assertMatchesRegularExpression('/^    ' . preg_quote($name, '/') . ':/m', $this->yaml, "#/components/$kind/$name is not defined");
        }
    }

    public function testEveryErrorCodeTheCodeEmitsIsInTheEnumAndTheGuide(): void
    {
        $this->assertSame(1, preg_match('/code:\n\s+type: string\n\s+enum: \[(.*?)\]/s', $this->yaml, $m));
        $enum = array_map('trim', explode(',', $m[1]));
        preg_match_all("/new ApiError\\(\\d+, '([a-z_]+)'/", $this->src, $codes);
        $this->assertNotEmpty($codes[1]);
        foreach (array_unique($codes[1]) as $code) {
            $this->assertContains($code, $enum, $code);
            $this->assertStringContainsString("`$code`", $this->md, $code);
        }
    }

    public function testTheNumbersInTheProseAreTheCodesValues(): void
    {
        $this->assertSame(10000, ReportingFeed::MAX_LIMIT);
        $this->assertSame(31, ReportingFeed::HOT_MAX_SPAN_DAYS);
        $this->assertSame(5000, ReportingFeed::MAX_SCOPE_IDS);
        $this->assertSame(365, ReportingTokens::MAX_VALID_DAYS);
        $this->assertSame(600, ReportingTokens::MAX_RATE_PER_MIN);
        $this->assertStringContainsString('maximum: 10000', $this->yaml);
        $this->assertStringContainsString('31 days', $this->md);
        $this->assertStringContainsString('5 000', $this->md);
        $this->assertStringContainsString('365 days', $this->md);
        foreach (ReportingFeed::PARAMS as $p) {
            $this->assertStringContainsString('name: ' . $p, $this->yaml, $p);
        }
    }

    public function testThePowerQuerySampleIsBalancedAndUsesRelativePath(): void
    {
        $m = (string) file_get_contents(dirname(__DIR__, 3) . '/docs/reporting/samples/power-query/feed/rpt_devices.pq');
        $bare = (string) preg_replace('~"(?:[^"]|"")*"~', '""', implode("\n", array_filter(explode("\n", $m), static fn (string $l): bool => !str_starts_with($l, '//'))));
        foreach (['()' => ['(', ')'], '[]' => ['[', ']'], '{}' => ['{', '}']] as [$o, $c]) {
            $this->assertSame(substr_count($bare, $o), substr_count($bare, $c), "$o$c");
        }
        $this->assertStringContainsString('RelativePath', $m);
        $this->assertStringContainsString('NOT VERIFIED', $m);
    }
}
