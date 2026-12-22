<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit;

use PHPUnit\Framework\TestCase;

/** scripts/check-release-heading.php: a tag needs a matching first numbered heading in CHANGELOG.md. */
final class ReleaseHeadingCheckTest extends TestCase
{
    private const SCRIPT = __DIR__ . '/../../scripts/check-release-heading.php';

    /** @return array{0: int, 1: string} */
    private function check(string $tag, string $changelog): array
    {
        $file = tempnam(sys_get_temp_dir(), 'chg');
        file_put_contents($file, $changelog);
        try {
            $p = proc_open([PHP_BINARY, self::SCRIPT, $tag, $file], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
            return [proc_close($p), $out];
        } finally {
            unlink($file);
        }
    }

    public function testTheMatchingHeadingPasses(): void
    {
        [$code] = $this->check('v1.0.0-rc.91', "# Changelog\n\n## [Unreleased]\n\n## 1.0.0-rc.91\n\n- x\n\n## 1.0.0-rc.90\n");
        $this->assertSame(0, $code);
    }

    public function testTheBracketFormPasses(): void
    {
        [$code] = $this->check('v1.0.0', "## [Unreleased]\n\n## [1.0.0] - 2026\n");
        $this->assertSame(1, $code, 'extra text after the version is not an exact heading');
        [$code] = $this->check('v1.0.0', "## [Unreleased]\n\n## [1.0.0]\n\n## [0.9.0]\n");
        $this->assertSame(0, $code);
        [$code] = $this->check('1.0.0', "## [1.0.0]\n");
        $this->assertSame(0, $code, 'a tag without the v is accepted');
    }

    public function testAMissingHeadingFails(): void
    {
        [$code, $out] = $this->check('v1.0.1', "# Changelog\n\n## [Unreleased]\n\n- later\n");
        $this->assertSame(1, $code);
        $this->assertStringContainsString('no numbered heading', $out);
    }

    public function testAnOlderHeadingFirstFails(): void
    {
        [$code, $out] = $this->check('v1.0.0-rc.92', "## [Unreleased]\n\n## 1.0.0-rc.91\n\n## 1.0.0-rc.92\n");
        $this->assertSame(1, $code, 'the matching heading must be the first one, not just present');
        $this->assertStringContainsString('1.0.0-rc.91', $out);
        [$code] = $this->check('v1.0.0', "## [1.0.0-rc.5]\n\n## [1.0.0]\n");
        $this->assertSame(1, $code);
    }

    public function testAPrefixOfTheVersionIsNotAMatch(): void
    {
        [$code] = $this->check('v1.0.0-rc.9', "## 1.0.0-rc.91\n");
        $this->assertSame(1, $code);
    }
}
