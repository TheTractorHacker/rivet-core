<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\ClamAv;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\ClamAv\ScanResult;

final class ScanResultTest extends TestCase
{
    public function testParsesAndCleans(): void
    {
        $r = ScanResult::fromReport(json_encode(['v' => 1, 'ok' => true, 'scanner' => 'clamdscan', 'scanned_files' => 40, 'infected_files' => 0, 'error_files' => 2, 'truncated' => false,
            'started_at' => '2026-12-16T10:00:00Z', 'ended_at' => '2026-12-16T10:05:00Z',
            'findings' => [['path' => "/h/a\nb", 'threat' => 'Eicar'], ['path' => '/h/c', 'threat' => ''], ['path' => 5, 'threat' => 'x'], 'junk']]));
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertSame('clamdscan', $r->scanner);
        $this->assertSame([['path' => '/h/a b', 'threat' => 'Eicar']], $r->findings);
        $this->assertSame(1, $r->infectedFiles, 'never fewer than the findings listed');
        $this->assertSame('infected', $r->state());
        $this->assertSame('2026-12-16T10:05:00+00:00', $r->endedAt?->format('c'));
    }

    public function testCleanScan(): void
    {
        $r = ScanResult::fromReport('{"ok":true,"scanner":"x","scanned_files":3,"findings":[]}');
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertSame('clean', $r->state());
        $this->assertSame('clamscan', $r->scanner, 'an unknown scanner name is not kept');
    }

    public function testFailuresAreCodes(): void
    {
        $this->assertSame('unreadable', ScanResult::fromReport('nope'));
        $this->assertSame('unreadable', ScanResult::fromReport('[1]'));
        $this->assertSame('not_installed', ScanResult::fromReport('{"ok":false,"detail":"not_installed"}'));
        $this->assertSame('scan_failed', ScanResult::fromReport('{"ok":false}'));
        $this->assertSame('unreadable', ScanResult::fromReport('{"ok":true,"findings":"x"}'));
    }

    public function testBadTimesAndCountsAreDropped(): void
    {
        $r = ScanResult::fromReport('{"ok":true,"scanned_files":-5,"infected_files":"9","started_at":"yesterday","findings":[]}');
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertSame(0, $r->scannedFiles);
        $this->assertSame(0, $r->infectedFiles);
        $this->assertNull($r->startedAt);
    }
}
