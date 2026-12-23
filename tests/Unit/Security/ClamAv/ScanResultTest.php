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

    public function testANumberOfFilesTheScannerDidNotStateIsNotZero(): void
    {
        foreach (['{"ok":true,"scanner":"clamdscan","findings":[]}' => false, '{"ok":true,"scanner":"clamdscan","scanned_files":0,"findings":[]}' => false,
            '{"ok":true,"scanner":"clamscan","scanned_files":0,"findings":[]}' => true, '{"ok":true,"scanner":"clamscan","scanned_files":7,"findings":[]}' => true] as $report => $reported) {
            $r = ScanResult::fromReport($report);
            $this->assertInstanceOf(ScanResult::class, $r);
            $this->assertSame([$reported, 'clean'], [$r->scannedReported, $r->state()], $report);
        }
    }

    public function testBadTimesAndCountsAreDropped(): void
    {
        $r = ScanResult::fromReport('{"ok":true,"scanned_files":-5,"infected_files":"9","started_at":"yesterday","findings":[]}');
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertSame(0, $r->scannedFiles);
        $this->assertSame(0, $r->infectedFiles);
        $this->assertNull($r->startedAt);
        $this->assertTrue($r->findingsAmbiguous, 'a count that cannot be read is never read as clean');
        $this->assertSame('infected', $r->state());
    }

    private const H = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

    public function testOldAgentReportHasNoNewFieldsAndNothingUnlisted(): void
    {
        $r = ScanResult::fromReport('{"v":1,"ok":true,"scanner":"clamscan","scanned_files":9,"infected_files":1,"findings":[{"path":"/h/a","threat":"Eicar"}]}');
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertSame([['path' => '/h/a', 'threat' => 'Eicar']], $r->findings, 'an entry of an older agent has exactly path and threat');
        $this->assertFalse($r->findingsAmbiguous);
        $this->assertFalse($r->unlistedDetections());
        $this->assertSame(0, $r->unlistedCount());
        $this->assertSame([], $r->confirmedFindings(), 'an agent from before the proof confirms nothing');
        $this->assertCount(1, $r->unprovenFindings());
        $this->assertSame([], $r->unverifiedFindings());
    }

    public function testUnverifiedFindingIsKeptAndMarkedNeverConfirmed(): void
    {
        $r = ScanResult::fromReport(json_encode(['ok' => true, 'scanned_files' => 3, 'infected_files' => 2, 'findings' => [
            ['path' => '/h/ok', 'threat' => 'A', 'sha256' => strtoupper(self::H), 'verified' => true],
            ['path' => "/h/x\ny", 'threat' => 'B', 'unverified' => true, 'sha256' => 'nothex'],
            ['path' => '/h/z', 'threat' => 'C', 'unverified' => 'yes'],
        ]]));
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertCount(3, $r->findings, 'an unverified finding is never dropped');
        $this->assertSame([['path' => '/h/ok', 'threat' => 'A', 'verified' => true, 'sha256' => self::H]], $r->confirmedFindings());
        $u = $r->unverifiedFindings();
        $this->assertCount(2, $u);
        $this->assertSame('/h/x y', $u[0]['path']);
        $this->assertTrue($u[0]['unverified']);
        $this->assertArrayNotHasKey('sha256', $u[0], 'a hash that is not 64 hex characters is dropped');
        $this->assertTrue($u[1]['unverified'], 'anything but false is read as unverified');
    }

    public function testAmbiguousFlagMeansDetectionsEvenWithoutAList(): void
    {
        $r = ScanResult::fromReport('{"ok":true,"scanned_files":5,"infected_files":0,"findings_ambiguous":true,"findings":[]}');
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertTrue($r->findingsAmbiguous);
        $this->assertTrue($r->unlistedDetections());
        $this->assertSame('infected', $r->state(), 'a flagged scan is never reported clean');
        $this->assertSame(0, $r->unlistedCount());
        $this->assertFalse(ScanResult::fromReport('{"ok":true,"findings_ambiguous":false,"findings":[]}')->findingsAmbiguous);
    }

    public function testInfectedCountAboveTheListIsUnlisted(): void
    {
        $r = ScanResult::fromReport('{"ok":true,"scanned_files":5,"infected_files":4,"truncated":true,"findings":[{"path":"/a","threat":"T"}]}');
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertTrue($r->unlistedDetections());
        $this->assertSame(3, $r->unlistedCount());
    }

    public function testAnUnverifiedEntryLosesCharactersThatReorderOrHideText(): void
    {
        $r = ScanResult::fromReport(json_encode(['ok' => true, 'infected_files' => 2, 'findings' => [
            ['path' => "/h/a\u{202E}gnp.exe", 'threat' => "T\u{200B}x", 'unverified' => true],
            ['path' => "/h/b\u{202E}c", 'threat' => 'T'],
        ]]));
        $this->assertSame('/h/agnp.exe', $r->findings[0]['path']);
        $this->assertSame('Tx', $r->findings[0]['threat']);
        $this->assertSame("/h/b\u{202E}c", $r->findings[1]['path'], 'an entry of the old shape is cleaned exactly as before');
    }

    /** @return array<string,array{mixed}> */
    public static function badCounts(): array
    {
        return ['negative' => [-1], 'huge' => [99999999999999999999], 'over limit' => [2000000001], 'string' => ['3'], 'float' => [1.5], 'bool' => [true], 'array' => [[1]]];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('badCounts')]
    public function testACountThatIsNotAWholeNumberNeverReadsAsClean(mixed $bad): void
    {
        foreach (['scanned_files', 'infected_files', 'error_files'] as $k) {
            $r = ScanResult::fromReport(json_encode(['ok' => true, $k => $bad, 'findings' => []]));
            $this->assertInstanceOf(ScanResult::class, $r);
            $this->assertTrue($r->unlistedDetections(), $k);
            $this->assertSame('infected', $r->state(), $k);
        }
    }

    public function testTheProofOfAnAgentIsKeptOnlyWhenTrueAndNeverWithTheUnverifiedFlag(): void
    {
        $r = ScanResult::fromReport(json_encode(['ok' => true, 'infected_files' => 4, 'findings' => [
            ['path' => '/a', 'threat' => 'T', 'verified' => true], ['path' => '/b', 'threat' => 'T', 'verified' => 'yes'],
            ['path' => '/c', 'threat' => 'T', 'verified' => true, 'unverified' => true], ['path' => '/d', 'threat' => 'T'],
        ]]));
        $this->assertSame(['/a'], array_column($r->confirmedFindings(), 'path'));
        $this->assertSame(['/b', '/d'], array_column($r->unprovenFindings(), 'path'));
        $this->assertSame(['/c'], array_column($r->unverifiedFindings(), 'path'));
    }

    public function testEntriesCutAtTheLimitWithoutACountFlagTheScan(): void
    {
        $list = [];
        for ($i = 0; $i < 501; $i++) {
            $list[] = ['path' => '/a/' . $i, 'threat' => 'T'];
        }
        $r = ScanResult::fromReport(json_encode(['ok' => true, 'findings' => $list]));
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertTrue($r->findingsAmbiguous);
        $r = ScanResult::fromReport(json_encode(['ok' => true, 'infected_files' => 501, 'findings' => $list]));
        $this->assertFalse($r->findingsAmbiguous, 'a count is there: the number beyond the list is known');
        $this->assertSame(1, $r->unlistedCount());
    }

    public function testAReportThatCarriesTheRedactionDroppedMarkerIsAmbiguous(): void
    {
        $r = ScanResult::fromReport(json_encode(['ok' => true, 'scanned_files' => 5, 'infected_files' => 0, 'findings' => [], '_redaction_dropped' => 7]));
        $this->assertInstanceOf(ScanResult::class, $r);
        $this->assertTrue($r->findingsAmbiguous);
        $this->assertSame('infected', $r->state());
    }

    public function testVerificationIsAFixedCode(): void
    {
        foreach (['complete', 'partial', 'failed', 'time_ran_out'] as $v) {
            $r = ScanResult::fromReport(['ok' => true, 'findings' => [], 'verification' => $v]);
            $this->assertInstanceOf(ScanResult::class, $r);
            $this->assertSame($v, $r->verification);
        }
        foreach ([null, 'nonsense', 5, ['complete'], 'complete '] as $v) {
            $r = ScanResult::fromReport(['ok' => true, 'findings' => [], 'verification' => $v]);
            $this->assertSame('', $r->verification, 'free text is never kept');
        }
        $this->assertSame('', ScanResult::fromReport(['ok' => true, 'findings' => []])->verification);
    }
}
