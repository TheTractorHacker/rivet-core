<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\StorageScan;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Remote\RemoteJobTypes;
use RivetCore\Rmm\Remote\RemoteProtocol;
use RivetCore\Rmm\StorageScan\StorageScanProtocol;
use RivetCore\Rmm\StorageScan\StorageScanService;
use RivetCore\Rmm\StorageScan\StorageTrend;

/** The strict parameters of the storage_scan job, the sanitiser of what an agent reports and the trend arithmetic. */
final class StorageScanRulesTest extends TestCase
{
    public function testWireNamesAndToolJobRules(): void
    {
        $this->assertSame('storage_scan', StorageScanProtocol::JOB);
        $this->assertLessThanOrEqual(20, strlen(StorageScanProtocol::JOB));
        $this->assertSame('remote:storage', RemoteProtocol::capabilityFor('storage_scan'));
        $this->assertTrue(RemoteProtocol::isToolJob('storage_scan'), 'the output lists paths: only rmm.remote.manage may read it');
        $this->assertNotContains('storage_scan', RemoteProtocol::JOB_TYPES, 'the frozen list does not move');
    }

    public function testDefaultsAndNormalisation(): void
    {
        $this->assertSame([[], null], RemoteJobTypes::storageScan([]));
        $this->assertSame([['depth' => 3, 'top_dirs' => 10, 'top_files' => 0, 'budget_s' => 60, 'mounts' => ['/', '/var']], null],
            RemoteJobTypes::storageScan(['budget_s' => 60, 'mounts' => ['/', '/var', '/'], 'top_files' => 0, 'top_dirs' => 10, 'depth' => 3]));
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function bad(): iterable
    {
        yield 'unknown key' => [['path' => '/etc']];
        yield 'depth 0' => [['depth' => 0]];
        yield 'depth 5' => [['depth' => 5]];
        yield 'depth string' => [['depth' => '2']];
        yield 'depth float' => [['depth' => 2.0]];
        yield 'top_dirs 0' => [['top_dirs' => 0]];
        yield 'top_dirs 101' => [['top_dirs' => 101]];
        yield 'top_files -1' => [['top_files' => -1]];
        yield 'budget 4' => [['budget_s' => 4]];
        yield 'budget 1801' => [['budget_s' => 1801]];
        yield 'mounts string' => [['mounts' => '/']];
        yield 'mounts object' => [['mounts' => ['a' => '/']]];
        yield 'mounts 17' => [['mounts' => array_map(static fn (int $i): string => "/m$i", range(1, 17))]];
        yield 'mount control' => [['mounts' => ["/a\nb"]]];
        yield 'mount empty' => [['mounts' => ['']]];
        yield 'mount int' => [['mounts' => [5]]];
        yield 'mount long' => [['mounts' => ['/' . str_repeat('a', 1001)]]];
    }

    /** @param array<string,mixed> $p */
    #[DataProvider('bad')]
    public function testHostileParametersAreRefused(array $p): void
    {
        $this->assertNotNull(RemoteJobTypes::storageScan($p)[1]);
    }

    public function testSanitizeKeepsOnlyKnownCleanFields(): void
    {
        $r = StorageScanService::sanitize(['v' => 1, 'ok' => true, 'scanned_at' => '2026-12-01T10:00:00Z', 'depth' => 2, 'complete' => true, 'secret_extra' => 'x', 'volumes' => [
            ['mount' => '/', 'fs' => 'ext4', 'total_bytes' => 100, 'free_bytes' => 40, 'status' => 'ok', 'scanned_bytes' => 60, 'evil' => 1, 'dirs' => [
                ['path' => '/var', 'bytes' => 50, 'files' => 3, 'x' => 1],
                ['path' => "/var/bad\nname", 'bytes' => 1, 'files' => 1],
                ['path' => "/var/\xff\xfe", 'bytes' => 1, 'files' => 1],
                ['path' => '/srv/password=hunter2', 'bytes' => 9, 'files' => 1],
                ['path' => '/' . str_repeat('a', 1001), 'bytes' => 1, 'files' => 1],
                ['path' => '/neg', 'bytes' => -5, 'files' => 'many'],
            ], 'files' => [['path' => '/var/big.iso', 'bytes' => 40]]],
            ['mount' => "/bad\0", 'status' => 'ok'],
            ['mount' => '/net', 'status' => 'weird', 'reason' => 'network'],
        ]]);
        $this->assertNotNull($r);
        $doc = $r['doc'];
        $this->assertSame('2026-12-01 10:00:00', $r['scanned_at']);
        $this->assertArrayNotHasKey('secret_extra', $doc);
        $this->assertCount(2, $doc['volumes'], 'the volume with a control character in its mount is dropped');
        $paths = array_column($doc['volumes'][0]['dirs'], 'path');
        $this->assertSame(['/var', '/neg'], array_values(array_filter($paths, static fn (string $p): bool => $p === '/var' || $p === '/neg')));
        $this->assertCount(3, $paths, 'newline, bad UTF-8 and over-long paths are dropped; the password path stays but redacted');
        $this->assertStringNotContainsString('hunter2', json_encode($doc, JSON_THROW_ON_ERROR));
        $this->assertArrayNotHasKey('evil', $doc['volumes'][0]);
        $this->assertSame(0, $doc['volumes'][0]['dirs'][2]['bytes'], 'a negative size is 0');
        $this->assertSame('skipped', $doc['volumes'][1]['status'], 'an unknown status never passes through');
    }

    public function testSanitizeRefusesWhatIsNotAScan(): void
    {
        $this->assertNull(StorageScanService::sanitize(['v' => 2, 'ok' => true, 'volumes' => []]));
        $this->assertNull(StorageScanService::sanitize(['v' => 1, 'ok' => false, 'volumes' => []]));
        $this->assertNull(StorageScanService::sanitize(['v' => 1, 'ok' => true]));
    }

    public function testSanitizeDropsDeniedPathsOnBothPlatforms(): void
    {
        $linux = ['v' => 1, 'ok' => true, 'volumes' => [['mount' => '/', 'status' => 'ok',
            'dirs' => [['path' => '/home/u/.ssh', 'bytes' => 5, 'files' => 1], ['path' => '/var', 'bytes' => 9, 'files' => 2], ['path' => '/proc/1', 'bytes' => 1, 'files' => 1]],
            'files' => [['path' => '/home/u/.ssh/id_rsa', 'bytes' => 5], ['path' => '/etc/shadow', 'bytes' => 5], ['path' => '/srv/x/tls.key', 'bytes' => 5], ['path' => '/var/log/a.log', 'bytes' => 7]]]]];
        $v = StorageScanService::sanitize($linux)['doc']['volumes'][0];
        $this->assertSame(['/var'], array_column($v['dirs'], 'path'));
        $this->assertSame(['/var/log/a.log'], array_column($v['files'], 'path'));
        $win = ['v' => 1, 'ok' => true, 'volumes' => [['mount' => 'C:\\', 'status' => 'ok',
            'dirs' => [['path' => 'C:\\Windows\\System32\\config', 'bytes' => 5, 'files' => 1], ['path' => 'C:\\Users', 'bytes' => 9, 'files' => 2]],
            'files' => [['path' => 'C:\\Users\\u\\.ssh\\id_ed25519', 'bytes' => 5], ['path' => 'C:\\Windows\\NTDS\\ntds.dit', 'bytes' => 5], ['path' => 'C:\\Users\\u\\big.iso', 'bytes' => 7]]]]];
        $v = StorageScanService::sanitize($win)['doc']['volumes'][0];
        $this->assertSame(['C:\\Users'], array_column($v['dirs'], 'path'));
        $this->assertSame(['C:\\Users\\u\\big.iso'], array_column($v['files'], 'path'));
    }

    public function testTrendProjectsDaysUntilFull(): void
    {
        $pts = [];
        for ($d = 0; $d < 10; $d++) {
            $pts[] = ['at' => new \DateTimeImmutable("2026-12-" . sprintf("%02d", $d + 1) . ' 06:00:00', new \DateTimeZone('UTC')), 'avg' => 50.0 + $d * 2.0];
        }
        $t = StorageTrend::build($pts, 68.0);
        $this->assertEqualsWithDelta(2.0, $t['slope_pct_per_day'], 0.01);
        $this->assertSame(16, $t['days_until_full']);   // (100 - 68) / 2
        $this->assertSame(10, $t['samples']);
        $this->assertSame(10, count($t['points']));
    }

    public function testTrendFlatShrinkingAndTooShortGiveNoProjection(): void
    {
        $mk = static fn (array $v): array => array_map(static fn (float $x, int $i): array => ['at' => new \DateTimeImmutable('2026-12-' . sprintf('%02d', $i + 1) . ' 00:00:00', new \DateTimeZone('UTC')), 'avg' => $x], $v, array_keys($v));
        $this->assertNull(StorageTrend::build($mk([50.0, 50.0, 50.0, 50.0]), 50.0)['days_until_full']);
        $this->assertNull(StorageTrend::build($mk([60.0, 55.0, 50.0, 45.0]), 45.0)['days_until_full']);
        $short = StorageTrend::build($mk([10.0, 90.0]), 90.0);
        $this->assertNull($short['slope_pct_per_day']);
        $this->assertNull($short['days_until_full']);
        $this->assertSame(0, StorageTrend::build($mk([90.0, 95.0, 100.0]), 100.0)['days_until_full']);
        $this->assertNull(StorageTrend::build($mk([10.0, 10.1, 10.2, 10.3]), 10.3)['days_until_full'], 'a trend that never fills inside two years is not a date');
        $this->assertSame([], StorageTrend::build([], null)['points']);
    }
}
