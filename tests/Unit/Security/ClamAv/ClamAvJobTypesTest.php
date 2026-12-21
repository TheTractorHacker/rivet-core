<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\ClamAv;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Security\ClamAv\ClamAvJobTypes;
use RivetCore\Security\ClamAv\ClamAvProtocol;
use RivetCore\Security\ClamAv\ScanRequest;

final class ClamAvJobTypesTest extends TestCase
{
    public function testDefaultsDoNotChangeAndRegisteringIsOptIn(): void
    {
        $r = JobTypeRegistry::withDefaults();
        foreach (ClamAvProtocol::JOB_TYPES as $t) {
            $this->assertFalse($r->has($t), 'the default registry must be what it was');
        }
        ClamAvJobTypes::register($r);
        $this->assertSame(ClamAvProtocol::JOB_TYPES, array_slice($r->types(), -3));
        $this->assertTrue($r->get('clamav_quarantine')?->destructive);
        $this->assertFalse($r->get('clamav_scan')?->destructive);
        $this->assertSame('clamav:scan', $r->get('clamav_scan')?->capability);
        foreach (ClamAvProtocol::JOB_TYPES as $t) {
            $this->assertLessThanOrEqual(20, strlen($t));
            $this->assertSame(['windows', 'linux'], $r->get($t)?->platforms);
        }
    }

    public function testScanParamsAreNormalised(): void
    {
        [$p, $e] = ClamAvJobTypes::scan(['paths' => "/home\nC:\\Users"]);
        $this->assertNull($e);
        $this->assertSame(['paths' => "/home\nC:\\Users", 'recursive' => true, 'max_findings' => 200, 'max_minutes' => 60], $p);
    }

    /** @return iterable<string,array{0:array<string,mixed>}> */
    public static function badScans(): iterable
    {
        yield 'none' => [[]];
        yield 'empty' => [['paths' => '']];
        yield 'array' => [['paths' => ['/a']]];
        yield 'relative' => [['paths' => 'a/b']];
        yield 'dotdot' => [['paths' => '/a/../b']];
        yield 'doubled' => [['paths' => '/a//b']];
        yield 'trailing' => [['paths' => '/a/']];
        yield 'option' => [['paths' => '--remove']];
        yield 'duplicate' => [['paths' => "/a\n/a"]];
        yield 'blank line' => [['paths' => "/a\n\n/b"]];
        yield 'control' => [['paths' => "/a\r"]];
        yield 'too many' => [['paths' => implode("\n", array_map(static fn (int $i): string => "/p$i", range(1, 21)))]];
        yield 'too long' => [['paths' => '/' . str_repeat('a', 1024)]];
        yield 'unknown key' => [['paths' => '/a', 'remove' => true]];
        yield 'recursive string' => [['paths' => '/a', 'recursive' => 'yes']];
        yield 'findings 0' => [['paths' => '/a', 'max_findings' => 0]];
        yield 'findings 501' => [['paths' => '/a', 'max_findings' => 501]];
        yield 'minutes 481' => [['paths' => '/a', 'max_minutes' => 481]];
    }

    /** @param array<string,mixed> $p */
    #[DataProvider('badScans')]
    public function testScanRefusals(array $p): void
    {
        $this->assertNotNull(ClamAvJobTypes::scan($p)[1]);
    }

    public function testQuarantineParams(): void
    {
        $id = str_repeat('ab', 16);
        $this->assertNull(ClamAvJobTypes::quarantine(['action' => 'quarantine', 'path' => '/tmp/x', 'threat' => 'Eicar'])[1]);
        $this->assertSame(['action' => 'restore', 'id' => $id], ClamAvJobTypes::quarantine(['action' => 'restore', 'id' => $id])[0]);
        $this->assertSame(['action' => 'list'], ClamAvJobTypes::quarantine(['action' => 'list'])[0]);
        foreach ([
            [], ['action' => 'rm'], ['action' => 'quarantine'], ['action' => 'quarantine', 'path' => 'rel'], ['action' => 'quarantine', 'path' => '/a', 'id' => $id],
            ['action' => 'restore', 'id' => 'short'], ['action' => 'restore', 'id' => strtoupper($id)], ['action' => 'restore', 'id' => $id, 'path' => '/etc/cron.d/x'],
            ['action' => 'restore', 'id' => $id, 'restore_to' => '/tmp'], ['action' => 'delete', 'id' => '../' . $id], ['action' => 'list', 'id' => $id],
        ] as $bad) {
            $this->assertNotNull(ClamAvJobTypes::quarantine($bad)[1], json_encode($bad));
        }
    }

    public function testStatusTakesNoParameters(): void
    {
        $this->assertNull(ClamAvJobTypes::status([])[1]);
        $this->assertNotNull(ClamAvJobTypes::status(['x' => 1])[1]);
    }

    public function testScanRequestValidatesAndRoundTrips(): void
    {
        $s = new ScanRequest(['/srv', '/home'], false, 10, 5);
        $this->assertSame(['paths' => "/srv\n/home", 'recursive' => false, 'max_findings' => 10, 'max_minutes' => 5], $s->toParams());
        $this->assertSame(['/srv', '/home'], ScanRequest::fromLines("/srv\n/home", false)->paths);
        $this->expectException(\InvalidArgumentException::class);
        new ScanRequest(['relative']);
    }

    public function testCleanAbsolutePath(): void
    {
        foreach (['/', '/a', '/a b/c.d', 'C:\\', 'C:\\Users\\x', 'c:/Users'] as $ok) {
            $this->assertTrue(ClamAvProtocol::isCleanAbsolutePath($ok), $ok);
        }
        foreach (['', 'a', './a', '/a/.', '/a/..', 'C:', 'C:Users', "/a\0b", "/a\nb"] as $bad) {
            $this->assertFalse(ClamAvProtocol::isCleanAbsolutePath($bad), $bad);
        }
    }

    public function testQuarantineAcceptsAnOptionalSha256OnlyForQuarantine(): void
    {
        $h = str_repeat('ab', 32);
        $this->assertSame([['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => $h], null], ClamAvJobTypes::quarantine(['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => $h]));
        $this->assertSame([['action' => 'quarantine', 'path' => '/tmp/x'], null], ClamAvJobTypes::quarantine(['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => null]), 'an older caller sends none');
        $id = str_repeat('c', 32);
        foreach ([
            ['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => strtoupper($h)], ['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => substr($h, 1)],
            ['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => 5], ['action' => 'quarantine', 'path' => '/tmp/x', 'sha256' => $h . "\n"],
            ['action' => 'restore', 'id' => $id, 'sha256' => $h], ['action' => 'delete', 'id' => $id, 'sha256' => $h], ['action' => 'list', 'sha256' => $h],
        ] as $bad) {
            $this->assertNotNull(ClamAvJobTypes::quarantine($bad)[1], json_encode($bad));
        }
    }
}
