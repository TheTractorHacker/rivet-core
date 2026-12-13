<?php

declare(strict_types=1);

namespace RivetCore\Tests\Support;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Remote\Provider\RemoteAccessProvider;
use RivetCore\Rmm\Remote\Provider\RemoteProviderRegistry;

/**
 * The reusable conformance test of a {@see RemoteAccessProvider}: extend it, implement the three factories, and the provider is held to the same contract as MeshCentral
 * (shapes of every answer, no throw for an expected refusal, an id the registry accepts). See docs/rmm/REMOTE_PROVIDERS.md.
 */
abstract class RemoteAccessProviderConformanceCase extends TestCase
{
    abstract protected function provider(): RemoteAccessProvider;

    /** @return array<string,mixed> a device row on which the provider is ready and a launch succeeds */
    abstract protected function readyDevice(): array;

    /** @return array<string,mixed> a device row on which the provider is NOT ready (for example not mapped) */
    abstract protected function notReadyDevice(): array;

    public function testIdIsAcceptedByTheRegistry(): void
    {
        $p = $this->provider();
        $this->assertMatchesRegularExpression(RemoteProviderRegistry::TOKEN_RE, $p->id());
        $this->assertNotContains($p->id(), RemoteProviderRegistry::RESERVED);
        $reg = new RemoteProviderRegistry();
        $reg->register($p);
        $this->assertSame($p, $reg->get($p->id()));
        $this->assertSame([$p->id()], $reg->ids());
    }

    public function testReadyHasTheContractShape(): void
    {
        $p = $this->provider();
        $yes = $p->ready($this->readyDevice());
        $this->assertSame(['ready', 'code', 'message'], array_keys($yes));
        $this->assertTrue($yes['ready'], $yes['message']);
        $this->assertSame('ok', $yes['code']);
        $no = $p->ready($this->notReadyDevice());
        $this->assertSame(['ready', 'code', 'message'], array_keys($no));
        $this->assertFalse($no['ready']);
        $this->assertNotSame('ok', $no['code']);
        $this->assertNotSame('', $no['message']);
    }

    public function testCapabilitiesAreBooleans(): void
    {
        $caps = $this->provider()->capabilities($this->readyDevice());
        $this->assertSame(['desktop', 'terminal', 'files', 'audio', 'privacy'], array_keys($caps));
        foreach ($caps as $k => $v) {
            $this->assertIsBool($v, $k);
        }
        $this->assertTrue($caps['desktop'] || $caps['terminal'] || $caps['files'], 'a ready device can open something');
    }

    public function testLaunchSucceedsOnAReadyDevice(): void
    {
        $r = $this->provider()->launch($this->readyDevice(), 'Tess', 18, true, 'desktop');
        $this->assertTrue($r['ok'], $r['message']);
        $this->assertSame('ok', $r['code']);
        $this->assertNotSame('', (string) ($r['url'] ?? ''));
        $this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', (string) ($r['session_id'] ?? ''));
    }

    public function testLaunchRefusesANotReadyDeviceWithoutThrowing(): void
    {
        $r = $this->provider()->launch($this->notReadyDevice(), 'Tess', 18, true, 'desktop');
        $this->assertFalse($r['ok']);
        $this->assertNotSame('ok', $r['code']);
        $this->assertNotSame('', $r['message']);
        $this->assertArrayNotHasKey('url', $r, 'a refusal carries no grant');
    }

    public function testRedeemHasTheContractShape(): void
    {
        $r = $this->provider()->redeem(18, 'Tess', true);
        if ($r['ok']) {
            $this->assertSame(['ok', 'technician', 'block'], array_keys($r));
            $this->assertNotSame('', $r['technician']);
            $this->assertIsArray($r['block']);
        } else {
            $this->assertSame(['ok', 'code'], array_keys($r));
            $this->assertNotSame('', $r['code']);
        }
    }

    public function testInstallAndEndHaveTheContractShape(): void
    {
        $p = $this->provider();
        foreach ([$p->install($this->readyDevice()), $p->end(str_repeat('a', 16))] as $r) {
            $this->assertSame(['ok', 'code', 'message'], array_keys($r));
            $this->assertIsBool($r['ok']);
            $this->assertNotSame('', $r['code']);
        }
    }

    public function testEvidenceNamesTheProviderAndTheSession(): void
    {
        $p = $this->provider();
        $e = $p->evidence(str_repeat('b', 16));
        $this->assertSame(['provider', 'session_id', 'source', 'provenance', 'events'], array_keys($e));
        $this->assertSame($p->id(), $e['provider']);
        $this->assertSame(str_repeat('b', 16), $e['session_id']);
        $this->assertNotSame('', $e['source']);
        $this->assertNotSame('', $e['provenance']);
        $this->assertIsArray($e['events']);
        $this->assertSame($e, $p->evidence(str_repeat('b', 16)), 'reading evidence changes nothing');
    }

    public function testNoMethodThrowsForAnUnknownSession(): void
    {
        $p = $this->provider();
        $this->assertIsArray($p->end('does-not-exist'));
        $this->assertIsArray($p->evidence('does-not-exist'));
    }
}
