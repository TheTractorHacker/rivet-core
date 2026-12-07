<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\RemoteProvider;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Remote\Provider\RemoteProviderRegistry;
use RivetCore\Rmm\Remote\Provider\RemoteProviderResolver;
use RivetCore\Rmm\Remote\Provider\RemoteProviderUnavailable;
use RivetCore\Testing\InMemoryRmmAudit;
use RivetCore\Tests\Support\FakeRemoteProvider;

/** The registry and the fail-closed rules of the resolver, with the fake provider and no database. */
final class RemoteProviderResolverTest extends TestCase
{
    /** @param array<int,string> $stored */
    private function resolver(array $stored, bool $flag, InMemoryRmmAudit $audit, ?\Closure $lookup = null): RemoteProviderResolver
    {
        $reg = new RemoteProviderRegistry();
        $reg->register(new FakeRemoteProvider('mesh'));
        $reg->register(new FakeRemoteProvider('fake'));

        return new RemoteProviderResolver($reg, $lookup ?? static fn (int $c): ?string => $stored[$c] ?? null, static fn (): bool => $flag, $audit);
    }

    public function testRegistryRefusesDuplicatesBadAndReservedIds(): void
    {
        $reg = new RemoteProviderRegistry();
        $reg->register(new FakeRemoteProvider('a_b1'));
        foreach (['a_b1', 'Bad', '1x', 'provider', 'mesh-x', ''] as $id) {
            try {
                $reg->register(new FakeRemoteProvider($id));
                $this->fail("'$id' was accepted");
            } catch (\LogicException | \InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame(['a_b1'], $reg->ids());
        $this->assertFalse($reg->has('x'));
        $this->assertNull($reg->get('x'));
    }

    public function testNoStoredChoiceIsMeshAndNeedsNoSwitch(): void
    {
        $audit = new InMemoryRmmAudit();
        $p = $this->resolver([], false, $audit)->resolve(5);
        $this->assertSame('mesh', $p->id());
        $this->assertSame([], $audit->records());
    }

    public function testNonMeshIsRefusedWhileTheSwitchIsOffAndAudited(): void
    {
        $audit = new InMemoryRmmAudit();
        $r = $this->resolver([5 => 'fake'], false, $audit);
        try {
            $r->resolve(5, 9, 'remote session on device 3');
            $this->fail('resolved');
        } catch (RemoteProviderUnavailable $e) {
            $this->assertSame('fake', $e->providerId);
            $this->assertStringContainsString('switched off', $e->getMessage());
        }
        $rec = $audit->records();
        $this->assertCount(1, $rec);
        $this->assertSame('Remote Provider Denied', $rec[0]['action']);
        $this->assertSame([5, 9], [$rec[0]['client_id'], $rec[0]['entity_id']]);
        $this->assertStringContainsString("'fake'", $rec[0]['description']);
        $this->assertStringContainsString('remote_providers switch is off', $rec[0]['description']);
    }

    public function testNonMeshIsUsedWhenTheSwitchIsOn(): void
    {
        $audit = new InMemoryRmmAudit();
        $this->assertSame('fake', $this->resolver([5 => 'fake'], true, $audit)->resolve(5)->id());
        $this->assertSame('mesh', $this->resolver([5 => 'fake'], true, $audit)->resolve(6)->id(), 'another client keeps the default');
        $this->assertSame([], $audit->records());
    }

    public function testUnknownProviderFailsClosedNeverFallsBackToMesh(): void
    {
        foreach ([true, false] as $flag) {
            $audit = new InMemoryRmmAudit();
            try {
                $this->resolver([5 => 'ghost'], $flag, $audit)->resolve(5);
                $this->fail('resolved');
            } catch (RemoteProviderUnavailable $e) {
                $this->assertSame('ghost', $e->providerId);
            }
            $this->assertCount(1, $audit->records());
            $this->assertStringContainsString('unknown provider', $audit->records()[0]['description']);
        }
    }

    public function testASwitchThatThrowsCountsAsOff(): void
    {
        $audit = new InMemoryRmmAudit();
        $reg = new RemoteProviderRegistry();
        $reg->register(new FakeRemoteProvider('mesh'));
        $reg->register(new FakeRemoteProvider('fake'));
        $r = new RemoteProviderResolver($reg, static fn (): string => 'fake', static function (): bool { throw new \RuntimeException('db'); }, $audit);
        $this->expectException(RemoteProviderUnavailable::class);
        $r->resolve(5);
    }

    public function testAMissingTableReadsAsTheDefault(): void
    {
        $audit = new InMemoryRmmAudit();
        $p = $this->resolver([], true, $audit, static function (int $c): ?string { throw new \RuntimeException("Table 'rmm_client_remote_provider' doesn't exist", 1146); })->resolve(5);
        $this->assertSame('mesh', $p->id());
    }

    public function testAnyOtherReadFailureFailsClosedAndIsAudited(): void
    {
        $audit = new InMemoryRmmAudit();
        $r = $this->resolver([], true, $audit, static function (int $c): ?string { throw new \RuntimeException('Lock wait timeout exceeded'); });
        try {
            $r->resolve(5);
            $this->fail('A failed read of the provider setting must not fall back to Mesh.');
        } catch (RemoteProviderUnavailable) {
            $this->assertSame('Remote Provider Denied', $audit->records()[0]['action']);
        }
    }

    public function testNoClosuresMeansMeshOnly(): void
    {
        $reg = new RemoteProviderRegistry();
        $reg->register(new FakeRemoteProvider('mesh'));
        $this->assertSame('mesh', (new RemoteProviderResolver($reg))->resolve(5)->id());
        $this->assertSame('mesh', (new RemoteProviderResolver($reg))->configuredId(0));
    }
}
