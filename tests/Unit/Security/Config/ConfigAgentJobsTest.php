<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\Config;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Security\Config\ConfigAgentJobs;
use RivetCore\Security\Config\ConfigGate;

final class ConfigAgentJobsTest extends TestCase
{
    private const REV = '1111111111111111111111111111111111111111111111111111111111111111';

    public function testSwitchOffRegistersNothingAndOnRegistersTwoTypes(): void
    {
        $r = JobTypeRegistry::withDefaults();
        $before = $r->types();
        $this->assertFalse(ConfigAgentJobs::register($r, ConfigGate::closed()));
        $this->assertSame($before, $r->types(), 'with the switch off the registry is what it was');
        $this->assertTrue(ConfigAgentJobs::register($r, ConfigGate::open()));
        foreach (ConfigAgentJobs::JOB_TYPES as $t) {
            $this->assertLessThanOrEqual(20, strlen($t));
            $this->assertTrue($r->has($t));
        }
        $this->assertTrue($r->get('sec_config_apply')?->destructive);
        $this->assertFalse($r->get('sec_config_hash')?->destructive);
        $this->assertSame('securitycfg:apply', $r->get('sec_config_apply')?->capability);
        $this->assertSame('config.deploy', $r->get('sec_config_apply')?->ability);
    }

    public function testApplyParamsRoundTripAndChunk(): void
    {
        $body = "# managed\n" . str_repeat("ExcludePath ^/a/b/c/d\n", 120);
        $p = ConfigAgentJobs::applyParams('clamav', 'clamd.conf', 'linux', self::REV, $body);
        $this->assertGreaterThan(1, count(array_filter(array_keys($p), static fn ($k): bool => str_starts_with((string) $k, 'body_'))));
        [$n, $err] = ConfigAgentJobs::apply($p);
        $this->assertNull($err);
        $this->assertSame($p, $n);
        $this->assertSame($body, implode('', array_map(static fn ($i): string => $p[sprintf('body_%02d', $i)], range(1, count($p) - 6))));
        $this->assertLessThanOrEqual(20, count($p), 'the registry allows 20 parameters');
    }

    /** @return iterable<string,array{0:callable(array<string,mixed>):array<string,mixed>}> */
    public static function badApplies(): iterable
    {
        yield 'wazuh' => [static fn (array $p): array => ['provider' => 'wazuh', 'file' => 'ossec.conf'] + $p];
        yield 'file path' => [static fn (array $p): array => ['file' => '/etc/passwd'] + $p];
        yield 'file traversal' => [static fn (array $p): array => ['file' => '../clamd.conf'] + $p];
        yield 'os' => [static fn (array $p): array => ['os' => 'macos'] + $p];
        yield 'extra key' => [static fn (array $p): array => $p + ['path' => '/etc/x']];
        yield 'bad revision' => [static fn (array $p): array => ['revision' => 'abc'] + $p];
        yield 'wrong sha' => [static fn (array $p): array => ['sha256' => str_repeat('a', 64)] + $p];
        yield 'wrong size' => [static fn (array $p): array => ['size' => 3] + $p];
        yield 'gap' => [static fn (array $p): array => $p + ['body_09' => 'x']];
        yield 'non ascii' => [static fn (array $p): array => ['body_01' => "LogFile /\u{e9}", 'sha256' => hash('sha256', "LogFile /\u{e9}"), 'size' => strlen("LogFile /\u{e9}")] + $p];
    }

    /** @param callable(array<string,mixed>):array<string,mixed> $mutate */
    #[\PHPUnit\Framework\Attributes\DataProvider('badApplies')]
    public function testBadApplyIsRefused(callable $mutate): void
    {
        $p = $mutate(ConfigAgentJobs::applyParams('clamav', 'clamd.conf', 'linux', self::REV, "LogTime yes\n"));
        [, $err] = ConfigAgentJobs::apply($p);
        $this->assertNotNull($err);
    }

    public function testBuilderRefusesWhatTheAgentWould(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        ConfigAgentJobs::applyParams('clamav', 'clamd.conf', 'linux', self::REV, str_repeat('a', ConfigAgentJobs::MAX_BODY_BYTES + 1));
    }

    public function testClamAvParamsAreRenderedByTheAdapter(): void
    {
        $p = ConfigAgentJobs::clamAvApplyParams(self::REV, ['clamd.MaxThreads' => 24, 'clamd.LogTime' => true], 'clamd.conf', 'linux');
        $this->assertStringContainsString("MaxThreads 24\n", (string) $p['body_01']);
        $this->assertSame('clamd.conf', $p['file']);
        $this->expectException(\InvalidArgumentException::class);
        ConfigAgentJobs::clamAvApplyParams(self::REV, ['clamd.VirusEvent' => '/bin/sh'], 'clamd.conf', 'linux');
    }

    public function testClamAvRevisionWithProxyPasswordIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('secret');
        ConfigAgentJobs::clamAvApplyParams(self::REV, ['freshclam.HTTPProxyServer' => 'p.example', 'freshclam.HTTPProxyPassword' => 'x'], 'freshclam.conf', 'linux');
    }


    public function testManagedFilesAreOnlyThoseWithSettings(): void
    {
        $this->assertSame(['clamd.conf'], ConfigAgentJobs::managedFiles('clamav', ['clamd.MaxThreads' => 8, 'freshclam.PrivateMirror' => []]));
        $this->assertSame([], ConfigAgentJobs::managedFiles('clamav', ['clamd.LocalSocket' => '/run/clamav/clamd.ctl'], 'windows'));
        $this->assertSame(['clamd.conf'], ConfigAgentJobs::managedFiles('clamav', ['clamd.MaxThreads' => 2]));
        $this->assertSame(['freshclam.conf'], ConfigAgentJobs::managedFiles('clamav', ['freshclam.Checks' => 2]));
        $this->assertSame(['clamd.conf', 'freshclam.conf'], ConfigAgentJobs::managedFiles('clamav', ['freshclam.Checks' => 2, 'clamd.LogTime' => true]));
        $this->assertSame([], ConfigAgentJobs::managedFiles('clamav', []));
        $this->assertSame([], ConfigAgentJobs::managedFiles('wazuh', ['x' => 1]));
    }

    public function testApplyAcceptsOnlyTheKnownPrivilegeDropToKeep(): void
    {
        $p = ConfigAgentJobs::applyParams('clamav', 'clamd.conf', 'linux', self::REV, "LogTime yes\n");
        $this->assertNull(ConfigAgentJobs::apply($p + ['preserve' => 'User'])[1]);
        $this->assertNotNull(ConfigAgentJobs::apply($p + ['preserve' => 'DatabaseOwner'])[1], 'that belongs to freshclam.conf');
        $this->assertNotNull(ConfigAgentJobs::apply($p + ['preserve' => 'User,Include'])[1]);
        $this->assertNotNull(ConfigAgentJobs::apply(['os' => 'windows'] + $p + ['preserve' => 'User'])[1], 'windows has none');
        $f = ConfigAgentJobs::applyParams('clamav', 'freshclam.conf', 'linux', self::REV, "Checks 12\n");
        $this->assertNull(ConfigAgentJobs::apply($f + ['preserve' => 'DatabaseOwner'])[1]);
        $this->assertSame('User', ConfigAgentJobs::preserveFor('clamav', 'clamd.conf', 'linux'));
        $this->assertSame('DatabaseOwner', ConfigAgentJobs::preserveFor('clamav', 'freshclam.conf', 'linux'));
        $this->assertNull(ConfigAgentJobs::preserveFor('clamav', 'clamd.conf', 'windows'));
    }

    public function testApplyParamsCarryThePreserveListWhenAsked(): void
    {
        $p = ConfigAgentJobs::applyParams('clamav', 'clamd.conf', 'linux', self::REV, "LogTime yes\n", 'User');
        $this->assertSame('User', $p['preserve']);
        $this->assertArrayNotHasKey('preserve', ConfigAgentJobs::applyParams('clamav', 'clamd.conf', 'linux', self::REV, "LogTime yes\n"));
    }

    public function testBuilderNeverRendersAHeaderOnlyFile(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('no settings');
        ConfigAgentJobs::clamAvApplyParams(self::REV, ['clamd.MaxThreads' => 2], 'freshclam.conf', 'linux');
    }

    public function testHashParams(): void
    {
        $p = ConfigAgentJobs::hashParams('clamav', 'freshclam.conf', 'windows');
        $this->assertNull(ConfigAgentJobs::hash($p)[1]);
        $this->assertNotNull(ConfigAgentJobs::hash($p + ['x' => 1])[1]);
        $this->assertNotNull(ConfigAgentJobs::hash(['provider' => 'clamav', 'file' => 'clamd.conf'])[1]);
    }

    public function testParseReportKeepsOnlyKnownValues(): void
    {
        $r = ConfigAgentJobs::parseReport((string) json_encode(['v' => 1, 'ok' => false, 'file' => '../etc', 'states' => ['downloading', 'bogus', 'failed'], 'effective_hash' => 'nothex', 'restored_hash' => self::REV, 'healthy' => 'yes', 'detail' => "a\nb", 'x' => 1]));
        $this->assertSame('', $r['file']);
        $this->assertSame(['downloading', 'failed'], $r['states']);
        $this->assertSame('', $r['effective_hash']);
        $this->assertSame(self::REV, $r['restored_hash']);
        $this->assertFalse($r['healthy']);
        $this->assertSame('a b', $r['detail']);
        foreach (['', 'null', '[]', '{"v":2,"ok":true}', '{"v":1}'] as $bad) {
            try {
                ConfigAgentJobs::parseReport($bad);
                $this->fail('accepted ' . $bad);
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testEffectiveHashIsTheBaselineOnlyWhenEveryFileMatches(): void
    {
        $ok = static fn (string $h): array => ['ok' => true, 'present' => true, 'effective_hash' => $h];
        $other = str_repeat('b', 64);
        $this->assertSame(self::REV, ConfigAgentJobs::effectiveHash([$ok(self::REV), $ok(self::REV)], self::REV));
        $this->assertSame($other, ConfigAgentJobs::effectiveHash([$ok(self::REV), $ok($other)], self::REV));
        $this->assertSame(ConfigAgentJobs::ABSENT_HASH, ConfigAgentJobs::effectiveHash([$ok(self::REV), ['ok' => true, 'present' => false, 'effective_hash' => '']], self::REV));
        $this->assertSame(ConfigAgentJobs::ABSENT_HASH, ConfigAgentJobs::effectiveHash([['ok' => false, 'present' => false, 'effective_hash' => '']], self::REV));
    }
}
