<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security\ClamAv;

use PHPUnit\Framework\TestCase;
use RivetCore\Security\ClamAv\ClamAvConfig;

final class ClamAvConfigTest extends TestCase
{
    public function testRenderIsDeterministicAndTyped(): void
    {
        $cfg = ['clamd.MaxThreads' => 4, 'clamd.LogTime' => true, 'clamd.ExcludePath' => ['^/proc', '^/sys'], 'clamd.MaxFileSize' => '100M', 'clamd.LogFile' => '/var/log/clamav/clamd.log'];
        $a = ClamAvConfig::render('clamd', $cfg);
        $b = ClamAvConfig::render('clamd', array_reverse($cfg, true));
        $this->assertSame($a, $b);
        $this->assertSame("# clamd.conf, managed by Rivet. Changes made here by hand are replaced at the next deployment.\nLogFile /var/log/clamav/clamd.log\nLogTime yes\nMaxThreads 4\nMaxFileSize 100M\nExcludePath ^/proc\nExcludePath ^/sys\n", $a);
        $this->assertStringContainsString("\r\n", ClamAvConfig::render('clamd', $cfg, 'windows'));
    }

    public function testLocalSocketIsSkippedOnWindows(): void
    {
        $this->assertStringNotContainsString('LocalSocket', ClamAvConfig::render('clamd', ['clamd.LocalSocket' => '/run/clamav/clamd.ctl'], 'windows'));
        $this->assertStringContainsString('LocalSocket', ClamAvConfig::render('clamd', ['clamd.LocalSocket' => '/run/clamav/clamd.ctl'], 'linux'));
    }

    public function testSecretIsNeverRendered(): void
    {
        $text = ClamAvConfig::render('freshclam', ['freshclam.HTTPProxyServer' => 'proxy.example', 'freshclam.HTTPProxyPassword' => 'hunter2-SECRET']);
        $this->assertStringNotContainsString('hunter2', $text);
        $this->assertStringContainsString('HTTPProxyPassword ' . ClamAvConfig::SECRET_MASK, $text);
        $this->assertTrue(ClamAvConfig::schema()['freshclam.HTTPProxyPassword']['secret']);
        $this->assertFalse(ClamAvConfig::schema()['clamd.MaxThreads']['secret']);
    }

    public function testUnknownAndDangerousSettingsAreRefused(): void
    {
        foreach (['clamd.VirusEvent', 'clamd.User', 'clamd.Include', 'clamd.TCPSocket', 'clamd.OnAccessIncludePath', 'freshclam.OnUpdateExecute', 'freshclam.OnErrorExecute', 'nope', 'clamd.'] as $k) {
            $this->assertNotSame([], ClamAvConfig::validate([$k => 'x']), $k);
        }
    }

    public function testValidation(): void
    {
        $this->assertSame([], ClamAvConfig::validate(['clamd.MaxThreads' => 10, 'freshclam.Checks' => 0, 'freshclam.DatabaseMirror' => ['db.local.clamav.net', 'mirror.example:8080']]));
        $bad = [
            ['clamd.MaxThreads' => 0], ['clamd.MaxThreads' => '4'], ['clamd.LogTime' => 'yes'], ['clamd.MaxFileSize' => '100 MB'], ['clamd.LogFile' => 'relative.log'],
            ['clamd.LogFile' => "/a\nVirusEvent /bin/sh"], ['clamd.ExcludePath' => '^/proc'], ['clamd.ExcludePath' => ["a\nb"]], ['freshclam.DatabaseMirror' => ['http://x/;rm']],
            ['freshclam.Checks' => 51], ['freshclam.HTTPProxyPort' => 70000], ['freshclam.HTTPProxyUsername' => 'a b'], ['freshclam.HTTPProxyPassword' => ''],
        ];
        foreach ($bad as $b) {
            $this->assertNotSame([], ClamAvConfig::validate($b), json_encode($b));
        }
    }

    public function testRenderRefusesAnInvalidConfiguration(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        ClamAvConfig::render('clamd', ['clamd.MaxThreads' => -1]);
    }

    public function testParseReadsKnownDropsUnknownValuesAndSecrets(): void
    {
        $text = "# comment\n\nLogFile /var/log/clamd.log\nMaxThreads 12\nLogTime yes\nExcludePath ^/a\nExcludePath ^/b\nVirusEvent /bin/evil %v\nUser clamav\nMaxFileSize\n";
        $r = ClamAvConfig::parse('clamd', $text);
        $this->assertSame(['clamd.ExcludePath' => ['^/a', '^/b'], 'clamd.LogFile' => '/var/log/clamd.log', 'clamd.LogTime' => true, 'clamd.MaxThreads' => 12], $r['known']);
        $this->assertSame(['User', 'VirusEvent'], $r['unknown']);
        $this->assertStringNotContainsString('evil', json_encode($r));
        $fr = ClamAvConfig::parse('freshclam', "HTTPProxyPassword secret\nChecks 24\n");
        $this->assertSame(['freshclam.Checks' => 24], $fr['known']);
    }

    public function testParseOfRenderedTextRoundTrips(): void
    {
        $cfg = ['clamd.MaxThreads' => 7, 'clamd.ScanPDF' => false, 'clamd.ExcludePath' => ['^/proc']];
        $parsed = ClamAvConfig::parse('clamd', ClamAvConfig::render('clamd', $cfg))['known'];
        ksort($cfg);
        $this->assertSame($cfg, $parsed);
    }

    public function testFilesWithSettingsCountsRenderedLinesNotKeys(): void
    {
        $this->assertSame(['clamd'], ClamAvConfig::filesWithSettings(['clamd.MaxThreads' => 8, 'freshclam.PrivateMirror' => []]), 'an empty list renders nothing');
        $this->assertSame([], ClamAvConfig::filesWithSettings(['clamd.LocalSocket' => '/run/clamav/clamd.ctl'], 'windows'), 'the Windows build leaves the socket out');
        $this->assertSame(['clamd'], ClamAvConfig::filesWithSettings(['clamd.LocalSocket' => '/run/clamav/clamd.ctl'], 'linux'));
        $this->assertSame(['clamd', 'freshclam'], ClamAvConfig::filesWithSettings(['freshclam.Checks' => 12, 'clamd.LogTime' => true]));
        $this->assertSame([], ClamAvConfig::filesWithSettings([]));
        foreach (['clamd', 'freshclam'] as $f) {
            $this->assertSame(1, preg_match_all('/^[^#\s]/m', ClamAvConfig::render($f, ['clamd.MaxThreads' => 8, 'freshclam.Checks' => 3])), "$f has a setting line");
        }
    }
}
