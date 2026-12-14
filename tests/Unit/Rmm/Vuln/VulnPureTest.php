<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\Vuln;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Vuln\AliasTable;
use RivetCore\Rmm\Vuln\Ecosystem;
use RivetCore\Rmm\Vuln\Feed\FeedUrls;
use RivetCore\Rmm\Vuln\OsvParser;
use RivetCore\Rmm\Vuln\Severity;

/** Ecosystem resolution, severity, the OSV record parser, the egress rule and the settings contract: all pure. */
final class VulnPureTest extends TestCase
{
    /** @return array<string,array{0:string,1:string,2:?string}> */
    public static function oses(): array
    {
        return [
            'debian 12' => ['dpkg', 'Debian GNU/Linux 12 (bookworm)', 'Debian:12'],
            'debian 11' => ['dpkg', 'Debian GNU/Linux 11 (bullseye)', 'Debian:11'],
            'debian testing has no number' => ['dpkg', 'Debian GNU/Linux trixie/sid', null],
            'ubuntu LTS' => ['dpkg', 'Ubuntu 22.04.4 LTS', 'Ubuntu:22.04:LTS'],
            'ubuntu non LTS' => ['dpkg', 'Ubuntu 23.10', 'Ubuntu:23.10'],
            'ubuntu 24.04' => ['dpkg', 'Ubuntu 24.04.1 LTS', 'Ubuntu:24.04:LTS'],
            'rocky' => ['rpm', 'Rocky Linux 9.4 (Blue Onyx)', 'Rocky Linux:9'],
            'alma' => ['rpm', 'AlmaLinux 9.3 (Shamrock Pampas Cat)', 'AlmaLinux:9'],
            'rhel is not covered yet' => ['rpm', 'Red Hat Enterprise Linux 9.4 (Plow)', null],
            'dpkg on an rpm distro' => ['dpkg', 'Rocky Linux 9.4', null],
            'rpm on debian' => ['rpm', 'Debian GNU/Linux 12', null],
            'alpine' => ['apk', 'Alpine Linux v3.20.3', 'Alpine:v3.20'],
            'snap' => ['snap', 'Ubuntu 22.04.4 LTS', null],
            'windows registry' => ['registry', 'Microsoft Windows 11 Pro', null],
            'empty os' => ['dpkg', '', null],
        ];
    }

    #[DataProvider('oses')]
    public function testEcosystemFromTheInventorySourceAndTheOsName(string $source, string $os, ?string $expected): void
    {
        $r = Ecosystem::resolve($source, $os);
        $this->assertSame($expected, $r['ecosystem'] ?? null);
    }

    public function testSchemesOfEcosystems(): void
    {
        $this->assertSame('dpkg', Ecosystem::scheme('Debian:12'));
        $this->assertSame('dpkg', Ecosystem::scheme('Ubuntu:22.04:LTS'));
        $this->assertSame('rpm', Ecosystem::scheme('Rocky Linux:9'));
        $this->assertSame('apk', Ecosystem::scheme('Alpine:v3.20'));
        $this->assertSame('windows', Ecosystem::scheme('CPE'));
        $this->assertNull(Ecosystem::scheme('npm'));
    }

    public function testCvssV3BaseScores(): void
    {
        $this->assertSame(9.8, Severity::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'));
        $this->assertSame(8.1, Severity::cvss3('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'));
        $this->assertSame(7.8, Severity::cvss3('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'));
        $this->assertSame(6.1, Severity::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'));
        $this->assertSame(10.0, Severity::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'));
        $this->assertSame(0.0, Severity::cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'));
        $this->assertNull(Severity::cvss3('CVSS:2.0/AV:N'));
        $this->assertNull(Severity::cvss3('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'));
        $this->assertSame('critical', Severity::fromScore(9.8));
        $this->assertSame('high', Severity::fromScore(7.0));
        $this->assertSame('medium', Severity::fromScore(4.0));
        $this->assertSame('low', Severity::fromScore(0.1));
        $this->assertSame('unknown', Severity::fromScore(0.0));
        $this->assertSame('high', Severity::fromWord('Important'));
        $this->assertNull(Severity::fromWord('nonsense'));
        $this->assertGreaterThan(Severity::rank('high'), Severity::rank('critical'));
    }

    public function testTheParserKeepsWhatItUnderstandsAndDropsTheRest(): void
    {
        $docs = json_decode((string) file_get_contents(dirname(__DIR__, 3) . '/Fixtures/vuln/debian12.json'), true, 32, JSON_THROW_ON_ERROR);
        $a = OsvParser::parse($docs[0]);
        $this->assertNotNull($a);
        $this->assertSame('DEBIAN-CVE-2024-6387', $a['id']);
        $this->assertSame(['CVE-2024-6387'], $a['cves']);
        $this->assertSame('high', $a['severity']);
        $this->assertSame(8.1, $a['cvss']);
        $this->assertSame('1:9.2p1-2+deb12u3', $a['affected'][0]['fixed']);
        $this->assertFalse($a['affected'][0]['no_fix']);
        $this->assertSame('dpkg', $a['affected'][0]['scheme']);
        $unfixed = OsvParser::parse($docs[3]);
        $this->assertNotNull($unfixed);
        $this->assertTrue($unfixed['affected'][0]['no_fix']);
        $this->assertNull($unfixed['affected'][0]['fixed']);
        $this->assertSame('low', $unfixed['severity'], 'database_specific severity word');
        $withdrawn = OsvParser::parse($docs[4]);
        $this->assertNotNull($withdrawn);
        $this->assertNotNull($withdrawn['withdrawn']);

        $this->assertNull(OsvParser::parse(['id' => 'bad id with spaces', 'affected' => []]));
        $this->assertNull(OsvParser::parse(['id' => 'X-1', 'affected' => [['package' => ['ecosystem' => 'npm', 'name' => 'left-pad'], 'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '0']]]]]]]), 'an ecosystem without a scheme is ignored');
        $this->assertNull(OsvParser::parse(['id' => 'X-2', 'affected' => [['package' => ['ecosystem' => 'Debian:12', 'name' => 'x'], 'ranges' => [['type' => 'GIT', 'events' => [['introduced' => '0']]]]]]]), 'git ranges are not used');
        $this->assertNull(OsvParser::parse(['id' => 'X-3']));
    }

    public function testAHugeRecordIsCutNotRefused(): void
    {
        $affected = [];
        for ($i = 0; $i < 2500; ++$i) {
            $affected[] = ['package' => ['ecosystem' => 'Debian:12', 'name' => "p$i"], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]]];
        }
        $a = OsvParser::parse(['id' => 'BIG-1', 'affected' => $affected]);
        $this->assertNotNull($a);
        $this->assertCount(2000, $a['affected']);
        $events = array_map(static fn (int $i): array => ['fixed' => "1.$i"], range(1, 800));
        $b = OsvParser::parse(['id' => 'BIG-2', 'affected' => [['package' => ['ecosystem' => 'Debian:12', 'name' => 'x'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => $events]]]]]);
        $this->assertCount(500, $b['affected'][0]['spec']['ranges'][0]['events']);
    }

    /** @return array<string,array{0:string,1:bool}> */
    public static function urls(): array
    {
        return [
            'osv archive' => [FeedUrls::osv('Debian:12'), true],
            'osv archive with a space' => [FeedUrls::osv('Rocky Linux:9'), true],
            'kev' => [FeedUrls::KEV, true],
            'plain http' => ['http://www.cisa.gov/x.json', false],
            'another host' => ['https://evil.example/all.zip', false],
            'lookalike host' => ['https://www.cisa.gov.evil.example/x.json', false],
            'userinfo' => ['https://user:pw@www.cisa.gov/x.json', false],
            'explicit port' => ['https://www.cisa.gov:8443/x.json', false],
            'query string' => ['https://www.cisa.gov/x.json?device=7', false],
            'fragment' => ['https://www.cisa.gov/x.json#a', false],
            'backslash' => ['https://www.cisa.gov\\@evil.example/', false],
            'control char' => ["https://www.cisa.gov/x\n.json", false],
            'empty' => ['', false],
            'file scheme' => ['file:///etc/passwd', false],
        ];
    }

    #[DataProvider('urls')]
    public function testTheEgressAllowList(string $url, bool $allowed): void
    {
        $this->assertSame($allowed, FeedUrls::allowed($url));
    }

    public function testEcosystemsAreChosenFromTheOsNameOnly(): void
    {
        $this->assertSame(['Debian:12'], FeedUrls::ecosystemsFor('Debian GNU/Linux 12 (bookworm)'));
        $this->assertSame([], FeedUrls::ecosystemsFor('Microsoft Windows 11 Pro'));
    }

    public function testAliasPatternsAreSafeToRun(): void
    {
        $this->assertTrue(AliasTable::matches('^7-Zip\b', '7-Zip 23.01 (x64)'));
        $this->assertTrue(AliasTable::matches('igor pavlov', 'Igor Pavlov'), 'case-insensitive');
        $this->assertFalse(AliasTable::matches('(unclosed', 'anything'), 'an invalid pattern never matches and never throws');
        $this->assertFalse(AliasTable::matches('', 'x'));
        $this->assertFalse(AliasTable::matches(str_repeat('a', 201), 'a'));
        $this->assertTrue(AliasTable::matches('a~b', 'xa~by'), 'the delimiter in a pattern is escaped');
    }

    public function testTheSwitchAndItsLimitsAreRegistered(): void
    {
        $this->assertContains('vulnerability_scan', RmmSettings::FEATURES);
        $this->assertNotContains('vulnerability_scan', RmmSettings::LEGACY_FEATURES, 'the legacy defaults never turn it on');
        [, $err] = RmmSettings::validateFeatures(['vulnerability_scan' => true]);
        $this->assertNotNull($err, 'it needs the software inventory');
        $this->assertStringContainsString('inventory_software', (string) $err);
        [$json, $err] = RmmSettings::validateFeatures(['inventory_software' => true, 'vulnerability_scan' => true]);
        $this->assertNull($err);
        $this->assertNotNull($json);
        [, $err] = RmmSettings::validateFeatures(['vulnerability_scan' => false]);
        $this->assertNull($err, 'switching it off never needs anything');
        foreach (array_keys(RmmSettings::LIMIT_KEYS_VULN) as $k) {
            $this->assertArrayHasKey($k, RmmSettings::limitKeys());
            $this->assertArrayHasKey($k, RmmSettings::limitDefaults());
            [$lo, $hi] = RmmSettings::limitKeys()[$k];
            $this->assertGreaterThanOrEqual($lo, RmmSettings::limitDefaults()[$k]);
            $this->assertLessThanOrEqual($hi, RmmSettings::limitDefaults()[$k]);
        }
        $this->assertSame(0, RmmSettings::limitDefaults()['vuln_feed_offline']);
        $this->assertSame(0, RmmSettings::limitDefaults()['vuln_nvd_enabled'], 'the NVD path is off by default');
        $this->assertArrayNotHasKey('vuln_feed_offline', RmmSettings::LIMIT_KEYS, 'the frozen LIMIT_KEYS constant did not change');
    }
}
