<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Navigation;

use PHPUnit\Framework\TestCase;
use RivetCore\Navigation\ManifestContext;
use RivetCore\Navigation\Navigation;
use RivetCore\Testing\NavigationChecks;

final class NavigationTest extends TestCase
{
    /** @param list<string> $switches @param list<string> $gates @param list<string> $abilities @param array<string,bool> $facts @param list<string> $reserved */
    private function ctx(array $switches, array $gates = [], array $abilities = [], array $facts = [], array $reserved = [], string $edition = 'msp'): ManifestContext
    {
        return new ManifestContext($edition, $switches, static fn (string $a): bool => in_array($a, $abilities, true), static fn (string $g): bool => in_array($g, $gates, true), $reserved, $facts);
    }

    /** @return list<string> */
    private function entryIds(ManifestContext $c): array
    {
        $o = [];
        foreach (Navigation::visible($c) as $h) {
            foreach ($h['entries'] as $e) {
                $o[] = $e['id'];
            }
        }

        return $o;
    }

    public function testSecurityHiddenUntilParentSwitchAndProviderSwitch(): void
    {
        $this->assertNotContains('security', $this->entryIds($this->ctx([])));
        $this->assertNotContains('security', $this->entryIds($this->ctx(['security_config'])), 'no visible tab: entry hidden');
        $this->assertContains('security', $this->entryIds($this->ctx(['security_config', 'security_providers'])));
    }

    public function testConfigurationNeedsSwitchAndAbility(): void
    {
        $this->assertNotContains('configuration', $this->entryIds($this->ctx(['config_management'])));
        $this->assertContains('configuration', $this->entryIds($this->ctx(['config_management'], [], ['config.edit'])));
    }

    public function testTabLevelGatingAndFirstTab(): void
    {
        $hubs = Navigation::visible($this->ctx([]));
        $assets = null;
        foreach ($hubs as $h) {
            foreach ($h['entries'] as $e) {
                if ($e['id'] === 'assets') {
                    $assets = $e;
                }
            }
        }
        $this->assertSame('active', $assets['first_tab']);
        $this->assertSame([], $assets['tabs'], 'one visible tab: no tab strip');
        $withTrash = Navigation::visible($this->ctx([], ['assets.level3']));
        foreach ($withTrash as $h) {
            foreach ($h['entries'] as $e) {
                if ($e['id'] === 'assets') {
                    $this->assertCount(2, $e['tabs']);
                }
            }
        }
    }

    public function testHubWithOneEntryIsPlainLinkAndEmptyHubAbsent(): void
    {
        $ids = array_column(Navigation::visible($this->ctx([])), 'id');
        $this->assertContains('dashboard', $ids);
        $this->assertNotContains('security', $ids);
        $this->assertNotContains('crm', $ids);
        foreach (Navigation::visible($this->ctx([])) as $h) {
            if ($h['id'] === 'dashboard') {
                $this->assertTrue($h['plain_link']);
            }
        }
    }

    public function testDeviceTabsFollowKindAndFacts(): void
    {
        $ids = static fn (array $t): array => array_map(static fn ($x) => $x->id, $t);
        $c = $this->ctx(['hypervisor', 'patching', 'remote_tools', 'security_config'], [], [], ['hypervisor_host' => true]);
        $agent = $ids(Navigation::deviceTabs($c, 'agent'));
        $this->assertContains('hypervisor', $agent);
        $this->assertContains('security', $agent);
        $this->assertNotContains('patches', $ids(Navigation::deviceTabs($c, 'mobile')));
        $noHost = $ids(Navigation::deviceTabs($this->ctx(['hypervisor']), 'agent'));
        $this->assertNotContains('hypervisor', $noHost);
    }

    public function testLabelClashesIncludeReservedAndAllowPlainLinkMatch(): void
    {
        $this->assertSame([], Navigation::labelClashes($this->ctx([])));
        $this->assertSame(['assets'], Navigation::labelClashes($this->ctx([], [], [], [], ['Assets'])));
    }

    public function testRedirectsKept(): void
    {
        $r = Navigation::redirects();
        $this->assertSame(['assets', 'trash'], $r['asset_trash']);
        $this->assertSame(['alerts', 'open'], $r['rmm_alerts']);
    }

    public function testPlainCallableChecksPassAndReportAMissingUrl(): void
    {
        $full = new ManifestContext('msp', ['alerting', 'logs', 'scripts', 'policies', 'patching', 'software_deploy', 'inventory_software'], static fn (): bool => true, static fn (): bool => true);
        $this->assertSame([], NavigationChecks::run($full, static fn (string $id): ?string => '/' . $id));
        $this->assertContains('no URL for entry logs', NavigationChecks::run($full, static fn (string $id): ?string => $id === 'logs' ? null : '/' . $id));
    }

    public function testPatchingSoftwareAndLogsNeedTheirAbility(): void
    {
        $only = static fn (string ...$granted): ManifestContext => new ManifestContext('msp', ['patching', 'software_deploy', 'inventory_software', 'logs'], static fn (string $a): bool => in_array($a, $granted, true), static fn (): bool => true);
        $tabs = static function (ManifestContext $ctx): array {
            $out = [];
            foreach (Navigation::visible($ctx) as $hub) {
                foreach ($hub['entries'] as $e) {
                    $out[$e['id']] = array_column($e['tabs'], 'id');
                }
            }

            return $out;
        };
        $none = $tabs($only());
        $this->assertArrayNotHasKey('patching_software', $none);
        $this->assertArrayNotHasKey('logs', $none);
        $this->assertSame(['patch_compliance', 'patch_approvals', 'patch_policies'], $tabs($only('patch.view'))['patching_software']);
        $this->assertSame(['catalog', 'assignments', 'software_report'], $tabs($only('software.view'))['patching_software']);
        $this->assertArrayHasKey('logs', $tabs($only('job.run_saved')));
    }
}

