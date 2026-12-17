<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;

final class SecuritySwitchesTest extends TestCase
{
    private const SECURITY = ['security_config', 'security_providers', 'config_management', 'wazuh', 'clamav'];

    /** @param array<string,bool>|null $stored */
    private function settings(?array $stored): RmmSettings
    {
        $db = new FakeDatabase();
        $db->rows = [['features_json' => $stored === null ? null : json_encode($stored === [] ? new \stdClass() : $stored), 'mesh_enabled' => 0]];

        return new RmmSettings(new Sql($db, new FixedClock()), new InMemorySecretBox(), new InMemoryRmmBridge());
    }

    public function testTheSwitchesExist(): void
    {
        foreach (self::SECURITY as $f) {
            $this->assertContains($f, RmmSettings::FEATURES);
        }
    }

    public function testAllDefaultOff(): void
    {
        foreach ([null, []] as $stored) {
            $f = $this->settings($stored)->features();
            foreach (self::SECURITY as $name) {
                $this->assertFalse($f[$name], $name);
            }
        }
    }

    /** @return iterable<string,array{0:array<string,bool>,1:array<string,bool>}> every one of the 32 combinations stored, and what is effective */
    public static function combinations(): iterable
    {
        for ($mask = 0; $mask < 32; $mask++) {
            $stored = [];
            foreach (self::SECURITY as $i => $name) {
                $stored[$name] = ($mask & (1 << $i)) !== 0;
            }
            $eff = $stored;
            $eff['security_providers'] = $stored['security_config'] && $stored['security_providers'];
            $eff['config_management'] = $stored['security_config'] && $stored['config_management'];
            $eff['wazuh'] = $eff['security_providers'] && $stored['wazuh'];
            $eff['clamav'] = $eff['security_providers'] && $stored['clamav'];
            yield sprintf('%05b', $mask) => [$stored, $eff];
        }
    }

    /**
     * @param array<string,bool> $stored
     * @param array<string,bool> $effective
     */
    #[DataProvider('combinations')]
    public function testEffectiveFeaturesFollowTheDependencies(array $stored, array $effective): void
    {
        $f = $this->settings($stored)->features();
        foreach (self::SECURITY as $name) {
            $this->assertSame($effective[$name], $f[$name], $name);
            $this->assertSame($effective[$name], $this->settings($stored)->featureOn($name), "featureOn($name)");
        }
    }

    /**
     * @param array<string,bool> $stored
     * @param array<string,bool> $effective
     */
    #[DataProvider('combinations')]
    public function testValidationRefusesASubSwitchWithoutItsParents(array $stored, array $effective): void
    {
        [$json, $error] = RmmSettings::validateFeatures($stored);
        if ($stored === $effective) {
            $this->assertNull($error);
            $this->assertNotNull($json);
        } else {
            $this->assertNull($json);
            $this->assertStringContainsString('needs', (string) $error);
        }
    }

    public function testTurningOnSecurityDoesNotChangeOtherSwitches(): void
    {
        $off = $this->settings(['monitoring' => true, 'patching' => true])->features();
        $on = $this->settings(['monitoring' => true, 'patching' => true, 'security_config' => true, 'wazuh' => true])->features();
        foreach (array_diff(RmmSettings::FEATURES, self::SECURITY) as $f) {
            $this->assertSame($off[$f], $on[$f], $f);
        }
    }

    public function testLegacyDefaultsLeaveSecurityOff(): void
    {
        $f = $this->settings(null)->features();
        $this->assertSame(['monitoring', 'metrics', 'jobs', 'updates'], array_keys(array_filter($f)));
    }
}
