<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Security;

/** Coverage counts devices where a provider is really installed; a state that says "not installed" is not coverage. */
final class SecurityCoverageTest extends WazuhHardeningTestCase
{
    protected function setUp(): void
    {
        $this->boot();
    }

    private function state(int $client, int $device, string $provider, ?string $version, string $health): void
    {
        $this->h->db->execute('INSERT INTO security_device_state (client_id, device_id, provider, installed_version, service_health, updated_at) VALUES (?, ?, ?, ?, ?, ?)', [$client, $device, $provider, $version, $health, gmdate('Y-m-d H:i:s')]);
    }

    private function announce(int $device): void
    {
        $this->h->db->execute('INSERT INTO rmm_device_state (device_id, capabilities_json) VALUES (?, ?) ON DUPLICATE KEY UPDATE capabilities_json = VALUES(capabilities_json)', [$device, '["clamav:status"]']);
    }

    public function testOnlyInstalledProvidersCoverADeviceAndEachProviderIsBrokenDown(): void
    {
        $ok = $this->device($this->a, 'ok');            // ClamAV installed and healthy, linked to Wazuh
        $prob = $this->device($this->a, 'prob');        // ClamAV installed but down
        $none = $this->device($this->a, 'none');        // ClamAV answered "not installed"
        $never = $this->device($this->a, 'never');      // can be asked, never was
        $unsup = $this->device($this->a, 'unsup');      // the agent does not announce clamav:status
        $mixed = $this->device($this->a, 'mixed');      // Wazuh yes, ClamAV not installed
        $this->device($this->b, 'other-client');
        foreach ([$ok, $prob, $none, $never, $mixed] as $d) {
            $this->announce($d);
        }
        $this->state($this->a, $ok, 'clamav', '1.4.2', 'ok');
        $this->state($this->a, $prob, 'clamav', '1.4.2', 'down');
        $this->state($this->a, $none, 'clamav', null, 'unknown');
        $this->state($this->a, $mixed, 'clamav', null, 'unknown');
        $key = '1:abc';
        foreach ([$ok, $mixed] as $i => $d) {
            $this->h->db->execute('INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at, connection_key) VALUES (?, ?, ?, ?, ?)', [$this->a, '00' . ($i + 1), $d, gmdate('Y-m-d H:i:s'), $key]);
        }

        $c = $this->h->module->securityDeviceStates()->coverage(self::VIEWER, $this->a);
        $this->assertSame(6, $c['devices_total']);
        $this->assertSame(3, $c['devices_covered'], 'ok (ClamAV and Wazuh), prob (ClamAV, with a problem) and mixed (Wazuh only); a "not installed" answer covers nothing');
        $this->assertSame([3, 50.0], [$c['devices_uncovered'], $c['percent']]);
        $this->assertSame(['clamav' => 2, 'wazuh' => 2], $c['by_provider']);
        $this->assertSame(['installed_ok' => 1, 'installed_problem' => 1, 'not_installed' => 2, 'never_checked' => 1, 'unsupported' => 1], $c['providers']['clamav']);
        $this->assertSame(['installed_ok' => 2, 'installed_problem' => 0, 'not_installed' => 4, 'never_checked' => 0, 'unsupported' => 0], $c['providers']['wazuh']);
        foreach ($c['providers'] as $p) {
            $this->assertSame(6, array_sum($p), 'every live device is in exactly one bucket of a provider');
        }

        // the overview and the REST route say the same
        [, $j] = $this->call(self::VIEWER, 'GET', ['security_state', 'devices'], ['client_id' => (string) $this->a]);
        $this->assertSame(3, $j['coverage']['devices_covered']);
        $this->assertSame(1, $j['coverage']['providers']['clamav']['unsupported']);
        $ov = (new \RivetCore\Security\SecurityOverviewService($this->h->module->sql(), $this->h->policy))->overview(self::VIEWER, null, $this->a);
        $this->assertSame([6, 3, 3, 50.0], [$ov['coverage']['devices_total'], $ov['coverage']['devices_covered'], $ov['coverage']['devices_uncovered'], $ov['coverage']['percent']]);
        $this->assertSame(2, $ov['coverage']['by_provider']['clamav']);
    }

    public function testAClientWithNothingReportsZeroAndNoPercent(): void
    {
        $c = $this->h->module->securityDeviceStates()->coverage(self::VIEWER, $this->b);
        $this->assertSame([0, 0, null, []], [$c['devices_total'], $c['devices_covered'], $c['percent'], $c['providers']]);
    }
}
