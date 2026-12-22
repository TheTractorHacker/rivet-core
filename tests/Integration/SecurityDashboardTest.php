<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\SecurityApi;
use RivetCore\Rmm\RmmEvent;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\ProviderHealth;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityAlerter;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityHealthMonitor;
use RivetCore\Security\SecurityOverviewOptions;
use RivetCore\Security\SecurityOverviewService;
use RivetCore\Security\SecurityProviderHealthStore;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\Severity;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemoryRmmEvents;
use RivetCore\Testing\InMemoryRmmTenancy;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Testing\InMemorySecurityProvider;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\MutableClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** The Security dashboard, health monitor, alerter and routes against a real scratch database (skipped without one). */
final class SecurityDashboardTest extends TestCase
{
    private MysqliDatabase $db;
    private Sql $sql;
    private MutableClock $clock;
    private InMemoryRmmBridge $bridge;
    private RmmSettings $settings;
    private int $now;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $this->clock = new MutableClock();
        (new MigrationRunner($this->db, CoreMigrations::all(), $this->clock))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state', 'security_provider_health', 'security_alert_state', 'endpoint_agent_devices'] as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
        $this->db->execute('DELETE FROM endpoint_agent_settings');
        $this->db->execute('INSERT INTO endpoint_agent_settings (id) VALUES (1)');
        $this->sql = new Sql($this->db, $this->clock);
        $this->bridge = new InMemoryRmmBridge();
        $this->settings = new RmmSettings($this->sql, new InMemorySecretBox(), $this->bridge);
        $this->now = $this->sql->time();
    }

    /** @param array<string,bool> $f */
    private function features(array $f): void
    {
        $this->settings->set(['features_json' => json_encode($f)]);
    }

    private function device(int $client, string $host, ?int $asset = null): int
    {
        static $n = 0;
        ++$n;
        $this->db->execute(
            "INSERT INTO endpoint_agent_devices (install_id, hostname, client_id, asset_id, link_state, first_seen_at) VALUES (?, ?, ?, ?, 'linked', ?)",
            [sprintf('00000000-0000-4000-8000-%012d', $n), $host, $client, $asset, gmdate('Y-m-d H:i:s', $this->now)]
        );

        return (int) $this->db->fetchOne('SELECT LAST_INSERT_ID() AS id')['id'];
    }

    private function finding(int $client, string $provider, string $ext, Severity $sev, ?int $device, string $kind = 'vulnerability', ?int $ago = 60): int
    {
        $t = new \DateTimeImmutable('@' . ($this->now - ($ago ?? 60)));

        return (new SecurityFindingStore($this->sql))->record(new SecurityFinding($provider, $client, $device, $sev, $kind, "T $ext", 'https://c/' . $ext, $t, $t, $ext));
    }

    private function state(int $client, int $device, string $provider, ?int $sigAge, ?int $rulesAge = null, HealthStatus $h = HealthStatus::Ok): void
    {
        $at = static fn (int $now, ?int $a): ?\DateTimeImmutable => $a === null ? null : new \DateTimeImmutable('@' . ($now - $a));
        (new SecurityDeviceStateStore($this->sql))->record(new SecurityDeviceState($provider, $client, $device, '1.0', $h, $at($this->now, $sigAge), $at($this->now, $rulesAge), $at($this->now, 5)));
    }

    private function integration(int $client, string $provider, bool $enabled = true): void
    {
        $this->db->execute('INSERT INTO security_integration (client_id, provider, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', [$client, $provider, $enabled ? 1 : 0, $this->sql->utcNow(), $this->sql->utcNow()]);
    }

    public function testMigrationIsIdempotent(): void
    {
        (new \RivetCore\Security\Migration\Migration0070SecurityDashboard())->up($this->db);
        $this->assertSame(2, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('security_provider_health','security_alert_state')")['c']);
    }

    public function testOverviewAggregatesAndIsTenantScoped(): void
    {
        $d1 = $this->device(1, 'alpha');
        $d2 = $this->device(1, 'bravo');
        $this->device(1, 'charlie');
        $d9 = $this->device(2, 'other');
        $this->integration(1, 'wazuh');
        $this->integration(2, 'wazuh');
        $this->state(1, $d1, 'wazuh', 100, 200);
        $this->state(1, $d2, 'wazuh', 4 * 86400, 8 * 86400);
        $this->state(2, $d9, 'wazuh', 1);
        $this->db->execute('DELETE FROM security_wazuh_link');   // other tests of the same database may have left links behind
        foreach ([[1, '001', $d1], [1, '002', $d2], [2, '001', $d9]] as [$c, $agent, $dev]) {
            $this->db->execute('INSERT INTO security_wazuh_link (client_id, agent_id, device_id, linked_at) VALUES (?, ?, ?, ?)', [$c, $agent, $dev, gmdate('Y-m-d H:i:s')]);   // a device is covered by Wazuh when it is linked to an agent
        }
        $this->finding(1, 'wazuh', 'a', Severity::Critical, $d1);
        $this->finding(1, 'wazuh', 'b', Severity::High, $d1, 'threat');
        $this->finding(1, 'wazuh', 'c', Severity::Low, $d2);
        $this->finding(2, 'wazuh', 'x', Severity::Critical, $d9, 'malware');
        $resolved = $this->finding(1, 'wazuh', 'r', Severity::Critical, $d2);
        (new SecurityFindingStore($this->sql))->setStatus(null, 1, $resolved, FindingStatus::Resolved);
        (new SecurityProviderHealthStore($this->sql))->record(1, 'wazuh', new ProviderHealth(HealthStatus::Degraded, 'slow'));

        $svc = new SecurityOverviewService($this->sql);
        $o = $svc->overview(7, [1]);
        $this->assertSame([1], $o['client_ids']);
        $this->assertSame(3, $o['findings']['open_total']);
        $this->assertSame(1, $o['findings']['by_severity']['critical']);
        $this->assertSame(1, $o['findings']['by_severity']['high']);
        $this->assertSame(['total' => 3, 'critical' => 1, 'high' => 1, 'medium' => 0, 'low' => 1, 'info' => 0], $o['findings']['by_provider']['wazuh']);
        $this->assertSame(3, $o['coverage']['devices_total']);
        $this->assertSame(2, $o['coverage']['devices_covered']);
        $this->assertSame(1, $o['coverage']['devices_uncovered']);
        $this->assertSame(66.7, $o['coverage']['percent']);
        $this->assertSame('alpha', $o['top_devices'][0]['hostname']);
        $this->assertSame(1, $o['stale']['signatures_count']);
        $this->assertSame('bravo', $o['stale']['signatures'][0]['hostname']);
        $this->assertSame(1, $o['stale']['rules_count']);
        $this->assertCount(1, $o['recent_threats']);
        $this->assertSame('threat', $o['recent_threats'][0]['kind']);
        $this->assertSame(['ok' => 0, 'degraded' => 1, 'down' => 0, 'unknown' => 0], $o['provider_summary']);
        $this->assertTrue($o['deployments']['available'], 'the configuration lane table is part of the schema now');
        $this->assertSame([], $o['deployments']['items']);
        $this->assertStringNotContainsString('other', (string) json_encode($o));

        $all = $svc->overview(7, null);
        $this->assertSame([1, 2], $all['client_ids']);
        $this->assertSame(4, $all['findings']['open_total']);
        $this->assertSame([], $svc->overview(7, [1], 2)['client_ids']);
        $this->assertSame(0, $svc->overview(7, [])['findings']['open_total']);
    }

    public function testPolicyDropsClientsWithoutSecurityView(): void
    {
        $this->integration(1, 'wazuh');
        $this->integration(2, 'wazuh');
        $policy = new class implements \RivetCore\Contracts\AccessPolicyInterface {
            public function can(?int $userId, string $ability, ?string $subjectType = null, string|int|null $subjectId = null, array $context = []): bool
            {
                return $ability === 'security.view' && (int) $subjectId === 2;
            }
        };
        $svc = new SecurityOverviewService($this->sql, $policy);
        $this->assertSame([2], $svc->overview(5, null)['client_ids']);
        $this->assertSame([], $svc->overview(5, [1, 2], 1)['client_ids']);
        $this->assertNull($svc->deviceSecurity(5, 1, $this->device(1, 'h')));
    }

    public function testDeviceDeploymentsReadTheConfigurationLanesDeviceTable(): void
    {
        $d = $this->device(1, 'alpha');
        $now = $this->sql->utcNow();
        $this->db->execute('DELETE FROM security_config_deployment');
        $this->db->execute('DELETE FROM security_config_deployment_device');
        $this->db->execute("INSERT INTO security_config_deployment (id, client_id, revision_id, state, created_by, created_at, updated_at) VALUES (1, 1, 1, 'verifying', 1, ?, ?), (2, 1, 1, 'draft', 1, ?, ?)", [$now, $now, $now, $now]);
        $this->db->execute("INSERT INTO security_config_deployment_device (client_id, deployment_id, device_id, updated_at) VALUES (1, 1, $d, ?)", [$now]);
        $svc = new SecurityOverviewService($this->sql, null);
        $this->assertCount(2, $svc->overview(1, [1])['deployments']['items']);
        $items = $svc->deviceSecurity(1, 1, $d)['deployments'];
        $this->assertTrue($items['available']);
        $this->assertCount(1, $items['items']);
        $this->assertSame('verifying', $items['items'][0]['state']);
        $this->db->execute('DELETE FROM security_config_deployment');
        $this->db->execute('DELETE FROM security_config_deployment_device');
    }

    public function testDeployments_AppearOnlyWhenTheTableExists(): void
    {
        $d = $this->device(1, 'alpha');
        $this->integration(1, 'wazuh');
        $svc = new SecurityOverviewService($this->sql, null, new SecurityOverviewOptions(deploymentTable: 'security_scratch_deployment'));
        $this->assertFalse($svc->overview(1, [1])['deployments']['available']);
        $this->db->execute('CREATE TABLE IF NOT EXISTS security_scratch_deployment (id bigint AUTO_INCREMENT PRIMARY KEY, client_id int, device_id bigint, state varchar(20), created_at datetime)');
        $this->db->execute('DELETE FROM security_scratch_deployment');
        $this->db->execute("INSERT INTO security_scratch_deployment (client_id, device_id, state, created_at) VALUES (1, $d, 'failed', '2026-01-01 00:00:00'), (2, 99, 'ok', '2026-01-01 00:00:00')");
        try {
            $o = $svc->overview(1, [1]);
            $this->assertTrue($o['deployments']['available']);
            $this->assertCount(1, $o['deployments']['items']);
            $this->assertSame('failed', $o['deployments']['items'][0]['state']);
            $this->assertCount(1, $svc->deviceSecurity(1, 1, $d)['deployments']['items']);
        } finally {
            $this->db->execute('DROP TABLE security_scratch_deployment');
        }
    }

    public function testDeviceSecurity(): void
    {
        $d = $this->device(1, 'alpha');
        $other = $this->device(2, 'zulu');
        $this->state(1, $d, 'clamav', 10 * 86400, null, HealthStatus::Degraded);
        $this->finding(1, 'clamav', 'f1', Severity::High, $d);
        $this->finding(1, 'clamav', 'f2', Severity::Info, $d);
        $svc = new SecurityOverviewService($this->sql);
        $t = $svc->deviceSecurity(1, 1, $d);
        $this->assertTrue($t['covered']);
        $this->assertSame('clamav', $t['providers'][0]['provider']);
        $this->assertTrue($t['providers'][0]['signatures_stale']);
        $this->assertFalse($t['providers'][0]['rules_stale']);
        $this->assertSame(2, $t['findings']['open_total']);
        $this->assertSame('high', $t['findings']['items'][0]['severity']);
        $this->assertNull($svc->deviceSecurity(1, 1, $other), 'a device of another client');
        $this->assertNull($svc->deviceSecurity(1, 2, $d), 'the right device under the wrong client');
        $this->assertFalse($svc->deviceSecurity(1, 1, $this->device(1, 'bare'))['covered']);
    }

    public function testHealthMonitorStoresAnswersAndNeverTheExceptionText(): void
    {
        $this->features(['security_config' => true, 'security_providers' => true]);
        $this->integration(1, 'inmemory');
        $this->integration(2, 'broken');
        $this->integration(3, 'inmemory', false);
        $reg = new ProviderRegistry();
        $reg->register(new InMemorySecurityProvider('inmemory'));
        $reg->register(new class extends InMemorySecurityProvider {
            public function __construct()
            {
                parent::__construct('broken');
            }

            public function health(int $clientId, ?int $deviceId = null): ProviderHealth
            {
                throw new \RuntimeException('connect to https://wazuh.internal with password hunter2 failed');
            }
        });
        $store = new SecurityProviderHealthStore($this->sql);
        $store->record(3, 'inmemory', ProviderHealth::unknown('old'));
        $r = (new SecurityHealthMonitor($this->sql, $this->settings, $reg, $store))->run();
        $this->assertSame(['checked' => 2, 'failed' => 1], $r);
        $rows = $this->db->fetchAll('SELECT client_id, status, message FROM security_provider_health ORDER BY client_id');
        $this->assertCount(2, $rows, 'the disabled integration lost its snapshot');
        $this->assertSame('down', $rows[1]['status']);
        $this->assertStringNotContainsString('hunter2', (string) json_encode($rows));
    }

    public function testNothingRunsWithTheSwitchOff(): void
    {
        $this->features(['security_config' => true]);
        $this->integration(1, 'inmemory');
        $f = $this->finding(1, 'wazuh', 'a', Severity::Critical, null);
        $reg = new ProviderRegistry();
        $reg->register(new InMemorySecurityProvider('inmemory'));
        $this->assertSame(['checked' => 0, 'failed' => 0], (new SecurityHealthMonitor($this->sql, $this->settings, $reg, new SecurityProviderHealthStore($this->sql)))->run());
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], (new SecurityAlerter($this->sql, $this->settings, $this->bridge))->run());
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_alert_state')['c']);
        $this->assertGreaterThan(0, $f);
    }

    public function testAlertsOpenOnceResolveWhenClearedAndReopenAsANewEpisode(): void
    {
        $this->features(['security_config' => true, 'security_providers' => true]);
        $events = new InMemoryRmmEvents();
        $alerter = new SecurityAlerter($this->sql, $this->settings, $this->bridge, new RmmEventPublisher($this->sql, $events), failuresBeforeAlert: 1, reopenCooldownSeconds: 0);
        $d = $this->device(1, 'alpha', 55);
        $crit = $this->finding(1, 'wazuh', 'a', Severity::Critical, $d);
        $this->finding(1, 'wazuh', 'low', Severity::Low, $d);
        $this->finding(1, 'wazuh', 'old', Severity::Critical, $d, 'vulnerability', 30 * 86400);
        (new SecurityProviderHealthStore($this->sql))->record(1, 'wazuh', new ProviderHealth(HealthStatus::Down, 'refused'));
        (new SecurityProviderHealthStore($this->sql))->record(1, 'clamav', new ProviderHealth(HealthStatus::Ok));

        $this->assertSame(['opened' => 2, 'resolved' => 0, 'failed' => 0], $alerter->run());
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], $alerter->run(), 'the same conditions alert once');
        $ids = array_map('intval', array_column($this->db->fetchAll('SELECT alert_id FROM security_alert_state WHERE kind = \'finding\''), 'alert_id'));
        $this->assertCount(1, $ids);
        $first = $this->bridge->alert($ids[0]);
        $this->assertSame(55, $first['asset_id']);
        $this->assertSame(1, $first['client_id']);
        $this->assertStringContainsString('T a', $first['message']);
        $this->assertCount(2, $events->of(RmmEvent::SECURITY_ALERT_OPENED));

        // clear both
        (new SecurityFindingStore($this->sql))->setStatus(null, 1, $crit, FindingStatus::Resolved);
        (new SecurityProviderHealthStore($this->sql))->record(1, 'wazuh', new ProviderHealth(HealthStatus::Ok));
        $this->assertSame(['opened' => 0, 'resolved' => 2, 'failed' => 0], $alerter->run());
        $this->assertCount(2, $this->bridge->autoClosedAlerts());
        $this->assertCount(2, $events->of(RmmEvent::SECURITY_ALERT_RESOLVED));
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], $alerter->run());

        // the provider fails again: a new episode, a new alert
        (new SecurityProviderHealthStore($this->sql))->record(1, 'wazuh', new ProviderHealth(HealthStatus::Degraded, 'slow'));
        $this->assertSame(1, $alerter->run()['opened']);
        $this->assertSame(3, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_alert_state')['c']);
        $this->assertSame(2, (int) $this->db->fetchOne("SELECT MAX(episode) m FROM security_alert_state WHERE dedupe_key = 'provider:wazuh'")['m']);
    }

    public function testAFindingOrProviderOfADisabledIntegrationDoesNotAlert(): void
    {
        $this->features(['security_config' => true, 'security_providers' => true]);
        $alerter = new SecurityAlerter($this->sql, $this->settings, $this->bridge, failuresBeforeAlert: 1, reopenCooldownSeconds: 0);
        $d = $this->device(1, 'alpha', 55);
        $this->integration(1, 'wazuh', false);
        $this->finding(1, 'wazuh', 'a', Severity::Critical, $d);
        (new SecurityProviderHealthStore($this->sql))->record(1, 'wazuh', new ProviderHealth(HealthStatus::Down, 'refused'));
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], $alerter->run());
        $this->db->execute('UPDATE security_integration SET enabled = 1');
        $this->assertSame(2, $alerter->run()['opened']);
    }

    public function testAcknowledgedFindingKeepsItsAlertAndABridgeFailureIsRetried(): void
    {
        $this->features(['security_config' => true, 'security_providers' => true]);
        $f = $this->finding(1, 'wazuh', 'a', Severity::High, null);
        $failing = new class extends InMemoryRmmBridge {
            public bool $fail = true;

            public function openAlert(int $integrationId, string $alertKey, ?int $assetId, int $clientId, string $severity, string $message, array $raw): int
            {
                if ($this->fail) {
                    throw new \RuntimeException('bridge down');
                }

                return parent::openAlert($integrationId, $alertKey, $assetId, $clientId, $severity, $message, $raw);
            }
        };
        $settings = new RmmSettings($this->sql, new InMemorySecretBox(), $failing);
        $alerter = new SecurityAlerter($this->sql, $settings, $failing);
        $prev = ini_set('error_log', '/dev/null');
        $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 1], $alerter->run());
        $this->assertSame(0, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM security_alert_state')['c'], 'a failed open leaves no row');
        $failing->fail = false;
        $this->assertSame(1, $alerter->run()['opened']);
        (new SecurityFindingStore($this->sql))->setStatus(null, 1, $f, FindingStatus::Acknowledged);
        $this->assertSame(0, $alerter->run()['resolved']);
        ini_set('error_log', (string) $prev);
    }

    public function testRoutesAreGatedScopedAndReadOnly(): void
    {
        $d = $this->device(1, 'alpha');
        $d2 = $this->device(2, 'beta');
        $this->integration(1, 'wazuh');
        $this->finding(1, 'wazuh', 'a', Severity::High, $d);
        $tenancy = new InMemoryRmmTenancy();
        $c1 = $tenancy->addClient('One');
        $c2 = $tenancy->addClient('Two');
        $this->assertSame([1, 2], [$c1, $c2]);
        $tenancy->restrictUser(7, [1]);
        $policy = new AllowUsersPolicy([7 => true]);
        $authz = new RmmAuthorizer($policy, $tenancy, static fn (): bool => true);
        $api = new SecurityApi($authz, new SecurityOverviewService($this->sql, $policy), $this->settings, new DeviceRepository($this->sql, $this->settings));
        $who = new RmmPrincipal(7);
        $get = static fn (array $seg, array $q = [], string $m = 'GET'): RmmRequest => new RmmRequest($m, 'endpoint_devices', $seg, $q, [], '127.0.0.1', null, true, null, null);

        $this->assertSame(404, $api->fleet($get(['security']), $who, ['security'])->status);
        $this->assertSame('disabled', json_decode($api->fleet($get(['security']), $who, ['security'])->body, true)['code']);

        $this->features(['security_config' => true]);
        $r = $api->fleet($get(['security']), $who, ['security']);
        $this->assertSame(200, $r->status);
        $body = json_decode($r->body, true);
        $this->assertSame([1], $body['client_ids']);
        $this->assertSame(1, $body['findings']['by_severity']['high']);
        $this->assertSame(404, $api->fleet($get(['security'], ['client_id' => '2']), $who, ['security'])->status);
        $this->assertSame(200, $api->fleet($get(['security'], ['client_id' => '1']), $who, ['security'])->status);
        $this->assertSame(405, $api->fleet($get(['security'], [], 'POST'), $who, ['security'])->status);
        $this->assertSame(403, $api->fleet($get(['security']), new RmmPrincipal(8), ['security'])->status);

        $this->assertSame(200, $api->device($get([(string) $d, 'security']), $who, $d, [(string) $d, 'security'])->status);
        $this->assertSame(404, $api->device($get([(string) $d2, 'security']), $who, $d2, [(string) $d2, 'security'])->status, 'another client\'s device');
        $this->assertSame(404, $api->device($get(['999', 'security']), $who, 999, ['999', 'security'])->status);
        $this->assertSame(RmmAbility::DEVICE_VIEW, 'rmm.device.view');
    }
}
