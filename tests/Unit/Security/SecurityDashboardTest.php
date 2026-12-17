<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Http\RmmRequest;
use RivetCore\Rmm\Http\SecurityApi;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\Migration\SecurityDashboardSchema;
use RivetCore\Security\SecurityAlerter;
use RivetCore\Security\ProviderRegistry;
use RivetCore\Security\SecurityHealthMonitor;
use RivetCore\Security\SecurityOverviewService;
use RivetCore\Security\SecurityProviderHealthStore;
use RivetCore\Testing\InMemoryRmmBridge;
use RivetCore\Testing\InMemoryRmmTenancy;
use RivetCore\Testing\InMemorySecretBox;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;

/** The switch-off and scope behaviour that needs no database (the aggregates are in tests/Integration/SecurityDashboardTest.php). */
final class SecurityDashboardTest extends TestCase
{
    private FakeDatabase $db;
    private Sql $sql;

    protected function setUp(): void
    {
        $this->db = new FakeDatabase();
        $this->sql = new Sql($this->db, new FixedClock());
    }

    private function settings(array $features): RmmSettings
    {
        $db = new FakeDatabase();
        $db->rows = [['features_json' => json_encode($features === [] ? new \stdClass() : $features), 'mesh_enabled' => 0]];

        return new RmmSettings(new Sql($db, new FixedClock()), new InMemorySecretBox(), new InMemoryRmmBridge());
    }

    public function testAlerterAndMonitorTouchNothingWhileTheSwitchIsOff(): void
    {
        foreach ([[], ['security_config' => true], ['security_providers' => true]] as $f) {
            $s = $this->settings($f);
            $this->assertSame(['opened' => 0, 'resolved' => 0, 'failed' => 0], (new SecurityAlerter($this->sql, $s, new InMemoryRmmBridge()))->run());
            $this->assertSame(['checked' => 0, 'failed' => 0], (new SecurityHealthMonitor($this->sql, $s, new ProviderRegistry(), new SecurityProviderHealthStore($this->sql)))->run());
        }
        $this->assertSame([], $this->db->calls);
    }

    public function testNoClientInScopeMeansNoQueries(): void
    {
        $svc = new SecurityOverviewService($this->sql);
        $o = $svc->overview(1, []);
        $this->assertSame([], $o['client_ids']);
        $this->assertSame(0, $o['findings']['open_total']);
        $this->assertNull($o['coverage']['percent']);
        $this->assertSame([], $this->db->calls);
        $this->assertSame([], $svc->overview(1, [3], 4)['client_ids'], 'a client outside the visible list');
        $this->assertNull($svc->deviceSecurity(1, 0, 5));
    }

    public function testEveryOverviewStatementIsScopedToTheClients(): void
    {
        $this->db->rows = [];
        (new SecurityOverviewService($this->sql))->overview(1, [3, 4]);
        $this->assertNotSame([], $this->db->calls);
        foreach ($this->db->calls as $c) {
            if (str_contains($c['sql'], 'information_schema')) {
                continue;
            }
            // the clients in scope, plus (in the providers query only) client 0: the company-wide connection every client without a row of its own uses
            $this->assertMatchesRegularExpression('/client_id IN \(\?,\?(,\?)?\)/', $c['sql'], $c['sql']);
        }
    }

    public function testRoutesAre404WhileSecurityConfigIsOff(): void
    {
        $tenancy = new InMemoryRmmTenancy();
        $policy = new AllowUsersPolicy([7 => true]);
        $authz = new RmmAuthorizer($policy, $tenancy, static fn (): bool => true);
        $settings = $this->settings([]);
        $api = new SecurityApi($authz, new SecurityOverviewService($this->sql, $policy), $settings, new DeviceRepository($this->sql, $settings));
        $req = new RmmRequest('GET', 'endpoint_devices', ['security'], [], [], '127.0.0.1', null, true, null, null);
        $r = $api->fleet($req, new RmmPrincipal(7), ['security']);
        $this->assertSame(404, $r->status);
        $this->assertSame('disabled', json_decode($r->body, true)['code']);
        $this->assertSame(404, $api->device($req, new RmmPrincipal(7), 5, ['5', 'security'])->status);
        $this->assertSame([], $this->db->calls);
    }

    public function testSchemaIsIdempotentDdlOnly(): void
    {
        foreach (SecurityDashboardSchema::tables() as $name => $ddl) {
            $this->assertStringStartsWith('CREATE TABLE IF NOT EXISTS `' . $name . '`', $ddl);
            $this->assertStringNotContainsString('FOREIGN KEY', $ddl);
        }
        $this->assertSame(['security_provider_health', 'security_alert_state'], array_keys(SecurityDashboardSchema::tables()));
    }
}
