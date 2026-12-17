<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Security;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditService;
use RivetCore\Contracts\AccessDenied;
use RivetCore\Contracts\RequestContextInterface;
use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityAbility;
use RivetCore\Security\SecurityAudit;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\Severity;
use RivetCore\Tests\Support\AllowUsersPolicy;
use RivetCore\Tests\Support\FakeDatabase;
use RivetCore\Tests\Support\FixedClock;

/** SQL-level checks against the recording fake (the real-database behaviour is in tests/Integration/SecurityStoresTest.php). */
final class SecurityStoresTest extends TestCase
{
    private FakeDatabase $db;

    protected function setUp(): void
    {
        $this->db = new FakeDatabase();
    }

    private function sql(): Sql
    {
        return new Sql($this->db, new FixedClock());
    }

    private function envelope(): Envelope
    {
        return new Envelope(KeyRing::single(random_bytes(32), 'k1'));
    }

    private function auditService(): AuditService
    {
        return new AuditService($this->db, new class implements RequestContextInterface {
            public function ipAddress(): ?string
            {
                return null;
            }

            public function userAgent(): ?string
            {
                return null;
            }

            public function requestId(): ?string
            {
                return null;
            }
        });
    }

    private function finding(int $client = 3): SecurityFinding
    {
        $t = new \DateTimeImmutable('2026-01-01 00:00:00', new \DateTimeZone('UTC'));

        return new SecurityFinding('wazuh', $client, 9, Severity::High, 'vuln', 'CVE-1', 'https://w.example/x', $t, $t, 'ext-1');
    }

    public function testSecretsAreSealedNeverStoredOrAuditedInClear(): void
    {
        $env = $this->envelope();
        $store = new SecurityIntegrationStore($this->sql(), $env, new SecurityAudit($this->auditService()));
        $integration = $store->save(5, 3, 'wazuh', ['url' => 'https://w.example'], ['api_password' => 'hunter2-SECRET']);
        $this->assertSame(['api_password'], $integration->secretNames);
        $this->assertStringNotContainsString('hunter2-SECRET', (string) json_encode($integration));
        $all = json_encode($this->db->calls);
        $this->assertStringNotContainsString('hunter2-SECRET', (string) $all);
        $insert = $this->db->calls[1];
        $this->assertStringContainsString('INSERT INTO security_integration', $insert['sql']);
        $enc = $insert['params'][4];
        $this->assertStringStartsWith('v3:', $enc);
        $this->assertStringContainsString('hunter2-SECRET', $env->open($enc, SecurityIntegrationStore::context(3, 'wazuh')));
        $this->assertStringContainsString('security.integration.created', (string) $all);
        $this->expectException(\Throwable::class);
        $env->open($enc, SecurityIntegrationStore::context(4, 'wazuh'));
    }

    public function testSaveWithoutEnabledKeepsAnAdminDisabledIntegrationDisabled(): void
    {
        $this->db->rows = [['id' => 1, 'client_id' => 3, 'provider' => 'wazuh', 'enabled' => 0, 'settings_json' => '{}', 'secrets_enc' => null, 'updated_at' => 'x']];
        $got = (new SecurityIntegrationStore($this->sql(), $this->envelope()))->save(null, 3, 'wazuh', ['url' => 'u']);
        $this->assertFalse($got->enabled);
        $updates = array_values(array_filter($this->db->calls, static fn (array $c): bool => str_starts_with($c['sql'], 'UPDATE security_integration')));
        $this->assertSame(0, $updates[0]['params'][0]);
    }

    public function testASecretCannotBeMovedToAnotherClientRow(): void
    {
        $env = $this->envelope();
        $enc = $env->seal('{"k":"v"}', SecurityIntegrationStore::context(3, 'wazuh'));
        $this->db->rows = [['id' => 1, 'client_id' => 4, 'provider' => 'wazuh', 'enabled' => 1, 'settings_json' => '{}', 'secrets_enc' => $enc, 'updated_at' => 'x']];
        $got = (new SecurityIntegrationStore($this->sql(), $env))->get(null, 4, 'wazuh');
        $this->assertSame([], $got?->secretNames, 'a ciphertext bound to another client does not open');
    }

    public function testGetReturnsSecretNamesButNoValues(): void
    {
        $env = $this->envelope();
        $enc = $env->seal('{"api_password":"hunter2-SECRET"}', SecurityIntegrationStore::context(3, 'wazuh'));
        $this->db->rows = [['id' => 1, 'client_id' => 3, 'provider' => 'wazuh', 'enabled' => 1, 'settings_json' => '{"url":"u"}', 'secrets_enc' => $enc, 'updated_at' => 'x']];
        $got = (new SecurityIntegrationStore($this->sql(), $env))->get(null, 3, 'wazuh');
        $this->assertSame(['api_password'], $got?->secretNames);
        $this->assertSame(['url' => 'u'], $got?->settings);
        $this->assertStringNotContainsString('hunter2', (string) json_encode($got));
        $seen = (new SecurityIntegrationStore($this->sql(), $env))->withSecrets(null, 3, 'wazuh', static fn (array $s): array => $s);
        $this->assertSame(['api_password' => 'hunter2-SECRET'], $seen);
    }

    public function testEveryStatementIsScopedByClient(): void
    {
        $env = $this->envelope();
        $this->db->rows = [['id' => 1, 'client_id' => 3, 'provider' => 'wazuh', 'enabled' => 1, 'settings_json' => '{}', 'secrets_enc' => null, 'updated_at' => 'x', 'status' => 'open', 'external_id' => 'e', 'device_id' => 9, 'severity' => 'low', 'kind' => 'k', 'title' => 't', 'ref_url' => '', 'first_seen' => '2026-01-01 00:00:00', 'last_seen' => '2026-01-01 00:00:00', 'service_health' => 'ok', 'installed_version' => null, 'signatures_updated_at' => null, 'rules_updated_at' => null, 'last_seen_x' => null]];
        $i = new SecurityIntegrationStore($this->sql(), $env);
        $i->get(null, 3, 'wazuh');
        $i->list(null, 3);
        $i->delete(null, 3, 'wazuh');
        $i->save(null, 3, 'wazuh', []);
        $f = new SecurityFindingStore($this->sql());
        $f->record($this->finding());
        $f->list(null, 3);
        $f->setStatus(null, 3, 1, FindingStatus::Resolved);
        $d = new SecurityDeviceStateStore($this->sql());
        $d->record(new SecurityDeviceState('wazuh', 3, 9, '5.0.0', HealthStatus::Ok, null, null, null));
        $d->forDevice(null, 3, 9);
        $d->forProvider(null, 3, 'wazuh');
        $this->assertNotEmpty($this->db->calls);
        foreach ($this->db->calls as $c) {
            if (str_starts_with($c['sql'], 'INSERT INTO audit_events')) {
                continue;
            }
            $this->assertMatchesRegularExpression('/client_id\s*(=|,)|\(client_id,/', $c['sql'], $c['sql']);
            $this->assertContains(3, $c['params'], $c['sql']);
        }
    }

    public function testStoresDemandTheAbilitiesAndCheckThemOnTheClient(): void
    {
        $policy = new AllowUsersPolicy([1 => [SecurityAbility::VIEW], 2 => [SecurityAbility::MANAGE]]);
        $env = $this->envelope();
        $i = new SecurityIntegrationStore($this->sql(), $env, new SecurityAudit(), $policy);
        $f = new SecurityFindingStore($this->sql(), new SecurityAudit(), $policy);
        $d = new SecurityDeviceStateStore($this->sql(), $policy);
        $this->db->rows = [];
        $i->list(1, 3);
        $f->list(1, 3);
        $d->forDevice(1, 3, 9);
        foreach ([
            static fn () => $i->list(2, 3),
            static fn () => $i->save(1, 3, 'wazuh', []),
            static fn () => $i->delete(1, 3, 'wazuh'),
            static fn () => $i->withSecrets(1, 3, 'wazuh', static fn (array $s): int => 1),
            static fn () => $f->setStatus(1, 3, 1, FindingStatus::Ignored),
            static fn () => $f->list(null, 3),
            static fn () => $d->get(2, 3, 9, 'wazuh'),
        ] as $n => $call) {
            try {
                $call();
                $this->fail("call $n was allowed");
            } catch (AccessDenied) {
                $this->addToAssertionCount(1);
            }
        }
        $this->assertSame([1, 'security.view', 'client', 3], $policy->asked[0]);
    }

    public function testStatusChangeIsAuditedAndNoChangeIsNot(): void
    {
        $f = new SecurityFindingStore($this->sql(), new SecurityAudit($this->auditService()));
        $this->db->rows = [['status' => 'open']];
        $this->assertTrue($f->setStatus(7, 3, 11, FindingStatus::Acknowledged));
        $this->assertStringContainsString('security.finding.status_changed', (string) json_encode($this->db->calls));
        $n = count($this->db->calls);
        $this->db->rows = [['status' => 'acknowledged']];
        $this->assertFalse($f->setStatus(7, 3, 11, FindingStatus::Acknowledged));
        $this->assertCount($n + 1, $this->db->calls, 'only the lookup ran');
        $this->db->rows = [];
        $this->assertFalse($f->setStatus(7, 3, 12, FindingStatus::Acknowledged), "someone else's or missing finding");
    }

    public function testBadKeysAreRefused(): void
    {
        $i = new SecurityIntegrationStore($this->sql(), $this->envelope());
        foreach ([[-1, 'wazuh'], [3, 'Bad Id'], [0, 'Bad Id']] as [$c, $p]) {
            try {
                $i->save(1, $c, $p, []);
                $this->fail();
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(\InvalidArgumentException::class);
        (new SecurityFindingStore($this->sql()))->record(new SecurityFinding('wazuh', 0, null, Severity::Info, 'k', 't', '', new \DateTimeImmutable(), new \DateTimeImmutable(), 'e'));
    }
}
