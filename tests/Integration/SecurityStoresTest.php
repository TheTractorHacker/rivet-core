<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Crypto\Envelope;
use RivetCore\Crypto\KeyRing;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Security\FindingStatus;
use RivetCore\Security\HealthStatus;
use RivetCore\Security\SecurityDeviceState;
use RivetCore\Security\SecurityDeviceStateStore;
use RivetCore\Security\SecurityFinding;
use RivetCore\Security\SecurityFindingStore;
use RivetCore\Security\SecurityIntegrationStore;
use RivetCore\Security\Severity;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

/** The Security stores and migration 0066 against a real scratch database (skipped without one). */
final class SecurityStoresTest extends TestCase
{
    private MysqliDatabase $db;
    private Sql $sql;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        (new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock()))->run();
        foreach (['security_integration', 'security_finding', 'security_device_state'] as $t) {
            $this->db->execute("DELETE FROM `$t`");
        }
        $this->sql = new Sql($this->db, new FixedClock());
    }

    public function testMigrationIsIdempotent(): void
    {
        (new \RivetCore\Security\Migration\Migration0066SecurityFoundation())->up($this->db);
        $this->assertSame(3, (int) $this->db->fetchOne("SELECT COUNT(*) c FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('security_integration','security_finding','security_device_state')")['c']);
    }

    public function testIntegrationRoundTripIsTenantScopedAndSealed(): void
    {
        $env = new Envelope(KeyRing::single(random_bytes(32), 'k1'));
        $s = new SecurityIntegrationStore($this->sql, $env);
        $s->save(1, 10, 'wazuh', ['url' => 'https://w'], ['password' => 'p-SECRET']);
        $s->save(1, 11, 'wazuh', ['url' => 'https://other']);
        $got = $s->get(null, 10, 'wazuh');
        $this->assertSame(['password'], $got?->secretNames);
        $this->assertSame([], $s->get(null, 11, 'wazuh')?->secretNames);
        $this->assertCount(1, $s->list(null, 10));
        $this->assertStringNotContainsString('p-SECRET', (string) $this->db->fetchOne('SELECT secrets_enc FROM security_integration WHERE client_id = 10')['secrets_enc']);
        $s->save(1, 10, 'wazuh', ['url' => 'https://w', 'label' => 'x']);
        $this->assertSame(['password'], $s->get(null, 10, 'wazuh')?->secretNames, 'null secrets keep the stored ones');
        $this->assertSame('p-SECRET', $s->withSecrets(null, 10, 'wazuh', static fn (array $x): string => $x['password']));
        $s->save(1, 10, 'wazuh', ['url' => 'https://moved']);
        $this->assertSame([], $s->get(null, 10, 'wazuh')?->secretNames, 'a changed address never keeps the secrets stored for the old one');
        $s->save(1, 10, 'wazuh', [], [], false);
        $s->save(1, 10, 'wazuh', ['url' => 'x']);
        $this->assertFalse($s->get(null, 10, 'wazuh')?->enabled, 'an update without $enabled keeps it disabled');
        $s->save(1, 10, 'wazuh', [], []);
        $this->assertSame([], $s->get(null, 10, 'wazuh')?->secretNames);
        $this->assertFalse($s->delete(1, 12, 'wazuh'));
        $this->assertTrue($s->delete(1, 10, 'wazuh'));
        $this->assertNull($s->get(null, 10, 'wazuh'));
        $this->assertNotNull($s->get(null, 11, 'wazuh'));
    }

    public function testFindingsUpsertKeepStatusAndReopenResolved(): void
    {
        $s = new SecurityFindingStore($this->sql);
        $t = new \DateTimeImmutable('2026-01-01 00:00:00', new \DateTimeZone('UTC'));
        $mk = static fn (int $client, \DateTimeImmutable $seen, Severity $sev = Severity::High): SecurityFinding => new SecurityFinding('wazuh', $client, 5, $sev, 'vuln', 'CVE', 'https://w/x', $t, $seen, 'ext-1');
        $id = $s->record($mk(1, $t));
        $this->assertSame($id, $s->record($mk(1, $t->modify('+1 day'), Severity::Critical)));
        $other = $s->record($mk(2, $t));
        $this->assertNotSame($id, $other);
        $f = $s->get(null, 1, $id);
        $this->assertSame(Severity::Critical, $f?->severity);
        $this->assertSame('2026-01-02 00:00:00', $f?->lastSeen->format('Y-m-d H:i:s'));
        $this->assertNull($s->get(null, 2, $id), 'not visible to another client');
        $this->assertFalse($s->setStatus(1, 2, $id, FindingStatus::Ignored));
        $this->assertTrue($s->setStatus(1, 1, $id, FindingStatus::Acknowledged));
        $s->record($mk(1, $t->modify('+2 days')));
        $this->assertSame(FindingStatus::Acknowledged, $s->get(null, 1, $id)?->status, 'a person\'s status is kept');
        $s->setStatus(1, 1, $id, FindingStatus::Resolved);
        $s->record($mk(1, $t->modify('+3 days')));
        $this->assertSame(FindingStatus::Open, $s->get(null, 1, $id)?->status, 'reported again after resolved: reopened');
        $this->assertCount(1, $s->list(null, 1, FindingStatus::Open, Severity::High));
        $this->assertCount(0, $s->list(null, 1, null, null, 99));
    }

    public function testDeviceStateUpsert(): void
    {
        $s = new SecurityDeviceStateStore($this->sql);
        $t = new \DateTimeImmutable('2026-01-01 00:00:00', new \DateTimeZone('UTC'));
        $s->record(new SecurityDeviceState('clamav', 1, 7, '1.4.0', HealthStatus::Ok, $t, null, $t));
        $s->record(new SecurityDeviceState('clamav', 1, 7, '1.4.1', HealthStatus::Degraded, $t, null, $t));
        $got = $s->get(null, 1, 7, 'clamav');
        $this->assertSame('1.4.1', $got?->installedVersion);
        $this->assertSame(HealthStatus::Degraded, $got?->serviceHealth);
        $this->assertNull($s->get(null, 2, 7, 'clamav'));
        $this->assertCount(1, $s->forProvider(null, 1, 'clamav', true));
        $this->assertSame(86400, $got?->signatureAgeSeconds($t->modify('+1 day')));
    }
}
