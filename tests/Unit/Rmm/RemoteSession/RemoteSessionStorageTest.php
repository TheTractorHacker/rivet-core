<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm\RemoteSession;

use PHPUnit\Framework\TestCase;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Rmm\Migration\Migration0050ClientRemotePolicy;
use RivetCore\Rmm\Migration\RemotePolicySchema;
use RivetCore\Rmm\Remote\DbRemoteSessionPolicyStore;
use RivetCore\Rmm\Remote\RemoteProtocol;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Tests\Support\FixedClock;

/** The `remote_console` switch, migration 0050 and the SQL of the policy store, against a recording database (no real database is needed or used). */
final class RemoteSessionStorageTest extends TestCase
{
    /** @return DatabaseInterface&object{calls:list<array{sql:string,params:array<mixed>}>,affected:int,row:?array<string,mixed>} */
    private function db(int $affected = 1, ?array $row = null): DatabaseInterface
    {
        return new class ($affected, $row) implements DatabaseInterface {
            /** @var list<array{sql:string,params:array<mixed>}> */
            public array $calls = [];

            /** @param array<string,mixed>|null $row */
            public function __construct(public int $affected, public ?array $row)
            {
            }

            public function fetchOne(string $sql, array $params = []): ?array
            {
                $this->calls[] = ['sql' => $sql, 'params' => $params];

                return $this->row;
            }

            public function fetchAll(string $sql, array $params = []): array
            {
                $this->calls[] = ['sql' => $sql, 'params' => $params];

                return $this->row === null ? [] : [$this->row];
            }

            public function execute(string $sql, array $params = []): ExecutionResult
            {
                $this->calls[] = ['sql' => $sql, 'params' => $params];

                return new ExecutionResult($this->affected, 1);
            }

            public function transaction(callable $callback): mixed
            {
                return $callback();
            }
        };
    }

    private function sql(DatabaseInterface $db): Sql
    {
        return new Sql($db, new FixedClock(new \DateTimeImmutable('2026-01-02 03:04:05', new \DateTimeZone('UTC'))));
    }

    // ------------------------------------------------------------------ the switch and the migration

    public function testTheConsoleSwitchExistsAndIsNotOnByDefault(): void
    {
        $this->assertContains('remote_console', RmmSettings::FEATURES);
        $this->assertSame('remote_console', RemoteProtocol::FEATURE_REMOTE_CONSOLE);
        $this->assertNotContains('remote_console', RmmSettings::LEGACY_FEATURES, 'the legacy defaults (no features_json) never turn it on');
        $this->assertNotContains('background_mode', RmmSettings::FEATURES, 'Background Mode was dropped');
        [, $err] = RmmSettings::validateFeatures(['background_mode' => true]);
        $this->assertNotNull($err, 'the dropped switch is refused, not ignored');
    }

    public function testTheMigrationIsRegisteredInOrderWithAUniqueIdAndSkipsTheMissing0045(): void
    {
        $ids = array_map(static fn ($m): string => $m->id(), CoreMigrations::all());
        $this->assertSame(
            [
                '0054_rmm_signed_contracts',
                '0055_rmm_hardening_repair',
                '0056_rmm_execution_context',
                '0057_rmm_exec_suspensions',
                '0058_rmm_client_remote_provider',
                '0059_audit_chain_start', '0060_rmm_storage_scan',
                '0061_reporting_feed_tokens',
                '0062_document_templates',
                '0063_todo_items',
                '0064_vulnerability_scanning',
                '0065_todo_board',
                '0066_security_foundation',
                '0068_clamav',
                '0069_config_management',
                '0070_security_dashboard',
                '0071_security_wiring',
                '0072_security_config_jobs',
                '0073_wazuh_sync_state',
                '0074_config_editors',
                '0075_wazuh_connection_hardening',
                '0076_clamav_finding_detail',
                '0077_clamav_apply_attempts',
                '0078_clamav_apply_claims',
                '0079_config_rollouts',
                '0080_wazuh_agent_snapshot',
                '0081_wazuh_vulnerable_packages',
                '0082_vuln_software_index',
                '0083_rmm_schedule_at_start',
                '0084_rmm_schedule_other_rmm',
            ],
            array_slice($ids, -30),
            'update this when a later migration is added',
        );
        $this->assertSame($ids, array_values(array_unique($ids)));
        $nums = array_map(static fn (string $id): int => (int) substr($id, 0, 4), $ids);
        $sorted = $nums;
        sort($sorted);
        $this->assertSame($sorted, $nums, 'ordered');
        $this->assertNotContains(45, $nums, '0045 was never shipped (the reporting views became 0047)');
        $this->assertCount(1, array_keys($nums, 50, true));
        $this->assertCount(1, array_keys($nums, 51, true));
    }

    public function testTheMigrationIsAdditiveAndIdempotent(): void
    {
        $db = $this->db();
        $m = new Migration0050ClientRemotePolicy();
        $m->up($db);
        $first = $db->calls;
        $m->up($db);
        $this->assertSame($first, array_slice($db->calls, count($first)), 'a second run issues the same statements: nothing depends on state it created');
        $tables = [];
        foreach ($first as $c) {
            $sql = $c['sql'];
            $this->assertMatchesRegularExpression('/^CREATE TABLE IF NOT EXISTS `rmm_[a-z_]+`/', $sql, 'only IF NOT EXISTS creates');
            $this->assertDoesNotMatchRegularExpression('/\b(ALTER|DROP|UPDATE|DELETE|TRUNCATE)\b/i', $sql);
            $this->assertStringNotContainsString('rmm_remote_sessions', $sql, 'the edition-owned session log is not touched');
            if (preg_match('/CREATE TABLE IF NOT EXISTS `([a-z_]+)`/', $sql, $mm) === 1) {
                $tables[] = $mm[1];
            }
        }
        $this->assertSame(['rmm_client_remote_policy'], $tables);
        $this->assertSame($tables, array_keys(RemotePolicySchema::tables()));
        $this->assertSame($first[0]['sql'], RemotePolicySchema::tables()['rmm_client_remote_policy']);
    }

    // ------------------------------------------------------------------ the store over SQL

    public function testReadsAreStrictAndAbsentMeansNoPolicy(): void
    {
        $this->assertNull((new DbRemoteSessionPolicyStore($this->sql($this->db(1, null))))->clientPolicy(5));
        $this->assertSame('everything', (new DbRemoteSessionPolicyStore($this->sql($this->db(1, ['policy' => 'everything']))))->clientPolicy(5), 'an unknown stored value is handed to the policy, which denies it');
        $this->assertSame('notify', (new DbRemoteSessionPolicyStore($this->sql($this->db(1, ['policy' => 'notify']))))->clientPolicy(5));
    }

    public function testSetterValidates(): void
    {
        $db = $this->db();
        $c = new DbRemoteSessionPolicyStore($this->sql($db));
        $this->assertFalse($c->setClientPolicy(0, 'allow', 1));
        $this->assertFalse($c->setClientPolicy(3, 'sometimes', 1));
        $this->assertSame([], $db->calls, 'nothing is written for a refused value');
        $this->assertTrue($c->setClientPolicy(3, 'notify', 9));
        $this->assertTrue($c->setClientPolicy(3, null, 9));
        $this->assertCount(2, $db->calls);
        $this->assertSame([3, 'notify', 9, '2026-01-02 03:04:05'], $db->calls[0]['params']);
        $this->assertStringContainsString('ON DUPLICATE KEY UPDATE policy = VALUES(policy)', $db->calls[0]['sql']);
        $this->assertStringStartsWith('DELETE FROM rmm_client_remote_policy WHERE client_id = ?', $db->calls[1]['sql']);
    }
}
