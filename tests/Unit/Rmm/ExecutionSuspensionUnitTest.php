<?php

declare(strict_types=1);

namespace RivetCore\Tests\Unit\Rmm;

use PHPUnit\Framework\TestCase;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Database\ExecutionResult;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Rmm\Authz\RmmAbility;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\Migration\Migration0057ExecSuspensions;
use RivetCore\Rmm\Migration\SuspensionSchema;
use RivetCore\Rmm\Suspension\ExecutionGate;
use RivetCore\Rmm\Suspension\SuspensionStore;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Tests\Support\FixedClock;

/** Migration 0057, the scope vocabulary, which job types a suspension stops, and the gate's fail-closed answer, without a database. */
final class ExecutionSuspensionUnitTest extends TestCase
{
    /** @return DatabaseInterface&object{calls:list<string>,fail:bool} */
    private function db(bool $fail = false): DatabaseInterface
    {
        return new class ($fail) implements DatabaseInterface {
            /** @var list<string> */
            public array $calls = [];

            public function __construct(public bool $fail)
            {
            }

            public function fetchOne(string $sql, array $params = []): ?array
            {
                $this->calls[] = $sql;
                if ($this->fail) {
                    throw new \RuntimeException('no such table');
                }

                return null;
            }

            public function fetchAll(string $sql, array $params = []): array
            {
                $this->calls[] = $sql;
                if ($this->fail) {
                    throw new \RuntimeException('no such table');
                }

                return [];
            }

            public function execute(string $sql, array $params = []): ExecutionResult
            {
                $this->calls[] = $sql;

                return new ExecutionResult(0, 0);
            }

            public function transaction(callable $callback): mixed
            {
                return $callback();
            }
        };
    }

    public function testTheMigrationIsAdditiveIdempotentAndRegisteredLast(): void
    {
        $db = $this->db();
        $m = new Migration0057ExecSuspensions();
        $this->assertSame('0057_rmm_exec_suspensions', $m->id());
        $m->up($db);
        $first = $db->calls;
        $m->up($db);
        $this->assertSame($first, array_slice($db->calls, count($first)), 'a second run issues the same statements');
        $this->assertSame([SuspensionSchema::tables()['rmm_exec_suspensions']], $first);
        $this->assertMatchesRegularExpression('/^CREATE TABLE IF NOT EXISTS `rmm_exec_suspensions`/', $first[0]);
        $this->assertDoesNotMatchRegularExpression('/\b(ALTER|DROP|UPDATE|DELETE|TRUNCATE)\b/i', $first[0]);
        $this->assertStringContainsString('UNIQUE KEY `uniq_active_scope` (`active_scope`)', $first[0], 'one active suspension per scope');
        $ids = array_map(static fn ($x): string => $x->id(), CoreMigrations::all());
        $this->assertSame(['0058_rmm_client_remote_provider', '0059_audit_chain_start', '0060_rmm_storage_scan', '0061_reporting_feed_tokens', '0062_document_templates', '0063_todo_items', '0064_vulnerability_scanning', '0065_todo_board', '0066_security_foundation', '0068_clamav', '0069_config_management', '0070_security_dashboard', '0071_security_wiring', '0072_security_config_jobs', '0073_wazuh_sync_state', '0074_config_editors', '0075_wazuh_connection_hardening', '0076_clamav_finding_detail', '0077_clamav_apply_attempts', '0078_clamav_apply_claims', '0079_config_rollouts', '0080_wazuh_agent_snapshot', '0081_wazuh_vulnerable_packages', '0082_vuln_software_index', '0083_rmm_schedule_at_start', '0084_rmm_schedule_other_rmm'], array_slice($ids, -26));   // 0058 (the remote access provider) and 0060 (the storage scan) follow it
        $this->assertCount(1, array_keys($ids, '0057_rmm_exec_suspensions', true));
    }

    public function testTheScopesAndThePermission(): void
    {
        $this->assertSame(['instance', 'client', 'site', 'group', 'device'], SuspensionStore::SCOPES);
        $this->assertSame(['instance', 'group'], SuspensionStore::FLEET_WIDE);
        $this->assertSame('execution_suspended', SuspensionStore::JOB_REASON);
        $this->assertSame('rmm.exec.suspend', RmmAbility::EXEC_SUSPEND);
        $this->assertContains(RmmAbility::EXEC_SUSPEND, RmmAbility::all());
        $this->assertFalse(RmmAbility::isAdministrative(RmmAbility::EXEC_SUSPEND), 'it needs device.view as well');
    }

    public function testOnlyScriptExecutionTypesAreStopped(): void
    {
        $gate = new ExecutionGate(new SuspensionStore(new Sql($this->db(), new FixedClock())), JobTypeRegistry::withDefaults());
        $this->assertSame(['powershell', 'python', 'shell'], (static function (array $t): array {
            sort($t);

            return $t;
        })($gate->executionTypes()));
        foreach (['collect', 'reboot', 'patch_scan', 'patch_install', 'software_detect', 'software_install', 'svc_list', 'file_get', 'mesh_install', 'nope'] as $t) {
            $this->assertFalse($gate->isExecutionType($t), $t);
        }
    }

    public function testAnUnreadableStateIsASuspensionFailClosed(): void
    {
        $gate = new ExecutionGate(new SuspensionStore(new Sql($this->db(true), new FixedClock())), JobTypeRegistry::withDefaults());
        $prev = ini_set('error_log', '/dev/null');
        try {
            $s = $gate->check(['device_id' => 1, 'client_id' => 2, 'location_id' => 0]);
            $i = $gate->instanceWide();
        } finally {
            ini_set('error_log', (string) $prev);
        }
        $this->assertNotNull($s);
        $this->assertSame([0, true], [$s['suspension_id'], $s['unreadable']]);
        $this->assertNotNull($i);
        $this->assertTrue($i['unreadable']);
        $this->assertStringContainsString('could not be read', ExecutionGate::message($s));
        $this->assertNull((new ExecutionGate(new SuspensionStore(new Sql($this->db(), new FixedClock())), JobTypeRegistry::withDefaults()))->check(['device_id' => 1, 'client_id' => 2]));
    }
}
