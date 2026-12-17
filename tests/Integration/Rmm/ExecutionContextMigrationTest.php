<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration\Rmm;

use RivetCore\Migration\CoreMigrations;
use RivetCore\Rmm\Migration\ExecContextSchema;
use RivetCore\Rmm\Migration\Migration0056ExecutionContext;
use RivetCore\Tests\Support\RmmTestCase;

/**
 * Migration 0056 (execution contexts): additive and idempotent, every legacy row reads `system` (and a legacy approval `single`), the new columns are the LAST
 * columns of their tables, and the instance policy row is seeded with the defaults (permission only for Restricted and Current User, no admin self-approval).
 */
final class ExecutionContextMigrationTest extends RmmTestCase
{
    /** Take a database back to before 0056: drop what it added. */
    private function unapply(): void
    {
        foreach (array_reverse(ExecContextSchema::columns()) as [$table, $column]) {
            $this->h->q("ALTER TABLE `$table` DROP COLUMN `$column`");
        }
        $this->h->q('DROP TABLE IF EXISTS rmm_exec_policy');
    }

    private function column(string $table, string $column): ?array
    {
        return $this->h->db->fetchOne('SELECT COLUMN_DEFAULT, IS_NULLABLE, ORDINAL_POSITION, (SELECT MAX(ORDINAL_POSITION) FROM information_schema.COLUMNS c2 WHERE c2.TABLE_SCHEMA = c.TABLE_SCHEMA AND c2.TABLE_NAME = c.TABLE_NAME) AS last_pos
            FROM information_schema.COLUMNS c WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$table, $column]);
    }

    public function testItIsRegisteredLastWithItsId(): void
    {
        $ids = array_map(static fn ($m): string => $m->id(), CoreMigrations::all());
        // 0057 (the execution suspensions, same programme) 0058 (the remote access provider) and 0060 (the storage scan) follow it.
        $this->assertSame(['0055_rmm_hardening_repair', '0056_rmm_execution_context', '0057_rmm_exec_suspensions', '0058_rmm_client_remote_provider', '0059_audit_chain_start', '0060_rmm_storage_scan', '0061_reporting_feed_tokens', '0062_document_templates', '0063_todo_items', '0064_vulnerability_scanning', '0065_todo_board'], array_slice($ids, (int) array_search('0055_rmm_hardening_repair', $ids, true), 11));
    }

    public function testLegacyRowsBecomeSystemAndTheMigrationIsIdempotent(): void
    {
        $this->unapply();
        // Rows written by the code before 0056.
        $this->h->q("INSERT INTO endpoint_agent_jobs (job_id, device_id, type, script, issued_at, expires_at, state) VALUES ('11111111-2222-4333-8444-555555555555', 1, 'powershell', 'Get-Date', '2026-01-01 00:00:00', '2026-01-02 00:00:00', 'queued')");
        $this->h->q("INSERT INTO rmm_scripts_v2 (script_id, name, language, platform, current_version) VALUES (7, 'legacy', 'powershell', 'windows', 1)");
        $this->h->q("INSERT INTO rmm_script_versions (script_id, version, body, body_sha256) VALUES (7, 1, 'Get-Date', REPEAT('a', 64))");
        $this->h->q("INSERT INTO rmm_schedules (schedule_id, name, script_id, script_version, body_sha256, target_type, kind) VALUES (3, 'legacy', 7, 1, REPEAT('a', 64), 'all', 'interval')");
        $this->h->q("INSERT INTO rmm_approvals (approval_id, kind, request_json, request_sha256, requested_by, requested_at, expires_at) VALUES (5, 'run', '{}', REPEAT('b', 64), 2, '2026-01-01 00:00:00', '2026-01-03 00:00:00')");

        (new Migration0056ExecutionContext())->up($this->h->db);

        $this->assertSame(['system', null, null, null], array_values($this->h->db->fetchOne('SELECT execution_context_requested, execution_context_actual, context_reason, user_session FROM endpoint_agent_jobs') ?? []));
        $this->assertSame('system', $this->h->one('SELECT execution_context FROM rmm_script_versions WHERE script_id = 7'));
        $this->assertSame(['system', null], array_values($this->h->db->fetchOne('SELECT execution_context, user_session FROM rmm_schedules WHERE schedule_id = 3') ?? []));
        $a = $this->h->db->fetchOne('SELECT execution_context, chain, stage, steps_json FROM rmm_approvals WHERE approval_id = 5') ?? [];
        $this->assertSame(['system', 'single', 0, null], [$a['execution_context'], $a['chain'], (int) $a['stage'], $a['steps_json']]);

        // Every new column is the last one(s) of its table: nothing existing moved.
        $byTable = [];
        foreach (ExecContextSchema::columns() as [$table, $column]) {
            $byTable[$table][] = $column;
        }
        foreach ($byTable as $table => $cols) {
            $c = $this->column($table, end($cols));
            $this->assertNotNull($c);
            $this->assertSame((int) $c['last_pos'], (int) $c['ORDINAL_POSITION'], "$table: the new columns are appended");
        }

        // The seeded instance policy: permission only, no self-approval.
        $p = $this->h->db->fetchOne('SELECT restricted_approval, current_user_approval, allow_admin_self_approval FROM rmm_exec_policy WHERE client_id = 0') ?? [];
        $this->assertSame(['none', 'none', 0], [$p['restricted_approval'], $p['current_user_approval'], (int) $p['allow_admin_self_approval']]);

        // Again: nothing changes, nothing fails, the seed row is not duplicated or reset.
        $this->h->q('UPDATE rmm_exec_policy SET restricted_approval = \'second\' WHERE client_id = 0');
        (new Migration0056ExecutionContext())->up($this->h->db);
        $this->assertSame('second', $this->h->one('SELECT restricted_approval FROM rmm_exec_policy WHERE client_id = 0'));
        $this->assertSame(1, (int) $this->h->one('SELECT COUNT(*) FROM rmm_exec_policy'));
        $this->assertSame(1, (int) $this->h->one('SELECT COUNT(*) FROM endpoint_agent_jobs'));
    }

    public function testTheDefaultsOfTheNewColumns(): void
    {
        // MariaDB quotes a string default in information_schema, MySQL does not.
        $default = fn (string $t, string $c): string => trim((string) ($this->column($t, $c)['COLUMN_DEFAULT'] ?? ''), "'");
        $this->assertSame('system', $default('endpoint_agent_jobs', 'execution_context_requested'));
        $this->assertSame('YES', (string) $this->column('endpoint_agent_jobs', 'execution_context_actual')['IS_NULLABLE']);
        $this->assertSame('single', $default('rmm_approvals', 'chain'));
        $this->assertSame('system', $default('rmm_script_versions', 'execution_context'));
        $this->assertSame('system', $default('rmm_schedules', 'execution_context'));
    }
}
