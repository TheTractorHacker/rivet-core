<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

use RivetCore\Database\DatabaseInterface;
use RivetCore\Migration\MigrationInterface;

/**
 * Execution contexts (System, Restricted, Current User) and their approval chain, see {@see ExecContextSchema} and docs/rmm/EXECUTION_CONTEXTS.md:
 *
 *  - `endpoint_agent_jobs`: `execution_context_requested` (default `system`), `execution_context_actual`, `context_reason`, `user_session`;
 *  - `rmm_script_versions.execution_context` (a version's default context), `rmm_schedules.execution_context` and `user_session`;
 *  - `rmm_approvals`: `execution_context`, `chain` (default `single`), `stage`, `steps_json`;
 *  - the new table `rmm_exec_policy` and its instance row (client 0): Restricted and Current User need only the requester's permission, an administrator may NOT
 *    approve their own System run, and `exec_approval_enforcement` is OFF: System runs keep the rules of before 1.0.0 (no approval chain, no new ability) until an
 *    administrator turns it on. That row is the only seed: Core owns no role or permission table (the abilities are the edition's, through its access policy).
 *
 * Additive and idempotent: every column is added only when missing, at the end of its table, with a default that keeps every existing row exactly as it was
 * (legacy = `system`); the seed row is INSERT IGNORE. Nothing is dropped or retyped.
 *
 * @internal
 */
final class Migration0056ExecutionContext implements MigrationInterface
{
    public function id(): string
    {
        return '0056_rmm_execution_context';
    }

    public function up(DatabaseInterface $database): void
    {
        foreach (ExecContextSchema::columns() as [$table, $column, $definition]) {
            if (!Migration0015EndpointAgentConverge::hasColumn($database, $table, $column)) {
                $database->execute("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
            }
        }
        foreach (ExecContextSchema::tables() as $ddl) {
            $database->execute($ddl);
        }
        foreach (ExecContextSchema::tableColumns() as [$table, $column, $definition]) {
            if (!Migration0015EndpointAgentConverge::hasColumn($database, $table, $column)) {
                $database->execute("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
            }
        }
        $database->execute("INSERT IGNORE INTO `rmm_exec_policy` (client_id, restricted_approval, current_user_approval, allow_admin_self_approval, updated_by, exec_approval_enforcement) VALUES (0, 'none', 'none', 0, 0, 0)");
    }
}
