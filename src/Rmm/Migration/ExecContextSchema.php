<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Migration;

/**
 * The execution-context columns and the approval-policy table of migration 0056. Do not edit a released statement, add a new migration instead.
 *
 * Every new column is the LAST column of its table and has a default that means "exactly as before": a legacy job, script version, schedule and approval is
 * `system` (the only context that existed). On MariaDB 10.3+ and MySQL 8.0.29+ an ADD COLUMN at the end with a constant default is an instant metadata change, so
 * the hot `endpoint_agent_jobs` table is not rebuilt.
 *
 * @internal
 */
final class ExecContextSchema
{
    /** @return list<array{0:string,1:string,2:string}> [table, column, column definition] in the order they are added */
    public static function columns(): array
    {
        return [
            // What the technician asked for, what the agent reported it actually ran as (filled by the agent's report, null until then) and why a context was
            // refused or changed (an agent refusal code, `capability_missing`, ...).
            ['endpoint_agent_jobs', 'execution_context_requested', "varchar(16) NOT NULL DEFAULT 'system'"],
            ['endpoint_agent_jobs', 'execution_context_actual', 'varchar(16) DEFAULT NULL'],
            ['endpoint_agent_jobs', 'context_reason', 'varchar(40) DEFAULT NULL'],
            // The session selector of a current_user job (signed as `user_session`); null = the single active console user.
            ['endpoint_agent_jobs', 'user_session', 'varchar(64) DEFAULT NULL'],
            // The default context of a script version: part of the version's signed message when it is not `system` (ScriptService::signedMessage v2).
            ['rmm_script_versions', 'execution_context', "varchar(16) NOT NULL DEFAULT 'system'"],
            ['rmm_schedules', 'execution_context', "varchar(16) NOT NULL DEFAULT 'system'"],
            ['rmm_schedules', 'user_session', 'varchar(64) DEFAULT NULL'],
            // The context of a request (a copy for lists; the authoritative value is inside request_json, covered by request_sha256), the approval chain it needs
            // (`single` = the one approval of before, `second`, `final`, `second_final`), how many approvals it has collected and who gave them.
            ['rmm_approvals', 'execution_context', "varchar(16) NOT NULL DEFAULT 'system'"],
            ['rmm_approvals', 'chain', "varchar(16) NOT NULL DEFAULT 'single'"],
            ['rmm_approvals', 'stage', 'tinyint(4) NOT NULL DEFAULT 0'],
            ['rmm_approvals', 'steps_json', 'text DEFAULT NULL'],
        ];
    }

    /** @return array<string,string> table name => CREATE TABLE IF NOT EXISTS statement (no trailing semicolon) */
    public static function tables(): array
    {
        return [
            // The approval policy of the Restricted and Current User contexts, per client (client_id 0 = the instance default every client without a row uses), and
            // the instance switches (client 0 only): `allow_admin_self_approval` lets an administrator approve their own System run, `exec_approval_enforcement`
            // turns the System approval chain and the per-context abilities of System runs on. A NULL mode inherits the instance default; no row at all = `none`
            // (the requester's permission is enough) and enforcement off. With enforcement off (the default of every install) a System run needs exactly what it
            // needed before 1.0.0: the run grant, and one other person only for a script flagged requires_approval or a run over the bulk threshold.
            'rmm_exec_policy' => <<<'SQL'
CREATE TABLE IF NOT EXISTS `rmm_exec_policy` (
  `client_id` int(11) NOT NULL,
  `restricted_approval` varchar(12) DEFAULT NULL,
  `current_user_approval` varchar(12) DEFAULT NULL,
  `allow_admin_self_approval` tinyint(1) NOT NULL DEFAULT 0,
  `updated_by` int(11) NOT NULL DEFAULT 0,
  `updated_at` datetime DEFAULT NULL,
  `exec_approval_enforcement` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci
SQL,
        ];
    }

    /**
     * Columns of the tables of {@see tables()} that a pre-release copy of migration 0056 created without them (added LAST, after the CREATE TABLE IF NOT
     * EXISTS, only when missing: a fresh table already has them in the same place).
     *
     * @return list<array{0:string,1:string,2:string}> [table, column, column definition]
     */
    public static function tableColumns(): array
    {
        return [
            // The compatibility switch of the System approval chain (default off for every install, new ones included).
            ['rmm_exec_policy', 'exec_approval_enforcement', 'tinyint(1) NOT NULL DEFAULT 0'],
        ];
    }
}
