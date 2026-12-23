<?php

declare(strict_types=1);

namespace RivetCore\Tests\Integration;

use PHPUnit\Framework\TestCase;
use RivetCore\Audit\AuditService;
use RivetCore\Migration\CoreMigrations;
use RivetCore\Migration\MigrationRunner;
use RivetCore\Support\NullRequestContext;
use RivetCore\Tests\Support\FixedClock;
use RivetCore\Tests\Support\MysqliDatabase;
use RivetCore\Tests\Support\ScratchDb;

final class MigrationAndAuditTest extends TestCase
{
    private MysqliDatabase $db;

    protected function setUp(): void
    {
        $m = ScratchDb::connect();
        if ($m === null) {
            $this->markTestSkipped('RIVETCORE_TEST_DB_NAME not set (scratch DB required).');
        }
        $this->db = new MysqliDatabase($m);
        $this->db->execute('DROP TABLE IF EXISTS audit_events');
        $this->db->execute('DROP TABLE IF EXISTS integration_jobs');
        $this->db->execute('DROP TABLE IF EXISTS mcp_unlinked_identities');
        $this->db->execute('DROP TABLE IF EXISTS problems');
        $this->db->execute('DROP TABLE IF EXISTS changes');
        foreach (['webhook_deliveries', 'automation_rules', 'workflow_run_tasks', 'workflow_runs', 'workflow_template_tasks', 'workflow_templates'] as $t) {
            $this->db->execute("DROP TABLE IF EXISTS $t");
        }
        foreach (['endpoint_agent_binaries', 'endpoint_agent_releases', 'endpoint_agent_mesh_nodes', 'endpoint_agent_jobs', 'endpoint_agent_checks', 'endpoint_agent_checkins', 'endpoint_agent_devices', 'endpoint_agent_enroll_attempts', 'endpoint_agent_enrollment_tokens', 'endpoint_agent_settings'] as $t) {
            $this->db->execute("DROP TABLE IF EXISTS $t");
        }
        $this->db->execute('DROP TABLE IF EXISTS rivet_core_migrations');
    }

    private function runner(): MigrationRunner
    {
        return new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock());
    }

    public function testAppliesThenIsIdempotent(): void
    {
        $this->assertSame(['0001_audit_events', '0002_integration_jobs', '0003_mcp_unlinked_identities', '0004_problems_and_changes', '0005_webhook_deliveries', '0006_automation_rules', '0007_workflow_tables', '0008_compliance', '0009_compliance_shared_report', '0010_compliance_subjects', '0011_compliance_responsibilities', '0012_job_heartbeat', '0013_retention_indexes', '0014_endpoint_agent_core', '0015_endpoint_agent_converge', '0016_rmm_module_switches', '0017_mcp_identity_binary_collation', '0018_rmm_inventory_foundation', '0019_rmm_policies_and_scripts', '0020_rmm_alerting_maturity', '0021_rmm_scale_storage', '0022_rmm_remote_and_logs', '0023_rmm_mesh_agent', '0024_rmm_mesh_group_url', '0025_rmm_msi_templates', '0026_rmm_mesh_hide', '0027_rmm_mesh_node_ids', '0028_rmm_patching', '0029_rmm_software_deploy', '0030_rmm_change_monitor', '0031_rmm_clock_skew', '0032_rmm_check_set', '0033_rmm_auto_install', '0034_rmm_mesh_after_approval', '0035_rmm_device_type', '0036_rmm_hypervisors', '0037_rmm_agent_os', '0038_rmm_config_seq', '0039_rmm_automation_disabled', '0040_panel_api', '0041_daily_budget', '0042_rmm_data_store', '0043_rmm_store_denormalisation', '0044_rmm_store_switch', '0046_compliance_framework_profiles', '0047_reporting_views', '0048_audit_hash_chain', '0049_rmm_installer_managed_externally', '0050_rmm_client_remote_policy', '0051_rmm_console_sessions', '0052_rmm_mesh_verify', '0053_rmm_mesh_token_exact', '0054_rmm_signed_contracts', '0055_rmm_hardening_repair', '0056_rmm_execution_context', '0057_rmm_exec_suspensions', '0058_rmm_client_remote_provider', '0059_audit_chain_start', '0060_rmm_storage_scan', '0061_reporting_feed_tokens', '0062_document_templates', '0063_todo_items', '0064_vulnerability_scanning', '0065_todo_board', '0066_security_foundation', '0068_clamav', '0069_config_management', '0070_security_dashboard', '0071_security_wiring', '0072_security_config_jobs', '0073_wazuh_sync_state', '0074_config_editors', '0075_wazuh_connection_hardening', '0076_clamav_finding_detail', '0077_clamav_apply_attempts', '0078_clamav_apply_claims', '0079_config_rollouts', '0080_wazuh_agent_snapshot', '0081_wazuh_vulnerable_packages', '0082_vuln_software_index', '0083_rmm_schedule_at_start', '0084_rmm_schedule_other_rmm'], $this->runner()->pending());
        $this->assertSame(['0001_audit_events', '0002_integration_jobs', '0003_mcp_unlinked_identities', '0004_problems_and_changes', '0005_webhook_deliveries', '0006_automation_rules', '0007_workflow_tables', '0008_compliance', '0009_compliance_shared_report', '0010_compliance_subjects', '0011_compliance_responsibilities', '0012_job_heartbeat', '0013_retention_indexes', '0014_endpoint_agent_core', '0015_endpoint_agent_converge', '0016_rmm_module_switches', '0017_mcp_identity_binary_collation', '0018_rmm_inventory_foundation', '0019_rmm_policies_and_scripts', '0020_rmm_alerting_maturity', '0021_rmm_scale_storage', '0022_rmm_remote_and_logs', '0023_rmm_mesh_agent', '0024_rmm_mesh_group_url', '0025_rmm_msi_templates', '0026_rmm_mesh_hide', '0027_rmm_mesh_node_ids', '0028_rmm_patching', '0029_rmm_software_deploy', '0030_rmm_change_monitor', '0031_rmm_clock_skew', '0032_rmm_check_set', '0033_rmm_auto_install', '0034_rmm_mesh_after_approval', '0035_rmm_device_type', '0036_rmm_hypervisors', '0037_rmm_agent_os', '0038_rmm_config_seq', '0039_rmm_automation_disabled', '0040_panel_api', '0041_daily_budget', '0042_rmm_data_store', '0043_rmm_store_denormalisation', '0044_rmm_store_switch', '0046_compliance_framework_profiles', '0047_reporting_views', '0048_audit_hash_chain', '0049_rmm_installer_managed_externally', '0050_rmm_client_remote_policy', '0051_rmm_console_sessions', '0052_rmm_mesh_verify', '0053_rmm_mesh_token_exact', '0054_rmm_signed_contracts', '0055_rmm_hardening_repair', '0056_rmm_execution_context', '0057_rmm_exec_suspensions', '0058_rmm_client_remote_provider', '0059_audit_chain_start', '0060_rmm_storage_scan', '0061_reporting_feed_tokens', '0062_document_templates', '0063_todo_items', '0064_vulnerability_scanning', '0065_todo_board', '0066_security_foundation', '0068_clamav', '0069_config_management', '0070_security_dashboard', '0071_security_wiring', '0072_security_config_jobs', '0073_wazuh_sync_state', '0074_config_editors', '0075_wazuh_connection_hardening', '0076_clamav_finding_detail', '0077_clamav_apply_attempts', '0078_clamav_apply_claims', '0079_config_rollouts', '0080_wazuh_agent_snapshot', '0081_wazuh_vulnerable_packages', '0082_vuln_software_index', '0083_rmm_schedule_at_start', '0084_rmm_schedule_other_rmm'], $this->runner()->run());
        $this->assertSame([], $this->runner()->run());
        $this->assertSame([], $this->runner()->pending());
        $row = $this->db->fetchOne('SELECT * FROM rivet_core_migrations');
        $this->assertSame('2026-01-02 03:04:05', $row['applied_at']);
    }

    public function testMigrationIsNoOpWhenEditionAlreadyOwnsTheTable(): void
    {
        $this->runner()->run();
        $this->db->execute('INSERT INTO audit_events (event_type, action) VALUES (?, ?)', ['keep', 'me']);
        $this->db->execute('DROP TABLE rivet_core_migrations');
        $this->assertSame(['0001_audit_events', '0002_integration_jobs', '0003_mcp_unlinked_identities', '0004_problems_and_changes', '0005_webhook_deliveries', '0006_automation_rules', '0007_workflow_tables', '0008_compliance', '0009_compliance_shared_report', '0010_compliance_subjects', '0011_compliance_responsibilities', '0012_job_heartbeat', '0013_retention_indexes', '0014_endpoint_agent_core', '0015_endpoint_agent_converge', '0016_rmm_module_switches', '0017_mcp_identity_binary_collation', '0018_rmm_inventory_foundation', '0019_rmm_policies_and_scripts', '0020_rmm_alerting_maturity', '0021_rmm_scale_storage', '0022_rmm_remote_and_logs', '0023_rmm_mesh_agent', '0024_rmm_mesh_group_url', '0025_rmm_msi_templates', '0026_rmm_mesh_hide', '0027_rmm_mesh_node_ids', '0028_rmm_patching', '0029_rmm_software_deploy', '0030_rmm_change_monitor', '0031_rmm_clock_skew', '0032_rmm_check_set', '0033_rmm_auto_install', '0034_rmm_mesh_after_approval', '0035_rmm_device_type', '0036_rmm_hypervisors', '0037_rmm_agent_os', '0038_rmm_config_seq', '0039_rmm_automation_disabled', '0040_panel_api', '0041_daily_budget', '0042_rmm_data_store', '0043_rmm_store_denormalisation', '0044_rmm_store_switch', '0046_compliance_framework_profiles', '0047_reporting_views', '0048_audit_hash_chain', '0049_rmm_installer_managed_externally', '0050_rmm_client_remote_policy', '0051_rmm_console_sessions', '0052_rmm_mesh_verify', '0053_rmm_mesh_token_exact', '0054_rmm_signed_contracts', '0055_rmm_hardening_repair', '0056_rmm_execution_context', '0057_rmm_exec_suspensions', '0058_rmm_client_remote_provider', '0059_audit_chain_start', '0060_rmm_storage_scan', '0061_reporting_feed_tokens', '0062_document_templates', '0063_todo_items', '0064_vulnerability_scanning', '0065_todo_board', '0066_security_foundation', '0068_clamav', '0069_config_management', '0070_security_dashboard', '0071_security_wiring', '0072_security_config_jobs', '0073_wazuh_sync_state', '0074_config_editors', '0075_wazuh_connection_hardening', '0076_clamav_finding_detail', '0077_clamav_apply_attempts', '0078_clamav_apply_claims', '0079_config_rollouts', '0080_wazuh_agent_snapshot', '0081_wazuh_vulnerable_packages', '0082_vuln_software_index', '0083_rmm_schedule_at_start', '0084_rmm_schedule_other_rmm'], $this->runner()->run());
        $this->assertSame(1, (int) $this->db->fetchOne('SELECT COUNT(*) c FROM audit_events')['c']);
    }

    public function testAuditWritesARealRow(): void
    {
        $this->runner()->run();
        (new AuditService($this->db, new NullRequestContext()))->log('t.e', 3, 'thing', 9, 'create', 'sum', ['k' => 'v']);
        $row = $this->db->fetchOne('SELECT * FROM audit_events');
        $this->assertSame('t.e', $row['event_type']);
        $this->assertEquals(3, $row['actor_user_id']);
        $this->assertSame('9', $row['entity_id']);
        $this->assertSame('{"k":"v"}', $row['metadata_json']);
        $this->assertNotEmpty($row['created_at']);
    }

    public function testStatusListsEveryMigrationWithItsAppliedTime(): void
    {
        $before = $this->runner()->status();
        $this->assertCount(count(\RivetCore\Migration\CoreMigrations::all()), $before);
        $this->assertSame(['0001_audit_events', null], [$before[0]['id'], $before[0]['applied_at']]);
        $this->runner()->run();
        $after = $this->runner()->status();
        $this->assertSame('2026-01-02 03:04:05', $after[0]['applied_at']);
        $this->assertNotContains(null, array_column($after, 'applied_at'));
    }

    public function testSecondRunnerGivesUpCleanlyWhileAnotherHoldsTheLock(): void
    {
        // A different connection holds the migration lock, as a concurrent web request or CLI run would.
        $other = ScratchDb::connect();
        $other->query("SELECT GET_LOCK(CONCAT('" . MigrationRunner::LOCK_NAME . "', ':', MD5(IFNULL(DATABASE(), ''))), 1)");
        try {
            $impatient = new MigrationRunner($this->db, CoreMigrations::all(), new FixedClock(), 1);
            $this->expectException(\RivetCore\Migration\MigrationInProgressException::class);
            $impatient->run();
        } finally {
            $other->query("SELECT RELEASE_LOCK(CONCAT('" . MigrationRunner::LOCK_NAME . "', ':', MD5(IFNULL(DATABASE(), ''))))");
            $this->assertCount(count(\RivetCore\Migration\CoreMigrations::all()), $this->runner()->pending(), 'nothing was applied while the lock was held elsewhere');
            $this->assertCount(count(\RivetCore\Migration\CoreMigrations::all()), $this->runner()->run());
        }
    }

    public function testRetentionIndexesExistAndTheMigrationIsIdempotent(): void
    {
        $this->runner()->run();
        $wanted = ['audit_events' => 'idx_audit_events_created', 'webhook_deliveries' => 'idx_webhook_deliveries_created', 'integration_jobs' => 'idx_integration_jobs_status_created'];
        $count = fn (string $t, string $i): int => (int) $this->db->fetchOne(
            'SELECT COUNT(*) c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?',
            [$t, $i]
        )['c'];
        foreach ($wanted as $table => $index) {
            $this->assertGreaterThan(0, $count($table, $index), $index);
        }
        (new \RivetCore\Retention\Migration\Migration0013RetentionIndexes())->up($this->db);
        foreach ($wanted as $table => $index) {
            $this->assertGreaterThan(0, $count($table, $index), "$index after a second up()");
        }
    }

    public function testRunTwiceInARowAppliesNothingTheSecondTime(): void
    {
        $first = $this->runner()->run();
        $this->assertCount(count(\RivetCore\Migration\CoreMigrations::all()), $first);
        $this->assertSame([], $this->runner()->run());
        $this->assertSame(count(\RivetCore\Migration\CoreMigrations::all()), (int) $this->db->fetchOne('SELECT COUNT(*) c FROM rivet_core_migrations')['c']);
    }
}
