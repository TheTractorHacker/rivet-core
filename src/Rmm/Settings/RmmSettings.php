<?php

declare(strict_types=1);

namespace RivetCore\Rmm\Settings;

use RivetCore\Rmm\Contracts\RmmBridgeInterface;
use RivetCore\Rmm\Contracts\SecretBoxInterface;
use RivetCore\Rmm\Crypto\Signer;
use RivetCore\Rmm\Checks\CheckCatalog;
use RivetCore\Rmm\Checks\RmmChecks;
use RivetCore\Rmm\RmmProtocol;
use RivetCore\Rmm\Store\DataStoreUnavailableException;
use RivetCore\Rmm\Store\RmmDataStoreFactory;
use RivetCore\Rmm\Store\RmmDataStoreKind;
use RivetCore\Rmm\Support\Sql;

/**
 * The one-row endpoint_agent_settings table (never the edition's `settings`, which is at the row-size limit): read, validate and
 * update, the module switch columns of migration 0016 (master `enabled`, `features_json`, `limits_json`, `shed_level`,
 * `ingest_mode`, `max_devices`), the instance signing key (minted here, sealed with the edition's SecretBox) and the check
 * schedule delivered to agents. The row is cached per instance and the cache is dropped on every write.
 *
 * @api
 */
final class RmmSettings
{
    /** Columns {@see set()} may write. Key material is written only by {@see generateSigningKey()}. Frozen: later additions go in {@see WRITABLE_ADDED}. */
    public const WRITABLE = [
        'enabled', 'service_url', 'check_in_interval_s', 'collect_interval_s', 'offline_after_s', 'stale_after_s',
        'failure_debounce', 'recovery_debounce', 'retention_days', 'job_retention_days', 'job_output_max_bytes',
        'job_default_timeout_s', 'job_max_timeout_s', 'job_expiry_s', 'job_ack_timeout_s', 'job_max_attempts', 'enroll_max_ttl_h',
        'unmatched_policy', 'checks_json', 'mesh_enabled', 'mesh_url', 'mesh_domain', 'mesh_login_key_enc', 'mesh_account_template',
        'mesh_policy', 'mesh_token_ttl_s', 'coexistence_policy', 'integration_id', 'ca_pem',
        'features_json', 'limits_json', 'shed_level', 'ingest_mode', 'max_devices',
    ];

    /**
     * Writable columns added after 1.0.0-rc.38, so that {@see WRITABLE} keeps its value (the backward-compatibility check treats a changed constant value as a break).
     * {@see set()} accepts both lists; use {@see writableColumns()} when you need the full set.
     *
     * @internal grows with every additive setting
     */
    public const WRITABLE_ADDED = ['data_store'];

    /** Writable columns added in 1.0.0-rc.41 (kept apart so that {@see WRITABLE_ADDED} keeps its value). @internal */
    public const WRITABLE_ADDED_RC41 = ['data_store_phase'];

    /** Writable columns added by the deep-scan fixes (migration 0053). @internal */
    public const WRITABLE_ADDED_DS = ['mesh_token_ttl_exact', 'signed_config', 'release_rollover_json'];

    /**
     * CORE-AGENT-4 (red team 2026-11-21): the signed-configuration level a NEW install starts at (written when the module is switched on for the first time
     * and mints its signing key with no device enrolled). An existing install keeps what it has; {@see hardeningStatus()} warns while it is below this.
     */
    public const SIGNED_CONFIG_DEFAULT = 2;

    /**
     * Server-side bounds for the intervals agents are told to use (design 13.3). The two floors are a DELIBERATE change from RivetIT's
     * original save handler (check-in 30 to 3600, collect 10 to 3600): they are capacity controls, because the check-in rate and the
     * sample rows per check-in are what a server pays for. Only a save clamps; a stored value below the new floor keeps working until
     * the settings are saved again (UPGRADING.md lists the difference).
     */
    public const CHECK_IN_INTERVAL_MIN_S = 60;
    public const CHECK_IN_INTERVAL_MAX_S = 3600;
    public const COLLECT_INTERVAL_MIN_S = 30;
    public const COLLECT_INTERVAL_MAX_S = 3600;
    /** MeshCentral login-token lifetime bounds, the same in {@see update()} and RmmAdmin::saveMesh() (RivetIT's original: 60 to 3600). */
    public const MESH_TOKEN_TTL_MIN_S = 60;
    public const MESH_TOKEN_TTL_MAX_S = 3600;
    public const MESH_TOKEN_TTL_DEFAULT_S = 300;

    /**
     * Every feature a sub-switch may name. Two are special: `remote` decides about remote sessions only after it was switched with {@see switchRemoteSessions()}, ask
     * {@see remoteSessionsOn()}; `reports` was reserved for the RMM reports, which came without a switch: nothing reads it, and it stays only so that stored lists remain valid.
     */
    public const FEATURES = ['monitoring', 'metrics', 'jobs', 'remote', 'updates', 'inventory_software', 'policies', 'scripts', 'patching', 'software', 'software_deploy', 'logs', 'change_monitor', 'hypervisor', 'reports', 'alerting', 'remote_tools', 'filetransfer', 'remote_console', 'remote_providers', 'storage_scan', 'vulnerability_scan', 'security_config', 'security_providers', 'config_management', 'wazuh', 'clamav', 'instant_jobs'];
    /**
     * Security module switches (docs/modules/security.md): `security_config` is the parent. Every other name here has no effect, and {@see features()} reports it off,
     * while the parent is off; `wazuh` and `clamav` also need `security_providers`. All five default off.
     *
     * @var array<string,list<string>> switch => the switches that must all be on for it to count
     */
    public const SECURITY_REQUIRES = ['security_providers' => ['security_config'], 'config_management' => ['security_config'], 'wazuh' => ['security_config', 'security_providers'], 'clamav' => ['security_config', 'security_providers']];
    /** What a NULL features_json means: today's behaviour. `remote` follows mesh_enabled. */
    public const LEGACY_FEATURES = ['monitoring', 'metrics', 'jobs', 'updates'];

    /** In features_json: `remote` was switched on purpose. Before 1.0.0-rc.94 nothing read `remote`, and every save of another switch stored it as it happened to be, often false. */
    private const REMOTE_DECIDED = 'remote_switch';

    public const INGEST_MODES = ['sync', 'queued'];

    /**
     * limits_json keys => [min, max]; unknown keys are refused. The table grows with the protocol (a new limit is additive), so it is not part of the frozen API.
     *
     * @internal
     * @var array<string,array{0:int,1:int}>
     */
    public const LIMIT_KEYS = [
        'max_checkins_per_min' => [0, 1000000],
        'retry_after_min_s' => [1, 3600],
        'retry_after_max_s' => [1, 3600],
        'shed_retry_min_s' => [1, 3600],
        'shed_retry_max_s' => [1, 3600],
        // Load shedding thresholds (Capacity\LoadShedder): queue backlog (pending rmm.ingest jobs), database probe latency in
        // milliseconds, check-ins in the last minute. 0 means that level never triggers on that signal; the others must not decrease from level 1 to 3.
        'shed_backlog_l1' => [0, 10000000],
        'shed_backlog_l2' => [0, 10000000],
        'shed_backlog_l3' => [0, 10000000],
        'shed_db_ms_l1' => [0, 60000],
        'shed_db_ms_l2' => [0, 60000],
        'shed_db_ms_l3' => [0, 60000],
        'shed_rate_per_min' => [0, 10000000],
        // Phase 1 history: days the per-check history ring keeps (0 = record none), the minimum seconds between two stored
        // results of one check that did not change status, and days the software change log is kept.
        'check_history_days' => [0, 365],
        'check_history_gap_s' => [60, 86400],
        'software_history_days' => [1, 3650],
        // Scale S3: when above 0, a check result that changes nothing (same status, detail and counters, same history bucket) does not refresh the
        // row's "last reported" stamp more often than this many seconds (0 = every check-in, the exact old behaviour).
        'check_touch_s' => [0, 3600],
        // Phase 2: a run on more devices than approval_bulk_threshold needs a second user (0 = never, the default), an approval request
        // lapses after approval_expiry_h hours, one scheduled run creates at most schedule_batch jobs per housekeeping pass (shed levels
        // divide it), and one bulk run may target at most bulk_run_max devices.
        'approval_bulk_threshold' => [0, 100000],
        'approval_expiry_h' => [1, 720],
        'schedule_batch' => [10, 5000],
        'bulk_run_max' => [1, 100000],
        // Scale S5 (storage): days the hourly and the daily metric rollups of the database sink are kept, time partitioning on (1) or off (0, the
        // batched DELETE pruning), the days one partition spans, and how many partitions are kept created ahead of now.
        'metric_hourly_days' => [1, 400],
        'metric_daily_days' => [1, 3650],
        'partitioning' => [0, 1],
        'partition_span_days' => [1, 7],
        'partition_ahead' => [1, 60],
        // Scale S6 (workers): most rmm.ingest jobs one drain() claims, and the most that may be running at once across all workers (0 = no limit).
        'ingest_batch' => [1, 200],
        'ingest_max_running' => [0, 10000],
        // Scale S8 (read path and herd control): seconds a cached fleet figure is fresh and the further seconds it may be served stale while one request
        // refreshes it (0 fresh = no caching); a token bucket per client for check-ins and enrollment (0 burst = off); the warm start ramp after the module is
        // switched back on or after a quiet gap (0 = off): seconds it lasts, the share of check-ins admitted at its start, and the quiet gap that counts as an outage.
        'cache_fresh_s' => [0, 3600],
        'cache_stale_s' => [0, 86400],
        'client_bucket_burst' => [0, 1000000],
        'client_bucket_per_min' => [0, 1000000],
        'warm_start_s' => [0, 7200],
        'warm_start_pct' => [1, 100],
        'warm_quiet_s' => [30, 86400],
        // Phase 4 (patching, `patching` switch): seconds between two patch scans of a device (jittered), days a critical or security update may be missing before the
        // compliance check warns (fails at twice that), most devices installing at once in the fleet and per client, whether the scheduler may do real installs
        // (0: dry runs only, the safe default), days of install history kept, and devices one scheduler pass works on (halved/quartered by load shedding).
        'patch_scan_interval_s' => [3600, 604800],
        'patch_overdue_days' => [1, 365],
        'patch_max_installs' => [1, 10000],
        'patch_max_installs_per_client' => [1, 1000],
        'patch_live_install' => [0, 1],
        'patch_history_days' => [30, 3650],
        'patch_batch' => [10, 5000],
        // Phase 5 (software deployment, `software_deploy` switch): seconds between two detections of a device (jittered), most devices installing or removing at once in
        // the fleet and per client, whether the scheduler may do real installs (0: dry runs only, the safe default), days of deployment history kept, and devices one
        // scheduler pass works on (halved/quartered by load shedding).
        'software_detect_interval_s' => [3600, 604800],
        'software_max_installs' => [1, 10000],
        'software_max_installs_per_client' => [1, 1000],
        'software_live_install' => [0, 1],
        'software_deploy_history_days' => [30, 3650],
        'software_batch' => [10, 5000],
        // Clock skew: the |device clock - server clock| in seconds above which a device raises `rmm.device.clock_skew` (at most once a day per device); 0 turns the event off.
        'clock_skew_alert_s' => [0, 86400],
        // 1 (default): the optional rc.25 per-check-in metrics (memory bytes, disk bytes, per-core, IOPS, ...) become samples; 0 ignores them (fleets that care about volume).
        'metrics_extended' => [0, 1],
        // Hypervisor visibility (`hypervisor` switch). The two intervals are part of the SIGNED configuration an agent gets (it clamps them again): a full list at most every
        // hypervisor_full_interval_s, a compact state-change summary in between. Caps are per host; a VM absent from a complete report is "missing" and purged after the retention days.
        'hypervisor_full_interval_s' => [300, 86400],
        'hypervisor_summary_interval_s' => [60, 600],
        'hypervisor_max_vms' => [1, 1000],
        'hypervisor_retention_days' => [1, 365],
        'hypervisor_history_per_vm' => [5, 100],
        // Alert thresholds: a snapshot older than N days, a last backup older than N days, a storage above N percent (warning, then critical).
        'hypervisor_snapshot_days' => [1, 365],
        'hypervisor_backup_days' => [1, 365],
        'hypervisor_storage_warn_pct' => [1, 100],
        'hypervisor_storage_crit_pct' => [1, 100],
        // A VM that stays stopped longer than this many hours is taken as switched off on purpose and its alert resolves.
        'hypervisor_vm_down_resolve_h' => [1, 720],
        // 1 (default) raises alerts for the condition, 0 only records it.
        'hypervisor_alert_vm_down' => [0, 1],
        'hypervisor_alert_backup' => [0, 1],
        'hypervisor_alert_snapshot' => [0, 1],
        'hypervisor_alert_storage' => [0, 1],
        'hypervisor_alert_pool' => [0, 1],
        'hypervisor_alert_quorum' => [0, 1],
    ];
    /** The default of every limit in {@see self::LIMIT_KEYS}; grows with it. @internal */
    public const LIMIT_DEFAULTS = [
        'max_checkins_per_min' => 0,
        'retry_after_min_s' => 30,
        'retry_after_max_s' => 120,
        'shed_retry_min_s' => 60,
        'shed_retry_max_s' => 300,
        'shed_backlog_l1' => 500,
        'shed_backlog_l2' => 2000,
        'shed_backlog_l3' => 8000,
        'shed_db_ms_l1' => 100,
        'shed_db_ms_l2' => 300,
        'shed_db_ms_l3' => 1000,
        'shed_rate_per_min' => 0,
        'check_history_days' => 7,
        'check_history_gap_s' => 3600,
        'software_history_days' => 365,
        'check_touch_s' => 0,
        'approval_bulk_threshold' => 0,
        'approval_expiry_h' => 48,
        'schedule_batch' => 200,
        'bulk_run_max' => 1000,
        'metric_hourly_days' => 14,
        'metric_daily_days' => 400,
        'partitioning' => 0,
        'partition_span_days' => 1,
        'partition_ahead' => 7,
        'ingest_batch' => 50,
        'ingest_max_running' => 0,
        'cache_fresh_s' => 15,
        'cache_stale_s' => 300,
        'client_bucket_burst' => 0,
        'client_bucket_per_min' => 0,
        'warm_start_s' => 0,
        'warm_start_pct' => 10,
        'warm_quiet_s' => 120,
        'patch_scan_interval_s' => 86400,
        'patch_overdue_days' => 14,
        'patch_max_installs' => 25,
        'patch_max_installs_per_client' => 5,
        'patch_live_install' => 0,
        'patch_history_days' => 365,
        'patch_batch' => 100,
        'software_detect_interval_s' => 86400,
        'software_max_installs' => 25,
        'software_max_installs_per_client' => 5,
        'software_live_install' => 0,
        'software_deploy_history_days' => 365,
        'software_batch' => 100,
        'clock_skew_alert_s' => 120,
        'metrics_extended' => 1,
        'hypervisor_full_interval_s' => 600,
        'hypervisor_summary_interval_s' => 120,
        'hypervisor_max_vms' => 1000,
        'hypervisor_retention_days' => 30,
        'hypervisor_history_per_vm' => 20,
        'hypervisor_snapshot_days' => 7,
        'hypervisor_backup_days' => 2,
        'hypervisor_storage_warn_pct' => 85,
        'hypervisor_storage_crit_pct' => 95,
        'hypervisor_vm_down_resolve_h' => 24,
        'hypervisor_alert_vm_down' => 1,
        'hypervisor_alert_backup' => 1,
        'hypervisor_alert_snapshot' => 1,
        'hypervisor_alert_storage' => 1,
        'hypervisor_alert_pool' => 1,
        'hypervisor_alert_quorum' => 1,
    ];

    /**
     * Limits added in 1.0.0-rc.41 (the RMM data store: when to recommend PostgreSQL, how long the old store is kept after a migration, how fast the migration copies), kept apart
     * so that {@see self::LIMIT_KEYS} keeps its value for the backward-compatibility check. Use {@see limitKeys()} for the full table.
     *
     * @internal
     * @var array<string,array{0:int,1:int}>
     */
    public const LIMIT_KEYS_RC41 = [
        'rmm_pg_recommend_devices' => [1, 10000000],
        'rmm_pg_recommend_hot_mb' => [0, 100000000],
        'rmm_store_rollback_days' => [0, 365],
        'rmm_store_migrate_batch' => [100, 50000],
        'rmm_store_migrate_pause_ms' => [0, 60000],
    ];
    /** The defaults of {@see self::LIMIT_KEYS_RC41}. @internal */
    public const LIMIT_DEFAULTS_RC41 = [
        'rmm_pg_recommend_devices' => 5000,
        'rmm_pg_recommend_hot_mb' => 51200,
        'rmm_store_rollback_days' => 7,
        'rmm_store_migrate_batch' => 2000,
        'rmm_store_migrate_pause_ms' => 100,
    ];

    /**
     * Limits of application vulnerability scanning (the `vulnerability_scan` sub-switch), kept apart so that {@see self::LIMIT_KEYS} keeps its value for the
     * backward-compatibility check. `vuln_feed_offline` 1 means "never open a socket: feeds come from an imported bundle"; `vuln_nvd_enabled` is reserved for the Windows
     * (NVD) feed of a later slice.
     *
     * @internal
     * @var array<string,array{0:int,1:int}>
     */
    public const LIMIT_KEYS_VULN = [
        'vuln_feed_offline' => [0, 1],
        'vuln_nvd_enabled' => [0, 1],
        'vuln_sync_budget_s' => [30, 3600],
        'vuln_scan_budget_s' => [10, 3600],
        'vuln_scan_batch' => [10, 5000],
        'vuln_feed_stale_days' => [1, 60],
        'vuln_history_days' => [7, 3650],
        'vuln_max_findings_per_device' => [100, 50000],
    ];
    /** The defaults of {@see self::LIMIT_KEYS_VULN}. @internal */
    public const LIMIT_DEFAULTS_VULN = [
        'vuln_feed_offline' => 0,
        'vuln_nvd_enabled' => 0,
        'vuln_sync_budget_s' => 600,
        'vuln_scan_budget_s' => 120,
        'vuln_scan_batch' => 500,
        'vuln_feed_stale_days' => 3,
        'vuln_history_days' => 365,
        'vuln_max_findings_per_device' => 5000,
    ];

    /** @return array<string,array{0:int,1:int}> every limit with its bounds */
    public static function limitKeys(): array
    {
        return self::LIMIT_KEYS + self::LIMIT_KEYS_RC41 + self::LIMIT_KEYS_VULN;
    }

    /** @return array<string,int> every limit with its default */
    public static function limitDefaults(): array
    {
        return self::LIMIT_DEFAULTS + self::LIMIT_DEFAULTS_RC41 + self::LIMIT_DEFAULTS_VULN;
    }

    /** @var array<string,mixed>|null */
    private ?array $cache = null;

    private ?RetentionFloorsInterface $floors = null;

    /** @var (\Closure(): void)|null called after a write that touches a column the state file mirrors */
    private ?\Closure $stateListener = null;
    private ?\Closure $instantOffListener = null;

    /** @var (\Closure(): void)|null called when the master switch goes from off to on (the warm start of {@see \RivetCore\Rmm\Capacity\HerdControl}) */
    private ?\Closure $enableListener = null;

    public function __construct(
        private readonly Sql $sql,
        private readonly SecretBoxInterface $box,
        private readonly RmmBridgeInterface $bridge,
        private readonly string $integrationName = RmmProtocol::DEFAULT_INTEGRATION_NAME,
        private readonly bool $allowInsecureHttp = false,
    ) {
    }

    /**
     * Register the callback that keeps the zero-database state file in step ({@see \RivetCore\Rmm\RmmState::sync()}). It runs after
     * every {@see set()} (and so after update/enable/disable) that writes enabled, features_json, limits_json, shed_level,
     * ingest_mode, mesh_enabled or max_devices. A failing listener never fails the write.
     *
     * @param \Closure(): void|null $listener
     */
    public function onStateChange(?\Closure $listener): void
    {
        $this->stateListener = $listener;
    }

    /**
     * Called after a {@see set()} that switched instant job delivery off: the `instant_jobs` or `jobs` sub-switch, or the module itself. A failing listener never fails the write.
     *
     * @internal
     * @param \Closure(): void|null $listener
     */
    public function onInstantOff(?\Closure $listener): void
    {
        $this->instantOffListener = $listener;
    }

    private function instantOn(): bool
    {
        return $this->enabled() && $this->featureOn('instant_jobs') && $this->featureOn('jobs');
    }

    /**
     * The settings row in one query. CORE-DS-16/26/39: the switches of the deep-scan fixes live in a table of their own (migration 0053), joined here so a read costs no more than
     * before; an install without that table (or without its row) simply has them off.
     *
     * @return array<string,mixed>|null
     */
    private function read(): ?array
    {
        try {
            $row = $this->sql->one('SELECT s.*, h.mesh_token_ttl_exact, h.signed_config, h.release_rollover_json FROM endpoint_agent_settings s LEFT JOIN rmm_hardening_settings h ON h.id = s.id WHERE s.id = 1');
        } catch (\Throwable) {
            $row = $this->sql->one('SELECT * FROM endpoint_agent_settings WHERE id = 1');
        }
        if ($row === null) {
            return null;
        }
        $row['mesh_token_ttl_exact'] = (int) ($row['mesh_token_ttl_exact'] ?? 0);
        $row['signed_config'] = (int) ($row['signed_config'] ?? 0);
        $row['release_rollover_json'] ??= null;

        return $row;
    }

    /** @return array<string,mixed> the settings row */
    public function get(bool $fresh = false): array
    {
        if ($this->cache === null || $fresh) {
            $row = $this->read();
            if ($row === null) {
                $this->sql->run('INSERT IGNORE INTO endpoint_agent_settings (id) VALUES (1)');
                $row = $this->read() ?? [];
            }
            $this->cache = $row;
        }

        return $this->cache;
    }

    /**
     * Where the HOT RMM tables live: one of {@see RmmDataStoreKind::ALL}. `mariadb` when the column does not exist yet (migration 0042 not applied) or holds
     * anything else. Only a value this release can run is ever saved by {@see update()}.
     */
    public function dataStore(): string
    {
        $v = $this->get()['data_store'] ?? RmmDataStoreKind::MARIADB;

        return is_string($v) && in_array($v, RmmDataStoreKind::ALL, true) ? $v : RmmDataStoreKind::MARIADB;
    }

    public function refresh(): void
    {
        $this->cache = null;
    }

    /**
     * Is there an active script schedule that runs when a computer starts? A copy the scheduler keeps in this row, so a check-in knows it without a query of its own
     * (false when migration 0083 has not run).
     */
    public function startSchedules(): bool
    {
        return (int) ($this->get()['start_schedules'] ?? 0) === 1;
    }

    /** @internal written by {@see \RivetCore\Rmm\Scripts\ScheduleRunner} only */
    public function setStartSchedules(bool $any): void
    {
        $this->sql->run('UPDATE endpoint_agent_settings SET start_schedules = ? WHERE id = 1', [$any ? 1 : 0]);
        $this->cache = null;
    }

    public function enabled(): bool
    {
        return (int) ($this->get()['enabled'] ?? 0) === 1;
    }

    /**
     * Minimum retention imposed from outside (the selected compliance framework, {@see RetentionFloorsInterface}). With one set, {@see update()} refuses a
     * retention limit below its floor (and names the framework) and {@see limits()} never answers less than the floor, so housekeeping
     * cannot delete younger rows ({@see effectiveExplicitLimits()} covers the metric tiers). Null (the default) changes nothing.
     */
    public function setRetentionFloors(?RetentionFloorsInterface $floors): void
    {
        $this->floors = $floors;
    }

    /**
     * CORE-39: true when floors were set but could not be read (a {@see \RivetCore\Compliance\Profile\RetentionFloors} whose load failed). They then answer
     * "none", which is wrong for a framework minimum: the housekeeping skips its history, log, change and metric prunes for that run instead of deleting below it.
     */
    public function retentionFloorsUnavailable(): bool
    {
        return $this->floors instanceof \RivetCore\Compliance\Profile\RetentionFloors && $this->floors->unavailable();
    }

    public function retentionFloors(): ?RetentionFloorsInterface
    {
        return $this->floors;
    }

    /** @return list<string> every column {@see set()} may write */
    public static function writableColumns(): array
    {
        return [...self::WRITABLE, ...self::WRITABLE_ADDED, ...self::WRITABLE_ADDED_RC41, ...self::WRITABLE_ADDED_DS];
    }

    /**
     * @param array<string,mixed> $values
     * @throws \InvalidArgumentException for a column that is not writable here
     */
    public function set(array $values): void
    {
        $sets = [];
        $params = [];
        $extraSets = [];
        $extraParams = [];
        foreach ($values as $k => $v) {
            if (!in_array($k, self::writableColumns(), true)) {
                throw new \InvalidArgumentException("unknown setting $k");
            }
            if (in_array($k, self::WRITABLE_ADDED_DS, true)) {
                $extraSets[] = "`$k` = ?";
                $extraParams[] = $v;

                continue;
            }
            $sets[] = "`$k` = ?";
            $params[] = $v;
        }
        $instantWasOn = false;
        if ($this->instantOffListener !== null && (array_key_exists('features_json', $values) || array_key_exists('enabled', $values))) {
            $this->get(true);
            $instantWasOn = $this->instantOn();
        }
        if ($sets !== []) {
            $this->sql->run('UPDATE endpoint_agent_settings SET ' . implode(', ', $sets) . ' WHERE id = 1', $params);
        }
        if ($extraSets !== []) {
            $this->sql->run('INSERT IGNORE INTO rmm_hardening_settings (id) VALUES (1)');
            $this->sql->run('UPDATE rmm_hardening_settings SET ' . implode(', ', $extraSets) . ' WHERE id = 1', $extraParams);
        }
        $this->cache = null;
        if ($this->stateListener !== null && array_intersect(array_keys($values), \RivetCore\Rmm\RmmState::MIRRORED_COLUMNS) !== []) {
            try {
                ($this->stateListener)();
            } catch (\Throwable $e) {
                error_log('rmm state file: ' . $e->getMessage());
            }
        }
        if ($instantWasOn && $this->instantOffListener !== null) {
            try {
                if (!$this->instantOn()) {
                    ($this->instantOffListener)();
                }
            } catch (\Throwable $e) {
                error_log('rmm instant delivery: ' . get_class($e));
            }
        }
    }

    /**
     * Validate an administrator's settings form (only the keys present are touched) and save it. Whole numbers are clamped to their
     * range, not refused; a bad URL, check schedule, feature or limit list refuses the whole save. Nothing is written on error.
     *
     * @param array<string,mixed> $in column => value (checks_json as JSON text, features_json/limits_json as JSON text or arrays)
     * @return list<string> error messages; empty when saved
     */
    public function update(array $in): array
    {
        $out = [];
        $err = [];
        $int = static function (string $k, int $min, int $max) use ($in, &$out): void {
            if (array_key_exists($k, $in) && is_numeric($in[$k])) {
                $out[$k] = max($min, min($max, (int) $in[$k]));
            }
        };
        if (array_key_exists('service_url', $in)) {
            $url = trim((string) (is_scalar($in['service_url']) ? $in['service_url'] : ''));
            if ($url !== '' && !self::serviceUrlOk($url, $this->allowInsecureHttp)) {
                $err[] = 'The service URL must be an https:// address that agents can reach.';
            }
            $out['service_url'] = $url;
        }
        $int('check_in_interval_s', self::CHECK_IN_INTERVAL_MIN_S, self::CHECK_IN_INTERVAL_MAX_S);
        $int('collect_interval_s', self::COLLECT_INTERVAL_MIN_S, self::COLLECT_INTERVAL_MAX_S);
        $int('offline_after_s', 60, 86400);
        $int('stale_after_s', 3600, 31536000);
        $int('failure_debounce', 1, 20);
        $int('recovery_debounce', 1, 20);
        $int('retention_days', 1, 400);
        $int('job_retention_days', 1, 3650);
        $int('job_output_max_bytes', 1024, 200000);
        $int('job_default_timeout_s', 5, 3600);
        $int('job_max_timeout_s', 30, 86400);
        $int('job_expiry_s', 60, 604800);
        $int('job_ack_timeout_s', 30, 3600);
        $int('job_max_attempts', 1, 10);
        $int('enroll_max_ttl_h', 1, 720);
        $int('max_devices', 0, 1000000);
        $int('mesh_token_ttl_s', self::MESH_TOKEN_TTL_MIN_S, self::MESH_TOKEN_TTL_MAX_S);
        $int('signed_config', 0, 2);   // CORE-AGENT-4: the hardening switch is part of the validated form (0 off, 1, 2 recommended)
        if (array_key_exists('unmatched_policy', $in)) {
            $out['unmatched_policy'] = in_array($in['unmatched_policy'], ['approval', 'auto_create'], true) ? $in['unmatched_policy'] : 'approval';
        }
        if (array_key_exists('ingest_mode', $in)) {
            if (!in_array($in['ingest_mode'], self::INGEST_MODES, true)) {
                $err[] = 'The ingest mode must be sync or queued.';
            } else {
                $out['ingest_mode'] = $in['ingest_mode'];
            }
        }
        if (array_key_exists('data_store', $in)) {
            $kind = is_string($in['data_store']) ? $in['data_store'] : '';
            try {
                RmmDataStoreFactory::assertSelectable($kind);
                if (array_key_exists('data_store', $this->get())) {   // an install that has not run migration 0042 yet is on mariadb already: nothing to write
                    $out['data_store'] = $kind;
                }
            } catch (DataStoreUnavailableException $e) {
                $err[] = $e->getMessage();
            }
        }
        if (array_key_exists('checks_json', $in)) {
            $text = trim((string) (is_scalar($in['checks_json']) ? $in['checks_json'] : ''));
            if ($text === '') {
                $out['checks_json'] = null;
            } else {
                [$list, $e] = ChecksValidator::validate($text);
                if ($e !== null) {
                    $err[] = $e;
                } else {
                    $out['checks_json'] = json_encode(ChecksValidator::toWire($list));
                }
            }
        }
        if (array_key_exists('features_json', $in)) {
            [$f, $e] = self::validateFeatures($in['features_json']);
            if ($e !== null) {
                $err[] = $e;
            } else {
                $out['features_json'] = $this->keepRemoteSwitch($f);
            }
        }
        if (array_key_exists('limits_json', $in)) {
            [$l, $e] = self::validateLimits($in['limits_json']);
            if ($e === null && $l !== null && $this->floors !== null) {
                $below = RetentionClasses::violations((array) json_decode($l, true), RetentionClasses::SOURCE_RMM, $this->floors);
                if ($below !== []) {
                    array_push($err, ...$below);
                    $e = $below[0];
                }
            }
            if ($e !== null) {
                if (!in_array($e, $err, true)) {
                    $err[] = $e;
                }
            } else {
                $out['limits_json'] = $l;
            }
        }
        if (array_key_exists('coexistence_policy', $in)) {
            $out['coexistence_policy'] = mb_substr(trim((string) (is_scalar($in['coexistence_policy']) ? $in['coexistence_policy'] : '')), 0, 4000);
        }
        if (array_key_exists('ca_pem', $in)) {
            // Already normalised by the installer service (InstallerService::normalizeCa); null clears it.
            $out['ca_pem'] = $in['ca_pem'] === null || $in['ca_pem'] === '' ? null : (string) (is_scalar($in['ca_pem']) ? $in['ca_pem'] : '');
        }
        if (array_key_exists('enabled', $in)) {
            $out['enabled'] = !empty($in['enabled']) ? 1 : 0;
        }
        if ($err !== []) {
            return $err;
        }
        if (($out['enabled'] ?? 0) === 1) {
            $this->enable();
        }
        $this->set($out);

        return [];
    }

    public static function serviceUrlOk(string $url, bool $allowInsecureHttp): bool
    {
        $p = parse_url($url);
        if ($p === false || empty($p['host']) || isset($p['user']) || strlen($url) > 500) {
            return false;
        }
        $scheme = $p['scheme'] ?? '';

        return $scheme === 'https' || ($allowInsecureHttp && $scheme === 'http');
    }

    // ------------------------------------------------------------------ the module switch

    /**
     * Turn the module on: mint the instance signing key the first time and make sure the synthetic RMM integration row exists
     * (asset_rmm_links.integration_id points at it, so devices appear in the edition's RMM views).
     */
    /** @param \Closure(): void|null $listener */
    public function onEnable(?\Closure $listener): void
    {
        $this->enableListener = $listener;
    }

    public function enable(): void
    {
        $cfg = $this->get(true);
        $wasOff = (int) ($cfg['enabled'] ?? 0) !== 1;
        if ((string) $cfg['signing_public_key'] === '' || empty($cfg['signing_private_key_enc'])) {
            $this->generateSigningKey();
            $this->defaultSignedConfigForNewInstall((int) ($cfg['signed_config'] ?? 0));
        }
        $this->integrationId();
        $this->set(['enabled' => 1]);
        if ($wasOff && $this->enableListener !== null) {
            try {
                ($this->enableListener)();
            } catch (\Throwable) {
                // a warm start that cannot be recorded is simply not in force
            }
        }
    }

    /**
     * CORE-AGENT-4: the very first switch-on of an install with no device enrolled is a new install: it starts with signed configuration at
     * {@see SIGNED_CONFIG_DEFAULT}, so every agent that enrolls refuses unsigned checks and unsigned log configuration from its first check-in. An install
     * that has devices keeps its value (they may run agents older than CORE-DS-16; see {@see hardeningStatus()} and UPGRADING.md). Never lowers a level;
     * an administrator can still choose another one afterwards. Needs migration 0053 (without it nothing is written and the level stays off).
     */
    private function defaultSignedConfigForNewInstall(int $current): void
    {
        if ($current >= self::SIGNED_CONFIG_DEFAULT) {
            return;
        }
        try {
            if ((int) $this->sql->val('SELECT COUNT(*) FROM endpoint_agent_devices') > 0) {
                return;
            }
            $this->set(['signed_config' => self::SIGNED_CONFIG_DEFAULT]);
        } catch (\Throwable) {
            // migration 0053 not applied yet: the level stays off, as before
        }
    }

    /**
     * CORE-AGENT-4: the state of the hardening switches for the administration page (a fixed, secret-free summary). `signed_config_warning` is a
     * sentence to show prominently while signed configuration is below the recommended level: with it off, anyone who can change a check-in response
     * (an in-path party, a database writer) can make every agent run unsigned http/port/cert checks and read their results back (red team Chain G).
     *
     * @return array{signed_config:int,signed_config_recommended:int,signed_config_ok:bool,signed_config_warning:?string,mesh_token_ttl_exact:bool,release_rollover_set:bool}
     */
    public function hardeningStatus(): array
    {
        $level = $this->signedConfigLevel();
        $warning = match (true) {
            $level >= self::SIGNED_CONFIG_DEFAULT => null,
            $level === 1 => 'Signed configuration is at level 1: checks and the log configuration are signed, but the log configuration is not yet bound to the device. '
                . 'Set it to 2 (agents that predate CORE-DS-16 ignore the setting, so it never breaks them; agents that know it keep it for good).',
            default => 'Signed configuration is OFF: agents accept unsigned check definitions and an unsigned log configuration, so anyone who can change a check-in '
                . 'response or the database can make every agent probe its network and report the results. Set it to 2. Agents that predate CORE-DS-16 ignore '
                . 'the setting (no harm, no protection); agents that know it refuse unsigned checks from then on, and keep doing so.',
        };
        $cfg = $this->get();

        return ['signed_config' => $level, 'signed_config_recommended' => self::SIGNED_CONFIG_DEFAULT, 'signed_config_ok' => $warning === null, 'signed_config_warning' => $warning,
            'mesh_token_ttl_exact' => (int) ($cfg['mesh_token_ttl_exact'] ?? 0) === 1, 'release_rollover_set' => is_string($cfg['release_rollover_json'] ?? null) && $cfg['release_rollover_json'] !== ''];
    }

    /** Switch the master off. Nothing is deleted. */
    public function disable(): void
    {
        $this->set(['enabled' => 0]);
    }

    /**
     * Effective sub-switches. NULL features_json is "legacy defaults" (monitoring, metrics, jobs, updates on; remote follows
     * mesh_enabled; everything newer off); a stored list names exactly the features that are on.
     *
     * @return array<string,bool>
     */
    public function features(): array
    {
        $cfg = $this->get();
        $raw = $cfg['features_json'] ?? null;
        $stored = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
        $out = array_fill_keys(self::FEATURES, false);
        if (!is_array($stored) || array_is_list($stored)) {
            foreach (self::LEGACY_FEATURES as $f) {
                $out[$f] = true;
            }
            $out['remote'] = (int) ($cfg['mesh_enabled'] ?? 0) === 1;

            return $out;
        }
        foreach (self::FEATURES as $f) {
            $out[$f] = !empty($stored[$f]);
        }

        return self::withSecurityDependencies($out);
    }

    /**
     * Turns off every Security sub-switch whose parent (or `security_providers`) is off, whatever is stored.
     *
     * @param array<string,bool> $features
     * @return array<string,bool>
     */
    public static function withSecurityDependencies(array $features): array
    {
        foreach (self::SECURITY_REQUIRES as $feature => $needs) {
            foreach ($needs as $need) {
                if (empty($features[$need])) {
                    $features[$feature] = false;
                    break;
                }
            }
        }

        return $features;
    }

    /** @return array<string,mixed> the stored list, [] when there is none */
    private function storedFeatures(): array
    {
        $raw = $this->get()['features_json'] ?? null;
        $d = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;

        return is_array($d) ? $d : [];
    }

    /**
     * May a remote session be started through Core? On, until an administrator switched it off with {@see switchRemoteSessions()}: the value of `remote` in {@see features()}
     * alone says nothing, because installations have `false` stored there without anybody having decided it.
     */
    public function remoteSessionsOn(): bool
    {
        $d = $this->storedFeatures();

        return empty($d[self::REMOTE_DECIDED]) || !empty($d['remote']);
    }

    /**
     * Allow or stop starting remote sessions through Core (docs/rmm/REMOTE_AND_LOGS.md). From the first call on, the sub-switch `remote` counts, also when it is saved with the
     * others through {@see update()}; a save that does not name it leaves it alone. Sessions that are open already go on. The caller checks the right and writes the audit line,
     * as `RemoteActions::updateSettings()` does.
     */
    public function switchRemoteSessions(bool $on): void
    {
        $this->get(true);
        if (empty($this->storedFeatures()[self::REMOTE_DECIDED]) || $this->remoteSessionsOn() !== $on) {   // the first "on" is a decision too
            $this->set(['features_json' => (string) json_encode(['remote' => $on, self::REMOTE_DECIDED => true] + $this->features())]);
        }
    }

    /** A list that is about to be stored, with the decision about `remote` kept. */
    private function keepRemoteSwitch(?string $features): ?string
    {
        $stored = $this->storedFeatures();
        if (empty($stored[self::REMOTE_DECIDED])) {
            return $features;
        }
        if ($features === null) {   // back to the legacy defaults
            return $this->remoteSessionsOn() ? null : (string) json_encode(array_fill_keys(self::LEGACY_FEATURES, true) + ['remote' => false, self::REMOTE_DECIDED => true]);
        }

        return (string) json_encode((array) json_decode($features, true) + ['remote' => !empty($stored['remote']), self::REMOTE_DECIDED => true]);
    }

    public function featureOn(string $feature): bool
    {
        return $this->features()[$feature] ?? false;
    }

    /**
     * Capacity limits with their defaults filled in.
     *
     * @return array<string,int>
     */
    public function limits(): array
    {
        $raw = $this->get()['limits_json'] ?? null;
        $stored = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
        $out = self::limitDefaults();
        if (is_array($stored)) {
            foreach (self::limitKeys() as $k => [$min, $max]) {
                if (isset($stored[$k]) && is_int($stored[$k]) && $stored[$k] >= $min && $stored[$k] <= $max) {
                    $out[$k] = $stored[$k];
                }
            }
        }

        return RetentionClasses::raise($out, RetentionClasses::SOURCE_RMM, $this->floors);
    }

    /**
     * Only the limits an administrator stored (valid ones), without the defaults filled in. For a setting that has an older home elsewhere (the retention
     * of the database metric sink is a constructor argument of the edition) the stored value wins and the absence of one means "keep what the edition set".
     *
     * @return array<string,int>
     */
    public function explicitLimits(): array
    {
        $raw = $this->get()['limits_json'] ?? null;
        $stored = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
        $out = [];
        if (is_array($stored)) {
            foreach (self::limitKeys() as $k => [$min, $max]) {
                if (isset($stored[$k]) && is_int($stored[$k]) && $stored[$k] >= $min && $stored[$k] <= $max) {
                    $out[$k] = $stored[$k];
                }
            }
        }

        return $out;
    }

    /**
     * {@see explicitLimits()} as the housekeeping must apply it: with the selected framework's minimums (see {@see setRetentionFloors()}) raised over what is
     * stored, and over what the metric store keeps when the administrator stored nothing for a metric tier (`$hourlyDefault` / `$dailyDefault` are that store's
     * own retention). A retention that is already at or above its minimum is left exactly as it was, so without floors this IS {@see explicitLimits()}.
     *
     * @return array<string,int>
     */
    public function effectiveExplicitLimits(int $hourlyDefault, int $dailyDefault): array
    {
        $out = $this->explicitLimits();
        if ($this->floors === null) {
            return $out;
        }
        $metricDefaults = ['metric_hourly_days' => $hourlyDefault, 'metric_daily_days' => $dailyDefault];
        foreach (RetentionClasses::classesOf(RetentionClasses::SOURCE_RMM) as $key => $class) {
            $floor = $this->floors->floorDays($class);
            $current = $out[$key] ?? $metricDefaults[$key] ?? null;
            if ($floor > 0 && $current !== null && $current < $floor) {
                $out[$key] = $floor;
            }
        }

        return $out;
    }

    /**
     * @return array{0:?string,1:?string} [normalised JSON text or null for "legacy defaults", error]
     */
    public static function validateFeatures(mixed $in): array
    {
        if ($in === null || $in === '') {
            return [null, null];
        }
        $d = is_string($in) ? json_decode($in, true) : $in;
        if (!is_array($d) || ($d !== [] && array_is_list($d))) {
            return [null, 'Features must be a JSON object of feature name to true or false.'];
        }
        unset($d[self::REMOTE_DECIDED]);   // in a list that was copied from the row; only switchRemoteSessions() sets it
        $out = [];
        foreach ($d as $k => $v) {
            if (!in_array($k, self::FEATURES, true)) {
                return [null, 'Unknown feature ' . (is_string($k) ? $k : (string) $k) . '.'];
            }
            if (!is_bool($v)) {
                return [null, "Feature $k must be true or false."];
            }
            $out[$k] = $v;
        }
        if (($out['vulnerability_scan'] ?? false) === true && ($out['inventory_software'] ?? false) !== true) {
            return [null, 'Vulnerability scanning needs the software inventory: turn inventory_software on as well.'];
        }

        foreach (self::SECURITY_REQUIRES as $feature => $needs) {
            if (($out[$feature] ?? false) !== true) {
                continue;
            }
            foreach ($needs as $need) {
                if (($out[$need] ?? false) !== true) {
                    return [null, "The $feature switch needs $need: turn $need on as well."];
                }
            }
        }

        return [(string) json_encode($out === [] ? new \stdClass() : $out), null];
    }

    /**
     * @return array{0:?string,1:?string} [normalised JSON text or null for "defaults", error]
     */
    public static function validateLimits(mixed $in): array
    {
        if ($in === null || $in === '') {
            return [null, null];
        }
        $d = is_string($in) ? json_decode($in, true) : $in;
        if (!is_array($d) || ($d !== [] && array_is_list($d))) {
            return [null, 'Limits must be a JSON object of limit name to whole number.'];
        }
        $out = [];
        foreach ($d as $k => $v) {
            $k = (string) $k;
            if (!isset(self::limitKeys()[$k])) {
                return [null, "Unknown limit $k."];
            }
            [$min, $max] = self::limitKeys()[$k];
            if (!is_int($v) || $v < $min || $v > $max) {
                return [null, "Limit $k must be a whole number from $min to $max."];
            }
            $out[$k] = $v;
        }
        $lo = $out['retry_after_min_s'] ?? self::LIMIT_DEFAULTS['retry_after_min_s'];
        $hi = $out['retry_after_max_s'] ?? self::LIMIT_DEFAULTS['retry_after_max_s'];
        $slo = $out['shed_retry_min_s'] ?? self::LIMIT_DEFAULTS['shed_retry_min_s'];
        $shi = $out['shed_retry_max_s'] ?? self::LIMIT_DEFAULTS['shed_retry_max_s'];
        if ($lo > $hi || $slo > $shi) {
            return [null, 'A retry-after minimum must not exceed its maximum.'];
        }
        if (($out['hypervisor_storage_warn_pct'] ?? self::LIMIT_DEFAULTS['hypervisor_storage_warn_pct']) > ($out['hypervisor_storage_crit_pct'] ?? self::LIMIT_DEFAULTS['hypervisor_storage_crit_pct'])) {
            return [null, 'The hypervisor storage warning percentage must not exceed the critical one.'];
        }
        if (($out['hypervisor_summary_interval_s'] ?? self::LIMIT_DEFAULTS['hypervisor_summary_interval_s']) > ($out['hypervisor_full_interval_s'] ?? self::LIMIT_DEFAULTS['hypervisor_full_interval_s'])) {
            return [null, 'The hypervisor summary interval must not exceed the full interval.'];
        }
        foreach (['shed_backlog', 'shed_db_ms'] as $family) {
            $t = [];
            foreach (['l1', 'l2', 'l3'] as $l) {
                $t[] = $out["{$family}_$l"] ?? self::LIMIT_DEFAULTS["{$family}_$l"];
            }
            $t = array_values(array_filter($t, static fn (int $v): bool => $v > 0));   // 0 = that level never triggers on this signal
            if ($t !== [] && $t !== (function (array $x): array { sort($x); return $x; })($t)) {
                return [null, 'The load-shedding thresholds must not decrease from level 1 to level 3.'];
            }
        }

        return [(string) json_encode($out === [] ? new \stdClass() : $out), null];
    }

    // ------------------------------------------------------------------ signing key and integration

    /** Mint a new instance signing key (agents must re-enroll to trust it). @return string the new key id */
    public function generateSigningKey(): string
    {
        $k = Signer::generateStoredKey($this->box);
        $this->sql->run('UPDATE endpoint_agent_settings SET signing_key_id = ?, signing_public_key = ?, signing_private_key_enc = ?, signing_key_created_at = ? WHERE id = 1',
            [$k['signing_key_id'], $k['signing_public_key'], $k['signing_private_key_enc'], $this->sql->utcNow()]);
        $this->cache = null;

        return $k['signing_key_id'];
    }

    /**
     * @return array{0:string,1:string,2:string} [secret key base64, public key base64, key id]
     * @throws \RuntimeException when no usable key is stored
     */
    public function signingKey(): array
    {
        $cfg = $this->get();
        $sec = Signer::openSecretKey($this->box, (string) ($cfg['signing_private_key_enc'] ?? ''));
        if ((string) $cfg['signing_public_key'] === '') {
            throw new \RuntimeException('endpoint agent signing key is not available');
        }

        return [$sec, (string) $cfg['signing_public_key'], (string) $cfg['signing_key_id']];
    }

    /** The synthetic integration row id, created on first use through the edition's bridge. */
    public function integrationId(): int
    {
        $id = (int) ($this->get()['integration_id'] ?? 0);
        if ($id > 0 && $this->bridge->integrationExists($id, RmmProtocol::INTEGRATION_TYPE)) {
            return $id;
        }
        $id = $this->bridge->ensureIntegration(RmmProtocol::INTEGRATION_TYPE, $this->integrationName);
        $this->set(['integration_id' => $id]);

        return $id;
    }

    // ------------------------------------------------------------------ checks delivered to agents

    /** @return list<array<string,mixed>> */
    public static function defaultChecks(): array
    {
        return [
            ['key' => 'disk_c', 'type' => 'disk', 'params' => ['mount' => 'C:', 'warn_pct' => 85, 'fail_pct' => 95], 'interval_s' => 300],
            ['key' => 'pending_reboot', 'type' => 'pending_reboot', 'params' => [], 'interval_s' => 3600],
            ['key' => 'svc_eventlog', 'type' => 'service', 'params' => ['name' => 'EventLog', 'expect' => 'running'], 'interval_s' => 300],
        ];
    }

    /** @return list<array<string,mixed>> */
    public function checks(): array
    {
        $raw = (string) ($this->get()['checks_json'] ?? '');
        $list = $raw === '' ? null : json_decode($raw, true);
        if (!is_array($list) || !array_is_list($list)) {
            return self::defaultChecks();
        }

        /** @var list<array<string,mixed>> $list */
        return $list;
    }

    /** True when the configured check list contains a type the original agent does not know (Phase 3). */
    public function hasExtendedChecks(): bool
    {
        foreach ($this->checks() as $c) {
            if (!CheckCatalog::isLegacy((string) ($c['type'] ?? ''))) {
                return true;
            }
        }

        return false;
    }

    /**
     * CORE-DS-16: is the signed-configuration contract on (`rmm_hardening_settings.signed_config`, migration 0053)? Then responses announce `config.signed_config: 1` and signed
     * checks carry the device they are for. Off (the column default, an install whose devices predate the switch, and when the column does not exist yet) the wire
     * is exactly what it was. A new install starts at {@see SIGNED_CONFIG_DEFAULT} (CORE-AGENT-4).
     */
    public function signedConfig(): bool
    {
        return $this->signedConfigLevel() >= 1;
    }

    /**
     * The contract version announced as `config.signed_config`: 0 off, 1 signed checks and logs, 2 as 1 and `config.logs` also carries `device_id` (a string) and a monotonic `seq`
     * inside the signature (docs/design/SIGNED_CONFIG_CONTRACT.md, item 3). Anything else stored counts as the nearest valid value.
     */
    public function signedConfigLevel(): int
    {
        return max(0, min(2, (int) ($this->get()['signed_config'] ?? 0)));
    }

    /**
     * Check definitions as delivered to the agent, each signed (script checks execute code on the endpoint).
     *
     * A Phase 3 check type is included only when $caps (the device's announced capabilities) lists `check:<type>`; the four original types
     * are always included. With no capabilities (enrollment, an old agent) the list is therefore exactly what it always was.
     *
     * With $os ('windows' or 'linux', the device's OS) a check limited to the other OS is not delivered (rc.24); the signature covers each
     * delivered entry, including its `os` member when it has one.
     *
     * @param list<string>|null $caps
     * @return list<array<string,mixed>>
     */
    public function signedChecks(?array $caps = null, ?string $os = null, ?int $deviceId = null): array
    {
        return $this->signCheckList($this->checks(), $caps, $os, $deviceId);
    }

    /**
     * Sign any list of check definitions exactly as {@see signedChecks()} does (the policy engine hands in the per-device list).
     *
     * @param list<array<string,mixed>> $checks
     * @param list<string>|null $caps
     * @return list<array<string,mixed>>
     */
    public function signCheckList(array $checks, ?array $caps = null, ?string $os = null, ?int $deviceId = null): array
    {
        $bind = $deviceId !== null && $this->signedConfig();
        [$sec] = $this->signingKey();
        $out = [];
        foreach ($checks as $c) {
            if (!CheckCatalog::offeredTo((string) $c['type'], $caps)) {
                continue;
            }
            if ($os !== null && !RmmChecks::appliesTo($c, $os)) {
                continue;
            }
            $item = [
                'key' => (string) $c['key'],
                'type' => (string) $c['type'],
                'params' => $c['params'] ?? new \stdClass(),
                'interval_s' => (int) $c['interval_s'],
            ];
            if (is_array($item['params']) && $item['params'] === []) {
                $item['params'] = new \stdClass();
            }
            $target = RmmChecks::osOf($c);
            if ($target !== null) {
                $item['os'] = $target;
            }
            if ($bind) {
                $item['device_id'] = $deviceId;   // CORE-DS-16: a signed check cannot be replayed on another device
            }
            $item['signature'] = Signer::sign(Signer::checkMessage($item), $sec);
            $out[] = $item;
        }

        return $out;
    }
}
