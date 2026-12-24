<?php

declare(strict_types=1);

namespace RivetCore\Rmm;

use RivetCore\Contracts\AccessPolicyInterface;
use RivetCore\Contracts\ClockInterface;
use RivetCore\Database\DatabaseInterface;
use RivetCore\Jobs\JobQueue;
use RivetCore\Jobs\JobWorker;
use RivetCore\Rmm\Alerting\AlertingActions;
use RivetCore\Rmm\Alerting\AlertingEngine;
use RivetCore\Rmm\Alerting\AlertingHousekeeping;
use RivetCore\Rmm\Alerting\AlertService;
use RivetCore\Rmm\Alerting\CheckEvalStore;
use RivetCore\Rmm\Alerting\DefaultThresholdResolver;
use RivetCore\Rmm\Alerting\DependencyService;
use RivetCore\Rmm\Alerting\EscalationService;
use RivetCore\Rmm\Alerting\MaintenanceScheduleGate;
use RivetCore\Rmm\Alerting\MaintenanceService;
use RivetCore\Rmm\Alerting\ScopeMatcher;
use RivetCore\Rmm\Alerting\StormControl;
use RivetCore\Rmm\Alerting\ThresholdResolverInterface;
use RivetCore\Rmm\Capacity\CapacityReport;
use RivetCore\Rmm\Capacity\IngestQueue;
use RivetCore\Rmm\Capacity\LoadShedder;
use RivetCore\Rmm\Admin\RmmAdmin;
use RivetCore\Rmm\Approvals\ApprovalService;
use RivetCore\Rmm\Authz\RmmAuthorizer;
use RivetCore\Rmm\Binaries\BinaryStore;
use RivetCore\Rmm\Checkin\CheckinService;
use RivetCore\Rmm\Checks\CheckEvaluator;
use RivetCore\Rmm\Contracts\RmmAssetNamesInterface;
use RivetCore\Rmm\Contracts\RmmAssetsInterface;
use RivetCore\Rmm\Contracts\RmmAuditInterface;
use RivetCore\Rmm\Contracts\RmmBridgeInterface;
use RivetCore\Rmm\Contracts\RmmEscalationInterface;
use RivetCore\Rmm\Contracts\RmmEventsInterface;
use RivetCore\Rmm\Contracts\RmmMetricReaderInterface;
use RivetCore\Rmm\Contracts\RmmMetricSinkInterface;
use RivetCore\Rmm\Contracts\RmmModuleStateInterface;
use RivetCore\Rmm\Contracts\RmmTenancyInterface;
use RivetCore\Rmm\Contracts\ScheduleGateInterface;
use RivetCore\Rmm\Contracts\SecretBoxInterface;
use RivetCore\Rmm\Device\DeviceRepository;
use RivetCore\Rmm\Device\DeviceState;
use RivetCore\Rmm\Device\DeviceService;
use RivetCore\Rmm\Enrollment\AttemptLog;
use RivetCore\Rmm\Enrollment\EnrollmentService;
use RivetCore\Rmm\Fields\CustomFieldService;
use RivetCore\Rmm\Http\DeviceApi;
use RivetCore\Rmm\Http\TechnicianApi;
use RivetCore\Rmm\Installer\InstallerDownload;
use RivetCore\Rmm\Installer\InstallerService;
use RivetCore\Rmm\Job\JobExtras;
use RivetCore\Rmm\Job\JobService;
use RivetCore\Rmm\Job\JobTypeRegistry;
use RivetCore\Rmm\Link\RmmLinker;
use RivetCore\Rmm\Logs\LogActions;
use RivetCore\Rmm\Logs\LogRuleService;
use RivetCore\Rmm\Logs\LogService;
use RivetCore\Rmm\Maintenance\Housekeeping;
use RivetCore\Rmm\Mesh\MeshAgentService;
use RivetCore\Rmm\Mesh\MeshAgentSettings;
use RivetCore\Rmm\Mesh\MeshService;
use RivetCore\Rmm\Policy\EffectivePolicy;
use RivetCore\Rmm\Policy\PolicyStore;
use RivetCore\Rmm\Read\AutomationReader;
use RivetCore\Rmm\Patch\PatchActions;
use RivetCore\Rmm\Patch\PatchApprovalService;
use RivetCore\Rmm\Patch\PatchComplianceService;
use RivetCore\Rmm\Patch\PatchConfigureService;
use RivetCore\Rmm\Patch\PatchInstallService;
use RivetCore\Rmm\Patch\PatchPolicyStore;
use RivetCore\Rmm\Patch\PatchProtocol;
use RivetCore\Rmm\Deploy\DeployProtocol;
use RivetCore\Rmm\Contracts\ChangeWatchPolicyInterface;
use RivetCore\Rmm\Contracts\PackageSourcePolicyInterface;
use RivetCore\Rmm\Patch\PatchReader;
use RivetCore\Rmm\Patch\PatchScanService;
use RivetCore\Rmm\Patch\PatchScheduler;
use RivetCore\Rmm\Remote\RemoteActions;
use RivetCore\Rmm\Remote\RemoteSettings;
use RivetCore\Rmm\Remote\TransferService;
use RivetCore\Rmm\Read\RmmReadModel;
use RivetCore\Rmm\Scripts\ApprovedRunExecutor;
use RivetCore\Rmm\Scripts\BulkRunner;
use RivetCore\Rmm\Scripts\ScheduleRunner;
use RivetCore\Rmm\Scripts\ScheduleService;
use RivetCore\Rmm\Scripts\ScriptRunner;
use RivetCore\Rmm\Scripts\ScriptService;
use RivetCore\Rmm\Scripts\TargetResolver;
use RivetCore\Rmm\Settings\RmmSettings;
use RivetCore\Rmm\Software\SoftwareService;
use RivetCore\Rmm\Capacity\DbTokenBucketStore;
use RivetCore\Rmm\Metrics\CompositeMetricSink;
use RivetCore\Rmm\Metrics\ExternalMetricSink;
use RivetCore\Rmm\Capacity\HerdControl;
use RivetCore\Rmm\Capacity\RedisTokenBucketStore;
use RivetCore\Rmm\Storage\PartitionMaintenance;
use RivetCore\Rmm\Store\DataStoreUnavailableException;
use RivetCore\Rmm\Store\LazyMetricStore;
use RivetCore\Rmm\Store\Postgres\Guard\HotStoreFaults;
use RivetCore\Rmm\Store\Postgres\Guard\WriteBehind;
use RivetCore\Rmm\Store\MetricStore;
use RivetCore\Rmm\Store\Postgres\Pdo\PdoPostgresConnection;
use RivetCore\Rmm\Store\Postgres\PostgresConfig;
use RivetCore\Rmm\Store\Postgres\PostgresConnectionInterface;
use RivetCore\Rmm\Store\Postgres\UnconfiguredPostgresConnection;
use RivetCore\Rmm\Store\RmmDataStoreFactory;
use RivetCore\Rmm\Store\RmmDataStoreKind;
use RivetCore\Rmm\Store\RmmDataStores;
use RivetCore\Rmm\Storage\StorageMaintenance;
use RivetCore\Rmm\Support\DatabaseMetricSink;
use RivetCore\Rmm\Support\RmmCache;
use RivetCore\Rmm\Support\NullRmmAudit;
use RivetCore\Rmm\Support\NullRmmEscalation;
use RivetCore\Rmm\Support\NullRmmEvents;
use RivetCore\Rmm\Support\NullRmmMetricSink;
use RivetCore\Rmm\Support\RmmEventPublisher;
use RivetCore\Rmm\Support\Sql;
use RivetCore\Rmm\Support\TrackedDatabase;
use RivetCore\Rmm\Tags\GroupService;
use RivetCore\Rmm\Tags\TagService;
use RivetCore\Rmm\Technician\FieldActions;
use RivetCore\Rmm\Technician\InventoryActions;
use RivetCore\Rmm\Technician\PolicyActions;
use RivetCore\Rmm\Technician\ScriptActions;
use RivetCore\Rmm\Technician\StarterActions;
use RivetCore\Rmm\Starter\StarterInstaller;
use RivetCore\Rmm\Starter\StarterPack;
use RivetCore\Rmm\Http\StarterApi;
use RivetCore\Rmm\Technician\TechnicianActions;
use RivetCore\Rmm\Update\UpdateService;
use RivetCore\Webhooks\UrlPolicy;

/**
 * The composition root: builds the module's services from the storage contract and the edition's adapters, once, lazily. The
 * edition's five-line REST bridges call {@see deviceApi()}; its cron entry calls {@see housekeeping()}.
 *
 * Options: `binary_dir` (where hosted agent binaries live, default none), `transfer_dir` (where file transfers are stored, default `<binary_dir>/transfers`; without either, file transfer answers not_configured), `allow_insecure_http` (loopback test servers only),
 * `allow_linux` (admit the Linux test agent), `host_fallback`, `integration_name`, `installer_prefix`, `max_upload_bytes` (size cap of one
 * hosted agent binary, default 64 MiB), `client_label` (what the edition calls a client in user-facing text, default "client"; RivetIT: "department"),
 * `denial_reasons` (ability => sentence, replaces the generic denial text of that ability, see {@see RmmAuthorizer}), `escalation` (a
 * {@see RmmEscalationInterface}: the edition's delivery of escalation notices, default none) and `threshold_resolver` (a
 * {@see ThresholdResolverInterface}: which thresholds apply to a check on a device, default the check definition plus the per-device override).
 *
 * The technician side ({@see technicianApi()}, {@see technician()}, {@see admin()}, {@see readModel()}) needs the edition's
 * AccessPolicyInterface (and may be given a UrlPolicy for the MeshCentral probe; the default refuses private addresses).
 *
 * @api
 */
final class RmmModule
{
    private ?Sql $sql = null;
    private ?RmmSettings $settings = null;
    private ?DeviceRepository $devices = null;
    private ?JobService $jobs = null;
    private ?\RivetCore\Rmm\Instant\InstantDelivery $instantDelivery = null;
    private ?CheckEvaluator $checks = null;
    private ?RmmLinker $linker = null;
    private ?UpdateService $updates = null;
    private ?EnrollmentService $enrollment = null;
    private ?AttemptLog $attempts = null;
    private ?RmmState $stateReader = null;
    private ?IngestQueue $ingestQueue = null;
    private ?LoadShedder $shedder = null;
    private ?CapacityReport $capacity = null;
    private ?RmmDataStores $dataStores = null;
    private ?RmmDataStores $resolvedStores = null;
    private ?HotStoreFaults $hotFaults = null;
    private ?PostgresConnectionInterface $pgConnection = null;
    private ?\RivetCore\Rmm\Store\DataStoreSwitch $dataStoreSwitch = null;
    private ?\RivetCore\Rmm\Store\DataStoreInfo $dataStoreInfo = null;
    private ?RmmCache $cache = null;
    private ?HerdControl $herd = null;
    private ?PartitionMaintenance $partitions = null;
    private ?RmmAuthorizer $authorizer = null;
    private ?RmmReadModel $readModel = null;
    private ?BinaryStore $binaryStore = null;
    private ?MeshService $mesh = null;
    private ?MeshAgentSettings $meshAgentSettings = null;
    private ?MeshAgentService $meshAgents = null;
    private ?\RivetCore\Rmm\Mesh\MeshMapping $meshMapping = null;
    private ?\RivetCore\Rmm\Mesh\MeshVerifySettings $meshVerifySettings = null;
    private ?\RivetCore\Rmm\Mesh\MeshVerifyService $meshVerifyService = null;
    private ?\RivetCore\Rmm\Mesh\MeshAfterApproval $meshAfterApproval = null;
    private ?InstallerService $installerService = null;
    private ?TechnicianActions $technician = null;
    private ?\RivetCore\Rmm\Remote\DbRemoteSessionPolicyStore $remotePolicyDbStore = null;
    private ?\RivetCore\Rmm\Remote\RemoteSessionPolicySettingsService $remotePolicySettingsService = null;
    private ?\RivetCore\Rmm\Remote\ConsoleSettings $consoleSettings = null;
    private ?\RivetCore\Rmm\Remote\ConsoleStore $consoleStore = null;
    private ?\RivetCore\Rmm\Remote\ConsoleSessionService $consoleSessions = null;
    private ?\RivetCore\Rmm\Remote\Provider\RemoteProviderResolver $remoteProviders = null;
    private ?\RivetCore\Rmm\Remote\Provider\DbRemoteProviderStore $remoteProviderStore = null;
    private ?\RivetCore\Rmm\Remote\Provider\RemoteProviderSettingsService $remoteProviderSettings = null;
    private ?RmmAdmin $admin = null;
    private ?DeviceState $deviceState = null;
    private ?SoftwareService $software = null;
    private ?RmmEventPublisher $eventPublisher = null;
    private ?TagService $tagService = null;
    private ?GroupService $groupService = null;
    private ?InventoryActions $inventory = null;
    private ?AlertingEngine $alertingEngine = null;
    private ?MaintenanceService $maintenanceService = null;
    private ?ScopeMatcher $scopeMatcher = null;
    private ?EscalationService $escalationService = null;
    private ?AlertService $alertService = null;
    private ?DependencyService $dependencyService = null;
    private ?StormControl $stormControl = null;
    private ?CheckEvalStore $checkEvalStore = null;
    private ?AlertingActions $alertingActions = null;
    private ?\RivetCore\Rmm\Http\AlertingApi $alertingApi = null;
    private ?PolicyStore $policyStore = null;
    private ?EffectivePolicy $effectivePolicy = null;
    private ?JobExtras $jobExtras = null;
    private ?ScriptService $scriptService = null;
    private ?CustomFieldService $fieldService = null;
    private ?ApprovalService $approvalService = null;
    private ?TargetResolver $targetResolver = null;
    private ?ScriptRunner $scriptRunner = null;
    private ?BulkRunner $bulkRunner = null;
    private ?ScheduleService $scheduleService = null;
    private ?ScheduleRunner $scheduleRunner = null;
    private ?ApprovedRunExecutor $approvedRunExecutor = null;
    private ?AutomationReader $automationReader = null;
    private ?PolicyActions $policyActions = null;
    private ?ScriptActions $scriptActions = null;
    private ?FieldActions $fieldActions = null;
    private ?StarterInstaller $starterInstaller = null;
    private ?StarterActions $starterActions = null;
    private ?StarterApi $starterApi = null;
    private ?\RivetCore\Rmm\Policy\StarterPack\PolicyPackInstaller $policyPackInstaller = null;
    private ?\RivetCore\Rmm\Technician\PolicyPackActions $policyPackActions = null;
    private ?ScheduleGateInterface $scheduleGate = null;
    private ?RemoteSettings $remoteSettings = null;
    private ?TransferService $transferService = null;
    private ?LogRuleService $logRuleService = null;
    private ?LogService $logService = null;
    private ?RemoteActions $remoteActions = null;
    private ?LogActions $logActions = null;
    private ?\RivetCore\Rmm\Http\RemoteApi $remoteApi = null;
    private ?\RivetCore\Rmm\StorageScan\StorageScanService $storageScans = null;
    private ?\RivetCore\Rmm\StorageScan\StorageScanActions $storageScanActions = null;
    private ?PatchPolicyStore $patchPolicies = null;
    private ?PatchScanService $patchScans = null;
    private ?PatchInstallService $patchInstalls = null;
    private ?PatchConfigureService $patchConfigure = null;
    private ?PatchApprovalService $patchApprovals = null;
    private ?PatchComplianceService $patchCompliance = null;
    private ?PatchReader $patchReader = null;
    private ?PatchActions $patchActions = null;
    private ?\RivetCore\Rmm\Http\PatchApi $patchApi = null;
    private ?PatchScheduler $patchScheduler = null;
    private ?PackageSourcePolicyInterface $packageSources = null;
    private ?\RivetCore\Rmm\Deploy\PackageCatalog $packageCatalog = null;
    private ?\RivetCore\Rmm\Deploy\DeployExpectations $deployExpectations = null;
    private ?\RivetCore\Rmm\Deploy\PackageParams $packageParams = null;
    private ?\RivetCore\Rmm\Deploy\HostedFiles $hostedFiles = null;
    private ?\RivetCore\Rmm\AutoInstall\AutoInstallService $autoInstall = null;
    private ?\RivetCore\Rmm\Deploy\DeployService $deployService = null;
    private ?\RivetCore\Rmm\Deploy\DeployApprovalService $deployApprovals = null;
    private ?\RivetCore\Rmm\Deploy\DeployReader $deployReader = null;
    private ?\RivetCore\Rmm\Deploy\DeployActions $deployActions = null;
    private ?\RivetCore\Rmm\Http\DeployApi $deployApi = null;
    private ?\RivetCore\Rmm\Deploy\DeployScheduler $deployScheduler = null;
    private ?ChangeWatchPolicyInterface $changeWatchPolicy = null;
    private ?\RivetCore\Rmm\Change\ChangeSettings $changeSettings = null;
    private ?\RivetCore\Rmm\Change\ChangeRuleService $changeRules = null;
    private ?\RivetCore\Rmm\Change\ChangeService $changeService = null;
    private ?\RivetCore\Rmm\Change\ChangeActions $changeActions = null;
    private ?\RivetCore\Rmm\Http\ChangeApi $changeApi = null;
    private ?\RivetCore\Rmm\Suspension\SuspensionStore $suspensionStore = null;
    private ?\RivetCore\Rmm\Suspension\ExecutionGate $executionGate = null;
    private ?\RivetCore\Rmm\Suspension\SuspensionActions $suspensionActions = null;
    private ?\RivetCore\Audit\AuditService $structuredAudit = null;
    private ?\RivetCore\Rmm\Hypervisor\HypervisorSettings $hypervisorSettings = null;
    private ?\RivetCore\Rmm\Hypervisor\HypervisorAlerts $hypervisorAlerts = null;
    private ?\RivetCore\Rmm\Hypervisor\HypervisorService $hypervisorService = null;
    private ?\RivetCore\Rmm\Hypervisor\HypervisorActions $hypervisorActions = null;
    private ?\RivetCore\Rmm\Http\HypervisorApi $hypervisorApi = null;
    private ?\RivetCore\Rmm\Vuln\VulnService $vulnService = null;
    private ?\RivetCore\Rmm\Vuln\VulnActions $vulnActions = null;
    private ?\RivetCore\Rmm\Http\VulnApi $vulnApi = null;
    private ?\RivetCore\Rmm\Read\ActiveSelection $activeSelection = null;
    private ?\RivetCore\Rmm\Technician\AppDevicesActions $appDevicesActions = null;
    private ?\RivetCore\Rmm\Http\AppDevicesApi $appDevicesApi = null;
    private ?\RivetCore\Rmm\Http\SecurityApi $securityApi = null;
    private ?\RivetCore\Rmm\Http\SecurityIntegrationApi $securityIntegrationApi = null;
    private ?\RivetCore\Rmm\Http\SecurityConfigApi $securityConfigApi = null;
    private ?\RivetCore\Security\ProviderRegistry $securityRegistry = null;
    private ?\RivetCore\Security\ClamAv\ClamAvService $clamAvService = null;
    private ?\RivetCore\Security\Config\ConfigApprovalService $configApprovals = null;
    private ?\RivetCore\Security\Config\ConfigProfileStore $configProfiles = null;
    private ?\RivetCore\Security\Config\ConfigCompanyGuard $configCompanyGuard = null;
    private ?\RivetCore\Security\Config\ConfigAgentDispatcher $configAgent = null;

    /** The control database as the services use it: reports its transactions to {@see WriteBehind}, which holds a PostgreSQL store's history writes until the commit. */
    private readonly DatabaseInterface $tracked;
    private readonly WriteBehind $writeBehind;
    private readonly RmmAuditInterface $audit;
    /** What the services ingest into and read from: the metric sink the edition passed, routed to the store the `rmm_data_store` setting chose ({@see routedMetrics()}). */
    private readonly RmmMetricSinkInterface $metrics;
    /** The metric sink exactly as the edition passed it. */
    private readonly RmmMetricSinkInterface $baseMetrics;
    private readonly RmmEventsInterface $events;

    /**
     * @param array{app_device_sources?:array<string,\RivetCore\Rmm\Read\AppDeviceSource|\Closure():?\RivetCore\Rmm\Read\AppDeviceSource>, vuln_fetcher?:\RivetCore\Rmm\Vuln\Feed\VulnFeedFetcherInterface,binary_dir?:?string,transfer_dir?:?string,instant_dir?:?string,allow_insecure_http?:bool,allow_linux?:bool,host_fallback?:?string,integration_name?:string,installer_prefix?:string,max_upload_bytes?:?int,hosted_max_bytes?:?int,client_label?:string,denial_reasons?:array<string,string>,remote_session_policy?:\RivetCore\Rmm\Contracts\RemoteSessionPolicyStoreInterface,escalation?:RmmEscalationInterface,audit_service?:\RivetCore\Audit\AuditService,threshold_resolver?:ThresholdResolverInterface,cache?:\Psr\SimpleCache\CacheInterface,redis?:\RivetCore\Redis\RedisClientProviderInterface,metric_reader?:RmmMetricReaderInterface,starter_packs?:list<string>,retention_floors?:\RivetCore\Rmm\Settings\RetentionFloorsInterface,postgres?:PostgresConnectionInterface|PostgresConfig|\Closure():(PostgresConnectionInterface|PostgresConfig|null)|null,security_envelope?:\RivetCore\Crypto\EnvelopeInterface,security_roles?:\RivetCore\Security\SecurityRoleResolver,config_company_scope?:\RivetCore\Security\Config\ConfigCompanyScope,wazuh_transport?:\RivetCore\Security\Wazuh\WazuhTransport,wazuh_auto_match_by_name?:bool,wazuh_sync_cooldown?:int,wazuh_request_timeout?:int|float,wazuh_request_total?:int|float,wazuh_slow_memory?:int} $options
     */
    public function __construct(
        private readonly DatabaseInterface $database,
        private readonly ClockInterface $clock,
        private readonly RmmTenancyInterface $tenancy,
        private readonly RmmAssetsInterface $assets,
        private readonly RmmBridgeInterface $bridge,
        private readonly SecretBoxInterface $box,
        ?RmmAuditInterface $audit = null,
        ?RmmMetricSinkInterface $metrics = null,
        private readonly ?RmmModuleStateInterface $state = null,
        private readonly array $options = [],
        private readonly ?JobTypeRegistry $registry = null,
        private readonly ?AccessPolicyInterface $policy = null,
        private readonly ?UrlPolicy $urlPolicy = null,
        ?RmmEventsInterface $events = null,
    ) {
        $this->writeBehind = new WriteBehind();
        $this->tracked = new TrackedDatabase($this->database, $this->writeBehind, $this->structuredAudit());
        $this->audit = $audit ?? new NullRmmAudit();
        $this->baseMetrics = $metrics ?? new NullRmmMetricSink();
        $this->metrics = $this->routedMetrics($this->baseMetrics);
        $this->events = $events ?? new NullRmmEvents();
    }

    /**
     * What this edition calls a client in text a user reads ("client", RivetIT: "department"): option `client_label`, lower case,
     * letters and spaces only (anything else falls back to "client").
     */
    public function clientLabel(): string
    {
        $l = $this->options['client_label'] ?? 'client';

        return preg_match('/^[a-z][a-z ]{0,29}$/D', $l) === 1 ? $l : 'client';
    }

    public function sql(): Sql
    {
        return $this->sql ??= new Sql($this->tracked, $this->clock);
    }

    public function settings(): RmmSettings
    {
        if ($this->settings === null) {
            $this->settings = new RmmSettings($this->sql(), $this->box, $this->bridge, $this->options['integration_name'] ?? RmmProtocol::DEFAULT_INTEGRATION_NAME, $this->options['allow_insecure_http'] ?? false);
            $this->settings->setRetentionFloors($this->options['retention_floors'] ?? null);   // compliance framework minimums (rc.44); absent = unchanged
            // Every change of a mirrored setting rewrites the zero-database state file in the same request.
            $this->settings->onStateChange(function (): void {
                $this->state()->sync();
            });
            // Scale S8: switching the module back on begins a warm start (when the `warm_start_s` limit is set).
            $this->settings->onEnable(function (): void {
                $this->herd()->startWarmStart();
            });
            // Instant delivery switched off: the tickets that are out are refused from now on.
            $this->settings->onInstantOff(function (): void {
                $this->instantDelivery()->dropAll();
            });
        }

        return $this->settings;
    }

    /**
     * Instant job delivery (docs/rmm/INSTANT_JOBS.md, `instant_jobs` switch, default off): its state for a status page. Needs the module option `instant_dir`, the directory
     * the application shares with the always-on process `scripts/rmm-instant-hub.php`.
     */
    public function instantDelivery(): \RivetCore\Rmm\Instant\InstantDelivery
    {
        return $this->instantDelivery ??= new \RivetCore\Rmm\Instant\InstantDelivery($this->options['instant_dir'] ?? null, $this->settings(), $this->sql(), $this->writeBehind);
    }

    /** The effective module switch (state file first, database second), see {@see RmmState}. */
    public function state(): RmmState
    {
        return $this->stateReader ??= new RmmState($this->settings(), $this->sql(), $this->state);
    }

    /**
     * Rewrite the state file from the database (and the edition's kill switch). The edition calls this after IT changes its own flag
     * (RivetMSP: config_core_rmm_enabled), which Core cannot observe; Core calls it itself after every settings change.
     */
    public function syncState(): bool
    {
        return $this->state()->sync();
    }

    public function devices(): DeviceRepository
    {
        return $this->devices ??= new DeviceRepository($this->sql(), $this->settings());
    }

    public function jobs(): JobService
    {
        if ($this->jobs === null) {
            $registry = $this->registry ?? JobTypeRegistry::withDefaults();
            $registry->registerLate(fn (JobTypeRegistry $r) => $this->registerClamAvJobTypes($r));   // decided on first lookup: the check-in of a disabled module reads nothing
            $this->jobs = new JobService($this->sql(), $this->settings(), $registry, $this->eventPublisher(), $this->jobExtras(), $this->deviceState());
            $this->jobs->setAudit($this->audit);   // EXEC-A1-1: refusals reported by agents are audited
            $this->jobs->setExecOutcomes($this->execOutcomes());   // 1.0.0: a script job's reported outcome goes to the execution audit trail at once
            // Execution hardening P2: the emergency suspension of script execution is enforced when a job is created and when it is offered.
            $this->jobs->setExecutionGate($this->executionGate());
            // Instant delivery: tell a connected agent at once that a person queued a job for it (nothing happens while the switch is off).
            $this->jobs->onJobQueued(fn (int $deviceId) => $this->instantDelivery()->signal($deviceId));
            // Phase 4: a finished patch job is applied as soon as its report arrives (the patch services are only built when one does).
            $this->jobs->onJobFinished(function (array $dev, string $jobId, string $type, string $state): void {
                if (PatchProtocol::isPatchJob($type) && $this->settings()->featureOn(PatchProtocol::FEATURE)) {
                    $this->patchJobFinished($dev, $jobId, $type);
                }
                // The storage scan: keep what the device reported (the sub-switch gates the read, not the write: a result that arrives is never lost).
                if ($type === \RivetCore\Rmm\StorageScan\StorageScanProtocol::JOB && $state === 'succeeded' && (int) ($this->settings()->get()['shed_level'] ?? 0) < 2) {
                    $row = $this->sql()->one('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
                    if ($row !== null) {
                        $this->storageScans()->applyJob($dev, $row);
                    }
                }
                // Security: a finished ClamAV job is applied once (device state, findings, quarantine); the housekeeping pass picks up any that is missed here.
                if (str_starts_with($type, 'clamav_') && $this->settings()->featureOn('clamav') && (int) ($this->settings()->get()['shed_level'] ?? 0) < 2) {
                    $row = $this->sql()->one('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
                    if ($row !== null) {
                        $this->clamAv()->applyJob($dev, $row);
                    }
                }
                // Security: the last finished job of a device's configuration batch applies the agent's report to the deployment (or the drift check).
                if (\RivetCore\Security\Config\ConfigAgentJobs::isConfigJob($type) && $this->settings()->featureOn('config_management') && (int) ($this->settings()->get()['shed_level'] ?? 0) < 2) {
                    $this->configAgent()->onJobFinished($dev, $jobId, $type, $state);
                }
                // Phase 5: the same for a finished software job.
                if (DeployProtocol::isDeployJob($type) && $this->settings()->featureOn(DeployProtocol::FEATURE) && (int) ($this->settings()->get()['shed_level'] ?? 0) < 2) {
                    $row = $this->sql()->one('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
                    if ($row !== null) {
                        $this->deployService()->applyJob($dev, $row);
                    }
                }
            });
        }

        return $this->jobs;
    }

    /**
     * @param array<string,mixed> $dev
     */
    private function patchJobFinished(array $dev, string $jobId, string $type): void
    {
        if ((int) ($this->settings()->get()['shed_level'] ?? 0) >= 2) {
            return;   // the housekeeping pass applies it when the load drops
        }
        $row = $this->sql()->one('SELECT * FROM endpoint_agent_jobs WHERE job_id = ?', [$jobId]);
        if ($row === null) {
            return;
        }
        if ($type === PatchProtocol::JOB_SCAN) {
            $this->patchScans()->applyJob($dev, $row);
        } elseif ($type === PatchProtocol::JOB_CONFIGURE) {
            $this->patchConfigure()->applyJob($dev, $row);
        } else {
            $this->patchInstalls()->applyJob($dev, $row);
        }
    }

    // ------------------------------------------------------------------ Phase 4: patch management

    /** Patch policies, their assignments and the rings. */
    public function patchPolicies(): PatchPolicyStore
    {
        return $this->patchPolicies ??= new PatchPolicyStore($this->sql(), $this->tenancy);
    }

    /** Queue a patch scan and apply what a device reports. */
    public function patchScans(): PatchScanService
    {
        return $this->patchScans ??= new PatchScanService($this->sql(), $this->jobs(), $this->devices(), $this->eventPublisher(), $this->patchApprovals(), $this->patchCompliance());
    }

    /** Queue a (gated) patch install and apply its result. */
    public function patchInstalls(): PatchInstallService
    {
        return $this->patchInstalls ??= new PatchInstallService($this->sql(), $this->settings(), $this->jobs(), $this->patchScans(), $this->patchPolicies(), $this->eventPublisher(), $this->patchCompliance(), $this->dataStores()->patchHistory(), $this->activeSelection());
    }

    /** Windows Update control: the policy-driven `patch_configure` job, the reported state and the reconciler. */
    public function patchConfigure(): PatchConfigureService
    {
        return $this->patchConfigure ??= new PatchConfigureService($this->sql(), $this->settings(), $this->jobs(), $this->patchScans(), $this->patchPolicies(), $this->devices(), $this->audit, $this->patchCompliance());
    }

    /** Approve, decline, approval rules and automatic approval. */
    public function patchApprovals(): PatchApprovalService
    {
        return $this->patchApprovals ??= new PatchApprovalService($this->sql(), $this->patchPolicies(), $this->approvals(), $this->eventPublisher(), $this->activeSelection());
    }

    /** The `patch.compliance` and `patch.install_failed` checks. */
    public function patchCompliance(): PatchComplianceService
    {
        return $this->patchCompliance ??= new PatchComplianceService($this->sql(), $this->settings(), $this->checks(), $this->patchPolicies());
    }

    /** Which computers a fleet list counts and a bulk decision acts on: active ones (see {@see \RivetCore\Rmm\Read\ActiveSelection}); archived clients when the tenancy adapter says which. */
    public function activeSelection(): \RivetCore\Rmm\Read\ActiveSelection
    {
        return $this->activeSelection ??= new \RivetCore\Rmm\Read\ActiveSelection($this->tenancy instanceof \RivetCore\Rmm\Contracts\RmmArchivedClientsInterface ? $this->tenancy : null);
    }

    /** Patch reads: one device, the fleet's compliance. */
    public function patchReader(): PatchReader
    {
        return $this->patchReader ??= new PatchReader($this->sql(), $this->settings(), $this->patchPolicies(), $this->tenancy, $this->dataStores()->patchHistory(), $this->patchConfigure(), $this->assets instanceof RmmAssetNamesInterface ? $this->assets : null, $this->activeSelection());
    }

    /** What technicians do with patching (shared by the REST API and the edition's pages). */
    public function patchActions(): PatchActions
    {
        if ($this->patchActions === null) {
            $this->patchActions = new PatchActions($this->devices(), $this->authorizer(), $this->settings(), $this->patchScans(), $this->patchInstalls(), $this->patchApprovals(), $this->patchPolicies(), $this->patchReader(), $this->audit, $this->eventPublisher(), $this->patchConfigure());
            $this->scriptActions()->setPatchActions($this->patchActions);
        }

        return $this->patchActions;
    }

    /** The patch routes (mounted by {@see technicianApi()}). */
    public function patchApi(): \RivetCore\Rmm\Http\PatchApi
    {
        return $this->patchApi ??= new \RivetCore\Rmm\Http\PatchApi($this->patchActions());
    }

    // ------------------------------------------------------------------ change monitoring

    /**
     * Replace the policy that decides what a custom watch (and a reported change) may point at (an edition may want its own rule). The default is
     * {@see \RivetCore\Rmm\Change\ChangeWatchPolicy}; set it before the first use of the module's change-monitoring services.
     */
    public function setChangeWatchPolicy(ChangeWatchPolicyInterface $policy): void
    {
        $this->changeWatchPolicy = $policy;
        $this->changeSettings = null;
        $this->changeService = null;
        $this->changeActions = null;
    }

    /** The change-monitoring settings and the signed configuration an agent receives. */
    public function changeSettings(): \RivetCore\Rmm\Change\ChangeSettings
    {
        if ($this->changeSettings === null) {
            $this->changeSettings = new \RivetCore\Rmm\Change\ChangeSettings($this->sql(), $this->settings(), $this->changeWatchPolicy ??= new \RivetCore\Rmm\Change\ChangeWatchPolicy());
            $this->changeSettings->setRetentionFloors($this->options['retention_floors'] ?? null);
        }

        return $this->changeSettings;
    }

    /** Change rules: a matching change raises an alert through the check evaluator. */
    public function changeRules(): \RivetCore\Rmm\Change\ChangeRuleService
    {
        return $this->changeRules ??= new \RivetCore\Rmm\Change\ChangeRuleService($this->sql(), $this->settings(), $this->checks(), $this->devices(), $this->eventPublisher(), $this->dataStores()->changes());
    }

    /** Recorded changes: ingest, search, the timeline, retention. */
    public function changeService(): \RivetCore\Rmm\Change\ChangeService
    {
        return $this->changeService ??= new \RivetCore\Rmm\Change\ChangeService($this->sql(), $this->changeSettings(), $this->changeRules(), $this->eventPublisher(), $this->dataStores()->changes(), $this->dataStores()->softwareHistory());
    }

    /** Reading changes and managing change monitoring (shared by the REST API and the edition's pages). */
    public function changeActions(): \RivetCore\Rmm\Change\ChangeActions
    {
        return $this->changeActions ??= new \RivetCore\Rmm\Change\ChangeActions($this->devices(), $this->authorizer(), $this->settings(), $this->changeSettings(), $this->changeService(), $this->changeRules(), $this->audit);
    }

    // ------------------------------------------------------------------ hypervisor visibility (Proxmox VE, Hyper-V)

    /** The hypervisor limits (thresholds, intervals) and the signed configuration an agent receives. */
    public function hypervisorSettings(): \RivetCore\Rmm\Hypervisor\HypervisorSettings
    {
        return $this->hypervisorSettings ??= new \RivetCore\Rmm\Hypervisor\HypervisorSettings($this->settings(), new \RivetCore\Rmm\Support\ConfigSequence($this->sql()));
    }

    /** Alerts and events from what a hypervisor host reported (through the check pipeline). */
    public function hypervisorAlerts(): \RivetCore\Rmm\Hypervisor\HypervisorAlerts
    {
        return $this->hypervisorAlerts ??= new \RivetCore\Rmm\Hypervisor\HypervisorAlerts($this->sql(), $this->settings(), $this->checks(), $this->eventPublisher());
    }

    /** Hypervisor ingest: validate a report and store hosts, VMs, storage and the state history; also the retention clean-up. */
    public function hypervisorService(): \RivetCore\Rmm\Hypervisor\HypervisorService
    {
        return $this->hypervisorService ??= new \RivetCore\Rmm\Hypervisor\HypervisorService($this->sql(), $this->settings(), $this->hypervisorAlerts(), $this->dataStores()->hypervisorHistory());
    }

    /** The hypervisor read model: hosts with VM counts, one host, the VM search, one VM with its history. */
    public function hypervisorReader(): \RivetCore\Rmm\Hypervisor\HypervisorReader
    {
        return new \RivetCore\Rmm\Hypervisor\HypervisorReader($this->sql(), $this->settings(), $this->dataStores()->hypervisorHistory());
    }

    /** Asset suggestions for a VM (hints only: the edition links, Core never auto-creates). */
    public function hypervisorLinker(): \RivetCore\Rmm\Hypervisor\HypervisorLinker
    {
        return new \RivetCore\Rmm\Hypervisor\HypervisorLinker($this->sql(), $this->assets);
    }

    /** Reading hypervisors and managing the monitoring (shared by the REST API and the edition's pages). */
    public function hypervisorActions(): \RivetCore\Rmm\Hypervisor\HypervisorActions
    {
        return $this->hypervisorActions ??= new \RivetCore\Rmm\Hypervisor\HypervisorActions($this->sql(), $this->devices(), $this->authorizer(), $this->settings(), $this->hypervisorSettings(), $this->hypervisorReader(),
            $this->hypervisorAlerts(), $this->hypervisorLinker(), $this->audit);
    }

    /** The hypervisor routes (mounted by {@see technicianApi()}). */
    /**
     * Application vulnerability scanning (feed sync, matcher, findings, rules). Off until the `vulnerability_scan` sub-switch is on. The feed downloader is the option
     * `vuln_fetcher` (a {@see \RivetCore\Rmm\Vuln\Feed\VulnFeedFetcherInterface}; tests and proxies supply their own), by default the HTTPS fetcher with its host allow-list.
     */
    public function vulnerabilities(): \RivetCore\Rmm\Vuln\VulnService
    {
        if ($this->vulnService === null) {
            $f = $this->options['vuln_fetcher'] ?? null;
            $this->vulnService = new \RivetCore\Rmm\Vuln\VulnService($this->sql(), $this->settings(), $f instanceof \RivetCore\Rmm\Vuln\Feed\VulnFeedFetcherInterface ? $f : new \RivetCore\Rmm\Vuln\Feed\CurlVulnFeedFetcher());
        }

        return $this->vulnService;
    }

    /** The read model of vulnerability findings (per device, client, fleet; scope aware). */
    public function vulnerabilityReader(): \RivetCore\Rmm\Vuln\VulnReadModel
    {
        return new \RivetCore\Rmm\Vuln\VulnReadModel($this->sql(), $this->settings(), $this->assets instanceof RmmAssetNamesInterface ? $this->assets : null, $this->activeSelection());
    }

    /** Read findings, mute, rescan, sync, import: shared by the REST API and the edition's pages. */
    public function vulnerabilityActions(): \RivetCore\Rmm\Vuln\VulnActions
    {
        return $this->vulnActions ??= new \RivetCore\Rmm\Vuln\VulnActions($this->devices(), $this->authorizer(), $this->settings(), $this->vulnerabilities(), $this->vulnerabilityReader(), $this->audit, $this->sql());
    }

    public function vulnApi(): \RivetCore\Rmm\Http\VulnApi
    {
        return $this->vulnApi ??= new \RivetCore\Rmm\Http\VulnApi($this->vulnerabilityActions());
    }

    // ------------------------------------------------------------------ Security wiring (docs/modules/security-api.md)

    private function securityAudit(): \RivetCore\Security\SecurityAudit
    {
        return new \RivetCore\Security\SecurityAudit($this->structuredAudit());
    }

    /** The secret envelope of the Security integrations (option `security_envelope`); null without one, and then integrations and Wazuh are unavailable (501), ClamAV is not affected. */
    private function securityEnvelope(): ?\RivetCore\Crypto\EnvelopeInterface
    {
        $e = $this->options['security_envelope'] ?? null;

        return $e instanceof \RivetCore\Crypto\EnvelopeInterface ? $e : null;
    }

    public function securityIntegrations(): ?\RivetCore\Security\SecurityIntegrationStore
    {
        $env = $this->securityEnvelope();

        return $env === null ? null : new \RivetCore\Security\SecurityIntegrationStore($this->sql(), $env, $this->securityAudit(), $this->policy, ($r = $this->options['security_roles'] ?? null) instanceof \RivetCore\Security\SecurityRoleResolver ? $r : null);
    }

    public function securityFindings(): \RivetCore\Security\SecurityFindingStore
    {
        return new \RivetCore\Security\SecurityFindingStore($this->sql(), $this->securityAudit(), $this->policy);
    }

    /** Device state as the caller sees it: with the edition's policy. */
    public function securityDeviceStates(): \RivetCore\Security\SecurityDeviceStateStore
    {
        return new \RivetCore\Security\SecurityDeviceStateStore($this->sql(), $this->policy);
    }

    /** Only the providers whose switches are on are registered (and {@see \RivetCore\Security\ProviderRegistry::enabled()} applies the switch rules again on every use). */
    public function securityProviders(): \RivetCore\Security\ProviderRegistry
    {
        if ($this->securityRegistry === null) {
            $r = new \RivetCore\Security\ProviderRegistry();
            if ($this->settings()->featureOn('clamav')) {
                // The provider answers for Core, so its state store has no access policy.
                $r->register(new \RivetCore\Security\ClamAv\ClamAvProvider($this->sql(), new \RivetCore\Security\SecurityDeviceStateStore($this->sql())));
            }
            $wazuh = $this->settings()->featureOn('wazuh') ? $this->wazuhProvider() : null;
            if ($wazuh !== null) {
                $r->register($wazuh);
            }
            $this->securityRegistry = $r;
        }

        return $this->securityRegistry;
    }

    private ?\RivetCore\Security\Wazuh\WazuhProvider $wazuhProviderObj = null;
    private ?\RivetCore\Security\Wazuh\WazuhProvider $wazuhProviderSyncObj = null;

    private function wazuhResolver(): ?\RivetCore\Security\Wazuh\WazuhConnectionResolver
    {
        $store = $this->securityIntegrations();

        // Reads as the system (no actor): the connection of a client is resolved for a request that was already authorized.
        return $store === null ? null : new \RivetCore\Security\Wazuh\StoreWazuhConnectionResolver(new \RivetCore\Security\SecurityIntegrationStore($this->sql(), $this->securityEnvelope() ?? throw new \LogicException('no envelope'), $this->securityAudit()));
    }

    /**
     * `$budgeted` is the transport of a page request: option `wazuh_request_timeout` (seconds in total for everything the request asks of the manager and the
     * Indexer, per manager or Indexer address, bounds 0.2 to 30, default 5), `wazuh_request_total` (the cap for the whole request over all addresses, default 20, at
     * least the per-address limit, at most 60) and `wazuh_slow_memory` (seconds a manager that did not answer in time is not asked again, 0 to 600, default 60; 0 = no
     * memory); not per connection. The scheduled sync, "sync now", the sync by hand, accepting a rebuild and linking a computer by hand are not budgeted (they keep the transport's own, longer limit; {@see WazuhManagement::longClient()}).
     */
    private function wazuhTransport(bool $budgeted = false): \RivetCore\Security\Wazuh\WazuhTransport
    {
        $t = $this->options['wazuh_transport'] ?? null;
        $inner = $t instanceof \RivetCore\Security\Wazuh\WazuhTransport ? $t : new \RivetCore\Security\Wazuh\CurlWazuhTransport($this->urlPolicy ?? new UrlPolicy(false));
        if (!$budgeted) {
            return $inner;
        }
        $limit = $this->options['wazuh_request_timeout'] ?? 5;
        $remember = $this->options['wazuh_slow_memory'] ?? 60;
        $own = max(0.2, min(30.0, (float) $limit));
        $total = max($own, min(60.0, (float) ($this->options['wazuh_request_total'] ?? 20)));

        return new \RivetCore\Security\Wazuh\BudgetedWazuhTransport(
            $inner,
            $own,
            new \RivetCore\Security\Wazuh\WazuhSlowMemory($this->sql()),
            max(0, min(600, $remember)),
            $total,
        );
    }

    /** @param bool $budgeted true (the default) for a page request: it waits at most `wazuh_request_timeout` seconds in total; the sync passes false */
    public function wazuhProvider(bool $budgeted = true): ?\RivetCore\Security\Wazuh\WazuhProvider
    {
        $res = $this->wazuhResolver();
        if ($res !== null && !$budgeted) {
            return $this->wazuhProviderSyncObj ??= new \RivetCore\Security\Wazuh\WazuhProvider($res, $this->wazuhTransport(), new \RivetCore\Security\Wazuh\SqlWazuhDeviceDirectory($this->sql()), $this->clock, null, new \RivetCore\Security\Wazuh\WazuhLinkStore($this->sql()), new \RivetCore\Security\Wazuh\Packages\PackageSummary($this->sql()));
        }

        return $res === null ? null : ($this->wazuhProviderObj ??= new \RivetCore\Security\Wazuh\WazuhProvider($res, $this->wazuhTransport(true), new \RivetCore\Security\Wazuh\SqlWazuhDeviceDirectory($this->sql()), $this->clock, null, new \RivetCore\Security\Wazuh\WazuhLinkStore($this->sql()), new \RivetCore\Security\Wazuh\Packages\PackageSummary($this->sql())));
    }

    /** @param bool $asSystem true for the scheduled pass: no acting user, so no policy question (the sync was authorized when the integration was saved) */
    public function wazuhManagement(bool $asSystem = false, ?bool $budgeted = null): ?\RivetCore\Security\Wazuh\WazuhManagement
    {
        $res = $this->wazuhResolver();
        if ($res === null) {
            return null;
        }
        $settings = $this->settings();

        return new \RivetCore\Security\Wazuh\WazuhManagement($res, $this->wazuhTransport($budgeted ?? !$asSystem), new \RivetCore\Security\Wazuh\SqlWazuhDeviceDirectory($this->sql()), $this->securityAudit(), $asSystem ? null : $this->policy, static fn (string $f): bool => $settings->featureOn($f), new \RivetCore\Security\Wazuh\WazuhSyncStateStore($this->sql()),
            new \RivetCore\Security\Wazuh\WazuhLinkStore($this->sql(), $this->securityAudit()), ($this->options['wazuh_auto_match_by_name'] ?? false) === true,
            ($r = $this->options['security_roles'] ?? null) instanceof \RivetCore\Security\SecurityRoleResolver ? $r : null, new \RivetCore\Security\Wazuh\WazuhAgentSnapshotStore($this->sql()), new \RivetCore\Security\Wazuh\WazuhSlowMemory($this->sql()), $this->wazuhTransport(false));
    }

    /**
     * The Wazuh sync, the one the scheduler runs: {@see \RivetCore\Security\Wazuh\WazuhScheduledSync::syncConnection()} syncs one connection now (client 0: the
     * company-wide connection) with the same steps as the cron. Built with the edition's policy, so a user is checked; `$asSystem` is for the scheduled pass.
     */
    public function wazuhSync(bool $asSystem = false): ?\RivetCore\Security\Wazuh\WazuhScheduledSync
    {
        $m = $this->wazuhManagement($asSystem, false);   // a sync keeps the longer limit, also when a person starts it
        $p = $this->wazuhProvider(false);

        return $m === null || $p === null ? null : new \RivetCore\Security\Wazuh\WazuhScheduledSync($this->sql(), $m, $p, $this->securityFindings(), new \RivetCore\Security\Wazuh\WazuhSyncStateStore($this->sql()), max(0, (int) ($this->options['wazuh_sync_cooldown'] ?? \RivetCore\Security\Wazuh\WazuhScheduledSync::MANUAL_COOLDOWN_SECONDS)), new \RivetCore\Security\Wazuh\Packages\PackageSync(new \RivetCore\Security\Wazuh\Packages\PackageStore($this->sql())));
    }

    /**
     * The result of the last Wazuh sync of a client (client 0: the company-wide connection) as `$actorUserId` may see it, or null when none is stored or the `wazuh` switch
     * is off. Needs `security.view` on the client; a client that uses the company-wide connection gets only its own numbers (see {@see \RivetCore\Security\Wazuh\WazuhManagement::syncState()}).
     *
     * @return array{scope:string,client_id:int,last_attempt_at:string,last_success_at:?string,agents_total:?int,agents_matched:?int,agents_ambiguous:?int,agents_unmatched:?int,findings_read:?int,last_error:?string}|null
     * @throws \RivetCore\Contracts\AccessDenied
     */
    public function wazuhSyncState(?int $actorUserId, int $clientId): ?array
    {
        return $this->wazuhManagement()?->syncState($actorUserId, $clientId);
    }

    /** The ClamAV job types exist only while the `clamav` switch is on (a server that never turns it on has exactly the job types it had). */
    private function registerClamAvJobTypes(JobTypeRegistry $registry): void
    {
        if (!$registry->has(\RivetCore\Security\ClamAv\ClamAvProtocol::JOB_STATUS) && $this->settings()->featureOn('clamav')) {
            \RivetCore\Security\ClamAv\ClamAvJobTypes::register($registry);
        }
        // Configuration management: sec_config_apply and sec_config_hash exist only while the `config_management` switch is on.
        if (!$registry->has(\RivetCore\Security\Config\ConfigAgentJobs::JOB_APPLY)) {
            \RivetCore\Security\Config\ConfigAgentJobs::register($registry, \RivetCore\Security\Config\ConfigGate::fromSettings($this->settings()));
        }
    }

    /** The ClamAV service (queues jobs, applies reports). The job types it queues exist only while the `clamav` switch is on. */
    public function clamAv(): \RivetCore\Security\ClamAv\ClamAvService
    {
        $this->registerClamAvJobTypes($this->jobs()->registry());   // the switch may have been turned on after the job service was built

        return $this->clamAvService ??= new \RivetCore\Security\ClamAv\ClamAvService($this->sql(), $this->jobs(), $this->settings(), $this->securityFindings(), new \RivetCore\Security\SecurityDeviceStateStore($this->sql()),
            new \RivetCore\Security\ClamAv\QuarantineStore($this->sql(), $this->securityAudit()), $this->securityAudit(), $this->policy, $this->eventPublisher(), $this->bridge);
    }

    private function securityScheduler(): \RivetCore\Security\SecurityScheduler
    {
        $devices = fn (int $id): ?array => $this->devices()->find($id);

        return new \RivetCore\Security\SecurityScheduler(
            $this->sql(),
            $this->settings(),
            fn () => $this->clamAv(),
            fn () => new \RivetCore\Security\ClamAv\ClamAvScheduler($this->sql(), $this->settings(), $this->clamAv(), $this->policy),
            fn () => new \RivetCore\Security\SecurityHealthMonitor($this->sql(), $this->settings(), $this->securityProviders(), new \RivetCore\Security\SecurityProviderHealthStore($this->sql())),
            fn () => new \RivetCore\Security\SecurityAlerter($this->sql(), $this->settings(), $this->bridge, $this->eventPublisher()),
            fn (): ?\RivetCore\Security\Wazuh\WazuhScheduledSync => $this->wazuhSync(true),
            $devices,
            fn (int $client): int => $this->configDeployments()->releaseDue($client),
            fn () => $this->configAgent(),
        );
    }

    /**
     * The host's company-wide configuration scope (host option `config_company_scope`, a {@see \RivetCore\Security\Config\ConfigCompanyScope}); null when the
     * host passes none, which is the default and keeps company-wide profiles switched off.
     */
    public function configCompany(): ?\RivetCore\Security\Config\ConfigCompanyScope
    {
        $c = $this->options['config_company_scope'] ?? null;
        if (!$c instanceof \RivetCore\Security\Config\ConfigCompanyScope) {
            return null;
        }

        // "all departments" is also judged by Core's own tenancy: only an unrestricted person counts (see ConfigCompanyGuard)
        return $this->configCompanyGuard ??= new \RivetCore\Security\Config\ConfigCompanyGuard($c, fn (int $userId): ?array => $this->authorizer()->visibleClientIds($userId));
    }

    public function configApprovals(): \RivetCore\Security\Config\ConfigApprovalService
    {
        return $this->configApprovals ??= new \RivetCore\Security\Config\ConfigApprovalService($this->sql(), \RivetCore\Security\Config\ConfigGate::fromSettings($this->settings()), $this->securityAudit(), $this->policy, $this->configCompany());
    }

    public function configProfiles(): \RivetCore\Security\Config\ConfigProfileStore
    {
        return $this->configProfiles ??= new \RivetCore\Security\Config\ConfigProfileStore($this->sql(), $this->securityProviders(), $this->configApprovals(), \RivetCore\Security\Config\ConfigGate::fromSettings($this->settings()), $this->securityAudit(), $this->policy, $this->configCompany());
    }

    public function configDeployments(): \RivetCore\Security\Config\ConfigDeploymentService
    {
        $sql = $this->sql();
        // Core has no device table of its own here: a device belongs to the client when its endpoint row says so.
        $scope = static function (int $client, array $ids) use ($sql): array {
            if ($ids === []) {
                return [];
            }
            $rows = $sql->all('SELECT device_id FROM endpoint_agent_devices WHERE client_id = ? AND revoked_at IS NULL AND retired_at IS NULL AND device_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', [$client, ...array_map('intval', $ids)]);

            return array_map(static fn (array $r): int => (int) $r['device_id'], $rows);
        };

        // What a site, group or operating system layer is matched against: the device's location, its groups (directly or through a tag of the group) and its OS.
        $context = static function (int $client, array $ids) use ($sql): array {
            if ($ids === []) {
                return [];
            }
            $ids = array_map('intval', $ids);
            $in = implode(',', array_fill(0, count($ids), '?'));
            $out = [];
            foreach ($sql->all("SELECT device_id, location_id, os FROM endpoint_agent_devices WHERE client_id = ? AND device_id IN ($in)", [$client, ...$ids]) as $r) {
                $out[(int) $r['device_id']] = ['os' => (string) $r['os']] + ((int) $r['location_id'] > 0 ? ['site_id' => (int) $r['location_id']] : []) + ['group_ids' => []];
            }
            $groups = $sql->all("SELECT gd.device_id, gd.group_id FROM rmm_group_devices gd WHERE gd.device_id IN ($in)
                UNION SELECT dt.device_id, gt.group_id FROM rmm_group_tags gt JOIN rmm_device_tags dt ON dt.tag_id = gt.tag_id WHERE dt.device_id IN ($in)", [...$ids, ...$ids]);
            foreach ($groups as $g) {
                if (isset($out[(int) $g['device_id']])) {
                    $out[(int) $g['device_id']]['group_ids'][] = (int) $g['group_id'];
                }
            }

            return $out;
        };

        return new \RivetCore\Security\Config\ConfigDeploymentService($sql, $this->configProfiles(), $this->configApprovals(), $this->securityProviders(), $scope, \RivetCore\Security\Config\ConfigGate::fromSettings($this->settings()), $this->securityAudit(), $this->policy, $context, $this->configCompany());
    }

    /** Queues the agent jobs of configuration deployments and drift checks and applies what the agents report (see {@see \RivetCore\Security\Config\ConfigAgentDispatcher}). */
    public function configAgent(): \RivetCore\Security\Config\ConfigAgentDispatcher
    {
        return $this->configAgent ??= new \RivetCore\Security\Config\ConfigAgentDispatcher(
            $this->sql(),
            \RivetCore\Security\Config\ConfigGate::fromSettings($this->settings()),
            $this->jobs(),
            $this->configProfiles(),
            $this->configDeployments(),
            $this->configDrift(),
            fn (int $id): ?array => $this->devices()->find($id),
            $this->securityAudit(),
            fn (int $id): array => \RivetCore\Rmm\Device\DeviceState::capabilitiesOf($this->deviceState()->get($id)),
        );
    }

    public function configDrift(): \RivetCore\Security\Config\ConfigDriftDetector
    {
        return new \RivetCore\Security\Config\ConfigDriftDetector($this->sql(), \RivetCore\Security\Config\ConfigGate::fromSettings($this->settings()), $this->securityAudit(), $this->policy, $this->configCompany());
    }

    private function securityHttp(): \RivetCore\Rmm\Http\SecurityHttp
    {
        return new \RivetCore\Rmm\Http\SecurityHttp($this->authorizer(), $this->settings(), $this->policy ?? throw new \LogicException('The Security routes need an AccessPolicyInterface.'));
    }

    /** Integrations, findings, device state, ClamAV and Wazuh routes (mounted by {@see technicianApi()}; 404 while their switch is off). */
    public function securityIntegrationApi(): \RivetCore\Rmm\Http\SecurityIntegrationApi
    {
        return $this->securityIntegrationApi ??= new \RivetCore\Rmm\Http\SecurityIntegrationApi(
            $this->securityHttp(),
            $this->settings(),
            $this->devices(),
            $this->sql(),
            fn () => $this->securityProviders(),
            fn () => $this->securityIntegrations(),
            fn () => $this->securityFindings(),
            fn () => $this->securityDeviceStates(),
            fn () => $this->clamAv(),
            fn () => new \RivetCore\Security\ClamAv\QuarantineStore($this->sql(), $this->securityAudit(), $this->policy),
            fn () => $this->wazuhManagement(),
            ($r = $this->options['security_roles'] ?? null) instanceof \RivetCore\Security\SecurityRoleResolver ? $r : null,
            fn () => $this->wazuhSync(),
            fn () => $this->wazuhPackageReader(),
        );
    }

    /**
     * The "apps to update" list of the Wazuh-linked computers (stored data only; `null` while the `wazuh` switch is off). It also answers `endpoint_devices/app_devices?kind=wazuh`
     * ({@see \RivetCore\Rmm\Read\AppDeviceSource}): an edition hands it over as the option `app_device_sources` (`['wazuh' => fn () => $module->wazuhPackageReader()]`).
     */
    public function wazuhPackageReader(): ?\RivetCore\Security\Wazuh\Packages\WazuhPackageReader
    {
        return $this->settings()->featureOn('wazuh')
            ? new \RivetCore\Security\Wazuh\Packages\WazuhPackageReader(
                $this->sql(),
                $this->policy,
                5000,
                $this->activeSelection(),
                $this->assets instanceof RmmAssetNamesInterface ? $this->assets : null,
                fn (): string => $this->sql()->utcAt(-(int) $this->settings()->get()['offline_after_s']),
            )
            : null;
    }

    /** Configuration management routes (`security_config/...`; 404 while `config_management` is off). */
    public function securityConfigApi(): \RivetCore\Rmm\Http\SecurityConfigApi
    {
        $roles = $this->options['security_roles'] ?? null;

        return $this->securityConfigApi ??= new \RivetCore\Rmm\Http\SecurityConfigApi($this->securityHttp(), $this->configProfiles(), $this->configApprovals(), $this->configDeployments(), $this->configDrift(),
            $roles instanceof \RivetCore\Security\SecurityRoleResolver ? $roles : null, $this->configAgent(), $this->configCompany());
    }

    /** The read-only Security dashboard routes (mounted by {@see technicianApi()}; they answer 404 while the `security_config` switch is off). */
    public function securityApi(): \RivetCore\Rmm\Http\SecurityApi
    {
        return $this->securityApi ??= new \RivetCore\Rmm\Http\SecurityApi($this->authorizer(), new \RivetCore\Security\SecurityOverviewService($this->sql(), $this->policy), $this->settings(), $this->devices());
    }

    public function hypervisorApi(): \RivetCore\Rmm\Http\HypervisorApi
    {
        return $this->hypervisorApi ??= new \RivetCore\Rmm\Http\HypervisorApi($this->hypervisorActions());
    }

    /** The change-monitoring routes (mounted by {@see technicianApi()}). */
    public function changeApi(): \RivetCore\Rmm\Http\ChangeApi
    {
        return $this->changeApi ??= new \RivetCore\Rmm\Http\ChangeApi($this->changeActions());
    }

    // ------------------------------------------------------------------ Phase 5: software deployment

    /**
     * Replace the policy that decides where an installer may be downloaded from (an edition may want its own rule). The default is the administrator's list of host
     * names ({@see \RivetCore\Rmm\Deploy\AllowedHostsPolicy}); set it before the first use of the module's deployment services.
     */
    public function setPackageSourcePolicy(PackageSourcePolicyInterface $policy): void
    {
        $this->packageSources = $policy;
        $this->packageCatalog = null;
        $this->deployService = null;
        $this->deployActions = null;
    }

    /** The package catalog, its versions and the allowed download hosts. */
    public function packageCatalog(): \RivetCore\Rmm\Deploy\PackageCatalog
    {
        if ($this->packageCatalog === null) {
            $sql = $this->sql();
            $this->packageSources ??= new \RivetCore\Rmm\Deploy\AllowedHostsPolicy(static function () use ($sql): array {
                return array_map(static fn (array $r): string => (string) $r['host'], $sql->all('SELECT host FROM rmm_software_hosts'));
            });
            $this->packageCatalog = new \RivetCore\Rmm\Deploy\PackageCatalog($sql, $this->packageSources);
        }

        return $this->packageCatalog;
    }

    /** What the assignments say each device should have. */
    public function deployExpectations(): \RivetCore\Rmm\Deploy\DeployExpectations
    {
        return $this->deployExpectations ??= new \RivetCore\Rmm\Deploy\DeployExpectations($this->sql(), $this->packageCatalog(), $this->patchPolicies());
    }

    /** Queue software jobs and apply their results. */
    public function deployService(): \RivetCore\Rmm\Deploy\DeployService
    {
        if ($this->deployService === null) {
            $this->deployService = new \RivetCore\Rmm\Deploy\DeployService($this->sql(), $this->settings(), $this->jobs(), $this->packageCatalog(), $this->deployExpectations(), $this->eventPublisher(), $this->packageParams(), $this->hostedFiles(), $this->dataStores()->deploymentHistory());
            // The result of an install job also settles the matching row of "install apps when the agent installs".
            $this->deployService->onInstallApplied(function (int $deviceId, int $packageId, array $parsed, string $mode, bool $lost): void {
                /** @var array{ok:bool,result:string,code:string,detail:string,version:string,reboot_required:bool} $parsed */
                $this->autoInstall()->onInstallResult($deviceId, $packageId, $parsed, $mode, $lost);
            });
        }

        return $this->deployService;
    }

    /** Vendor parameter values of packages, sealed with the edition's SecretBox (never returned by any read). */
    public function packageParams(): \RivetCore\Rmm\Deploy\PackageParams
    {
        return $this->packageParams ??= new \RivetCore\Rmm\Deploy\PackageParams($this->sql(), $this->box, $this->packageCatalog());
    }

    /** Installer files uploaded to the server (option `binary_dir`, subdirectory `hosted`; option `hosted_max_bytes` caps one file, default 512 MiB). */
    public function hostedFiles(): \RivetCore\Rmm\Deploy\HostedFiles
    {
        return $this->hostedFiles ??= new \RivetCore\Rmm\Deploy\HostedFiles($this->sql(), $this->updates(), $this->audit, $this->options['binary_dir'] ?? null, $this->options['hosted_max_bytes'] ?? null);
    }

    /**
     * The device-facing download of a hosted installer (`GET /api/v1/agent_software/{job_id}/{secret}`); the edition mounts it next to the other device routes.
     *
     * @param \Closure(string,int,int):bool $rateLimit (bucket, limit, windowSeconds): true when within budget
     */
    public function hostedFileApi(\Closure $rateLimit): \RivetCore\Rmm\Http\HostedFileApi
    {
        return new \RivetCore\Rmm\Http\HostedFileApi($this->hostedFiles(), $this->settings(), $rateLimit, $this->options['allow_insecure_http'] ?? false);
    }

    /** Two-person approval of software runs and assignments. */
    public function deployApprovals(): \RivetCore\Rmm\Deploy\DeployApprovalService
    {
        if ($this->deployApprovals === null) {
            $this->deployApprovals = new \RivetCore\Rmm\Deploy\DeployApprovalService($this->sql(), $this->approvals(), $this->deployService(), $this->deployExpectations(), $this->devices(), $this->packageCatalog());
            $this->deployApprovals->setActive($this->activeSelection());
            $this->deployApprovals->setClientLabel($this->clientLabel());
        }

        return $this->deployApprovals;
    }

    /** Deployment reads: one device, the fleet report. */
    public function deployReader(): \RivetCore\Rmm\Deploy\DeployReader
    {
        return $this->deployReader ??= new \RivetCore\Rmm\Deploy\DeployReader($this->sql(), $this->settings(), $this->dataStores()->deploymentHistory());
    }

    /** What technicians do with software deployment (shared by the REST API and the edition's pages). */
    public function deployActions(): \RivetCore\Rmm\Deploy\DeployActions
    {
        if ($this->deployActions === null) {
            $this->deployActions = new \RivetCore\Rmm\Deploy\DeployActions($this->devices(), $this->authorizer(), $this->settings(), $this->sql(), $this->packageCatalog(), $this->deployService(), $this->deployExpectations(),
                $this->deployApprovals(), $this->deployReader(), $this->audit, $this->tenancy);
            $this->scriptActions()->setDeployActions($this->deployActions);
        }

        return $this->deployActions;
    }

    /** The software routes (mounted by {@see technicianApi()}). */
    public function deployApi(): \RivetCore\Rmm\Http\DeployApi
    {
        return $this->deployApi ??= new \RivetCore\Rmm\Http\DeployApi($this->deployActions());
    }

    /** The software work of the housekeeping pass. */
    public function deployScheduler(): \RivetCore\Rmm\Deploy\DeployScheduler
    {
        if ($this->deployScheduler === null) {
            $this->deployScheduler = new \RivetCore\Rmm\Deploy\DeployScheduler($this->sql(), $this->settings(), $this->devices(), $this->deployService(), $this->deployExpectations(),
                $this->scheduleGate ?? new MaintenanceScheduleGate($this->maintenance(), $this->settings()), $this->autoInstall(), $this->hostedFiles(), $this->dataStores()->deploymentHistory());
            $this->deployScheduler->setActive($this->activeSelection(), $this->audit);
            $this->deployScheduler->setClientLabel($this->clientLabel());
        }

        return $this->deployScheduler;
    }

    /** What technicians and administrators do with auto-install (shared by the REST API and the edition's pages). */
    public function autoInstallActions(): \RivetCore\Rmm\AutoInstall\AutoInstallActions
    {
        return new \RivetCore\Rmm\AutoInstall\AutoInstallActions($this->devices(), $this->authorizer(), $this->settings(), $this->packageCatalog(), $this->packageParams(), $this->hostedFiles(), $this->autoInstall(), $this->audit);
    }

    public function autoInstallApi(): \RivetCore\Rmm\Http\AutoInstallApi
    {
        return new \RivetCore\Rmm\Http\AutoInstallApi($this->autoInstallActions(), $this->hostedFiles()->maxBytes());
    }

    /** Install apps when the agent installs: auto-install policies, installer-time selection, planning at enrollment, the per-device app status. */
    public function autoInstall(): \RivetCore\Rmm\AutoInstall\AutoInstallService
    {
        if ($this->autoInstall === null) {
            $this->autoInstall = new \RivetCore\Rmm\AutoInstall\AutoInstallService($this->sql(), $this->settings(), $this->deployService(), $this->packageCatalog(), $this->deployExpectations(), $this->packageParams(),
                $this->deployApprovals(), $this->tenancy, $this->audit);
            $this->autoInstall->setActive($this->activeSelection());
            $this->autoInstall->setClientLabel($this->clientLabel());
        }

        return $this->autoInstall;
    }

    /** The patch work of the housekeeping pass. */
    public function patchScheduler(): PatchScheduler
    {
        if ($this->patchScheduler === null) {
            $this->patchScheduler = new PatchScheduler($this->sql(), $this->settings(), $this->devices(), $this->patchScans(), $this->patchInstalls(), $this->patchApprovals(), $this->patchCompliance(), $this->patchPolicies(), $this->maintenance(),
                $this->scheduleGate ?? new MaintenanceScheduleGate($this->maintenance(), $this->settings()), $this->dataStores()->patchHistory(), $this->patchConfigure(), $this->activeSelection());
            $this->patchScheduler->setAudit($this->audit);
            $this->patchScheduler->setClientLabel($this->clientLabel());
        }

        return $this->patchScheduler;
    }

    public function checks(): CheckEvaluator
    {
        return $this->checks ??= new CheckEvaluator($this->sql(), $this->settings(), $this->bridge, $this->devices(), $this->eventPublisher(), $this->alertingEngine(), $this->dataStores()->checkHistory());
    }

    // ------------------------------------------------------------------ Phases 6 and 8: remote tools and log collection

    /** The remote-tools row: allowed transfer folders, log sources and the caps on both. */
    public function remoteSettings(): RemoteSettings
    {
        if ($this->remoteSettings === null) {
            $this->remoteSettings = new RemoteSettings($this->sql());
            $this->remoteSettings->setRetentionFloors($this->options['retention_floors'] ?? null);
            $this->remoteSettings->setAudit($this->audit);
        }

        return $this->remoteSettings;
    }

    /**
     * File transfer between devices and the server. Needs a storage folder: option `transfer_dir`, else `<binary_dir>/transfers`; with neither, transfers answer
     * 409 `not_configured` and nothing is stored.
     */
    public function transfers(): TransferService
    {
        $dir = $this->options['transfer_dir'] ?? (isset($this->options['binary_dir']) && $this->options['binary_dir'] !== '' ? rtrim($this->options['binary_dir'], '/\\') . '/transfers' : null);

        return $this->transferService ??= new TransferService($this->sql(), $this->remoteSettings(), $this->jobs(), $dir, $this->audit, $this->eventPublisher());
    }

    /** Log rules: a match raises an alert through the check evaluator (and so through the Phase 3 alerting engine). */
    public function logRules(): LogRuleService
    {
        return $this->logRuleService ??= new LogRuleService($this->sql(), $this->settings(), $this->checks(), $this->devices(), $this->eventPublisher(), $this->dataStores()->logs());
    }

    /** Collected logs: ingest, search, retention. */
    public function logService(): LogService
    {
        return $this->logService ??= new LogService($this->sql(), $this->remoteSettings(), $this->logRules(), $this->dataStores()->logs());
    }

    /** Service and process managers, file transfer, Mesh view information and the remote-tools settings (shared by the REST API and the edition's pages). */
    public function remoteActions(): RemoteActions
    {
        return $this->remoteActions ??= new RemoteActions($this->sql(), $this->devices(), $this->authorizer(), $this->settings(), $this->jobs(), $this->transfers(), $this->remoteSettings(), $this->mesh(), $this->audit, $this->meshAgentSettings(), $this->meshAgents(), $this->targets(), $this->consoleSettings(), $this->meshVerifySettings());
    }

    /** Reading collected logs and managing log rules. */
    public function logActions(): LogActions
    {
        return $this->logActions ??= new LogActions($this->devices(), $this->authorizer(), $this->logService(), $this->logRules(), $this->audit);
    }

    /** The storage scan (Storage tab): queue scans, keep the last two results per device, run the weekly schedule. Off until the `storage_scan` sub-switch is on. */
    public function storageScans(): \RivetCore\Rmm\StorageScan\StorageScanService
    {
        return $this->storageScans ??= new \RivetCore\Rmm\StorageScan\StorageScanService($this->sql(), $this->settings(), $this->jobs(), $this->devices(), $this->deviceState(), $this->audit);
    }

    /** The Storage tab of a device and the scan-now / client-policy actions (shared by the REST API and the edition's pages). */
    public function storageScanActions(): \RivetCore\Rmm\StorageScan\StorageScanActions
    {
        return $this->storageScanActions ??= new \RivetCore\Rmm\StorageScan\StorageScanActions($this->devices(), $this->authorizer(), $this->settings(), $this->storageScans(),
            new \RivetCore\Rmm\StorageScan\StorageScanReader($this->sql(), $this->storageScans(), $this->metricReader(), $this->deviceState()), $this->audit);
    }

    /** The remote-tools, log and storage routes (mounted by {@see technicianApi()}). */
    public function remoteApi(): \RivetCore\Rmm\Http\RemoteApi
    {
        if ($this->remoteApi === null) {
            $this->remoteApi = new \RivetCore\Rmm\Http\RemoteApi($this->remoteActions(), $this->logActions(), $this->technician());
            $this->remoteApi->setStorage($this->storageScanActions());
        }

        return $this->remoteApi;
    }

    // ------------------------------------------------------------------ Phase 3: alerting

    /** Threshold tiers, flap dampening, maintenance, dependency and storm control behind the check evaluator (active only while the `alerting` sub-switch is on). */
    public function alertingEngine(): AlertingEngine
    {
        return $this->alertingEngine ??= new AlertingEngine($this->settings(), $this->checkEval(), $this->options['threshold_resolver'] ?? new DefaultThresholdResolver(),
            $this->maintenance(), $this->dependencies(), $this->storm(), $this->alerts());
    }

    /** Per-check threshold and flap state, and the per-device threshold override. */
    public function checkEval(): CheckEvalStore
    {
        return $this->checkEvalStore ??= new CheckEvalStore($this->sql());
    }

    public function scopes(): ScopeMatcher
    {
        return $this->scopeMatcher ??= new ScopeMatcher($this->sql());
    }

    /** Maintenance windows and the "which windows are open for this device" lookup (also for the Phase 2 scheduler). */
    public function maintenance(): MaintenanceService
    {
        return $this->maintenanceService ??= new MaintenanceService($this->sql(), $this->eventPublisher(), $this->scopes());
    }

    /** Escalation policies and the escalation clock. */
    public function escalation(): EscalationService
    {
        return $this->escalationService ??= new EscalationService($this->sql(), $this->settings(), $this->scopes(), $this->maintenance(), $this->options['escalation'] ?? new NullRmmEscalation(), $this->eventPublisher());
    }

    /** The alert lifecycle record: acknowledge, resolve, list, group. */
    public function alerts(): AlertService
    {
        return $this->alertService ??= new AlertService($this->sql(), $this->settings(), $this->bridge, $this->escalation(), $this->options['escalation'] ?? new NullRmmEscalation(), $this->eventPublisher());
    }

    /** Device parent links for dependency suppression. */
    public function dependencies(): DependencyService
    {
        return $this->dependencyService ??= new DependencyService($this->sql(), $this->settings());
    }

    /** Per-client and global alert rate caps. */
    public function storm(): StormControl
    {
        return $this->stormControl ??= new StormControl($this->sql(), $this->settings(), $this->bridge);
    }

    /** Technician actions of the alerting area (shared by the REST API and the edition's pages). */
    public function alertingActions(): AlertingActions
    {
        return $this->alertingActions ??= new AlertingActions($this->sql(), $this->devices(), $this->authorizer(), $this->alerts(), $this->maintenance(), $this->escalation(), $this->dependencies(),
            $this->storm(), $this->checkEval(), $this->settings(), $this->audit, $this->effectivePolicy());
    }

    public function linker(): RmmLinker
    {
        return $this->linker ??= new RmmLinker($this->sql(), $this->settings(), $this->bridge, $this->assets);
    }

    public function updates(): UpdateService
    {
        return $this->updates ??= new UpdateService($this->sql(), $this->settings(), $this->audit, $this->options['binary_dir'] ?? null, $this->options['allow_insecure_http'] ?? false, $this->options['host_fallback'] ?? null, $this->cache(), $this->effectivePolicy());
    }

    public function attempts(): AttemptLog
    {
        return $this->attempts ??= new AttemptLog($this->sql());
    }

    public function enrollment(): EnrollmentService
    {
        if ($this->enrollment === null) {
            $this->enrollment = new EnrollmentService($this->sql(), $this->settings(), $this->assets, $this->tenancy, $this->linker(), $this->audit, $this->attempts(), $this->options['allow_linux'] ?? false, $this->clientLabel(), $this->eventPublisher(), $this->cache(), $this->herd(), $this->dataStores());
            // Install apps when the agent installs: plan the catalog apps of a device that has just enrolled (a no-op while `software_deploy` is off).
            $this->enrollment->onEnrolled(function (int $deviceId, int $tokenId, string $event): void {
                if ($this->settings()->featureOn(DeployProtocol::FEATURE) && ($dev = $this->devices()->find($deviceId)) !== null) {
                    $this->autoInstall()->planDevice($dev, $tokenId, $event);
                }
                // Install the Mesh agent after the device is approved: remember the plan (only when the token asked for it) and, for an automatically linked device, start it.
                if (($dev = $this->devices()->find($deviceId)) !== null) {
                    $this->meshAfterApproval()->plan($dev, $tokenId);
                }
            });
            $this->enrollment->onCredentialEnded(fn (int $deviceId) => $this->instantDelivery()->drop($deviceId));
            $this->enrollment->onApproved(function (int $deviceId, int $userId): array {
                // One approval for the device and its own pending Mesh node (a person's approval only); then the "install after approval" plan moves on.
                $mesh = $this->meshAgents()->approveWithDevice($deviceId, $userId);
                if (($dev = $this->devices()->find($deviceId)) !== null) {
                    $this->meshAfterApproval()->advance($dev);
                }

                return $mesh;
            });
        }

        return $this->enrollment;
    }

    public function deviceService(): DeviceService
    {
        $service = new DeviceService($this->sql(), $this->devices(), $this->settings(), $this->jobs(), $this->checks(), $this->linker(), $this->bridge, $this->assets, $this->tenancy, $this->audit, $this->enrollment(), $this->cache(), $this->dataStores());
        $service->onCredentialEnded(fn (int $deviceId) => $this->instantDelivery()->drop($deviceId));
        $service->setStorageScans($this->storageScans());   // a retired device keeps no path listings

        return $service;
    }

    public function checkin(): CheckinService
    {
        $checkin = new CheckinService($this->sql(), $this->settings(), $this->devices(), $this->checks(), $this->jobs(), $this->updates(), $this->linker(), $this->assets, $this->metrics,
            function (array $work): void {
                $this->ingestQueue()->enqueue($work);
            }, $this->deviceState(), $this->software(), $this->eventPublisher(), $this->effectivePolicy(), $this->remoteSettings(), $this->meshAgents(), $this->changeSettings(), $this->meshAfterApproval(), $this->hypervisorSettings(), $this->hypervisorService());
        $checkin->setInstantDelivery($this->instantDelivery());

        return $checkin;
    }

    /** Capabilities, presence and software bookkeeping of a device (table rmm_device_state). */
    public function deviceState(): DeviceState
    {
        return $this->deviceState ??= new DeviceState($this->sql());
    }

    /** Delivers `rmm.*` events to the edition's {@see RmmEventsInterface} (after commit; a failing bus never fails the caller). */
    public function eventPublisher(): RmmEventPublisher
    {
        return $this->eventPublisher ??= new RmmEventPublisher($this->sql(), $this->events);
    }

    /** The software inventory: apply a report, current state, change log. */
    public function software(): SoftwareService
    {
        return $this->software ??= new SoftwareService($this->sql(), $this->deviceState(), $this->eventPublisher(), $this->dataStores()->softwareHistory());
    }

    /** Tags on devices. */
    public function tags(): TagService
    {
        return $this->tagService ??= new TagService($this->sql());
    }

    /** Static device groups with tag membership. */
    public function groups(): GroupService
    {
        return $this->groupService ??= new GroupService($this->sql());
    }

    /** Tag, group and software actions of technicians (shared by the REST API and the edition's pages). */
    public function inventory(): InventoryActions
    {
        return $this->inventory ??= new InventoryActions($this->devices(), $this->authorizer(), $this->tags(), $this->groups(), $this->deviceState(), $this->audit);
    }

    /** Queued ingest (`rmm.ingest` jobs on Core's JobQueue): enqueue, batch worker, backlog metric. */
    public function ingestQueue(): IngestQueue
    {
        return $this->ingestQueue ??= new IngestQueue(new JobQueue($this->tracked), $this->tracked, $this->checkin(), $this->metrics, $this->settings(), $this->state());
    }

    /** The staged load shedder (cron: {@see LoadShedder::evaluate()}; request path: {@see LoadShedder::tick()}). */
    public function shedder(): LoadShedder
    {
        return $this->shedder ??= new LoadShedder($this->sql(), $this->settings(), $this->ingestQueue(), $this->state(), $this->audit);
    }

    /** Data of the "Performance and capacity" panel. */
    public function capacity(): CapacityReport
    {
        return $this->capacity ??= new CapacityReport($this->sql(), $this->settings(), $this->ingestQueue(), $this->state(), $this->shedder(), $this->cache(), $this->herd(), $this->externalSink(), $this->dataStores()->maintenance(), $this->dataStores()->changes(), $this->hotStoreFaults(), fn (): string => $this->dataStores()->kind(),
            fn (): ?\RivetCore\Rmm\Store\StoreSizes => $this->dataStores()->kind() === RmmDataStoreKind::POSTGRES ? new \RivetCore\Rmm\Store\Sizes\PostgresStoreSizes(fn (): PostgresConnectionInterface => $this->pgConnection ?? $this->postgresConnection() ?? new UnconfiguredPostgresConnection('no PostgreSQL connection is configured')) : null);
    }

    /**
     * Register the `rmm.*` job handlers on Core's job worker. They are always registered, and each releases its job (no attempt spent)
     * while the module is off, so disabling never dead-letters queued work. An edition whose cron finds the state file off may skip
     * the whole worker run instead (and should, to keep the disabled module at zero cost).
     */
    public function registerHandlers(JobWorker $worker): void
    {
        $this->ingestQueue()->register($worker);
    }

    public function installerDownload(): InstallerDownload
    {
        return new InstallerDownload($this->sql(), $this->settings(), $this->updates(), $this->tenancy, $this->audit, $this->attempts(), $this->options['installer_prefix'] ?? RmmProtocol::INSTALLER_NAME_PREFIX, $this->clientLabel(), $this->meshAgents(), $this->binaryStore());
    }

    /**
     * One-off (idempotent) cleanup of checks that no longer apply to a device, for every live device or just one: removes the
     * `endpoint_agent_checks` row of a check key the device would not be given now (other OS, off the schedule, removed by a policy) and resolves
     * its open alert as "no longer applies" (system, no ticket). The check-in does the same lazily for a device that checks in; this reaches the
     * devices that are offline and is what to run once after upgrading to 1.0.0-rc.24. Server-reported keys (log, change, patch rules) are kept.
     *
     * @return array{devices:int,removed:int}
     */
    public function reconcileChecks(?int $deviceId = null): array
    {
        $rec = new \RivetCore\Rmm\Checks\CheckReconciler($this->sql(), $this->checks());
        $policies = $this->settings()->featureOn('policies');
        $n = 0;
        $removed = 0;
        $rows = $deviceId !== null
            ? array_filter([$this->sql()->one('SELECT * FROM endpoint_agent_devices WHERE device_id = ?', [$deviceId])])
            : $this->sql()->all('SELECT * FROM endpoint_agent_devices WHERE retired_at IS NULL AND revoked_at IS NULL');
        foreach ($rows as $dev) {
            $caps = DeviceState::capabilitiesOf($this->deviceState()->get((int) $dev['device_id']));
            if ($policies) {
                $list = $this->effectivePolicy()->forDevice($dev, $caps)['checks'];
            } else {
                $os = \RivetCore\Rmm\Checks\RmmChecks::deviceOs($dev);
                $list = $os === null ? $this->settings()->checks() : \RivetCore\Rmm\Checks\RmmChecks::forOs($this->settings()->checks(), $os);
                $offerCaps = $this->settings()->hasExtendedChecks() ? $caps : null;
                $list = array_values(array_filter($list, static fn (array $c): bool => \RivetCore\Rmm\Checks\CheckCatalog::offeredTo((string) $c['type'], $offerCaps)));
            }
            $removed += $rec->reconcile($dev, array_map(static fn (array $c): string => (string) $c['key'], $list), [], true);
            ++$n;
        }

        return ['devices' => $n, 'removed' => $removed];
    }

    public function housekeeping(): Housekeeping
    {
        $h = new Housekeeping($this->sql(), $this->settings(), $this->bridge, $this->jobs(), null, $this->shedder(), $this->ingestQueue(), $this->eventPublisher(), $this->deviceState(),
            null, $this->scheduleRunner(), $this->approvals(), $this->approvedRunExecutor(), $this->jobExtras(), $this->policyStore(),
            new AlertingHousekeeping($this->maintenance(), $this->escalation(), $this->alerts(), $this->storm(), $this->checkEval()), null, $this->cache(), $this->externalSink(),
            $this->logService(), $this->logRules(), $this->transfers(), $this->patchScheduler(), $this->deployScheduler(), $this->changeService(), $this->changeRules(), $this->hypervisorService(),
            $this->dataStores()->checkHistory(), $this->dataStores()->softwareHistory(), $this->metricStore(), $this->dataStores()->maintenance(), $this->dataStores(), $this->remoteSettings(), new \RivetCore\Rmm\Remote\ConsoleRetention($this->sql()), fn () => $this->meshVerifyService());
        $h->setStorageScans($this->storageScans());
        $h->setVulnerabilities($this->vulnerabilities());
        $h->setSecurity($this->securityScheduler());
        $h->setExecOutcomes($this->execOutcomes());   // 1.0.0: the outcome of every script job in the execution audit trail

        return $h;
    }

    /**
     * A database metric sink (a {@see MetricStore}) is replaced by a lazy store that asks the `rmm_data_store` setting on first use, so one wiring serves MariaDB (the sink
     * the edition passed, unchanged) and PostgreSQL. Any other sink, and a composite without a database sink, is used as it is.
     */
    private function routedMetrics(RmmMetricSinkInterface $sink): RmmMetricSinkInterface
    {
        $lazy = new LazyMetricStore(fn (): RmmDataStores => $this->resolvedDataStores());
        if ($sink instanceof MetricStore) {
            return $lazy;
        }

        return $sink instanceof CompositeMetricSink && $sink->find(MetricStore::class) !== null ? $sink->replacing(MetricStore::class, $lazy) : $sink;
    }

    /** The metric store the edition passed (a {@see MetricStore}; Core's {@see DatabaseMetricSink} is the MariaDB one), whether it was passed as the sink or inside a {@see CompositeMetricSink}. */
    private function baseMetricStore(): ?MetricStore
    {
        if ($this->baseMetrics instanceof MetricStore) {
            return $this->baseMetrics;
        }

        return $this->baseMetrics instanceof CompositeMetricSink ? $this->baseMetrics->find(MetricStore::class) : null;
    }

    /** The metric store the services use (the routed one, see {@see routedMetrics()}), whether it is the sink itself or inside a {@see CompositeMetricSink}. */
    private function metricStore(): ?MetricStore
    {
        if ($this->metrics instanceof MetricStore) {
            return $this->metrics;
        }

        return $this->metrics instanceof CompositeMetricSink ? $this->metrics->find(MetricStore::class) : null;
    }

    /**
     * The HOT RMM stores, chosen by the `rmm_data_store` setting (docs/design/rmm-data-store.md). Phase 1 of #89 has one implementation, MariaDB / MySQL, which runs
     * exactly the statements the services ran before the stores existed. The stores resolve on first use, so building the module still reads nothing from the
     * database (an off module answers from its state file with zero queries). A setting this release cannot run (a hand-edited `postgres`) is logged and answered
     * with MariaDB, which is where the data is: the module never refuses check-ins over it.
     */
    public function dataStores(): RmmDataStores
    {
        return $this->dataStores ??= RmmDataStores::lazy(fn (): RmmDataStores => $this->resolvedDataStores(), $this->metricStore());
    }

    private function resolvedDataStores(): RmmDataStores
    {
        if ($this->resolvedStores === null) {
            $kind = $this->settings()->dataStore();
            $pg = $kind === RmmDataStoreKind::POSTGRES ? $this->postgresConnection() : null;   // MariaDB never builds, let alone opens, the PostgreSQL connection
            $this->pgConnection = $pg;
            try {
                $this->resolvedStores = RmmDataStoreFactory::create($kind, $this->sql(), $this->baseMetricStore(), $this->partitions(), $pg, $this->hotStoreFaults(), $this->writeBehind);
            } catch (DataStoreUnavailableException $e) {
                // The administrator chose PostgreSQL but the edition gave no connection (or the setting is unknown). The data is not in MariaDB, so using it would hide the problem:
                // run the PostgreSQL stores on a connection that fails with this message. Check-ins keep working, history writes are dropped and counted, see HotStoreGuard.
                error_log('rmm data store: ' . $e->getMessage());
                $this->resolvedStores = RmmDataStoreFactory::create(RmmDataStoreKind::POSTGRES, $this->sql(), $this->baseMetricStore(), $this->partitions(), new UnconfiguredPostgresConnection($e->getMessage()), $this->hotStoreFaults(), $this->writeBehind);
            }
            $this->resolvedStores = $this->withMigration($this->resolvedStores, $kind);
        }

        return $this->resolvedStores;
    }

    /**
     * While a data store migration runs (the settings row says `copy:<store>` or `dual:<store>`, migration 0044) retention is paused on the active store and, in the dual-write
     * phase, every write also goes to the other store (docs/design/rmm-data-store.md section 13.4). The phase is read with the settings row the module reads anyway.
     */
    private function withMigration(RmmDataStores $stores, string $kind): RmmDataStores
    {
        $phase = $this->settings()->get()['data_store_phase'] ?? null;
        if (!is_string($phase) || preg_match('/^(copy|dual):(mariadb|postgres)$/D', $phase, $m) !== 1) {
            return $stores;
        }
        $second = null;
        if ($m[1] === 'dual' && $m[2] !== $kind) {
            try {
                $second = RmmDataStoreFactory::createUnguarded($m[2], $this->sql(), $this->baseMetricStore(), $this->partitions(), $m[2] === RmmDataStoreKind::POSTGRES ? $this->postgresConnection() : null);
            } catch (\Throwable $e) {
                error_log('rmm data store migration: the second store cannot be built, writes go to the active store only (the catch-up pass will repair it): ' . $e->getMessage());
                try {
                    $this->sql()->run('UPDATE rmm_store_migration SET dual_faults = dual_faults + 1, last_error = ? WHERE dual_write = 1', [mb_substr($e->getMessage(), 0, 480)]);
                } catch (\Throwable) {
                }
            }
        }

        return \RivetCore\Rmm\Store\Migration\DualWrite\DualWriteStores::wrap($stores, $second, $this->sql(), $this->writeBehind, $m[2] === RmmDataStoreKind::POSTGRES);
    }

    /**
     * The PostgreSQL connection: the `postgres` option the edition passed (a {@see PostgresConnectionInterface}, a closure that returns one, called once on first use so nothing
     * connects while the store is MariaDB, or a {@see PostgresConfig}), otherwise the connection stored by the data store setting ({@see DataStoreSwitch}, password sealed).
     * Null when there is none.
     */
    private function postgresConnection(): ?PostgresConnectionInterface
    {
        $given = $this->options['postgres'] ?? null;
        try {
            if ($given instanceof \Closure) {
                $given = $given();
            }
            if ($given === null) {
                $given = $this->dataStoreSwitch()->postgresConfig();
            }
            if ($given instanceof PostgresConfig) {
                $given = PdoPostgresConnection::fromConfig($given);
            }
        } catch (\Throwable $e) {
            error_log('rmm data store: the PostgreSQL connection could not be built: ' . get_class($e) . ': ' . mb_substr($e->getMessage(), 0, 200));

            return new UnconfiguredPostgresConnection('The "postgres" module option could not be turned into a connection: ' . mb_substr($e->getMessage(), 0, 200));
        }

        return $given instanceof PostgresConnectionInterface ? $given : null;
    }

    /**
     * Moves the RMM history between the stores, verifies it, cuts over, rolls back and purges ({@see \RivetCore\Rmm\Store\Migration\RmmStoreMigrator}). The PostgreSQL
     * connection is the `postgres` option or the one the data store setting stored. Runs in a command or a background job, not in a web request.
     */
    public function storeMigrator(): \RivetCore\Rmm\Store\Migration\RmmStoreMigrator
    {
        return new \RivetCore\Rmm\Store\Migration\RmmStoreMigrator($this->sql(), $this->settings(), fn (): ?PostgresConnectionInterface => $this->postgresConnection(), $this->audit);
    }

    /**
     * Choose the RMM data store: connection settings (password sealed), connection test, schema, the setting. The one supported way to select PostgreSQL
     * ({@see RmmSettings::update()} still refuses it). See docs/rmm/POSTGRES.md.
     */
    public function dataStoreSwitch(): \RivetCore\Rmm\Store\DataStoreSwitch
    {
        return $this->dataStoreSwitch ??= new \RivetCore\Rmm\Store\DataStoreSwitch($this->sql(), $this->settings(), $this->box, $this->audit);
    }

    /**
     * What to show about the RMM data store on an Update or Server page: the store in use and, for PostgreSQL, its version, mode, schema state and size
     * ({@see \RivetCore\Rmm\Store\DataStoreInfo::report()}). Never throws; makes no PostgreSQL connection while the store is MariaDB unless asked. See docs/rmm/POSTGRES.md.
     */
    public function dataStoreInfo(): \RivetCore\Rmm\Store\DataStoreInfo
    {
        return $this->dataStoreInfo ??= new \RivetCore\Rmm\Store\DataStoreInfo($this->dataStoreSwitch(), $this->settings(), fn (): array => $this->infoTarget(),
            ($this->options['postgres'] ?? null) !== null, $this->cache());
    }

    /**
     * The PostgreSQL a status check asks, built only when it is asked: the connection the edition supplied, or the saved one (with its own short timeouts).
     *
     * @return array{0:?PostgresConnectionInterface,1:?PostgresConfig}
     */
    private function infoTarget(): array
    {
        $given = $this->options['postgres'] ?? null;
        if ($given instanceof \Closure) {
            $given = $this->pgConnection ?? $given();
        }
        if ($given === null) {
            $given = $this->dataStoreSwitch()->postgresConfig();
        }
        if ($given instanceof PostgresConfig) {
            return [\RivetCore\Rmm\Store\DataStoreInfo::connectionFor($given), $given];
        }

        return [$given instanceof PostgresConnectionInterface ? $given : null, null];
    }

    /** The record of what the hot store could not do (empty on MariaDB), shown in the capacity panel. */
    private function hotStoreFaults(): HotStoreFaults
    {
        return $this->hotFaults ??= new HotStoreFaults($this->sql());
    }

    /**
     * Where the hot tables live and what could not be written there: the figures of the capacity panel's "data store" block ({@see CapacityReport::dataStore()}).
     *
     * @return array{kind:string,dropped:int,errors:int,first_at:?string,last_at:?string,last_error:string,stores:array<string,array{dropped:int,errors:int,last_at:string,last_error:string}>}
     */
    public function dataStoreHealth(): array
    {
        return $this->capacity()->dataStore();
    }

    /** Forget the recorded hot store faults (an administrator fixed the cause and acknowledged the warning). */
    public function clearDataStoreFaults(): void
    {
        $this->hotStoreFaults()->clear();
    }

    /** The buffer in front of an external metric store (scaling item S4), whether it was passed as the sink or inside a {@see CompositeMetricSink}. */
    private function externalSink(): ?ExternalMetricSink
    {
        if ($this->metrics instanceof ExternalMetricSink) {
            return $this->metrics;
        }

        return $this->metrics instanceof CompositeMetricSink ? $this->metrics->find(ExternalMetricSink::class) : null;
    }

    /**
     * What answers the pages' history questions: the `metric_reader` option (for example an {@see \RivetCore\Rmm\Metrics\ExternalMetricReader}), else the sink when it
     * is a reader, else the database sink inside a composite.
     */
    private function metricReader(): ?RmmMetricReaderInterface
    {
        $given = $this->options['metric_reader'] ?? null;
        if ($given !== null) {
            return $given;
        }
        if ($this->metrics instanceof RmmMetricReaderInterface) {
            return $this->metrics;
        }

        return $this->metricStore();
    }

    /**
     * Scale S5: the daily metric rollup (only with a {@see DatabaseMetricSink}) and the time partitions of the history tables. Called by {@see housekeeping()};
     * also the entry point for an administrator's explicit probe or conversion (`partitions()->probe()`, `partitions()->convert()`).
     */
    public function storage(): StorageMaintenance
    {
        $maintenance = $this->resolvedDataStores()->maintenance();
        if (!$maintenance instanceof StorageMaintenance) {
            throw new \LogicException('storage() is the MariaDB maintenance; use dataStores()->maintenance() with other stores.');
        }

        return $maintenance;
    }

    /**
     * The read-path cache (scaling item S8): fleet counters, the capacity panel, the release list. Pass a PSR-16 cache as the `cache` option to share it across web nodes
     * (Core's {@see \RivetCore\Mcp\RedisMetadataCache} is one); without it the `rmm_cache` table is used.
     */
    public function cache(): RmmCache
    {
        return $this->cache ??= new RmmCache($this->sql(), $this->options['cache'] ?? null);
    }

    /**
     * Warm start and the per-client token buckets. The buckets use Redis when the edition passes a `redis` option (a RedisClientProviderInterface), otherwise the
     * `rmm_token_buckets` table.
     */
    public function herd(): HerdControl
    {
        if ($this->herd === null) {
            $redis = $this->options['redis'] ?? null;
            $this->herd = new HerdControl($this->sql(), $this->settings(), $this->state(), $redis !== null ? new RedisTokenBucketStore($redis) : new DbTokenBucketStore($this->sql()));
        }

        return $this->herd;
    }

    /** Capability probe, conversion and maintenance of the time partitions (docs/rmm/STORAGE.md). */
    public function partitions(): PartitionMaintenance
    {
        return $this->partitions ??= new PartitionMaintenance($this->sql());
    }

    // ------------------------------------------------------------------ Phase 2: policies, script library, schedules, approvals, custom fields

    /** Policies and their assignments (tables rmm_policies, rmm_policy_assignments). */
    public function policyStore(): PolicyStore
    {
        return $this->policyStore ??= new PolicyStore($this->sql(), $this->tenancy);
    }

    /** What one device is told, given the policies that reach it (used by the check-in; the `policies` sub-switch must be on). */
    public function effectivePolicy(): EffectivePolicy
    {
        return $this->effectivePolicy ??= new EffectivePolicy($this->settings(), $this->policyStore());
    }

    /** The sidecar of library jobs (script, schedule, approval, idempotency key, sealed secret parameters). */
    public function jobExtras(): JobExtras
    {
        return $this->jobExtras ??= new JobExtras($this->sql(), $this->box);
    }

    /** The script library: versions signed with the instance key. */
    public function scripts(): ScriptService
    {
        return $this->scriptService ??= new ScriptService($this->sql(), $this->settings());
    }

    /** Custom fields and their values. */
    public function customFields(): CustomFieldService
    {
        return $this->fieldService ??= new CustomFieldService($this->sql(), $this->box, $this->tenancy);
    }

    /** Two-person approval requests. */
    public function approvals(): ApprovalService
    {
        return $this->approvalService ??= new ApprovalService($this->sql(), $this->settings());
    }

    /** Which devices a run or schedule target reaches. */
    public function targets(): TargetResolver
    {
        if ($this->targetResolver === null) {
            $this->targetResolver = new TargetResolver($this->sql(), $this->tenancy, $this->activeSelection());
            $this->targetResolver->setClientLabel($this->clientLabel());
        }

        return $this->targetResolver;
    }

    /** Library script plus parameters to a queued job on one device. */
    public function scriptRunner(): ScriptRunner
    {
        return $this->scriptRunner ??= new ScriptRunner($this->jobs(), $this->customFields(), $this->eventPublisher());
    }

    public function bulkRunner(): BulkRunner
    {
        return $this->bulkRunner ??= new BulkRunner($this->targets(), $this->scriptRunner(), $this->sql());
    }

    /**
     * The state of the schedulers for a page: what is stopped and since when, held-back starts. Read this, not the table `rmm_scheduler_watch`.
     */
    public function schedulerWatch(): \RivetCore\Rmm\Job\SchedulerWatch
    {
        return new \RivetCore\Rmm\Job\SchedulerWatch($this->sql(), $this->settings(), $this->schedules(), $this->clientLabel());
    }

    /** Scheduled scripts: definitions and history. */
    public function schedules(): ScheduleService
    {
        return $this->scheduleService ??= new ScheduleService($this->sql(), $this->settings(), $this->scripts(), $this->scriptRunner(), $this->targets());
    }

    /**
     * Give scheduled scripts a say before they start on a device (the alerting phase's maintenance windows). Call it once, before the first
     * {@see housekeeping()} of the process; the default lets everything run.
     */
    public function setScheduleGate(ScheduleGateInterface $gate): void
    {
        $this->scheduleGate = $gate;
        $this->scheduleRunner = null;
    }

    public function scheduleRunner(): ScheduleRunner
    {
        if ($this->scheduleRunner === null) {
            $this->scheduleRunner = new ScheduleRunner($this->sql(), $this->settings(), $this->scripts(), $this->scriptRunner(), $this->targets(), $this->jobExtras(),
                $this->scheduleGate ?? new MaintenanceScheduleGate($this->maintenance(), $this->settings()), $this->audit);
            if ($this->policy !== null) {
                // 1.0.0: a schedule queues only while its creator may still run library scripts (rmm.job.run_saved) in its context on each client; the context's own
                // ability is asked unless it needs none (a System schedule while exec_approval_enforcement is off).
                $this->scheduleRunner->setGrantCheck(function (int $userId, int $clientId, string $context): bool {
                    if (!\RivetCore\Rmm\Exec\ExecutionContext::valid($context)) {
                        return false;
                    }
                    $ability = $this->execPolicy()->contextAbility($context);

                    return $this->authorizer()->allowed($userId, \RivetCore\Rmm\Authz\RmmAbility::JOB_RUN_SAVED, $clientId) && ($ability === null || $this->authorizer()->allowed($userId, $ability, $clientId));
                });
            }
        }

        return $this->scheduleRunner;
    }

    public function approvedRunExecutor(): ApprovedRunExecutor
    {
        if ($this->approvedRunExecutor === null) {
            $this->approvedRunExecutor = new ApprovedRunExecutor($this->sql(), $this->settings(), $this->approvals(), $this->scripts(), $this->bulkRunner(), $this->tenancy, $this->audit,
                $this->authorizer(), $this->targets(), $this->jobs());
            $this->approvedRunExecutor->setExecPolicy($this->execPolicy());   // exec_approval_enforcement decides whether a System run needs rmm.script.run_system
            $this->approvedRunExecutor->setExecAudit($this->execAudit());     // approved runs queued or refused are part of the execution audit trail
        }

        return $this->approvedRunExecutor;
    }

    private ?\RivetCore\Rmm\Exec\ExecPolicyStore $execPolicyStore = null;
    private ?\RivetCore\Rmm\Exec\ExecPolicy $execPolicy = null;
    private ?\RivetCore\Rmm\Exec\ExecAudit $execAudit = null;
    private ?\RivetCore\Rmm\Exec\ExecPolicySettingsService $execPolicySettings = null;

    /** 1.0.0: the per-client approval policy of the Restricted and Current User contexts (Core's table `rmm_exec_policy`). */
    public function execPolicyStore(): \RivetCore\Rmm\Exec\ExecPolicyStore
    {
        return $this->execPolicyStore ??= new \RivetCore\Rmm\Exec\ExecPolicyStore($this->sql());
    }

    /** 1.0.0: who may run what in which execution context, and which approvals a run needs (needs the edition's AccessPolicy). */
    public function execPolicy(): \RivetCore\Rmm\Exec\ExecPolicy
    {
        return $this->execPolicy ??= new \RivetCore\Rmm\Exec\ExecPolicy($this->authorizer(), $this->execPolicyStore(), $this->deviceState());
    }

    /**
     * 1.0.0: THE execution audit trail (docs/rmm/EXECUTION_CONTEXTS.md section 9): the module's free-text line plus a structured `rmm.exec.*` row for every
     * permission denial, approval step, queued or refused run, script job outcome (with the actual execution context), agent refusal, context failure and
     * suspension. The structured rows go through the `audit_service` option (the edition's {@see \RivetCore\Audit\AuditService}, with its request facts and hash
     * chain) or, without it, through an unchained AuditService over the module's own database, so the trail always exists.
     */
    public function execAudit(): \RivetCore\Rmm\Exec\ExecAudit
    {
        return $this->execAudit ??= new \RivetCore\Rmm\Exec\ExecAudit($this->audit, $this->structuredAudit());
    }

    /**
     * 1.0.0: the shortest audit retention (days) the execution audit trail needs: the horizon of the RMM job, approval and schedule-run rows whose history then
     * lives only in the trail (`max(30, job_retention_days)`, what {@see housekeeping()} prunes them at). The edition passes it to Core's
     * {@see \RivetCore\Retention\RetentionService::withAuditFloor()} so that pruning the audit trail never removes the record of a job or approval that is still kept,
     * or was kept until a moment ago: `(new RetentionService($db))->withAuditFloor($rmm->execAuditRetentionDays())->prune(...)`.
     */
    public function execAuditRetentionDays(): int
    {
        return max(30, (int) ($this->settings()->get()['job_retention_days'] ?? 180));
    }

    private ?\RivetCore\Rmm\Exec\ExecAuditReader $execAuditReader = null;

    /** 1.0.0: reading the execution audit trail: filters, tenant isolation, paging; `rmm.audit.read` or `rmm.admin` (needs the edition's AccessPolicy). */
    public function execAuditReader(): \RivetCore\Rmm\Exec\ExecAuditReader
    {
        return $this->execAuditReader ??= new \RivetCore\Rmm\Exec\ExecAuditReader($this->sql(), $this->authorizer(), $this->execAudit());
    }

    /** The execution audit trail route of the technician REST API (mounted by {@see technicianApi()}). */
    public function execAuditApi(): \RivetCore\Rmm\Http\ExecAuditApi
    {
        return new \RivetCore\Rmm\Http\ExecAuditApi($this->execAuditReader());
    }

    private ?\RivetCore\Rmm\Exec\ExecOutcomes $execOutcomes = null;

    /**
     * 1.0.0: the outcome of every script job in the execution audit trail ({@see \RivetCore\Rmm\Exec\ExecOutcomes}): written at once when the agent reports, and by
     * housekeeping for every other way a job ends (expired, lost, cancelled, failed at delivery) and for an outcome whose first write failed.
     */
    public function execOutcomes(): \RivetCore\Rmm\Exec\ExecOutcomes
    {
        return $this->execOutcomes ??= new \RivetCore\Rmm\Exec\ExecOutcomes($this->sql(), $this->execAudit(), $this->jobs()->registry(), new \RivetCore\Rmm\Storage\StorageState($this->sql()));
    }

    /** 1.0.0: reading and changing the execution-context approval policy (administrators; audited, fail closed). */
    public function execPolicySettings(): \RivetCore\Rmm\Exec\ExecPolicySettingsService
    {
        return $this->execPolicySettings ??= new \RivetCore\Rmm\Exec\ExecPolicySettingsService($this->authorizer(), $this->execPolicyStore(), $this->execAudit());
    }

    /** The Phase 2 reads (also reachable as `readModel()->automation()`). */
    public function automationReader(): AutomationReader
    {
        if ($this->automationReader === null) {
            $this->automationReader = new AutomationReader($this->sql(), $this->policyStore(), $this->effectivePolicy(), $this->scripts(), $this->approvals(), $this->schedules(), $this->customFields(), $this->deviceState());
            $this->automationReader->setSchedulerWatch($this->schedulerWatch());
        }

        return $this->automationReader;
    }

    /** Policy administration (needs the edition's AccessPolicy). */
    public function policyActions(): PolicyActions
    {
        return $this->policyActions ??= new PolicyActions($this->authorizer(), $this->policyStore(), $this->audit, $this->eventPublisher());
    }

    /** The script library, library runs, approvals and schedules for technicians (needs the edition's AccessPolicy). */
    public function scriptActions(): ScriptActions
    {
        if ($this->scriptActions === null) {
            $this->scriptActions = new ScriptActions($this->devices(), $this->authorizer(), $this->settings(), $this->scripts(), $this->scriptRunner(), $this->bulkRunner(), $this->targets(),
                $this->approvals(), $this->schedules(), $this->approvedRunExecutor(), $this->audit, $this->eventPublisher(), $this->execPolicy(), $this->execAudit());
            $this->scriptActions->setExecutionGate($this->executionGate());
        }

        return $this->scriptActions;
    }

    // ------------------------------------------------------------------ execution hardening P2: emergency suspension of script execution

    /** The suspension records (migration 0057). Raw storage: suspend and resume through {@see suspensionActions()}. */
    public function suspensions(): \RivetCore\Rmm\Suspension\SuspensionStore
    {
        return $this->suspensionStore ??= new \RivetCore\Rmm\Suspension\SuspensionStore($this->sql());
    }

    /** Is a device suspended, and does a job type stop for it: what {@see jobs()} and {@see scriptActions()} enforce. */
    public function executionGate(): \RivetCore\Rmm\Suspension\ExecutionGate
    {
        if ($this->executionGate === null) {
            $registry = $this->jobs()->registry();   // building the job service asks for the gate itself: build it once, with the same registry
            $this->executionGate ??= new \RivetCore\Rmm\Suspension\ExecutionGate($this->suspensions(), $registry, $this->audit);
        }

        return $this->executionGate;
    }

    /**
     * Suspend and resume remote script execution (instance, client, site, group, device), with the `rmm.exec.suspend` permission, tenant isolation and structured
     * audit events (needs the edition's AccessPolicy). The structured events are part of the execution audit trail ({@see execAudit()}): through the option
     * `audit_service` (an {@see \RivetCore\Audit\AuditService} with the edition's request context and, when it uses one, the hash chain); without it Core writes them to
     * `audit_events` itself, unchained and without request facts.
     */
    public function suspensionActions(): \RivetCore\Rmm\Suspension\SuspensionActions
    {
        return $this->suspensionActions ??= new \RivetCore\Rmm\Suspension\SuspensionActions($this->suspensions(), $this->executionGate(), $this->authorizer(), $this->tenancy,
            $this->devices(), $this->groups(), $this->audit, $this->execAudit());
    }

    /** The suspension routes of the technician REST API (mounted by {@see technicianApi()}). */
    public function suspensionApi(): \RivetCore\Rmm\Http\SuspensionApi
    {
        return new \RivetCore\Rmm\Http\SuspensionApi($this->suspensionActions());
    }

    /** The edition's AuditService (option `audit_service`) or an unchained one over the module's database, without request facts. */
    private function structuredAudit(): \RivetCore\Audit\AuditService
    {
        $given = $this->options['audit_service'] ?? null;

        return $this->structuredAudit ??= $given instanceof \RivetCore\Audit\AuditService ? $given : new \RivetCore\Audit\AuditService($this->database, new \RivetCore\Support\NullRequestContext());
    }

    /** Custom field definitions and values (needs the edition's AccessPolicy). */
    public function fieldActions(): FieldActions
    {
        return $this->fieldActions ??= new FieldActions($this->authorizer(), $this->customFields(), $this->devices(), $this->audit, $this->tenancy);
    }

    /**
     * The starter pack installer: the bundled pack plus any pack folders listed in the `starter_packs` option (see docs/rmm/STARTER_PACK.md). No tables of
     * its own; it installs through {@see scripts()} and {@see policyStore()}.
     */
    public function starterInstaller(): StarterInstaller
    {
        if ($this->starterInstaller === null) {
            $packs = [StarterPack::bundled()];
            foreach ((array) ($this->options['starter_packs'] ?? []) as $dir) {
                if ($dir !== '') {
                    $packs[] = StarterPack::fromDirectory($dir);
                }
            }
            $this->starterInstaller = new StarterInstaller($this->sql(), $this->scripts(), $this->policyStore(), $this->settings(), $packs);
        }

        return $this->starterInstaller;
    }

    /** Browse, preview, install and remove starter pack content (administrators; needs the edition's AccessPolicy). */
    public function starterActions(): StarterActions
    {
        return $this->starterActions ??= new StarterActions($this->authorizer(), $this->starterInstaller(), $this->audit, $this->eventPublisher());
    }

    /** The policy starter pack (checks, alerting presets, patch policies, maintenance windows, change presets; administrators). */
    public function policyPackInstaller(): \RivetCore\Rmm\Policy\StarterPack\PolicyPackInstaller
    {
        return $this->policyPackInstaller ??= new \RivetCore\Rmm\Policy\StarterPack\PolicyPackInstaller($this->policyStore(), $this->patchPolicies(), $this->maintenance(), $this->changeSettings());
    }

    public function policyPackActions(): \RivetCore\Rmm\Technician\PolicyPackActions
    {
        return $this->policyPackActions ??= new \RivetCore\Rmm\Technician\PolicyPackActions($this->authorizer(), $this->policyPackInstaller(), $this->audit);
    }

    /** The starter pack routes (mounted by {@see technicianApi()}). */
    public function starterApi(): StarterApi
    {
        return $this->starterApi ??= new StarterApi($this->starterActions(), $this->policyPackActions());
    }

    // ------------------------------------------------------------------ technician and administration side

    /** Who may do what: the edition's AccessPolicy plus its tenancy scope, with the module switch. @throws \LogicException without a policy */
    public function authorizer(): RmmAuthorizer
    {
        if ($this->policy === null) {
            throw new \LogicException('The RMM technician side needs an AccessPolicyInterface: pass it as the policy argument of RmmModule.');
        }

        return $this->authorizer ??= new RmmAuthorizer($this->policy, $this->tenancy, fn (): bool => $this->enabled(), $this->clientLabel(), $this->options['denial_reasons'] ?? []);
    }

    /** Everything the technician REST API and the administration pages read, as arrays. */
    public function readModel(): RmmReadModel
    {
        return $this->readModel ??= new RmmReadModel($this->sql(), $this->settings(), $this->devices(), $this->updates(), $this->binaryStore(),
            $this->assets instanceof RmmAssetNamesInterface ? $this->assets : null, $this->clientLabel(),
            $this->policy === null ? null : $this->authorizer(), $this->tags(), $this->groups(), $this->metricReader(), $this->automationReader(), $this->cache(), $this->logService(), $this->transfers(), $this->meshAgents(), $this->patchReader(), $this->deployReader(), $this->changeService(), $this->meshAfterApproval(),
            $this->dataStores()->checkHistory(), $this->dataStores()->softwareHistory());
    }

    /** Hosted agent binaries: validate, store, publish, serve. */
    public function binaryStore(): BinaryStore
    {
        return $this->binaryStore ??= new BinaryStore($this->sql(), $this->updates(), $this->audit, $this->options['binary_dir'] ?? null, $this->options['max_upload_bytes'] ?? null);
    }

    /** MeshCentral remote access (URL checks, probe through the UrlPolicy, launch). */
    public function mesh(): MeshService
    {
        return $this->mesh ??= new MeshService($this->sql(), $this->settings(), $this->devices(), $this->box, $this->urlPolicy ?? new UrlPolicy(false), $this->options['allow_insecure_http'] ?? false, $this->meshAgentSettings());
    }

    /** The install settings of the optional MeshCentral agent (device group, certificate pin, overwrite switch, table corrections). */
    public function meshMapping(): \RivetCore\Rmm\Mesh\MeshMapping
    {
        return $this->meshMapping ??= new \RivetCore\Rmm\Mesh\MeshMapping($this->sql());
    }

    public function meshVerifySettings(): \RivetCore\Rmm\Mesh\MeshVerifySettings
    {
        return $this->meshVerifySettings ??= new \RivetCore\Rmm\Mesh\MeshVerifySettings($this->sql());
    }

    /** The verified Mesh node mapping (off unless an administrator turned it on); the housekeeping job runs it. */
    public function meshVerifyService(): \RivetCore\Rmm\Mesh\MeshVerifyService
    {
        $insecure = $this->options['allow_insecure_http'] ?? false;

        return $this->meshVerifyService ??= new \RivetCore\Rmm\Mesh\MeshVerifyService($this->sql(), $this->settings(), $this->meshVerifySettings(), new \RivetCore\Rmm\Mesh\MeshControlClient($this->urlPolicy ?? new UrlPolicy(false), $insecure), $this->meshAgents(), $this->devices(), $this->audit, $this->box, $insecure);
    }

    public function meshAgentSettings(): MeshAgentSettings
    {
        return $this->meshAgentSettings ??= new MeshAgentSettings($this->sql(), $this->settings());
    }

    /** The optional MeshCentral agent: the installer's Mesh block, the device's report and the automatic node-id mapping. */
    public function meshAfterApproval(): \RivetCore\Rmm\Mesh\MeshAfterApproval
    {
        return $this->meshAfterApproval ??= new \RivetCore\Rmm\Mesh\MeshAfterApproval($this->sql(), $this->settings(), $this->meshAgents(), $this->audit, fn () => $this->remoteActions());
    }

    public function meshAgents(): MeshAgentService
    {
        return $this->meshAgents ??= new MeshAgentService($this->sql(), $this->settings(), $this->meshAgentSettings(), $this->devices(), $this->audit, $this->eventPublisher(),
            fn (int $userId, int $clientId): bool => $this->authorizer()->allowed($userId, \RivetCore\Rmm\Authz\RmmAbility::DEVICE_MANAGE, $clientId, false));
    }

    /** Per-client installers and deployment snippets (the administrator side). */
    public function installerService(): InstallerService
    {
        return $this->installerService ??= new InstallerService($this->sql(), $this->updates(), $this->installerDownload(), $this->enrollment(), $this->tenancy, $this->audit, $this->binaryStore(), $this->clientLabel(), $this->meshAgents(), $this->autoInstall());
    }

    /** Technician and administrator actions on devices, shared by the web handlers and the REST API. */
    public function technician(): TechnicianActions
    {
        return $this->technician ??= new TechnicianActions($this->sql(), $this->devices(), $this->deviceService(), $this->enrollment(), $this->jobs(), $this->updates(),
            $this->mesh(), $this->authorizer(), $this->bridge, $this->audit, $this->clientLabel(), $this->scriptActions(), $this->settings(), $this->consoleSessions(), $this->meshMapping(), $this->meshAgents(), $this->execPolicy(), $this->remoteProviders());
    }

    /** The per-client remote-session policy store: the Core table (migration 0050) unless the edition passes its own `remote_session_policy` option. */
    public function remoteSessionPolicyStore(): \RivetCore\Rmm\Contracts\RemoteSessionPolicyStoreInterface
    {
        return $this->options['remote_session_policy'] ?? ($this->remotePolicyDbStore ??= new \RivetCore\Rmm\Remote\DbRemoteSessionPolicyStore($this->sql()));
    }

    /** What the person at a client's devices is owed (`allow`, `notify`, `approve`), see {@see \RivetCore\Rmm\Remote\RemoteSessionPolicy}. */
    public function remoteSessionPolicy(): \RivetCore\Rmm\Remote\RemoteSessionPolicy
    {
        return new \RivetCore\Rmm\Remote\RemoteSessionPolicy($this->remoteSessionPolicyStore());
    }

    /** Database access of the per-client remote access provider choice (migration 0058). */
    public function remoteProviderStore(): \RivetCore\Rmm\Remote\Provider\DbRemoteProviderStore
    {
        return $this->remoteProviderStore ??= new \RivetCore\Rmm\Remote\Provider\DbRemoteProviderStore($this->sql());
    }

    /** The remote access providers this install knows: `mesh` always; an edition may register more on the returned registry before the first launch. */
    public function remoteProviders(): \RivetCore\Rmm\Remote\Provider\RemoteProviderResolver
    {
        if ($this->remoteProviders === null) {
            $registry = new \RivetCore\Rmm\Remote\Provider\RemoteProviderRegistry();
            $registry->register(new \RivetCore\Rmm\Remote\Provider\MeshRemoteProvider($this->mesh(), $this->meshAgents()));
            $this->remoteProviders = new \RivetCore\Rmm\Remote\Provider\RemoteProviderResolver(
                $registry,
                fn (int $clientId): ?string => $this->remoteProviderStore()->clientProvider($clientId),
                fn (): bool => $this->settings()->featureOn(\RivetCore\Rmm\Remote\Provider\RemoteProviderResolver::FEATURE),
                $this->audit,
            );
        }

        return $this->remoteProviders;
    }

    /** Changing a client's remote access provider: administrator check, known provider only, audit row first. */
    public function remoteProviderSettings(): \RivetCore\Rmm\Remote\Provider\RemoteProviderSettingsService
    {
        return $this->remoteProviderSettings ??= new \RivetCore\Rmm\Remote\Provider\RemoteProviderSettingsService($this->authorizer(), $this->remoteProviderStore(), $this->remoteProviders()->registry(), $this->audit, $this->settings());
    }

    /** The Rivet Console settings (migration 0051): public URL, minimum version, file-path logging, cookie `once` claim. Changed through {@see remoteActions()}. */
    public function consoleSettings(): \RivetCore\Rmm\Remote\ConsoleSettings
    {
        return $this->consoleSettings ??= new \RivetCore\Rmm\Remote\ConsoleSettings($this->sql(), $this->options['allow_insecure_http'] ?? false);
    }

    /** Database access of the console's codes and sessions. */
    public function consoleStore(): \RivetCore\Rmm\Remote\ConsoleStore
    {
        return $this->consoleStore ??= new \RivetCore\Rmm\Remote\ConsoleStore($this->sql());
    }

    /** Mints the single-use redeem code of a Rivet Console launch (used by {@see technician()}). */
    public function consoleSessions(): \RivetCore\Rmm\Remote\ConsoleSessionService
    {
        return $this->consoleSessions ??= new \RivetCore\Rmm\Remote\ConsoleSessionService($this->consoleStore(), $this->consoleSettings(), $this->remoteSessionPolicy());
    }

    /**
     * The two public Rivet Console endpoints (redeem and events): mount them as public, POST-only, JSON-only routes, see {@see \RivetCore\Rmm\Http\ConsoleApi}.
     *
     * @param \Closure(string,int,int):bool $rateLimit (bucket, limit, windowSeconds): true when within budget, the same kind of limiter {@see deviceApi()} takes
     * @param bool|null $allowInsecureHttp serve plain http (loopback test servers only); null follows the module's `allow_insecure_http` option
     */
    public function consoleApi(\Closure $rateLimit, ?bool $allowInsecureHttp = null): \RivetCore\Rmm\Http\ConsoleApi
    {
        return new \RivetCore\Rmm\Http\ConsoleApi(
            new \RivetCore\Rmm\Remote\ConsoleRedeemService($this->consoleStore(), $this->consoleSettings(), $this->authorizer(), $this->settings(), $this->devices(), $this->mesh(), $this->remoteSessionPolicy(), $this->audit, $rateLimit, $this->eventPublisher(), $this->remoteProviders()),
            new \RivetCore\Rmm\Remote\ConsoleEventsService($this->consoleStore(), $this->consoleSettings(), $this->audit, $rateLimit, $this->eventPublisher()),
            $allowInsecureHttp ?? ($this->options['allow_insecure_http'] ?? false),
        );
    }

    /**
     * Changing a client's remote-session policy: administrator check, audit row with the old and the new value, fail closed. Uses Core's table, so it is only available
     * when the edition did not pass its own `remote_session_policy` (then it manages its own policy storage and its own audit).
     */
    public function remoteSessionPolicySettings(): \RivetCore\Rmm\Remote\RemoteSessionPolicySettingsService
    {
        if (isset($this->options['remote_session_policy'])) {
            throw new \LogicException('The edition supplied its own remote_session_policy; it changes that policy itself.');
        }

        return $this->remotePolicySettingsService ??= new \RivetCore\Rmm\Remote\RemoteSessionPolicySettingsService($this->authorizer(), $this->remotePolicyDbStore ??= new \RivetCore\Rmm\Remote\DbRemoteSessionPolicyStore($this->sql()), $this->audit);
    }

    /** The validated administration operations (settings, MeshCentral, signing key, binaries, releases, installers). */
    public function admin(): RmmAdmin
    {
        return $this->admin ??= new RmmAdmin($this->sql(), $this->settings(), $this->box, $this->authorizer(), $this->binaryStore(), $this->updates(), $this->mesh(),
            $this->installerService(), $this->devices(), $this->audit, $this->meshAgentSettings());
    }

    /** The technician REST API handler (`endpoint_devices`): the edition authenticates and passes the principal. */
    public function technicianApi(): TechnicianApi
    {
        return new TechnicianApi($this->authorizer(), $this->technician(), $this->readModel(), $this->inventory(), $this->policyActions(), $this->scriptActions(), $this->fieldActions(), $this->alertingApi(), $this->remoteApi(), $this->starterApi(), $this->patchApi(), $this->deployApi(), $this->changeApi(), $this->autoInstallApi(), $this->hypervisorApi(), $this->execPolicySettings(), $this->suspensionApi(), $this->execAuditApi(), $this->vulnApi(), $this->securityApi(), $this->securityIntegrationApi(), $this->securityConfigApi(), $this->appDevicesApi());
    }

    /** "The computers behind this row" for the update, vulnerability and (with the option `app_device_sources`) Wazuh lists. */
    public function appDevicesActions(): \RivetCore\Rmm\Technician\AppDevicesActions
    {
        $wazuh = ($this->options['app_device_sources'] ?? [])['wazuh'] ?? null;
        $wazuh = $wazuh instanceof \Closure ? $wazuh() : $wazuh;

        return $this->appDevicesActions ??= new \RivetCore\Rmm\Technician\AppDevicesActions($this->patchActions(), $this->vulnerabilityActions(), $this->authorizer(), $wazuh === null ? [] : ['wazuh' => $wazuh], $this->sql(), $this->policy, $this->settings());
    }

    public function appDevicesApi(): \RivetCore\Rmm\Http\AppDevicesApi
    {
        return $this->appDevicesApi ??= new \RivetCore\Rmm\Http\AppDevicesApi($this->appDevicesActions());
    }

    /** The alerts, maintenance windows, escalation policies and thresholds routes (mounted by {@see technicianApi()}). */
    public function alertingApi(): \RivetCore\Rmm\Http\AlertingApi
    {
        return $this->alertingApi ??= new \RivetCore\Rmm\Http\AlertingApi($this->alertingActions());
    }

    /**
     * @param \Closure(string,int,int):bool $rateLimit (bucket, limit, windowSeconds): true when the call is within budget
     * @param bool $withModuleState legacy switch, kept for editions that call it positionally: false is the same as $disabledAnswer
     *        'compat'. Ignored when $disabledAnswer is given
     * @param (\Closure(int):void)|null $sleep long-poll pause
     * @param (\Closure():float)|null $now monotonic seconds for the long-poll deadline
     * @param string|null $disabledAnswer what a switched-off module answers: {@see DeviceApi::DISABLED_UNIFORM} (503 module_disabled, the
     *        default) or {@see DeviceApi::DISABLED_COMPAT} (403 forbidden, RivetIT's goldens). In both modes a missing state file is re-created
     */
    public function deviceApi(\Closure $rateLimit, bool $withModuleState = true, ?\Closure $sleep = null, ?\Closure $now = null, ?string $disabledAnswer = null): DeviceApi
    {
        return new DeviceApi(
            $this->settings(), $this->devices(), $this->enrollment(), $this->checkin(), $this->jobs(), $this->updates(),
            $this->installerDownload(), $this->audit, $rateLimit, $this->options['allow_insecure_http'] ?? false,
            $this->state, $sleep, $now, $this->shedder(),
            $disabledAnswer ?? ($withModuleState ? DeviceApi::DISABLED_UNIFORM : DeviceApi::DISABLED_COMPAT), $this->state(), $this->herd(), $this->transfers(), $this->logService(), $this->changeService(),
        );
    }

    /** Edition kill switch AND the master switch: from the state file when there is a valid one, from the database otherwise. */
    public function enabled(): bool
    {
        return $this->state()->enabled();
    }

    /** True when the module is on and the named sub-switch is (state file first, database second). */
    public function featureOn(string $feature): bool
    {
        return $this->state()->featureOn($feature);
    }
}
