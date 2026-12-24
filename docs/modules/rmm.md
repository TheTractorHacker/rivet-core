# RMM (endpoint agent)

Status: Phase 0 complete in Core (the extraction of RivetIT's endpoint agent): contracts, HTTP objects, migrations, the device-facing services and `DeviceApi`, and the technician, administration, installer, binary and MeshCentral side. Editions adopt it next (RivetIT first). Design: [endpoint-module-extraction.md](../design/endpoint-module-extraction.md); decision: [ADR-010](../architecture/ADR-010-endpoint-agent-module.md); wire protocol: [PROTOCOL.md](../rmm/PROTOCOL.md); API description: [openapi-device.yaml](../rmm/openapi-device.yaml). Phase 1 (software inventory, tags and groups, events, the database metric sink, check history, the live document) is built in Core as of v1.0.0-rc.9 and not yet adopted by an edition; see "Phase 1" below. Phase 3 (alerting maturity: threshold tiers, flap detection, maintenance windows, dependency suppression, storm control, escalation, twelve more check types) is built in Core behind the `alerting` sub-switch; see "Phase 3" below.

## Overview

`RivetCore\Rmm` is the edition-neutral home of the endpoint agent's server side (enrollment, devices, check-in, signed jobs, hosted updates, per-client installers, MeshCentral launch, the technician REST API and the administration operations behind an edition's settings page) and the base of a full RMM. It is **off by default** and costs nothing when off. Platforms in scope for Phase 0: Windows and Linux; macOS is deferred.

- **Owns:** the ten `endpoint_agent_*` tables, created by migrations `0014_endpoint_agent_core` (exact RivetIT DB 2.6.146 DDL, `CREATE TABLE IF NOT EXISTS`, `utf8mb4_general_ci`), `0015_endpoint_agent_converge` (installs that stopped at RivetIT 2.6.145: `ca_pem`, `arch`, `binary_id`, the `(version, ring, arch)` key) and `0016_rmm_module_switches` (`features_json`, `limits_json`, `shed_level`, `ingest_mode`, `max_devices`). All three are in `CoreMigrations::all()`; on an install that already has the tables they are no-ops (apart from 0016's columns). There is no opt-in migration list: **an edition that runs `CoreMigrations::all()` gets these tables whether or not it enables the module** (RivetMSP included); the module itself stays off until the master switch is turned on. Never touched: `enabled`, keys, credentials, rows.
- **Does not own:** `assets`, `asset_interfaces`, `asset_rmm_links`, `rmm_alerts`, `rmm_integrations`, `rmm_scripts`, `rmm_remote_sessions`, `clients`, `locations`, `users` (ADR-002): they are reached only through the contracts below.
- **Ships data, not markup.** Core returns read models and validated operations; each edition renders its own pages, keeps its CSRF, session, permission wiring and navigation, and writes no SQL against `endpoint_agent_*`.
- The wire protocol, credential formats and signing vectors are frozen; `RmmProtocol` holds every frozen constant and `tests/Unit/Rmm/FrozenConstantsTest.php` pins them.

## Contracts an edition must implement

Required (all in `RivetCore\Rmm\Contracts`):

| Interface | Purpose | Reference adapter | Conformance case |
|---|---|---|---|
| `RmmTenancyInterface` | clients, locations, per-user client scope | `Testing\InMemoryRmmTenancy` | `Testing\RmmTenancyConformanceTestCase` |
| `RmmAssetsInterface` | asset match (serial, MAC, hostname), create, fill blanks, move | `Testing\InMemoryRmmAssets` | `Testing\RmmAssetsConformanceTestCase` |
| `RmmBridgeInterface` | integration row, link rows, alerts with ticket auto-close, saved scripts, remote-session log | `Testing\InMemoryRmmBridge` | `Testing\RmmBridgeConformanceTestCase` |
| `SecretBoxInterface` | encrypt the signing and Mesh keys with the edition's key | `Testing\InMemorySecretBox` | `Testing\SecretBoxConformanceTestCase` |
| `Contracts\AccessPolicyInterface` (existing, ADR-003) | who may view, run, reboot, open a remote session, administer | none: yours | `Testing\AccessPolicyConformanceTestCase` |

`AccessPolicyInterface` is asked `can($userId, $ability, 'client', $clientId)` (`$clientId = 0` is the role-level question) with the abilities of `Authz\RmmAbility`:

| Ability | Meaning | RivetIT's rule today |
|---|---|---|
| `rmm.device.view` | see devices, checks, job history (every other device ability needs it too) | `module_rmm >= 1` |
| `rmm.job.run_saved` | queue a saved-library script or a collect job, cancel a queued job, read job output | `module_rmm_scripts >= 2`, not a module-only login |
| `rmm.job.reboot` | queue a reboot | the same as run_saved |
| `rmm.job.run_script` | queue free-form script text; publish scripts to the library (Phase 2) | `module_rmm_scripts >= 3`, not a module-only login |
| `rmm.job.approve` | Phase 2: approve or reject a run or schedule that needs a second person (a script flagged `requires_approval`, or a run on more devices than the `approval_bulk_threshold` limit); never one's own request | new: give it to fewer people than `run_saved`, e.g. `role_is_admin` or `module_rmm_scripts >= 4` |
| `rmm.script.run_system` | 1.0.0: run a script (library, free-form, edition-saved, schedule) in the System context, BESIDES its run grant, and a System run waits for its approval chain, both only while the instance switch `exec_approval_enforcement` is on (default off: System runs are decided as before 1.0.0, [EXECUTION_CONTEXTS.md](../rmm/EXECUTION_CONTEXTS.md) 5a) | not mapped yet (denied): recommended like `rmm.job.run_saved` |
| `rmm.script.run_restricted` | 1.0.0: run a script in the Restricted context (the device's non-administrative account), besides its run grant | not mapped yet (denied): recommended like `rmm.job.run_saved` |
| `rmm.script.run_current_user` | 1.0.0: run a script in the Current User context (the logged-on user), besides its run grant | not mapped yet (denied): recommended like `rmm.job.run_saved` |
| `rmm.script.approve_final` | 1.0.0: give the final approval of a run whose chain ends with one (administrators always may); needs `rmm.job.approve` too | not mapped yet: recommended for administrators plus whoever an administrator grants it to |
| `rmm.audit.read` | 1.0.0 (lane B3): read the execution audit trail (`GET endpoint_devices/exec_audit`, `Exec\ExecAuditReader`) for the clients the caller may see; `rmm.admin` reads it too ([EXECUTION_CONTEXTS.md](../rmm/EXECUTION_CONTEXTS.md) section 9) | not mapped yet (denied; administrators read through `rmm.admin`): recommended for auditors |
| `rmm.remote.launch` | open a MeshCentral session | `module_rmm_remote_connect >= 1`, not a module-only login |
| `rmm.device.manage` | approve, reject, revoke, retire, transfer, re-enroll, rotate, set ring, map a MeshCentral node | `role_is_admin` |
| `rmm.token.manage` | create and revoke enrollment tokens, issue installers | `role_is_admin` |
| `rmm.binary.publish` | upload agent binaries, make one current, manage releases and rings (fleet-wide: also refused to a caller limited to some clients, TEN-3) | `role_is_admin` |
| `rmm.alert.manage` | acknowledge and resolve alerts, maintenance windows of one client or one device, a device's parent (Phase 3; needs `rmm.device.view` too) | suggested: like `rmm.job.run_saved` |
| `rmm.admin` | module settings, switches, signing key, MeshCentral settings; Phase 2: policies, schedules, custom field definitions, secret field values, re-signing scripts; Phase 3: escalation policies, storm-control limits and maintenance windows that span clients (all, site, group, tag); sending a file to a device (`file_put`), which is **root/SYSTEM-equivalent** on every device in scope (it can write any file the never-transfer list does not name; the list only keeps the agent's own files and credentials out of reach, CORE-AGENT-6) | `role_is_admin` |

A policy that enforces anything must deny an ability it does not know. An inactive account, a module-only login and the client scope (RivetIT: `user_client_permissions`) are the edition's rules; the client scope reaches Core through `RmmTenancyInterface::visibleClientIds()`.

Optional or defaulted: `RmmMetricSinkInterface` (`Support\NullRmmMetricSink` for editions without Metrics, `Support\DatabaseMetricSink` for editions that want history without a metrics subsystem; `Testing\RmmMetricSinkConformanceTestCase`), `RmmMetricReaderInterface` (what a sink that keeps history can answer: latest, peak, series; implemented by `DatabaseMetricSink`; `Testing\RmmMetricReaderConformanceTestCase`), `RmmEventsInterface` (the edition's event bus for the `rmm.*` events; `Support\NullRmmEvents` by default; `Testing\RmmEventsConformanceTestCase`), `RmmEscalationInterface` (Phase 3: the edition's delivery of escalation notices, acknowledgement and severity changes; `Support\NullRmmEscalation` by default, which delivers nothing and says so; `Testing\RmmEscalationConformanceTestCase`, reference `Testing\InMemoryRmmEscalation`), `RmmAuditInterface` (`Support\AuditServiceRmmAudit`; `Testing\RmmAuditConformanceTestCase`), `RmmModuleStateInterface` (edition kill switch and state-file directory; `Testing\RmmModuleStateConformanceTestCase`).

Reused: `DatabaseInterface`, `ClockInterface`, `Webhooks\UrlPolicy` (the MeshCentral probe: pass one with the networks an administrator allowed; the default refuses private addresses).

Run `RmmBridgeInterface` on the same database connection Core uses so its writes take part in Core's transactions. The in-memory adapters are reference implementations for Core's tests (`@internal`), not API.

## Key classes

| Class | Role |
|---|---|
| `RmmModule` | the composition root: `deviceApi()`, `technicianApi()`, `technician()`, `admin()`, `readModel()`, `installerService()`, `binaryStore()`, `mesh()`, `authorizer()`, `housekeeping()`, `enabled()`; Phase 2: `policyStore()`, `policyActions()`, `scripts()`, `scriptActions()`, `customFields()`, `fieldActions()`, `approvals()`, `schedules()`, `setScheduleGate()` |
| `Http\RmmRequest`, `RmmResponse`, `RmmFileBody`, `ApiError`, `SapiEmitter`, `FileDownload` | framework-neutral HTTP objects; the edition builds the request (TLS and proxy trust, client IP stay its job), Core answers, `SapiEmitter` (or the edition) emits and never exits; a file body is verified (size, SHA-256) before a byte is sent and streamed in 64 KiB chunks |
| `Http\DeviceApi` | the five device endpoints (enroll, check-in, jobs, update, installer) |
| `Http\TechnicianApi` | `endpoint_devices`: list, detail, jobs, cancel, remote launch; the edition authenticates and passes an `Authz\RmmPrincipal` |
| `Authz\RmmAuthorizer`, `RmmAbility`, `RmmPrincipal` | one decision for the REST API, the web handlers and the administration operations |
| `Technician\TechnicianActions`, `ActionResult` | submit and cancel jobs, launch remote, approve or reject a pending device, link or create its asset, revoke, retire, transfer, re-enroll, rotate, ring, map a MeshCentral node, enrollment tokens |
| `Read\RmmReadModel` | device list (filters, pagination, scope), device view, fleet counters, approval queue with candidates and reasons, tokens, releases, binaries, settings summary; Phase 1: software, tags, groups, check history, network peak, live document |
| `Admin\RmmAdmin` | settings (switch, intervals, limits, checks, CA certificate, sub-switch presets), MeshCentral settings, signing key rotation, binaries, releases and rings, installers and deployment commands |
| `Binaries\BinaryStore` | validate (PE and ELF headers), store, publish, make current, offer as an update, serve agent binaries |
| `Installer\InstallerService`, `InstallerDownload`, `InstallerStamp` | per-client installers, token-gated download, deployment snippets (PowerShell for an RMM, Intune or GPO; a shell one-liner for Linux), the stamp format |
| `Mesh\MeshService`, `MeshCookie` | MeshCentral URL and node-id validation, the network-policy probe, the pin probe, the launch |
| `Mesh\MeshAgentCatalog`, `MeshAgentSettings`, `MeshAgentService` | the optional MeshCentral agent install: id tables and validation, the settings row, the installer's Mesh block, the device report and the automatic node-id mapping |
| `Settings\RmmSettings`, `Job\JobService`, `Device\DeviceService`, ... | the device-facing services (see the design) |

### Compose the module and answer a device request

<!-- skip: fragment of an edition-side example, needs a configured edition or live service -->
```php
// docs-test: compose
use RivetCore\Rmm\Http\{RmmRequest, SapiEmitter};
use RivetCore\Rmm\RmmModule;

// $database, $clock, $tenancy, $assets, $bridge, $box, $audit, $policy are your adapters (see "Contracts").
$module = new RmmModule($database, $clock, $tenancy, $assets, $bridge, $box, audit: $audit, policy: $policy,
    options: ['binary_dir' => $binaryDir]);   // where hosted agent binaries live (denied over HTTP, outside your backups)

$api = $module->deviceApi(fn (string $bucket, int $limit, int $window): bool => true);   // your rate limiter: true = within budget
$request = new RmmRequest('GET', 'agent_jobs', [], [], ['authorization' => 'Bearer ' . str_repeat('a', 64)], '203.0.113.5', null, true, null, null);
$response = $api->handle($request);              // 401 invalid_token: the credential is unknown
// (new SapiEmitter())->emit($response);         // in an api/v1/agent_jobs.php bridge: status, headers, body, then exit
```

### Administer: switch on, publish a binary, create a deployment command

<!-- skip: fragment of an edition-side example, needs a configured edition or live service -->
```php
// docs-test: administer
use RivetCore\Rmm\Authz\RmmPrincipal;

$admin = $module->admin();
$me = new RmmPrincipal(1, 'Alex');                       // the signed-in administrator
$admin->saveSettings($me, ['enabled' => 1, 'service_url' => 'https://rmm.example.com'])->ok;   // true; the first switch-on mints the signing key
$admin->uploadBinary($me, $uploadedTmpFile, '1.2.0', 'amd64', ['activate' => true, 'release_ring' => 'pilot', 'rollout_pct' => 10]);
$r = $admin->deploymentCommands($me, $clientId, 0, 'stable', 72, 25, 'Front desk', 'amd64');
echo $r->data['commands']['powershell'];                 // paste into an RMM, an Intune platform script or a GPO startup script
echo $r->data['commands']['linux'];                      // run as root next to install-linux.sh
```

### The technician REST API (the edition's `api/v1/endpoint_devices.php`)

<!-- skip: fragment of an edition-side example, needs a configured edition or live service -->
```php
// docs-test: technician
use RivetCore\Rmm\Authz\RmmPrincipal;
use RivetCore\Rmm\Http\RmmRequest;

$who = new RmmPrincipal(7, 'Sam');                       // your API-token authentication already ran
$request = new RmmRequest('GET', 'endpoint_devices', [], ['status' => 'online', 'limit' => '50'], [], '198.51.100.7', null, true, null, null);
$response = $module->technicianApi()->handle($request, $who);   // {"data": [...], "total": N}; POST .../jobs, .../remote take a JSON body stream
```

### The same operations as plain calls (a web handler)

<!-- skip: fragment of an edition-side example, needs a configured edition or live service -->
```php
// docs-test: actions
$t = $module->technician();
$r = $t->submitJob($who, $deviceId, ['type' => 'reboot', 'confirm' => true]);   // ActionResult: ok, http, code, message, data
if (!$r->ok) { /* $r->http, $r->code ('forbidden', 'not_found', 'conflict', 'invalid', 'confirmation_required'), $r->message are safe to show */ }
$list = $module->readModel()->listDevices(['status' => 'pending_approval'], $module->authorizer()->visibleClientIds(7), 50, 0);
```

## Phase 1: inventory, tags, groups, events, history

Added in v1.0.0-rc.9 (migration `0018_rmm_inventory_foundation`, DB-additive: eleven new tables, none of the ten original ones is altered). Everything is off or empty until used: the software inventory needs the `inventory_software` sub-switch, the events need an `RmmEventsInterface` that is not the null one, the metric history needs the sink. An edition that does nothing sees no change (the golden transcripts replay identically).

| Area | What it does | Core classes | Storage |
|---|---|---|---|
| Capabilities | the agent announces `capabilities` (`software_inventory`, `job:<type>`, `check:<type>`); the server stores them and, only for a device that announced `software_inventory` while `inventory_software` is on, answers `features: ["software_inventory"]` | `Device\DeviceState` | `rmm_device_state` |
| Software inventory | validates and applies the `software` block of a check-in: baseline on the first report, then deltas by hash chain, a full list on request and daily; every install, upgrade, downgrade and removal is logged | `Software\SoftwareService`, `SoftwareHash`, `SoftwareVersion` | `rmm_device_software` (current, with `first_seen_at`, `last_seen_at`, `removed_at`), `rmm_software_history` |
| Tags and groups | free tags on devices; static groups made of devices added by hand plus every device that carries one of the group's tags | `Tags\TagService`, `GroupService`, `Technician\InventoryActions` | `rmm_tags`, `rmm_device_tags`, `rmm_groups`, `rmm_group_devices`, `rmm_group_tags` |
| Events | nine `rmm.*` events (see below), published after commit | `RmmEvent`, `Support\RmmEventPublisher`, `Webhooks\EventCatalog` group `rmm` | none |
| Check history | every change of a check's status, and an unchanged status at most once per `check_history_gap_s` (3600), kept `check_history_days` (7); read as a trend with time-weighted availability | `Checks\CheckEvaluator`, `RmmReadModel::checkHistory()` | `endpoint_agent_check_history` |
| Metric history | hourly rollups (count, sum, min, max) and the latest reading per metric instance; the 24 hour network peak | `Support\DatabaseMetricSink`, `RmmReadModel::networkPeak()` | `rmm_metric_latest`, `rmm_metric_hourly` |
| Live document | the small JSON the device page polls, with an ETag and a poll interval that slows under load | `RmmReadModel::deviceLive()` | none |

**Read model additions** (`RmmReadModel`): `softwareState()`, `softwareFor()`, `softwareHistory()`, `softwareCatalog()`, `outdatedSoftware()`, `deviceTags()`, `deviceGroups()`, `tags()`, `groups()`, `checkHistory()`, `networkPeak()`, `deviceLive()`; `listDevices()` takes the filters `tag`, `group`, `software` and `location_id`, and its extras mode adds each device's `tags`. The technician REST list keeps its frozen shape.

**REST routes** (all additive, JSON shapes in [openapi-device.yaml](../rmm/openapi-device.yaml)): `endpoint_devices/{id}/software`, `.../software/history`, `.../software/refresh`, `.../tags`, `.../checks/{key}/history`, `.../network`, `.../live`, and the fleet routes `endpoint_devices/tags`, `groups`, `software`, `software/outdated`. Reads need `rmm.device.view`; changing a device's tags needs `rmm.device.manage` for its client; creating, renaming and deleting tags and groups needs `rmm.device.manage` as a role; a software refresh needs `rmm.job.run_saved`.

**Events.** `RmmEventsInterface::publish($event, $payload)` receives, after the change is committed (a rolled-back check-in publishes nothing), `rmm.device.enrolled`, `rmm.device.offline`, `rmm.device.online`, `rmm.check.failed`, `rmm.check.recovered`, `rmm.job.completed`, `rmm.job.failed`, `rmm.software.installed` and `rmm.software.removed`. Every payload has `device_id`, `asset_id`, `client_id`, `hostname` and `occurred_at`; the event's own fields are in `Webhooks\EventCatalog` and `RmmEvent`. A bus that throws is logged and ignored. Offline is announced once per offline period by `Housekeeping::run()` (devices silent for longer than the stale window are recorded without an event); online is announced by the first check-in after it; at most 25 software events are published per report (the change log keeps all of them). While the null bus is in place the module does no extra work to detect events.

**What an edition does to adopt Phase 1**
1. Run the Core migrations (0018 creates the tables).
2. Pass an `RmmEventsInterface` on its event bus as the last constructor argument of `RmmModule` (optional).
3. RivetMSP: pass `new Support\DatabaseMetricSink($database, $clock)` as the metric sink; RivetIT keeps its own Metrics subsystem and can implement `RmmMetricReaderInterface` on its adapter to feed the network peak.
4. Switch on `inventory_software` (`RmmAdmin`/`RmmSettings::update(['features_json' => ...])`) once agents of this release are rolled out.
5. Render the new read models and routes on the device and fleet pages; pass the new limits (`check_history_days`, `check_history_gap_s`, `software_history_days`) through its settings page if it wants them editable.

Capacity numbers for the new write paths are in [CAPACITY.md](../rmm/CAPACITY.md).

## Phase 2: policies, script library, schedules, approvals, custom fields

Added in the release after v1.0.0-rc.9 (migration `0019_rmm_policies_and_scripts`, DB-additive: eleven new tables, nothing existing is altered). Two new sub-switches, both off until an administrator turns them on: `policies` (the check-in delivers the effective policy) and `scripts` (the scheduler, approvals housekeeping and library jobs run; after rc.79 a manual, target or approved library run is refused with `409 feature_disabled` while it is off, see [CAPACITY.md](../rmm/CAPACITY.md) 1.1; free-form script text follows the `jobs` switch only). Without them a check-in, a job and a cron run behave exactly as before and the golden transcripts replay identically. Nothing here is adopted by an edition yet.

| Area | What it does | Core classes | Storage |
|---|---|---|---|
| Policies | settings assigned to a global, client, site (location), group, tag or device scope; the most specific scope wins each setting; priority, `enforce`, `disable` and per-assignment `overrides`; check templates, intervals inside the global clamps, three feature toggles, update-ring pinning; versioned | `Policy\PolicyResolver` (pure), `PolicyLayer`, `PolicySettings`, `EffectiveConfig` (pure), `PolicyStore`, `EffectivePolicy`, `Technician\PolicyActions` | `rmm_policies`, `rmm_policy_versions`, `rmm_policy_assignments` |
| Delivery | `CheckinService` lays the resolved policy over the instance configuration and answers with the usual fields; an agent that announced `policies` also gets `config.policy` and the feature `policies` | `Checkin\CheckinService`, `Settings\RmmSettings::signCheckList()` | none |
| Script library | named scripts (`powershell`, `bash`, `python`), immutable numbered versions signed with the instance Ed25519 key, a parameter definition (string, int, bool, choice, secret), tags, `requires_approval`, `destructive`; the integrity check (hash and signature) runs before every run | `Scripts\ScriptService`, `ScriptLanguage`, `ParamSchema` | `rmm_scripts_v2`, `rmm_script_versions` |
| Running | one device (`POST endpoint_devices/{id}/jobs` with `library_script_id`, or `TechnicianActions::submitJob`), or a target: device, tag, group, client, site, policy or all (`POST endpoint_devices/runs`); parameters checked per device; `{{field.name}}` filled per device | `Scripts\ScriptRunner`, `BulkRunner`, `TargetResolver`, `Technician\ScriptActions` | `rmm_job_extra` (script, version, schedule, approval, idempotency key, sealed secrets) |
| Schedules | an interval or a cron expression (UTC or a named time zone), optionally also when a computer starts ([SCRIPT_SCHEDULES.md](../rmm/SCRIPT_SCHEDULES.md)), a target, jitter, overlap `skip` or `queue`, a window for offline devices, a pinned version and body hash; housekeeping turns each due slot into one run and one job per device, guarded by an idempotency key; per-device result history | `Scripts\ScheduleService`, `ScheduleRunner`, `CronSchedule`, `Contracts\ScheduleGateInterface` | `rmm_schedules`, `rmm_schedule_runs`, `rmm_job_extra` |
| Approvals | pending_approval, approved, rejected, cancelled, expired; the request is frozen as canonical JSON with its SHA-256; a different user with `rmm.job.approve` for every client reached decides once; an approved run is queued as the requester, inside the requester's clients, and finished by housekeeping if the process died half way | `Approvals\ApprovalService`, `Scripts\ApprovedRunExecutor` | `rmm_approvals` |
| Custom fields | typed values (text, number, bool, date, list, secret) per client, site or device; defaults; usable as script parameters | `Fields\CustomFieldService`, `FieldPlaceholders`, `Technician\FieldActions` | `rmm_custom_fields`, `rmm_custom_field_values` |
| Starter pack | 73 library scripts (41 Windows PowerShell, 32 Linux bash; risk class, dry run by default for anything that changes the machine, approval per risk), 3 check template sets and 3 policy drafts (disabled, unassigned), shipped in a versioned, checksummed folder; `StarterInstaller` plans and installs through `ScriptService` and `PolicyStore` (idempotent by pack, item and content hash, an edited script is never overwritten, uninstall removes only untouched items); routes `endpoint_devices/starter/{catalog,plan,install,uninstall}` (`rmm.admin`); event `rmm.starter.installed`; optional extra packs through the `starter_packs` option. See [docs/rmm/STARTER_PACK.md](../rmm/STARTER_PACK.md) | `Starter\StarterPack`, `StarterInstaller`, `StarterLint`, `Technician\StarterActions`, `Http\StarterApi` | none (markers in script version notes, script tags and policy descriptions) |
| Policy starter pack | 24 items, versioned (pack 1.0.0, per-item revision): check policies (Windows workstation and server baselines, server role add-ons, Linux server, laptop, minimal), alerting presets, patch policies, maintenance window templates and an optional (instance-wide) change-monitoring item; all created switched off and unassigned; validated at load by the UI validators; install, update, reset, uninstall by marker and content hash, an edited item is never overwritten; routes `endpoint_devices/starter/policies[/{plan,install,update,reset,uninstall}]` (`rmm.admin`), CLI `scripts/policy-pack.php`. See [docs/rmm/POLICY_STARTER_PACK.md](../rmm/POLICY_STARTER_PACK.md) | `Policy\StarterPack\PolicyPack`, `PolicyPackInstaller`, `Technician\PolicyPackActions` | none (markers in descriptions) |

**Settings and precedence.** See PROTOCOL.md 3.2.2 for the wire effect and `PolicyResolver` for the rules. A policy cannot switch on what the instance has off: `feature.*` toggles can only narrow. The instance's own check list stays the base layer, so a policy adds, replaces or removes checks by key.

**Script safety, in order of what protects what.**
- A script version is immutable and signed; `ScriptService::load()` refuses a version whose text no longer matches its hash or whose signature does not verify (an edit in the database, or a signing-key rotation until `resign` is called). A schedule or an approval pins a version and its hash, so a later edit never changes what was approved.
- Script text is never written to the audit log or to an event: audit lines carry the name, the version and the first 16 characters of the SHA-256.
- Parameters are validated against the definition and passed to the agent as environment variables and generated variable definitions, never spliced into code (PROTOCOL.md 3.3). Parameter names that would shadow an interpreter variable (`path`, `home`, `error`, `if`, ...) are refused when the script is saved. In a PowerShell script with a `param` block, give a parameter the name of the variable, not that of an `[Alias()]`: an alias is not bound, and the script runs with its default without a message. For a library script a `null` or empty value counts as not given, so the default of the parameter definition applies, or the script's own; the `null` of a free-form job reaches the script and replaces the default in the `param` block.
- A `secret` parameter (a literal or a `{{field.name}}` placeholder of a secret field) is sealed with the edition's `SecretBoxInterface` in `rmm_job_extra`, replaced by a marker in the job row, put back only when the job is signed for the device, removed from the reported output, and wiped when the job is final (housekeeping wipes the leftovers of jobs that never reported). A secret field can only fill a secret parameter, alone. In an approved run or a schedule a secret parameter must be a placeholder, so no secret is stored in a request.
- Everything runs as the agent's service account (SYSTEM on Windows, root on Linux); there is no run-as choice.

**Limits** (the `limits_json` setting): `approval_bulk_threshold` (0 = never; a run or schedule on more devices than this needs approval), `approval_expiry_h` (48), `schedule_batch` (200 jobs per run per housekeeping pass; divided by 2 at load-shedding level 1, by 4 at level 2, paused at level 3) and `bulk_run_max` (1000 devices in one run).

**Events**: `rmm.policy.assigned`, `rmm.script.run`, `rmm.approval.requested`, `rmm.approval.decided`. The policy and approval events are not about one device: `device_id` is 0, `asset_id` null, `hostname` empty.

**What an edition does to adopt Phase 2**
1. Run the Core migrations (0019 creates the tables) before deploying the new code.
2. Map the new ability `rmm.job.approve` in its `AccessPolicyInterface` (an unknown ability is denied, so until it does nobody can approve; nothing else is affected).
3. Switch on `policies` and `scripts` (`RmmSettings::update(['features_json' => ...])`) once agents of this release are rolled out. Old agents keep working and receive the policy's values without the new keys.
4. Optional: implement `Contracts\ScheduleGateInterface` (the alerting phase's maintenance windows) and call `RmmModule::setScheduleGate()`.
5. Render the new pages from `readModel()->automation()` (`AutomationReader`) and the actions `policyActions()`, `scriptActions()`, `fieldActions()`; the REST routes are served by `technicianApi()` unchanged.

Capacity numbers for the scheduler and the check-in policy read are in [CAPACITY.md](../rmm/CAPACITY.md).

## Execution contexts and the approval chain (1.0.0, migration 0056)

A script job runs in the System, Restricted or Current User context; the context is a signed member of the job object only when it is not System (System jobs
are byte-identical to before), and a non-system job is only queued for and offered to an agent that announced `exec:restricted` / `exec:current_user`. The
System approval chain is behind the instance switch `exec_approval_enforcement`, OFF for every install: while off a System run needs exactly what it needed
before 1.0.0. While on, every script run needs the context's ability besides its run grant, a technician's System run needs a second person and then a final
approval by an administrator or a holder of `rmm.script.approve_final` (three different people), and an administrator's needs another final-level approval
unless `allow_admin_self_approval` is on. Turn it on after the edition maps the four abilities.
Restricted and Current User follow the clients' policy (`rmm_exec_policy`, default: the permission alone). Free-form and edition-saved scripts go through the same
gate (an `adhoc` request freezes the text). Classes: `Exec\ExecutionContext`, `Exec\ApprovalChain`, `Exec\ExecPolicy`, `Exec\ExecPolicyStore`,
`Exec\ExecPolicySettingsService`, `Exec\ExecAudit`. Full contract and edition checklist: [docs/rmm/EXECUTION_CONTEXTS.md](../rmm/EXECUTION_CONTEXTS.md); the
ordered edition guide: [docs/rmm/EXEC_EDITION_ADOPTION.md](../rmm/EXEC_EDITION_ADOPTION.md); the threat model: [docs/rmm/EXEC_THREAT_MODEL.md](../rmm/EXEC_THREAT_MODEL.md).

## Phase 3: alerting maturity

Migration `0020_rmm_alerting_maturity` (eight new tables, nothing existing altered, idempotent). It stays dormant until the **`alerting` sub-switch** (`features_json`) is turned on: with it off the check evaluator runs the Phase 0 code, no Phase 3 table is read and a check-in costs the same number of statements as before (measured, see [CAPACITY.md](../rmm/CAPACITY.md)). Old agents and the golden transcripts are unaffected either way. Wire changes are additive and agent-invisible except the optional `value` of a check result and the new check types, which are offered only to an agent that announced `check:<type>` ([PROTOCOL.md](../rmm/PROTOCOL.md) 3.2.2).

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Threshold tiers | A check that reports a `value` can carry `params.thresholds`: `warn` and `crit` limits (`gt`, `gte`, `lt`, `lte`), `hysteresis`, and a duration (`for_samples` consecutive samples AND `for_minutes`). The final status is the worse of the agent's own verdict and the tier of the value. A duration replaces the failure debounce (the alert opens when the tier takes effect); lowering a tier is immediate and the recovery debounce still applies | `Alerting\Thresholds`, `CheckPipeline` | `rmm_check_eval` |
| Per-device override and policies | `PUT endpoint_devices/{id}/checks/{key}/thresholds` replaces fields of the definition's thresholds for one device (`rmm.device.manage`); a check must declare `thresholds` to be overridable. Phase 2's policies work as they are: a policy's `check.<key>` template is a normal check definition, so it can carry `params.thresholds`, `flap` and `ignore_parent`, and the evaluation reads them from the device's own effective check list (the check-in hands that list's alerting parameters on, also in queued mode). The `threshold_resolver` option (`ThresholdResolverInterface`) replaces how the override and the definition are combined | `ThresholdResolverInterface`, `DefaultThresholdResolver`, `CheckEvalStore`, `AlertingEngine::definitionsOf()` | `rmm_check_eval.override_json` |
| Severity | `warn` and `fail` results are two severities (`warning`/`error` to the bridge). A rise or fall of an open alert updates Core's record, tells the edition (`RmmEscalationInterface::raiseAlertSeverity`) and emits `rmm.alert.escalated` with `reason: severity` | `AlertService` | `rmm_alert_meta` |
| Flap detection | `params.flap` (`window` 6 to 50, `high_pct`, `low_pct`): when the share of status changes in the window reaches the high mark the check is "flapping" until it falls to the low mark; while it flaps no alert opens and none resolves | `FlapDetector` | `rmm_check_eval` |
| Maintenance windows | One-time or recurring (daily, weekly, monthly; time zone aware; day numbers a month does not have are clamped to its last day; DST gaps and repeats resolved by Core itself). Scope: all, client, site (`location_id`), group, tag, device. `mute`: alerts that would open are held back and open after the window if the check is still bad, escalation pauses, an open alert stays open; `suppress`: results are recorded but not evaluated at all. `MaintenanceService::activeFor($device)` is the lookup for any consumer; `MaintenanceScheduleGate` (Phase 2's `ScheduleGateInterface`, installed by default while `alerting` is on) makes a scheduled script wait while a `suppress` window is open for the device (`defer`: it starts after the window if the schedule's own window is still open); a `mute` window never holds a script back | `Alerting\MaintenanceSchedule`, `MaintenanceService`, `ScopeMatcher` | `rmm_maintenance_windows` |
| Dependency suppression | A device may name one parent (same client, no loops). While an ancestor (up to 5 levels) is offline, alerts of its children do not open (`params.ignore_parent: true` opts a check out) | `DependencyService` | `rmm_device_parents` |
| Storm control | At most N alerts may open per client and in total per window (defaults 100 and 500 per 10 minutes; 0 = off). A held alert is asked again on its next sample, so nothing is lost; one summary alert (`agent:storm:<scope>:<window>`) says that storm control is active and is resolved when the rate drops | `StormControl` | `rmm_alerting_settings`, `rmm_storm_summaries` |
| Dedupe and grouping | One record per (device, check, episode), enforced by a unique key, on top of the bridge's unique alert key; alerts of one check kind in one client share a `group_key` and `GET alerts/groups` counts them | `AlertService` | `rmm_alert_meta` |
| Escalation | Policies (scope, minimum severity, steps `after_min` + targets, optional repeat) evaluated by `Housekeeping::run()`, never inside a check-in. Acknowledging or resolving stops the clock. Delivery is the edition's: `RmmEscalationInterface::notify()`; a `false` answer or an exception is retried after a minute, 5 times per step, then the chain moves on | `Alerting\EscalationService`, `AlertingHousekeeping` | `rmm_escalation_policies`, `rmm_escalation_steps`, `rmm_alert_meta` |
| Events | `rmm.alert.opened`, `.escalated`, `.acknowledged`, `.resolved`, `rmm.maintenance.started`, `.ended` through `RmmEventsInterface` (the maintenance events are not about one device: `device_id` 0, like the Phase 2 events; a device-scoped window carries the device in `scope_id`) | `RmmEvent`, `Support\RmmEventPublisher` | none |
| Check types | `cpu`, `memory` (`mem_used_pct`, `swap_used_pct`, Linux `psi_some_avg10`), `process`, `port`, `ping`, `http` (status, latency, text, certificate expiry), `cert` (files, directories, Windows stores, a TLS endpoint), `ntp` (SNTP offset), `smart`; Windows `av` (Defender); Linux `systemd_failed`, `inodes`. Every type has a param schema with size caps and defaults in `Checks\CheckCatalog`; `GET endpoint_devices/check_types` serves it | `Checks\CheckCatalog`, `Settings\ChecksValidator`; Go: `endpoint-agent/internal/collect/checks_ext*.go` | none |

**REST routes** (all additive, shapes in [openapi-device.yaml](../rmm/openapi-device.yaml)): `endpoint_devices/alerts` (list, `groups`, `{id}`, `{id}/ack`, `{id}/resolve`), `maintenance` (CRUD), `escalation_policies` (CRUD), `alerting/settings`, `check_types`, and per device `{id}/alerts`, `{id}/alerting` (why a bad check has no alert), `{id}/maintenance`, `{id}/parent`, `{id}/checks/{key}/thresholds`. Grants: reads `rmm.device.view`; acknowledge, resolve, parents and windows of one client or device `rmm.alert.manage`; windows over all, a site, a group or a tag, escalation policies and the storm limits `rmm.admin`; threshold overrides `rmm.device.manage`. The same operations are plain calls on `RmmModule::alertingActions()` (`Alerting\AlertingActions`) and the reads on `alerts()` (`AlertService::list/find/groups`).

**What an edition does to adopt Phase 3**
1. Run the Core migrations (0020).
2. Optional: implement `RmmEscalationInterface` and pass it as the `escalation` option of `RmmModule`. Without it nothing is delivered and escalation steps stay due (they are retried, then skipped; Core never marks an undelivered notice as sent). Use `Testing\RmmEscalationConformanceTestCase`.
3. If its own screens acknowledge or resolve alerts, call `$module->alerts()->acknowledge($alertId, $userId)` / `resolveExternal($alertId)` from that path so Core's record and the escalation clock agree.
4. Map the new ability `rmm.alert.manage` in its `AccessPolicyInterface`.
5. Switch on `alerting` (`RmmSettings::update(['features_json' => [..., 'alerting' => true]])`) once agents of this release are rolled out. Alerts that were open before are adopted by the next housekeeping run.
6. Render the new read models; it should also stop honouring its own `rmm_maintenance_mode` flag for agent alerts if it wants windows to be the single source (Core's windows do not read that flag).

## Phase 4: patch management

Migration `0028_rmm_patching` (eight new tables, nothing existing altered, idempotent). It stays dormant until the **`patching` sub-switch** (`features_json`, in `RmmSettings::FEATURES` since Phase 0) is turned on: with it off no patch table is read, `Housekeeping` skips the patch step, a check-in costs the same number of statements, and an agent that does not announce `patch:scan` / `patch:install` is never offered a patch job (the golden transcripts replay identically). The operator guide, the safety defaults and what is not done: [PATCHING.md](../rmm/PATCHING.md).

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Job types | `patch_configure` (Windows Update control, 1.0.0-rc.65, capability `patch:configure`; see PATCHING.md section 12), `patch_scan` (read only; params `categories`, `max_items`) and `patch_install` (params `ids` of at most 40, `mode` = `dry_run` by default, `max_minutes`; destructive: offered at most once). Strict allow-list validators; each needs an announced capability (`patch:scan`, `patch:install`); the generic job endpoint refuses both | `Patch\PatchProtocol`, `PatchJobTypes` | `endpoint_agent_jobs` |
| Scan | Queue (never twice while one waits), signed job, result applied from the job report (or by the next housekeeping pass: load shedding, a lost result that arrives late). The report is validated defensively: ids that are not valid for the platform are dropped, strings are cleaned, counts are recomputed, a truncated list never marks the rest installed | `PatchScanService` | `rmm_patch_scans`, `rmm_patch_available`, `rmm_patch_jobs` |
| Approval | By hand (`update_ids`, narrowed by device or client, only the caller's clients), by rule, by policy (`auto_days_<kind>` plus the ring's delay), optionally by two people (a Phase 2 approval of kind `patch` freezing the (device, update) pairs). A declined update is never approved automatically | `PatchApprovalService` | `rmm_patch_available`, `rmm_patch_rules`, `rmm_approvals` |
| Policies and rings | A patch policy holds only the settings it decides (ring, approval mode, per-kind days, install enabled, window, restart policy, max minutes, two person). The scope mechanism and the resolver are Phase 2's (`Policy\PolicyResolver`): client, site, group, tag, device, priority, enforce; no policy means the safe defaults | `PatchPolicyStore`, `PatchPolicyResolver`, `PatchPolicySettings` | `rmm_patch_policies`, `rmm_patch_assignments`, `rmm_patch_rings` |
| Install | Only approved updates, a dry run by default, one install job per device, 40 ids per job, the agent re-checks every id, never accepts an EULA, never removes a package, never restarts. A restart is a separate confirmed `reboot` job. Results become history rows, statuses, `reboot_pending`, events, a follow-up scan | `PatchInstallService` | `rmm_patch_history`, `rmm_patch_available` |
| Scheduler | In `Housekeeping::run()`: due scans (jittered by device), automatic approvals, installs for devices whose policy has `install_enabled`, window open (daily, or a Phase 3 maintenance window), not suppressed (schedule gate), online, under the fleet and per-client limits, shed level 0 or 1. Dry runs only until `patch_live_install` is 1 | `PatchScheduler` | the above |
| Alerts | `patch.compliance` (warn after `patch_overdue_days`, fail at twice that, warn on a stale scan) and `patch.install_failed`, through the check evaluator so Phase 3 rules apply | `PatchComplianceService` | `endpoint_agent_checks` |
| Reads | `RmmReadModel::patchSummary($device)`, `patchCompliance($visibleClientIds, $filters)` (by client, site, group; ring distribution), the updates and history of a device, one row per missing update across the fleet | `PatchReader` | none |
| Events | `rmm.patch.scan_completed`, `.approved`, `.install_started`, `.install_finished`, `.install_failed` (the approval event is not about one device: `device_id` 0) | `RmmEvent` | none |

**REST routes** (all additive, shapes in [openapi-device.yaml](../rmm/openapi-device.yaml)): per device `{id}/patches`, `{id}/patches/history`, `POST {id}/patches/scan`, `POST {id}/patches/install`; fleet `patches`, `patches/compliance`, `POST patches/approve`, `POST patches/decline`, `patches/rules`, `patches/rings`, and `patch_policies` with `{id}/assignments`. Grants: reads `rmm.patch.view`; scan, approve, decline, dry run, rules, rings and policies `rmm.patch.manage`; a real install `rmm.patch.install` (plus `rmm.job.reboot` when it asks for a restart); the second approver `rmm.job.approve` and `rmm.patch.manage`. Rings and patch policies change only for a caller whose scope is not limited to some clients.

**What an edition does to adopt Phase 4**
1. Run the Core migrations (0028).
2. Map the abilities `rmm.patch.view`, `rmm.patch.manage` and `rmm.patch.install` in its `AccessPolicyInterface`.
3. Roll out an agent of this release (0.8.0 or later), then switch on `patching`.
4. Render the read models: a Patches tab on the asset page, a fleet compliance page, patch policy pages (policies, assignments, rings, rules, install window picker), and show `patch` approvals on the approvals page.
5. Leave `patch_live_install` at 0 until a dry run has been seen on a pilot machine.

## Phase 5: software deployment and reporting

Migration `0029_rmm_software_deploy` (eight new tables, nothing existing altered, idempotent). It stays dormant until the **`software_deploy` sub-switch** (`features_json`; new in `RmmSettings::FEATURES`) is turned on: with it off no software table is read, `Housekeeping` skips the software step, a check-in costs the same number of statements, and an agent that does not announce `software:detect` / `software:install` is never offered a software job (the golden transcripts replay identically). The operator guide, the safety defaults and what is not done: [SOFTWARE_DEPLOY.md](../rmm/SOFTWARE_DEPLOY.md).

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Job types | `software_detect` (read only; one parameter `rules`, a JSON text of up to 25 `{key, kind, value, min}`) and `software_install` (`action`, `mode` = `dry_run` by default, `fmt`, then the package name or the pinned download; destructive: offered at most once). Strict allow-list validators, mirrored by the Go agent and by shared accept/reject vectors; each needs an announced capability (`software:detect`, `software:install`); the generic job endpoint refuses both | `Deploy\DeployProtocol`, `DeployJobTypes` | `endpoint_agent_jobs` |
| Catalog | Packages and **immutable** versions (apt, dnf: a package name; msi: address, SHA-256, size, product code; exe: address, SHA-256, size, silent arguments, detection rule). Everything an agent will run is validated when saved and again when a job is built | `Deploy\PackageCatalog` | `rmm_packages`, `rmm_package_versions` |
| Package source | An address must be https on an allowed host, a DNS name, no user information, only the default port, no fragment or query; the hash and size are required. The decision is `PackageSourcePolicyInterface` (default `AllowedHostsPolicy` over `rmm_software_hosts`); an edition may replace it (`RmmModule::setPackageSourcePolicy()`) and runs the conformance kit | `Contracts\PackageSourcePolicyInterface`, `Deploy\AllowedHostsPolicy`, `Deploy\SourceUrl`, `Testing\PackageSourcePolicyConformanceTestCase` | `rmm_software_hosts` |
| Assignments | A package to global / client / site / group / tag / device, install or uninstall, optional version; the most specific scope wins; the patch ring's delay is added to the activation time; a `two_person` package waits for a second user | `Deploy\DeployExpectations`, `DeployApprovalService` | `rmm_package_assignments`, `rmm_package_installs`, `rmm_approvals` (kind `software`) |
| Detection and install | Detection every `software_detect_interval_s` (jittered); a dry run for anything missing; the real install only when `software_live_install` is 1, one per device, under the fleet and per-client limits, outside "leave this device alone" windows, retried at most three times 12 hours apart; the agent verifies by detection and never restarts | `Deploy\DeployService`, `DeployScheduler` | `rmm_package_installs`, `rmm_package_history`, `rmm_package_jobs`, `rmm_deploy_state` |
| Reads | `RmmReadModel::deploymentStatus($device)`, `deploymentReport($visibleClientIds, $filters)` (by package, client, ring or device), history of a device, a formula-safe CSV | `Deploy\DeployReader` | none |
| Events | `rmm.deploy.started`, `rmm.deploy.finished`, `rmm.deploy.failed` (job id, package name, action, mode, result; never an address, hash or output) | `RmmEvent` | none |

**REST routes** (all additive, shapes in [openapi-device.yaml](../rmm/openapi-device.yaml)): per device `{id}/deployments`, `{id}/deployments/history`, `POST {id}/deployments/detect`, `POST {id}/deployments/run`; fleet `software_packages` (+ `{id}`, `{id}/versions`, `{id}/versions/{version_id}`), `software_assignments`, `software_hosts`, `software_report` and `software_report/csv`. Grants: reads `rmm.software.view`; catalog, detection and dry run `rmm.software.manage`; assignments and a real install or removal `rmm.software.deploy`; the host list `rmm.admin`; the second approver `rmm.job.approve` and `rmm.software.deploy`. The catalog, the host list and fleet-wide assignments change only for a caller whose scope is not limited to some clients.

**What an edition does to adopt Phase 5**
1. Run the Core migrations (0028 and 0029).
2. Map the abilities `rmm.software.view`, `rmm.software.manage` and `rmm.software.deploy` in its `AccessPolicyInterface`.
3. Roll out an agent of this release, then switch on `software_deploy`.
4. Render the read models: a Software tab on the asset page, a catalog page (with the allowed hosts), an assignments page, a deployment report page with a CSV button, and show `software` approvals on the approvals page.
5. Leave `software_live_install` at 0 until a dry run has been seen on a pilot machine.

## Change monitoring (registry, configuration files, groups, tasks, Security log presets)

Migration `0030_rmm_change_monitor` (four new tables, nothing existing altered, idempotent). Dormant until the **`change_monitor` sub-switch** is on (`RmmSettings::FEATURES`): with it off no change table is read by a check-in, `agent_changes` answers `503 feature_disabled`, the offer is not made and an agent that does not announce `change:monitor` is answered exactly as before. Operator guide, privacy rules, scale numbers and the security review: [CHANGE_MONITOR.md](../rmm/CHANGE_MONITOR.md). Wire contract: [PROTOCOL.md](../rmm/PROTOCOL.md) 3.2.7 and 3.9.

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Offer | Only to an agent that announced `change:monitor`, switch on, shed level below 2, a watch for its platform, a usable signing key: `features: ["change:monitor"]` and `config.change`, an Ed25519-signed object (domain line `rivetit-change-config-v1`, canonical JSON) | `Change\ChangeSettings::agentConfig()`, `Crypto\Signer::changeConfigMessage()`, `Checkin\CheckinService` | `endpoint_agent_change_settings` |
| Presets | Code constants: Windows startup, services, Defender, firewall, RDP, UAC, Update policy, local administrators, scheduled tasks, hosts; Linux ssh, sudo, accounts, cron, systemd, startup, hosts, PAM; two inventory entries that are merged, not read | `Change\ChangePresets` | none |
| Watch policy | `ChangeWatchPolicyInterface::allows($kind, $target, $clientId)`: never the credential hives, shadow files, private keys, certificate stores; never a whole hive or system folder; no control or invisible character. Asked on save, on building a device's configuration and for every record; the agent has a copy of the rules. Default `ChangeWatchPolicy`; replace with `RmmModule::setChangeWatchPolicy()` and run the conformance kit | `Contracts\ChangeWatchPolicyInterface`, `Change\ChangeWatchPolicy`, `Testing\ChangeWatchPolicyConformanceTestCase` | none |
| Ingest | `agent_changes`: bounded batch, per-minute budget, device and fleet caps, duplicates stored once, every record validated against the device's own watches, texts cleaned and redacted again | `Change\ChangeService`, `Http\DeviceApi::changes()` | `endpoint_agent_change_records`, `endpoint_agent_change_state` |
| Search and timeline | search by device, client, time, kind, watch, change, target, item, actor, text; a per-device timeline that merges the software inventory, with actors and a count per day | `Change\ChangeService`, `Change\ChangeActions`, `Read\RmmReadModel::changeSearch()`, `changeTimeline()`, `changeStats()` | none |
| Rules | A plain filter (no regular expression) plus a count in a window drives the check `change.rule_<id>` through the check evaluator; a recommended set; recovery by housekeeping | `Change\ChangeRuleService` | `endpoint_agent_change_rules` |
| Events | `rmm.change.detected` (at most 20 per batch), `rmm.change.rule_matched` | `RmmEvent` | none |
| Security log presets | Eight named presets expand into three ordinary `eventlog` sources of the Windows log configuration; the aggregated failed-logon source only for an agent that announced `logs:presets` | `Logs\SecurityLogPresets`, `Remote\RemoteSettings` | `endpoint_agent_remote_settings.logs_collect_json` |

**REST routes** (additive, [openapi-device.yaml](../rmm/openapi-device.yaml)): `GET endpoint_devices/changes`, `changes/stats`, `GET|PUT changes/settings`, `changes/rules` (+ `{id}`, `recommended`), `{id}/changes`, `{id}/changes/timeline`, `{id}/changes/status`; device endpoint `agent_changes`. Abilities: `rmm.change.view` (read; map like `rmm.job.run_saved`), `rmm.change.manage` (presets, custom watches, rules; needs all-client access for the global parts); the switch and the caps need `rmm.admin`. Audit rows for every settings change, rule change and denial.

**What an edition does to adopt change monitoring**
1. Run the Core migrations (through 0030).
2. Map `rmm.change.view` and `rmm.change.manage` in its `AccessPolicyInterface`.
3. Route the new device endpoint `agent_changes` to `DeviceApi::handle()` like `agent_logs` (a flat per-resource file in RivetIT's `api/v1`).
4. Roll out an agent of this release, then switch on `change_monitor` (with the storage acknowledgement).
5. Render the read models: a Changes tab on the asset page (search and timeline), a settings page (presets, custom watches, caps, the storage text and sizes), a rules page with the recommended set, and HTML-escape every record text.
6. If it replaces the watch policy, run `ChangeWatchPolicyConformanceTestCase`.

## Scale: the write path, storage, workers, read cache, herd control

Migration `0021_rmm_scale_storage` (five new tables, nothing existing altered). All of it is on by default only where it changes no behaviour (the cheaper check-in, the cache of the dashboard counters); the rest is off until a limit or an option turns it on. Measurements and the model are in [CAPACITY.md](../rmm/CAPACITY.md) 13 to 16; [SCALING.md](../rmm/SCALING.md) says what is done and what is pending (the 24 hour / 10,000 device validation is NOT done).

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Write path | A steady check-in: one device `UPDATE`, no re-read of the device row, check rows read in one statement and upserted in one, one job probe. Same response bytes (the golden replay is the proof). Opt-in `check_touch_s` skips the "last reported" refresh of an unchanged healthy check | `Checkin\CheckinService`, `Checks\CheckEvaluator`, `Job\JobService` | none |
| Rollups and partitions | Daily tier from the hourly rows (windows over 7 days read it); opt-in, probed time partitions of the history tables with `DROP PARTITION` retention, the batched DELETE as the fallback | `Storage\MetricRollup`, `PartitionMaintenance`, `StorageMaintenance`; `Support\DatabaseMetricSink` | `rmm_metric_daily`, `rmm_storage_state` |
| Workers | SKIP LOCKED claiming (lease fallback), exact per-queue limit, dead-worker reclaim, autoscaling hint and Prometheus gauges | `Jobs\JobClaimer`, `Capacity\IngestQueue`, `AutoscaleHint` | `integration_jobs` |
| Read path | Stale-while-revalidate cache for the fleet counters, the panel and (shared cache) the release list; soft and hard invalidation hooks | `Support\RmmCache` | `rmm_cache` or your PSR-16 cache |
| Herd control | Warm start ramp, token bucket per client for check-ins and enrollment, both optional; the gate template enforces the warm start before any database work | `Capacity\HerdControl`, `DbTokenBucketStore`, `RedisTokenBucketStore` | `rmm_token_buckets`, `rmm_herd.json` |
| External metric store | Optional time-series store behind a bounded outbox; the database sink stays for "latest" and as the fallback | `Metrics\*`, `Contracts\ExternalMetricStoreInterface` | `rmm_metric_outbox` |

**What an edition does to adopt it:** see UPGRADING.md ("Adopting RMM scale"). The new `RmmModule` options are `cache` (a PSR-16 cache), `redis` (a `RedisClientProviderInterface`) and `metric_reader`; the new accessors are `storage()`, `partitions()`, `cache()` and `herd()`.

## Phases 6 and 8: remote tools and log collection

Built after v1.0.0-rc.10 (migration `0022_rmm_remote_and_logs`, five new tables, nothing existing altered). Everything is off until an administrator turns on the sub-switches `remote_tools`, `filetransfer` and `logs` (none of them is in the legacy defaults, so an upgrade changes nothing and the golden transcripts of the old agents replay identically). The operator guide, with the risk texts, the limits and the built-versus-remaining list, is [REMOTE_AND_LOGS.md](../rmm/REMOTE_AND_LOGS.md); the wire contract is PROTOCOL.md 3.2.4 and 3.6 to 3.8.

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Job types | `svc_list`, `svc_control`, `proc_list`, `proc_kill`, `file_get`, `file_put` in the registry, each with a capability flag the device must have announced (`remote:services`, `remote:processes`, `remote:files`; a device that announced nothing is never assumed to have it), a strict parameter validator and a default timeout. `JobType::$capability` is the new registry field; `JobService::create()` refuses (`code: unsupported`) and `offer()` skips a job the device cannot run | `Remote\RemoteJobTypes`, `RemoteProtocol`, `Job\JobType`, `JobTypeRegistry`, `JobService` | `endpoint_agent_jobs` |
| Services and processes | Queue a list, read the latest answer, control a service, end a process. Confirmation rules and the agent's own-service guard are on the server and again on the agent. The generic `POST .../jobs` refuses these types, so nothing can bypass the validators, the confirmation or the switch | `Remote\RemoteActions` | `endpoint_agent_jobs` |
| File transfer | Ledger of transfers (state machine `awaiting_content` / `queued` / `receiving` / `delivering` / `complete` / `failed` / `expired` / `deleted`), a one-time token per transfer (only its SHA-256 is stored), chunks of at most 1 MiB, the server hashes what it stored, size cap, storage budget, expiry and pruning; download is open to `rmm.remote.manage`, upload to `rmm.admin` | `Remote\TransferService`, `PathPolicy`, `Http\DeviceApi::transfer()` | `endpoint_agent_transfers`, files under `transfer_dir` |
| Mesh | `POST endpoint_devices/{id}/remote` takes `view` (`desktop`, `terminal`, `files`); the last two also need `rmm.remote.manage` and `remote_tools`. `MeshService::launch($dev, $user, $id, $force, $view)` and `MeshCookie::launchUrl(..., $viewmode)` (11, 12, 13). `GET .../remote/mesh` says what a caller may open; `PUT .../remote/node` maps the node | `Mesh\MeshService`, `MeshCookie`, `Technician\TechnicianActions::launchRemote()` | `endpoint_agent_mesh_nodes` |
| Log ingest | `agent_logs`: bounded batch, per-minute budget, row caps, duplicate detection, redaction, level mapping; `config.logs` offered in the check-in only to an agent that announced `logs:collect` while the switch is on and nothing is shed | `Logs\LogService`, `Remote\RemoteSettings`, `Checkin\CheckinService` | `endpoint_agent_log_events`, `endpoint_agent_log_state` |
| Retention | `Housekeeping::run()` prunes by age, then trims devices above their cap, then the fleet above its cap, in transactions of 2000 rows that also lower the counters (keys `pruned_logs_retention`, `pruned_logs_device_cap`, `pruned_logs_fleet_cap`, `transfers_expired`, `transfers_pruned`, `log_rule_alerts_recovered`) | `Logs\LogService::prune()`, `Remote\TransferService::prune()` | |
| Search | newest first; device, client, time range (a fleet search spans at most 7 days, a device search 90), severity or worse, source, event id, text (substring, wildcards escaped); client scoped | `Logs\LogService::search()`, `RmmReadModel::logSearch()` | |
| Log rules | `Logs\LogRuleService` (CRUD, evaluation per accepted batch, `sweep()` from housekeeping); a match reports `log.rule_<id>` through `CheckEvaluator::apply()`; never a regular expression | `Logs\LogRuleService`, `LogActions` | `endpoint_agent_log_rules` |
| Events | `rmm.file.transferred`, `rmm.log.rule_matched`, (and the existing `rmm.job.*`, `rmm.check.*`, `rmm.alert.*`) | `RmmEvent`, `Webhooks\EventCatalog` | |

**Read model additions** (`RmmReadModel`, no authorization inside, the caller has authorized the device): `remoteSnapshot($deviceId, 'services'|'processes')`, `fileTransfers($deviceId)`, `logSearch($filters, $visibleClientIds, $limit, $offset)`, `logStats($deviceId)`. `jobs()` and `deviceView()` no longer carry the output of a remote-tool job (it is read through the remote endpoints, which need `rmm.remote.manage`); `job()` asks for `rmm.remote.manage` on those types.

**Plain calls** for an edition's pages: `$module->remoteActions()` (`listServices`, `controlService`, `listProcesses`, `killProcess`, `snapshot`, `jobResult`, `requestDownload`, `createUpload`, `uploadContent`, `listTransfers`, `transfer`, `downloadContent`, `deleteTransfer`, `meshInfo`, `settings`, `updateSettings`) and `$module->logActions()` (`deviceLogs`, `fleetLogs`, `stats`, rule CRUD). Each returns an `ActionResult`; `downloadContent()` returns the path, length, SHA-256 and a safe file name for the caller to stream (`Http\FileDownload` does it for the REST route).

**What an edition does to adopt Phases 6 and 8**
1. Run the Core migrations (0022; 0021 belongs to the RMM scale work).
2. Route the two new device endpoints like the others: `agent_transfer` and `agent_logs` map to `DeviceApi::handle()` through an `RmmRequest` whose `endpoint` is that name (a raw body stream, the `X-Transfer-*` headers lower-cased into `headers`, the same TLS and client-IP rules). `agent_transfer` accepts GET and POST, `agent_logs` POST. Add both to the pre-bootstrap gate's list if you use one; the state file already carries the sub-switches.
3. Give the module a transfer folder: the `transfer_dir` option (or `binary_dir`). Without one, file transfer answers `not_configured`.
4. Map the new ability `rmm.remote.manage` in your `AccessPolicyInterface` (RivetIT: `module_rmm_remote_connect >= 2`, or `module_rmm_scripts >= 3`; it is stronger than `rmm.remote.launch`). `rmm.admin` already covers sending files and the settings. No new ability for logs: reading uses `rmm.job.run_saved`, rules use `rmm.alert.manage`.
5. Serve the new technician routes: `TechnicianApi` already mounts them (`RemoteApi`); a raw `PUT` body (a file) must reach it as the request's `bodyStream` with no JSON decoding in front.
6. Optional: subscribe to `rmm.file.transferred` and `rmm.log.rule_matched`.
7. Render the pages, using `remoteActions()`, `logActions()` and the read-model methods above, and show the two risk texts verbatim when an administrator turns a switch on.
8. Roll out an agent of this release (it announces `remote:*` and `logs:collect`), then switch the features on. An older agent keeps working and is simply never offered a remote tool or a log config.

## Pushed Mesh agent install and the MSI installer (1.0.0-rc.16)

Built after v1.0.0-rc.15 (migration `0025_rmm_msi_templates`, one new table). Operator guides: [REMOTE_AND_LOGS.md](../rmm/REMOTE_AND_LOGS.md) ("Push the Mesh agent to a device that is already enrolled"), [AGENT_BUILD.md](../rmm/AGENT_BUILD.md) ("The Windows MSI template"), [MSI_VERIFY.md](../rmm/MSI_VERIFY.md) (the Windows checklist); wire contract: [PROTOCOL.md](../rmm/PROTOCOL.md) 3.2.6, 3.5 and 6.

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Push install | `RemoteActions::installMeshAgent($who, $deviceId, $force)` queues a signed `mesh_install` job whose parameters are `MeshAgentService::jobParams()` (the stored Mesh settings, nothing the caller sent); the device group id is sealed out of the job row (`extra.secret`). Idempotent, `rmm.remote.manage`, `remote_tools` switch, Mesh configured, agent announced `job:mesh_install` | `Remote\RemoteActions`, `Remote\RemoteJobTypes`, `Mesh\MeshAgentService`, `Job\JobExtras` | `endpoint_agent_jobs`, `rmm_job_extra` |
| Bulk install | `installMeshAgentBulk($who, {target, force?, confirm})`: the target's live linked devices inside the caller's clients, capped by `bulk_run_max`, refused above `approval_bulk_threshold` | `Remote\RemoteActions`, `Scripts\TargetResolver` | none |
| Removal | `uninstallMeshAgent($who, $deviceId, $confirm)`: destructive `mesh_uninstall` job | `Remote\RemoteActions` | `endpoint_agent_jobs` |
| Routes | `POST {id}/mesh/install`, `POST {id}/mesh/uninstall`, `POST mesh/install` | `Http\RemoteApi` | none |
| Device detail | `mesh_install` `{available, agent_supports, installed}` while the install is available | `Read\RmmReadModel` | none |
| MSI templates | `BinaryStore::publishMsi/setCurrentMsi/currentMsi/deactivateMsi/activateMsi/downloadMsi`, `RmmAdmin::uploadMsiTemplate/msiTemplateAction`, `RmmReadModel::msiTemplates()`; validated by `Binaries\MsiInspector` (OLE signature, size, not stamped, platform from the summary information) | `Binaries\BinaryStore`, `Binaries\MsiInspector` | `endpoint_agent_msi_templates` |
| Installer format | `format` = `exe` (default) or `msi` on `InstallerService::issue/issueDownload`, `RmmAdmin::downloadInstaller/deploymentCommands` and `POST agent_installer`; an MSI is a copy of the current template for the architecture with the unchanged `payload || footer` trailer appended, named `RivetIT-Agent-<client>-x64.msi` | `Installer\InstallerService`, `Installer\InstallerDownload`, `Installer\InstallerFormat`, `Http\DeviceApi` | `endpoint_agent_installer_options` (unchanged) |

Edition work: the device-page and fleet buttons, the Add device `Format` selector, the MSI template upload page and the `msiexec` deployment commands (UPGRADING.md, "1.0.0-rc.16").

## Optional MeshCentral agent install and node-id mapping (1.0.0-rc.12)

Built after v1.0.0-rc.11 (migration `0023_rmm_mesh_agent`, three new tables, nothing existing altered). Off by default: nothing changes until an administrator saves the Mesh install settings and ticks "also install the MeshCentral agent" when issuing an installer. The RivetIT installer never bundles a Mesh binary; the agent pulls it from the customer's own Mesh server over https (system roots or a pinned certificate hash), a failure never fails the RivetIT install, and uninstall leaves Mesh alone unless `--remove-meshagent`. From rc.15 (migration `0024_rmm_mesh_group_url`) the device group id is MeshCentral's 64-character URL form (the `meshid` of its download address, verified against a real MeshCentral), accepted as the bare value, the whole pasted address, `mesh//...` or hex, and a public-CA certificate needs no pin. Operator guide: [REMOTE_AND_LOGS.md](../rmm/REMOTE_AND_LOGS.md) ("Install the MeshCentral agent with the RivetIT agent"); wire contract: [PROTOCOL.md](../rmm/PROTOCOL.md) 3.2.5 and 6.

| Area | Behaviour | Core classes | Storage |
|---|---|---|---|
| Installer option | `InstallerService::issue()` / `issueDownload()` and `RmmAdmin::downloadInstaller()` / `deploymentCommands()` take a trailing `bool $installMeshAgent = false`. Refused up front (nothing created) unless Mesh is enabled, the address is https and a group id is set. Remembered per enrollment token, so the token-gated `agent_installer` download serves the same payload; if the Mesh settings stopped allowing it by then the installer is served WITHOUT it and `Installer Mesh Skipped` is audited | `Installer\InstallerService`, `InstallerDownload`, `InstallerStamp` | `endpoint_agent_installer_options` |
| Payload | (tokens issued before rc.27 only; newer tokens carry nothing of Mesh and the server pushes a `mesh_install` job after approval) two optional members after `expires_at`: `install_mesh_agent` (true) and `mesh` (`url`, `meshid`, optional `pin`, the full `agent_ids` table, `install_args`). A payload that does not ask for Mesh is byte for byte the old one; the version stays 1 | `Installer\InstallerStamp::buildPayload()` | |
| Settings | `mesh_group_id` (hex 32 to 128, or `mesh//...`, converted), `mesh_server_cert_pin` (SHA-384 or SHA-256 hex, empty = system roots), `mesh_auto_map_overwrite`, optional corrections `mesh_agent_ids` / `mesh_install_args`, and the launch view parameters `mesh_hide` (0 to 255, default 31) / `mesh_hide_tools` (empty = same). All validated, nothing written on any error. `mesh_enabled` and `mesh_url` stay in `RmmSettings`. REST `GET`/`PUT endpoint_devices/remote/mesh` (`rmm.admin`); `RmmAdmin::saveMesh()` takes them too | `Mesh\MeshAgentSettings`, `MeshAgentCatalog`, `Remote\RemoteActions::meshSettings()`, `updateMeshSettings()` | `endpoint_agent_mesh_settings` |
| Pin probe | `MeshService::probePin($base)`: TLS only, through the `UrlPolicy`-vetted pinned addresses, certificate NOT verified (trust on first use), proposes the SHA-384; never saved by the probe (`saveMesh(['mesh_probe_pin' => true])` returns `pin_probe`) | `Mesh\MeshService` | |
| Device report | optional `mesh_agent` member of the check-in and capability `mesh:nodeid`: state recorded on change, `rmm.mesh.agent_installed` once, node-id mapping (rules in [REMOTE_AND_LOGS.md](../rmm/REMOTE_AND_LOGS.md)), conflicts refused and flagged. Never fails a check-in; costs nothing for an agent that does not send it | `Mesh\MeshAgentService::report()`, `Checkin\CheckinService` | `endpoint_agent_mesh_agents`, `endpoint_agent_mesh_nodes` |
| Read model | `RmmReadModel::detail()` / REST `GET endpoint_devices/{id}` gain `mesh_agent` only once the device has reported one (the golden transcripts therefore replay identically); `conflict_device_id` is given only when the other device belongs to the same client | `Mesh\MeshAgentService::stateFor()` | |
| Events | `rmm.mesh.agent_installed`, `rmm.mesh.node_conflict` (23 `rmm.*` events); audit `Mesh Agent Installed`, `Mesh Agent Install Failed`, `Mesh Node Mapped`, `Mesh Node Moved`, `Mesh Node Differs`, `Mesh Node Conflict`, `Installer Mesh Skipped` | `RmmEvent`, `Webhooks\EventCatalog` | |

**What an edition does to adopt it**
1. Run the Core migrations (0023). Until then an installer download is never refused over the optional feature.
2. Add the check box "Also install the MeshCentral agent (after the device is approved)" (off by default; since rc.27 the installer carries no Mesh data and the server pushes the install once the device is linked, see UPGRADING.md "Adopting Mesh install after approval") to the Add device / download installer dialog and pass it as `$installMeshAgent`; show the refusal text when it comes back.
3. Add the fields to the MeshCentral settings page: device group id, certificate pin with a "read it from the server" button (`mesh_probe_pin`, show `pin_probe`, let the administrator confirm before saving), the overwrite switch, and (advanced) the id and argument corrections.
4. Show the Mesh agent state on the device page from `detail()['mesh_agent']`, with a visible hint for `conflict` and `kept_manual`.
5. Optional: subscribe to the two events. No new ability: settings are `rmm.admin`, issuing the installer is `rmm.token.manage`.
6. Ship the agent of this release (an older agent never sends the report and ignores the payload members).

**Verified:** PHP unit and integration tests, the Go tests with a mock Mesh server, a Linux container run against a mock Mesh server serving a fake `meshagent`. **Not verified against a real MeshCentral:** the download address, the agent ids (Windows ARM64 least certain), the install and uninstall arguments, where the node id can be read, and the Windows code on a Windows host.

## Device header view-model

`RmmReadModel::header($detail)` (pure, no query; `Rmm\Presentation\DeviceHeader::build()`) turns the device detail into the short header both editions render, and `RemoteActions::headerRemote($principal, $deviceId, $hints)` gives the remote-access part for one caller (`Presentation\RemoteHeader::decide()` is the pure table). Nothing existing changed; `meshInfo()` and the detail keys are as before.

`header()` returns `name`, `status`, `os {family: windows|linux|other, label}`, `meta {os_version, arch, last_seen_at, agent_version, ring}`, `has_desktop` (bool or null from an older agent), `chips` and `volumes`. `chips` holds at most four entries in the fixed order **cpu, ram, disk, uptime** (a chip without data is left out): `{key:cpu|ram, pct, level}`, `{key:disk, label, used_pct, free_bytes, total_bytes, level, pool, more}`, `{key:uptime, seconds}`. `level` is `ok|warn|crit`, from the same threshold shape alerting uses: CPU and memory warn at 85 and crit at 95; disk warn at 80 and crit at 90 (the limit itself counts; override per key with the second argument).

**Which volume is the disk chip** (first match wins):

| Step | Rule |
|---|---|
| 1 | Pseudo volumes are never a unit: file systems tmpfs, devtmpfs, ramfs, squashfs, overlay, aufs, proc, sysfs, devpts, cgroup\*, fuse.\*; mounts under /run, /sys, /proc, /dev, /snap, /var/lib/docker, /var/lib/containers, /var/lib/kubelet; size 0. Windows: anything that is not a drive letter, and a label of Recovery, System Reserved or EFI. They stay in `volumes` with `pseudo: true`. |
| 2 | `/boot/efi`, `/boot/firmware`, `/efi` are minor: chosen only when nothing else is left. |
| 3 | Pool members collapse into one unit (see below). |
| 4 | The system unit wins (C: on Windows, / on Linux; the pool that holds it), else the fullest unit. |

`more` is the number of other non-pseudo, non-minor units (pools count once). Fresh metrics figures (`used_pct`, `free_bytes`, `total_bytes`) win over the inventory's for the same mount; a metrics-only disk still shows.

**Pools.** With the agent's additive `source` (the device column of /proc/mounts, or the Windows volume GUID): ZFS volumes group by the first path segment of the dataset (`rpool/data/subvol-102-disk-0` -> `rpool`); any other volume that shares a `/dev/...` source with another (btrfs subvolumes, bind mounts) groups under that device. Without it (old agents) the fallback is: ZFS volumes with the same free figure, or volumes with the same free and total figures. A pool's figures: ZFS used = sum of the members' used, free = the shared free space, total = used + free; other kinds report the shared total and free once. A pool entry in `volumes` is `{mount, label (pool name), fs_type, used_pct, free_bytes, total_bytes, level, pseudo:false, pool:{name, kind: zfs|device|shared, used_pct, free_bytes, total_bytes, level, count, children[]}}`; a loose volume is `{mount, label, fs_type, used_pct, free_bytes, total_bytes, level, pseudo}`. Mount strings lose control characters and are cut at 200 characters, the list at 200 entries (the check-in itself keeps 32 disks).

**Remote.** `{state, views[{view: desktop|terminal|files, label, available, reason?}], primary, hint, can_map_manually}`.

| State (first match) | When |
|---|---|
| `disabled` | Mesh switched off |
| `not_configured` | on, but no address or login key |
| `unmapped_agent_installed` | no node yet and the device reported an installed Mesh agent |
| `unmapped` | no node, no agent reported |
| `offline` | mapped, but the device is offline, stale or never checked in |
| `ready` | otherwise |

Views: desktop needs `rmm.remote.launch`; terminal and files need `rmm.remote.manage` and the `remote_tools` switch; all three need state `ready` or `offline`. Primary: Windows leads with desktop (terminal when the agent reports `desktop_session: false`, i.e. Server Core); Linux and other leads with terminal, except desktop when the agent reports `desktop_session: true` and the edition did not pass `server: true`. A primary that is not available is null (Windows falls back to the other available view). `can_map_manually` is true while Mesh is configured, no node is mapped and the caller may manage. A caller outside the device's scope gets 404; one without remote abilities gets every view unavailable with the reason.

**Agent (additive, protocol unchanged).** Inventory disks gain optional `source` and `label` (Linux: the /proc/mounts device; Windows: the volume GUID and label) and the inventory gains `desktop_session` (Linux: graphical default target, an enabled display manager or an X/Wayland socket; Windows: false only for Server Core and Nano). The server keeps them in the stored inventory and ignores nothing else; an older agent simply omits them.

## Behaviour that matters

- **Authorization is decided on every call.** The role may not view devices at all: 403, which reveals nothing about any device. The device is missing **or** outside the caller's clients: the same 404. The role lacks the specific ability: 403 with a generic reason, audited for jobs and remote sessions. A destructive job (every reboot) needs `confirm`; only a device linked to an asset receives jobs.
- **The authorizer remembers its answers for the life of the object.** `RmmAuthorizer` asks the policy once per user, ability and client and the tenancy once per user, so a page that checks fifteen things costs a handful of edition calls. The module switch is never remembered. An edition whose process outlives a request, or that changes a role mid-request, calls `forget()` (or passes `memoize: false`); the policy and tenancy adapters themselves still answer immediately.
- **Authorized reads.** `RmmReadModel::job()` (one job with its redacted output, same 403/404 rules as the REST API) and `recentFailedJobs()` (metadata only, client-scoped) take an `RmmPrincipal`, so an edition renders them without SQL.
- **Administration works while the module is off** (turning it on is one of the operations); jobs, remote and the technician REST API do not (`404 disabled`).
- **A hostname alone never links a device** to an asset; two machines are never merged; the matching rules are in [PROTOCOL.md](../rmm/PROTOCOL.md).
- **Installers.** `InstallerService::issue()` creates an audited enrollment token and the stamp payload from the current base binary; a token whose installer could not be served is revoked again. Only Windows (PE) agents are hosted: the binaries table has no platform column, so a Linux agent is installed from the release tarball with `install-linux.sh` (the Linux snippet does that); `BinaryStore::detect()` still identifies an ELF file and refuses it with that hint.
- **MeshCentral.** The login key is stored encrypted (`SecretBoxInterface`) and used to impersonate ONE limited MeshCentral account; the login URL is minted at the click and never stored or logged, only a random session id reaches the edition's remote-session log. The health probe goes through the injected `UrlPolicy` (private, loopback, link-local and metadata addresses refused unless the administrator allowed the network; loopback and metadata are never allowed) and is pinned to the vetted addresses.
- **Binaries.** A released version never changes under devices: re-publishing the identical file is a no-op, a different file for an existing `(version, arch)` is refused. File names are random (`bin_<hex>.bin`); deleting only deactivates.
- **Signing key rotation** makes every enrolled agent refuse jobs and updates until it re-enrolls (it pins the key it received); `RmmAdmin::rotateSigningKey()` says so and counts the devices affected.

## Configuration

Constructor options of `RmmModule`: `binary_dir`, `transfer_dir` (Phase 6: where file transfers are stored, default `<binary_dir>/transfers`), `max_upload_bytes` (default 64 MiB), `allow_insecure_http` (loopback test servers only), `allow_linux`, `host_fallback`, `integration_name`, `installer_prefix`, `client_label` (what your edition calls a client in text users read, default `client`; RivetIT: `department`) and `denial_reasons` (ability => sentence, replaces that ability's generic denial text). `deviceApi()` takes a `$disabledAnswer`: `uniform` (default, `503 module_disabled`) or `compat` (RivetIT's legacy `403 forbidden`); see UPGRADING. Everything else is stored in `endpoint_agent_settings` and edited through `Admin\RmmAdmin`. The module switch (master, sub-switches, limits, load shedding) and its zero-database state file are specified in the design (sections 12 and 13) and in [CAPACITY.md](../rmm/CAPACITY.md).

## How it fails

- Device endpoints answer `{"error", "code"}` with the statuses listed in [PROTOCOL.md](../rmm/PROTOCOL.md); an unexpected exception is a generic `500 internal` (details go to the PHP log only). `SapiEmitter` answers a file body that fails verification with the same 500.
- `TechnicianApi` answers `401 {"error":"Unauthorized"}` without a principal, `404 disabled` when the module is off (after the 401: an anonymous caller learns nothing about the switch, and the pre-bootstrap gate deliberately does not answer this endpoint), 403/404 as above, `413` for a body over 1 MiB, `400` for a body that is not a JSON object, `500 internal` for an unexpected exception.
- `TechnicianActions` and `RmmAdmin` never throw for a refusal: they return an `ActionResult`. `InvalidArgumentException` comes only from programming errors (an unknown setting column). `BinaryStore::publish()` throws `RuntimeException` when the storage directory is not writable.
- A policy that throws is treated as a denial.

## Security notes

Device authentication, SYSTEM-level job execution and remote access make this a high-risk module: a focused review is required before it is enabled by default anywhere. Credentials are stored as hashes (device and enrollment tokens), the signing key and the Mesh login key are sealed with the edition's key, no read model contains a secret, job output is redacted and capped when it is stored, script text is never written to the audit log (a hash is), and every denial is a generic message.

**Redaction of job output, logs and change text** (`Crypto\Redactor`, pattern-based and best effort: a secret in free text with no marker stays visible). It masks PEM
private keys, `Authorization`/`Bearer`, JWTs, the value after secret-looking names (`password`, `token`, `api_key`, `DB_PASS`, `licenseKey`, ...; quoted values to the closing
quote), `curl -u`, `mysql -p`, `sshpass -p`, PowerShell `-Password`, AWS/GitHub/Slack-bot keys, this product's own tokens and 64-hex strings, and since CORE-DATA-2 (red team
2026-11-21): the password of `scheme://user:<password>@host` (also with an empty user, `redis://:pw@host`; only the password), the whole value of a `Cookie:`/`Set-Cookie:`
header line (also curl -v's `< `/`> ` lines; not the word elsewhere), `--pass x` / `-pw x` / `-pass x`, the password of `net use \\server\share <password>` and after
`/user:name`, a `sig=` query parameter (Azure SAS), Stripe `sk_live_`/`sk_test_`/`rk_live_` keys, the path of a `hooks.slack.com/services/` webhook, and the unquoted value of a
password-like name (`password`, `passwd`, `passphrase`, `pwd`) to the end of its line (`password: a b c`). The rows of `src/Rmm/Crypto/redaction-vectors.json` are replayed by
the Go agent's `jobs.Redact` too. The change monitor keeps the end-of-line rule off (`Redactor::redact($s, false)`), because its text must match the frozen rc.38 vectors the
agent's change monitor replays. The rules stay linear: 800 KB of adversarial text is redacted in well under half a second.

What is **verified**: the golden transcripts of the original replay identically through `DeviceApi` and `TechnicianApi` (`php scripts/rmm-golden/replay-core.php replay`); the RivetIT role matrix (`RoleMatrixTest`), deployment (`DeployTest`), administration (`AdminTest`), read models (`ReadModelTest`) and technician actions (`TechnicianTest`) run against a scratch database. **Not verified**: a real MeshCentral server (only `tests/Support/MockMeshCentral.php`; the Phase 6 terminal and files views use MeshCentral's `viewmode` 12 and 13 from its URL scheme and have not been opened in a real MeshCentral), the Windows installer on a Windows host, the Windows code of the Phase 6 and 8 agent (cross-compiled and vetted only), the Linux agent on a physical host.

## Client scoping matrix

MeshCentral does not separate clients: one Mesh account reaches every device of the server, so Core's own client scoping is the barrier between one client's devices and a technician who works for another. `tests/Integration/Rmm/TenantIsolationMatrixTest.php` proves it for every public method of the action and service entry points that takes a device id or an id derived from a device (job, transfer, alert, approval, package assignment, schedule, policy assignment, token, rule, window, VM ...) and for every id-bearing REST route. The principal holds EVERY `rmm.*` ability and is restricted by the tenancy to client A. For client B's object, and for an id that does not exist, the method must answer the same refusal (403 or 404, the same status, code and text, so there is no existence oracle) and change nothing: no table of the module, no audit row, no event, no remote session, no request to the Mesh server, no file in the transfer folder. A positive control per method (a fresh object of client A, same principal) must succeed, so the test cannot pass vacuously. A "fleet-wide object" (script library, package catalog, tags, groups, patch policies and rings, custom field definitions, script policies, a schedule or window on every client) belongs to no client: a caller limited to some clients may not change it at all, and the control runs as the unrestricted administrator. A coverage guard walks the public methods of these classes by reflection and fails when one that takes an id-like parameter is neither in the matrix nor in the allow-list below (with its reason). When you add such a method or a REST route, add a row to the matrix and a line here.

| Method | Ability | Client scope enforced | Where |
|---|---|---|---|
| `AlertingActions::acknowledge` | `rmm.alert.manage` | yes | manageable(): find(id, visibleClientIds()) -> 404, then alert.manage for the client |
| `AlertingActions::clearParent` | `rmm.alert.manage` | yes | device(alert.manage): 404 |
| `AlertingActions::createPolicy` | `rmm.admin` | yes | (all) scopeWriteRefusal(): a policy on every client (all, site, group, tag) needs a caller not limited to some clients (TEN-4); (scope) scopeWriteRefusal(): a client or device scope must be inside the caller's clients (404) (TEN-4) |
| `AlertingActions::createWindow` | `rmm.alert.manage`, `rmm.admin` | yes | (client) windowScopeAllowed(): alert.manage for that client (incl. clientOk -> 403); (device) windowScopeAllowed(): the device must be inside the caller's clients (404); (all) windowScopeAllowed(): a window on every client (all, site, group, tag) needs a caller not limited to some clients (TEN-4) |
| `AlertingActions::deletePolicy` | `rmm.admin` | yes | scopeVisible() on the policy's scope -> 404, then scopeWriteRefusal() |
| `AlertingActions::deleteWindow` | `rmm.alert.manage` | yes | scopeVisible() (404) then windowScopeAllowed() |
| `AlertingActions::deviceAlerting` | `rmm.device.view` | yes | device() |
| `AlertingActions::deviceMaintenance` | `rmm.device.view` | yes | device(): DEVICE_VIEW for the client -> 404 |
| `AlertingActions::getAlert` | `rmm.device.view` | yes | alerts->find($id, visibleClientIds()) -> 404 |
| `AlertingActions::getParent` | `rmm.device.view` | yes | device(): 404 |
| `AlertingActions::getPolicy` | `rmm.device.view` | yes | scopeVisible(): an escalation policy of a client outside the caller's clients is 404 |
| `AlertingActions::getThresholds` | `rmm.device.view` | yes | device(): 404 |
| `AlertingActions::getWindow` | `rmm.device.view` | yes | (client) scopeVisible(): a client scope outside the caller's clients is 404; (device) scopeVisible(): a device scope whose client is outside the caller's clients is 404 |
| `AlertingActions::listAlerts` | `rmm.device.view` | yes | alerts->list() is bounded by visibleClientIds(): a filter on another client's device returns nothing |
| `AlertingActions::resolve` | `rmm.alert.manage` | yes | manageable() |
| `AlertingActions::setParent` | `rmm.alert.manage` | yes | (child) device(alert.manage): 404; (parent) the PARENT device is looked up with the same scope: 404 |
| `AlertingActions::setThresholds` | `rmm.device.manage` | yes | device(device.manage): 404 |
| `AlertingActions::updatePolicy` | `rmm.admin` | yes | scopeVisible() on the policy's scope -> 404, then scopeWriteRefusal() on the old scope; (rescope) the NEW scope is checked too: an own policy cannot be moved onto another client |
| `AlertingActions::updateWindow` | `rmm.alert.manage` | yes | scopeVisible() (404) then windowScopeAllowed() for the old AND the new scope; (rescope) the NEW scope is checked too: an own window cannot be moved onto another client |
| `AutoInstallActions::clearParam` | `rmm.software.manage` | yes | (client) a client parameter needs that client: clientOk -> 404 |
| `AutoInstallActions::deleteFile` | `rmm.software.manage` | yes (fleet-wide object) | unrestricted(): hosted installers are shared by every client |
| `AutoInstallActions::deviceApps` | `rmm.software.view` | yes | clientOk + DEVICE_VIEW + SOFTWARE_VIEW for the client -> 404 |
| `AutoInstallActions::mayTick` | `rmm.software.deploy` | yes | SOFTWARE_DEPLOY(client) incl. clientOk |
| `AutoInstallActions::selectable` | `rmm.software.view` | yes | clientOk -> 404 |
| `AutoInstallActions::setAuto` | `rmm.software.deploy` | yes (fleet-wide object) | unrestricted(): a package that installs on new devices of every client |
| `AutoInstallActions::setParam` | `rmm.software.manage` | yes | (client) a client parameter needs that client: clientOk -> 404 |
| `ChangeActions::createRule` | `rmm.change.manage` | yes | client_id is checked with the grant for that client |
| `ChangeActions::deleteRule` | `rmm.change.manage` | yes | the rule of another client is 404 |
| `ChangeActions::deviceChanges` | `rmm.change.view` | yes | device(): clientOk + the grant for the client -> 404 |
| `ChangeActions::deviceStatus` | `rmm.change.view` | yes | device() |
| `ChangeActions::fleetChanges` | `rmm.change.view` | yes | (device) a device filter goes through device() (404); (client) a client filter outside the caller's clients is 404 |
| `ChangeActions::getRule` | `rmm.change.view` | yes | the rule of another client is 404 |
| `ChangeActions::timeline` | `rmm.change.view` | yes | device() |
| `ChangeActions::updateRule` | `rmm.change.manage` | yes | the rule of another client is 404; (rescope) a NEW client_id is checked too |
| `DeployActions::addHost` | `rmm.admin` | yes (fleet-wide object) | unrestricted() (a download host is allowed for every client) |
| `DeployActions::addVersion` | `rmm.software.manage` | yes (fleet-wide object) | unrestricted() |
| `DeployActions::assign` | `rmm.software.deploy` | yes | (device) a device scope must be a device inside the caller's clients (404); (client) a client scope must be a client inside the caller's clients (404) |
| `DeployActions::decideApproval` | `rmm.software.deploy` | yes | every client of the frozen request must be inside the caller's scope BEFORE the decision closure runs |
| `DeployActions::deletePackage` | `rmm.software.manage` | yes (fleet-wide object) | unrestricted() |
| `DeployActions::detect` | `rmm.software.manage` | yes | deviceFor() before the queue |
| `DeployActions::deviceHistory` | `rmm.software.view` | yes | deviceFor() |
| `DeployActions::deviceStatus` | `rmm.software.view` | yes | deviceFor(): clientOk + DEVICE_VIEW + SOFTWARE_VIEW for the client -> 404 |
| `DeployActions::removeHost` | `rmm.admin` | yes (fleet-wide object) | unrestricted() |
| `DeployActions::report` | `rmm.software.view` | yes | a client filter outside the caller's clients is 404 |
| `DeployActions::reportCsv` | `rmm.software.view` | yes | report() |
| `DeployActions::retireVersion` | `rmm.software.manage` | yes (fleet-wide object) | unrestricted() |
| `DeployActions::run` | `rmm.software.manage`, `rmm.software.deploy` | yes | (dry) deviceFor(); (install) deviceFor() |
| `DeployActions::savePackage` | `rmm.software.manage` | yes (fleet-wide object) | unrestricted(): a catalog write needs a caller whose access is not limited to some clients |
| `DeployActions::unassign` | `rmm.software.deploy` | yes | (device) assignmentVisible(): the device of the assignment must be inside the caller's clients; (client) assignmentVisible(): the client scope must be inside the caller's clients |
| `FieldActions::change` | `rmm.admin` | yes (fleet-wide object) | a custom field definition is fleet-wide (no client owns it): a caller limited to some clients may not change it |
| `FieldActions::delete` | `rmm.admin` | yes (fleet-wide object) | a custom field definition is fleet-wide |
| `FieldActions::setValue` | `rmm.device.manage` | yes | (device) a device-scope value: the device must be inside the caller's clients (404); (client) a client-scope value: clientOk -> 404; (site) a site-scope value: the client the site belongs to must be inside the caller's clients |
| `HypervisorActions::host` | `rmm.hypervisor.view` | yes | clientOk + the grant for the device's client -> 404 |
| `HypervisorActions::hosts` | `rmm.hypervisor.view` | yes | a client filter outside the caller's clients is 404 |
| `HypervisorActions::setHostIgnored` | `rmm.hypervisor.manage` | yes | clientOk + the grant for the device's client -> 404 |
| `HypervisorActions::setVmIgnored` | `rmm.hypervisor.manage` | yes | reader->vm($id, visible clients) -> 404 |
| `HypervisorActions::suggestAssets` | `rmm.hypervisor.view` | yes | reader->vm($id, visible clients) -> 404 |
| `HypervisorActions::vm` | `rmm.hypervisor.view` | yes | reader->vm($id, visible clients) -> 404 |
| `HypervisorActions::vms` | `rmm.hypervisor.view` | yes | a client filter outside the caller's clients is 404 |
| `InventoryActions::addGroupDevices` | `rmm.device.manage` | yes | every device is checked with device(): one outside the scope refuses the whole call (404) |
| `InventoryActions::deleteGroup` | `rmm.device.manage` | yes (fleet-wide object) | fleetWide() |
| `InventoryActions::deleteTag` | `rmm.device.manage` | yes (fleet-wide object) | fleetWide() |
| `InventoryActions::refreshSoftware` | `rmm.job.run_saved` | yes | device() -> 404 |
| `InventoryActions::removeGroupDevice` | `rmm.device.manage` | yes | device() -> 404 |
| `InventoryActions::setGroupTags` | `rmm.device.manage` | yes (fleet-wide object) | fleetWide() |
| `InventoryActions::tagDevice` | `rmm.device.manage` | yes | device(): clientOk + DEVICE_VIEW(client) -> 404 |
| `InventoryActions::untagDevice` | `rmm.device.manage` | yes | device() -> 404 |
| `InventoryActions::updateGroup` | `rmm.device.manage` | yes (fleet-wide object) | fleetWide(): groups are shared by every client |
| `InventoryActions::updateTag` | `rmm.device.manage` | yes (fleet-wide object) | fleetWide(): tags are shared by every client |
| `LogActions::createRule` | `rmm.device.manage` | yes | manage(client): clientOk |
| `LogActions::deleteRule` | `rmm.device.manage` | yes | visibleRule(): 404 |
| `LogActions::deviceLogs` | `rmm.job.run_saved` | yes | device(): clientOk + the grant for the client -> 404 |
| `LogActions::fleetLogs` | `rmm.job.run_saved` | yes | (device) a device filter goes through device() (404); (client) a client filter outside the caller's clients is 404 |
| `LogActions::getRule` | `rmm.device.view` | yes | visibleRule(): 404 |
| `LogActions::stats` | `rmm.job.run_saved` | yes | a device goes through device() (404) |
| `LogActions::updateRule` | `rmm.device.manage` | yes | visibleRule(): a rule of another client is 404; (rescope) a NEW client_id is checked with manage() too |
| `PatchActions::approve` | `rmm.patch.manage` | yes | (device) a named device goes through deviceFor() (404); (client) a client filter outside visibleClientIds() is 404 |
| `PatchActions::assignPolicy` | `rmm.patch.manage` | yes (fleet-wide object) | writeGate() |
| `PatchActions::compliance` | `rmm.patch.view` | yes | a client filter outside visibleClientIds() is 404 |
| `PatchActions::decideApproval` | `rmm.patch.manage` | yes | every client of the frozen request must be inside the caller's scope BEFORE the decision closure runs |
| `PatchActions::decline` | `rmm.patch.manage` | yes | (device) a named device goes through deviceFor() (404); (client) a client filter outside visibleClientIds() is 404 |
| `PatchActions::deletePolicy` | `rmm.patch.manage` | yes (fleet-wide object) | writeGate() |
| `PatchActions::deleteRing` | `rmm.patch.manage` | yes (fleet-wide object) | writeGate() |
| `PatchActions::deleteRule` | `rmm.patch.manage` | yes | the rule's client is checked first: 404 |
| `PatchActions::fleetUpdates` | `rmm.patch.view` | yes | a client filter outside visibleClientIds() is 404 |
| `PatchActions::updateDevices` | `rmm.patch.view` | yes | (client) a client filter outside visibleClientIds() is 404; (key) the update id is looked up among the rows of the caller's clients only: one that only other clients have answers like one that does not exist |
| `PatchActions::history` | `rmm.patch.view` | yes | deviceFor() |
| `PatchActions::configure` | `rmm.patch.manage` | no | deviceFor() |
| `PatchActions::install` | `rmm.patch.manage`, `rmm.patch.install` | yes | (dry) deviceFor(); (install) deviceFor() |
| `PatchActions::savePolicy` | `rmm.patch.manage` | yes (fleet-wide object) | writeGate(): a patch policy is fleet-wide, needs a caller not limited to some clients |
| `PatchActions::saveRing` | `rmm.patch.manage` | yes (fleet-wide object) | writeGate() |
| `PatchActions::saveRule` | `rmm.patch.manage` | yes | (update) a rule of a client outside the caller's clients is 404 (the rule's client is read first); (create) a rule for another client or for every client is 403 |
| `PatchActions::scan` | `rmm.patch.manage` | yes | deviceFor() before the queue |
| `PatchActions::summary` | `rmm.patch.view` | yes | deviceFor(): clientOk + DEVICE_VIEW + PATCH_VIEW for the client -> 404 |
| `PatchActions::unassignPolicy` | `rmm.patch.manage` | yes (fleet-wide object) | writeGate() |
| `PatchActions::updates` | `rmm.patch.view` | yes | deviceFor() |
| `PatchApprovalService::select` | `rmm.patch.view` | yes | the visible clients bound the SQL: nothing of another client is selected |
| `PolicyActions::assign` | `rmm.admin` | yes | (client) an assignment to a client outside the caller's clients is refused; (device) an assignment to a device outside the caller's clients is refused; (global) a fleet-wide assignment (global scope) needs a caller not limited to some clients |
| `PolicyActions::delete` | `rmm.admin` | yes (fleet-wide object) | a script policy is fleet-wide |
| `PolicyActions::unassign` | `rmm.admin` | yes | (client) the assignment of another client is 404; (device) the assignment of a device of another client is 404 |
| `PolicyActions::update` | `rmm.admin` | yes (fleet-wide object) | a script policy is fleet-wide: a caller limited to some clients may not change it |
| `RemoteActions::controlService` | `rmm.remote.manage` | yes | gate() |
| `RemoteActions::createUpload` | `rmm.admin` | yes | gate() |
| `RemoteActions::deleteTransfer` | `rmm.remote.manage` | yes | transferOf(); (cross) own device + the transfer of another client: not found |
| `RemoteActions::downloadContent` | `rmm.remote.manage` | yes | transferOf(); (cross) own device + the transfer of another client: not found |
| `RemoteActions::headerRemote` | `rmm.remote.launch` | yes | deviceFor() (404) |
| `RemoteActions::installMeshAgent` | `rmm.remote.manage` | yes | gate() |
| `RemoteActions::installMeshAgentBulk` | `rmm.remote.manage` | yes | (device) TargetResolver counts only devices inside visibleClientIds(); (client) TargetResolver counts only devices inside visibleClientIds() |
| `RemoteActions::jobResult` | `rmm.remote.manage` | yes | deviceFor(); the job is looked up by (job, device); (cross) own device + the job of another client: looked up by (job, device), not found |
| `RemoteActions::killProcess` | `rmm.remote.manage` | yes | gate() |
| `RemoteActions::listProcesses` | `rmm.remote.manage` | yes | gate() |
| `RemoteActions::listServices` | `rmm.remote.manage` | yes | gate(): deviceFor() (404) before the ability, the feature and the queue |
| `RemoteActions::listTransfers` | `rmm.remote.manage` | yes | deviceFor() (404) then remote.manage |
| `RemoteActions::meshInfo` | `rmm.remote.launch` | yes | deviceFor() (404) before any node is revealed |
| `RemoteActions::requestDownload` | `rmm.remote.manage` | yes | gate() |
| `RemoteActions::snapshot` | `rmm.remote.manage` | yes | deviceFor() (404) then remote.manage |
| `RemoteActions::transfer` | `rmm.remote.manage` | yes | transferOf(): deviceFor() then the transfer by (transfer, device); (cross) own device + the transfer of another client: not found |
| `RemoteActions::uninstallMeshAgent` | `rmm.remote.manage` | yes | gate() |
| `RemoteActions::uploadContent` | `rmm.admin` | yes | gate(); the transfer is looked up by (transfer, device); (cross) own device + the transfer of another client: looked up by (transfer, device), not found |
| `RmmAdmin::clearUpdateFailures` | `rmm.binary.publish` | yes | a named device must be inside the caller's clients (404); (all) with no device the call reaches every client: needs a caller not limited to some clients |
| `RmmAdmin::deploymentCommands` | `rmm.token.manage` | yes | deny(TOKEN_MANAGE, client) incl. clientOk -> 403, before any token is minted |
| `RmmAdmin::downloadInstaller` | `rmm.token.manage` | yes | deny(TOKEN_MANAGE, client) incl. clientOk -> 403, before any token is minted |
| `ScriptActions::approvalVisible` | `rmm.job.approve` | yes | approvalVisible(): target inside visibleClientIds() |
| `ScriptActions::cancel` | `rmm.job.approve` | yes | the requester or an administrator withdraws a request; an administrator limited to some clients only a visible one |
| `ScriptActions::decide` | `rmm.job.approve`, `rmm.software.deploy`, `rmm.patch.manage` | yes | the approval is visible only when its target lies inside the caller's clients (approvalVisible); approving also checks approverScope; (reject) rejecting needs the same visibility as approving; (software) delegates to DeployActions::decideApproval(): every client of the request; (patch) delegates to PatchActions::decideApproval(): every client of the request |
| `ScriptActions::deleteSchedule` | `rmm.admin` | yes | a schedule of a client the caller cannot see is 404 |
| `ScriptActions::previewTarget` | `rmm.job.run_saved` | yes | validateFor(): a device or client outside visibleClientIds() does not exist; only visible devices are counted |
| `ScriptActions::resignScript` | `rmm.admin` | yes (fleet-wide object) | fleetWide() (re-signing rewrites the signature every client's devices verify) |
| `ScriptActions::retireScript` | `rmm.job.run_script` | yes (fleet-wide object) | fleetWide() |
| `ScriptActions::runOnDevice` | `rmm.job.run_saved` | yes | device view check (404) before the ability and the script |
| `ScriptActions::runOnTarget` | `rmm.job.run_saved` | yes | (device) TargetResolver counts only devices inside visibleClientIds(): nothing to run on; (client) TargetResolver counts only devices inside visibleClientIds() |
| `ScriptActions::saveSchedule` | `rmm.admin` | yes | an existing schedule of a client the caller cannot see is 404; a schedule is scoped by its target; (create) a new schedule may only target devices inside the caller's clients |
| `ScriptActions::setScheduleOtherRmm` | `rmm.admin` | yes | saveSchedule() with one member: a schedule of a client the caller cannot see is 404 |
| `ScriptActions::updateScript` | `rmm.job.run_script` | yes (fleet-wide object) | fleetWide(): a caller limited to some clients may not change library scripts (shared by every client) |
| `SuspensionActions::deviceState` | `rmm.device.view` | yes | DEVICE_VIEW for the device's client -> 404 |
| `SuspensionActions::get` | `rmm.device.view` | yes | visible(): another client's (or, for a caller limited to some clients, a group's) suspension is 404 |
| `SuspensionActions::resume` | `rmm.exec.suspend` | yes | recordAccess(): the suspension's client, and a device's current client, inside the caller's clients -> 404 (nothing written); group and instance: a caller not limited to some clients (instance also `rmm.admin`) -> 403, audited |
| `SuspensionActions::suspend` | `rmm.exec.suspend` | yes | scopeAccess(): (client) the client exists and is inside the caller's clients; (site) the site belongs to the given client, inside them; (device) the device's client inside them -> 404, nothing written; group and instance: 403, audited |
| `TechnicianActions::allowReenroll` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::cancelJob` | `rmm.job.run_saved` | yes | deviceFor() (404), then the job is looked up by (job, device); (cross) own device + the job of another client: the job is looked up by (job, device), so it is not found |
| `TechnicianActions::clearUpdateFailures` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::explainAgentUpdate` | `rmm.device.view` | no | deviceFor(): a device of another client is the same 404 as a missing one |
| `TechnicianActions::createToken` | `rmm.token.manage` | yes | authz->check(TOKEN_MANAGE, client) incl. clientOk -> 403 |
| `TechnicianActions::meshMapping` | `rmm.device.view` | no | deviceFor(): a device of another client is the same 404 as a missing one |
| `TechnicianActions::launchRemote` | `rmm.remote.launch`, `rmm.remote.manage` | yes | deviceFor() before any Mesh call, session or token; (forced) deviceFor() (force only skips the offline check); (terminal) deviceFor() before the remote.manage and feature checks; (files) deviceFor() before the remote.manage and feature checks |
| `TechnicianActions::resolvePending` | `rmm.device.manage` | yes | manage(); (link) manage(), then the asset's client must be one the caller manages (CORE-02) |
| `TechnicianActions::retire` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::revoke` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::revokeToken` | `rmm.token.manage` | yes | the token's client is checked (clientOk + TOKEN_MANAGE) before it is revoked: missing and foreign both 404 |
| `TechnicianActions::rotateCredential` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::setAutomationDisabled` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::setAutomationDisabledBulk` | `rmm.device.manage` | yes | (devices) each device must be inside the caller's clients and manageable; any other is "skipped" exactly like an unknown id; (client) a client selection needs clientOk + DEVICE_MANAGE for that client -> 403 (same for an unknown client) |
| `TechnicianActions::setMeshNode` | `rmm.device.manage` | yes | manage(): deviceFor(administrative) -> 404 |
| `TechnicianActions::setRing` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::submitJob` | `rmm.job.run_script`, `rmm.job.run_saved`, `rmm.job.reboot` | yes | deviceFor(): clientOk + DEVICE_VIEW(client) -> 404, then the ability for the client; (saved) deviceFor() as above (saved script path); (reboot) deviceFor() as above (reboot); (library) delegates to ScriptActions::runOnDevice() |
| `TechnicianActions::transfer` | `rmm.device.manage` | yes | manage() on the device (404): a device of another client is never reached (moving into the device's own client is a no-op, so no change is asserted); (target) manage() on the device, then the TARGET client: clientOk + DEVICE_MANAGE(target) -> 403 (the control moves into the device's own client: a no-op) |
| `TechnicianActions::pushAgentUpdate` | `rmm.device.manage` | yes | manage() |
| `TechnicianActions::visibleDevice` | `rmm.device.view` | yes | visibleDevice(): authz->check(DEVICE_VIEW, client) incl. clientOk -> null |
| `TransferService::find` | none | yes | keyed by (transfer, device): the transfer of another device is never returned for this one |
| `DeployActions::package` | n/a | no (not client-scoped) | Reads one package of the catalog, which is shared by every client; the installer address is masked for a caller who is not fleet-wide. Writes are in the matrix. |
| `AutoInstallActions::paramsOf` | n/a | no (not client-scoped) | Reads where the parameters of a catalog package are set (never a value); the client-scoped entries are filtered to the caller's clients. Writes are in the matrix. |
| `TechnicianActions::approveMeshNodes` | n/a | no (not client-scoped) | Bulk approve-and-map: every id goes through setMeshNode(), whose deviceFor() hides a device of another client; an id outside the caller's clients is reported per device as refused, never acted on. |
| `PatchActions::getPolicy` | n/a | no (not client-scoped) | Reads one patch policy, a fleet-wide object: settings only. Its assignments are filtered to the caller's clients (testPolicyDetailsHideTheAssignmentsOfOtherClients); its writes are in the matrix. |
| `RmmAdmin::msiTemplateAction` | n/a | no (not client-scoped) | Activates or retires an MSI installer template: a fleet-wide release asset no client owns; needs rmm.binary.publish and a caller not limited to some clients (TEN-3). |
| `RmmAdmin::setReleaseSignature` | n/a | no (not client-scoped) | Stores the offline release signature of a hosted agent binary: a fleet-wide release asset no client owns; needs rmm.binary.publish and a caller not limited to some clients (TEN-3; CORE-DS-26). |
| `RmmAdmin::binaryAction` | n/a | no (not client-scoped) | Publishes, promotes or retires a hosted agent binary: a fleet-wide release asset no client owns; needs rmm.binary.publish and a caller not limited to some clients (TEN-3). |
| `RmmAdmin::updateRelease` | n/a | no (not client-scoped) | Changes the rollout percentage of an agent release: fleet-wide, no client owns it; needs rmm.binary.publish and a caller not limited to some clients (TEN-3). |
| `TransferService::listFor` | n/a | no (not client-scoped) | Service layer, no principal: RemoteActions::listTransfers() resolves the device and the ability first (matrix row). |
| `TransferService::receiveChunk` | n/a | no (not client-scoped) | Agent-facing: the device is authenticated by its own token and the transfer by a one-time token; find() is keyed by (transfer, device), see TransferService::find. |
| `TransferService::serveChunk` | n/a | no (not client-scoped) | Agent-facing: the device is authenticated by its own token and the transfer by a one-time token; find() is keyed by (transfer, device), see TransferService::find. |
| `TransferService::storeUploadContent` | n/a | no (not client-scoped) | Service layer: RemoteActions::uploadContent() resolves the device and the ability first (matrix row). |
| `PatchApprovalService::saveRule` | n/a | no (not client-scoped) | Service layer: PatchActions::saveRule() applies the client scope first (matrix rows). |
| `PatchApprovalService::deleteRule` | n/a | no (not client-scoped) | Service layer: PatchActions::deleteRule() applies the client scope first (matrix row). |
| `PatchApprovalService::rule` | n/a | no (not client-scoped) | Service layer lookup; PatchActions::saveRule()/deleteRule() filter on the rule's client before it is used. |
| `PatchApprovalService::applyApproved` | n/a | no (not client-scoped) | Applies a frozen approval request after PatchActions::decideApproval() checked the approver against every client of the request. |
| `PatchApprovalService::approve` | n/a | no (not client-scoped) | Service layer: PatchActions::approve() selects only rows inside the caller's scope first (PatchApprovalService::select is in the matrix). |
| `PatchApprovalService::decline` | n/a | no (not client-scoped) | Service layer: PatchActions::decline() selects only rows inside the caller's scope first. |
| `PatchApprovalService::requestSecond` | n/a | no (not client-scoped) | Service layer: called with rows PatchActions::approve() already scoped. |
| `PatchApprovalService::autoApprove` | n/a | no (not client-scoped) | Server-side rule engine (scheduler), no principal; it works device by device on the rules of the device's own client. |
| `PatchInstallService::queue` | n/a | no (not client-scoped) | Service layer: PatchActions::install() resolves the device, the client scope and the ability first (matrix rows). |
| `PatchInstallService::rebootJobId` | n/a | no (not client-scoped) | Pure text: derives the id of a restart from the id of its install job; reads nothing. |
| `PatchInstallService::applyJob` | n/a | no (not client-scoped) | Agent-facing: applies the report of a job to the device that authenticated. |
| `RemoteActions::installMeshAgentAfterApproval` | n/a | no (not client-scoped) | Server-side (MeshAfterApproval), no principal: the administrator's tick-box on the installer was the decision; it takes the device row of the device that was just approved. |
| `ScriptActions::requestAdhoc` | n/a | no (not client-scoped) | Called only by TechnicianActions::submitJob() (in the matrix) after deviceFor() resolved the device inside the caller's clients and the run and context abilities were checked for that client; $savedId names the edition's saved script whose body submitJob() already read and which is frozen in the request. |
| `ConfigDeploymentService::create` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::start` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::promote` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::cancel` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::retry` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::requestRollback` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::status` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::devices` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::page` | n/a | no (not client-scoped) | A department deployment method: SecurityAccess on the department comes first (a department outside the caller's list is AccessDenied whatever the id), then every statement filters on client_id, so a deployment id of another department is "no such deployment". Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::createRollout` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::rolloutStatus` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::openRollbacks` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::startRollout` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::promoteRollout` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::removeTestDevice` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::addTestDevice` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::cancelRollout` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::retryRolloutDevice` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::rollbackRolloutDevice` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::uncovered` | n/a | no (not client-scoped) | A company-wide rollout method: the company-wide right (the host switch, the policy on the company subject, access to ALL departments, checked by Core against the tenancy) comes before any id is looked up, so a person limited to departments, to none, or to a list of only 0 or -1 is refused the same way for any id. Exercised for every such method by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment. |
| `ConfigDeploymentService::releaseDue` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::advance` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::recordVerification` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::recordRollback` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::recordAgentReports` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::plan` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. For a company-wide revision the optional fourth argument names the person who asks, and without the company right (or with none) it answers AccessDenied, so a body of the company is not handed out to a department. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::unreachedDevices` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |
| `ConfigDeploymentService::overriddenLayer` | n/a | no (not client-scoped) | Called by the host or the agent job path, never with a person's id: the dispatcher and the job service resolve the device of the department first, and every statement filters on the client_id they name. Not reachable from a REST route (listed and checked by CompanyConfigTest::testEveryIdBearingMethodOfTheDeploymentServiceRefusesAPersonOfAnotherDepartment). |

REST routes (`{d}` is the device id, `{dq}` a device a request may queue on; the other `{...}` are the object of the same name: all go through the same checks; the matrix asserts unknown and another client's id answer identically at the HTTP layer):

- `AlertingApi::device`: `GET {d}/alerts`, `GET {d}/alerting`, `GET {d}/maintenance`, `GET {d}/parent`, `PUT {dq}/parent (child)`, `PUT {dfresh}/parent (parent of another client)`, `DELETE {d}/parent`, `GET {d}/checks/cpu_tm/thresholds`, `PUT {d}/checks/cpu_tm/thresholds`
- `AlertingApi::fleet`: `GET alerts/{alert}`, `POST alerts/{alert}/ack`, `POST alerts/{alert}/resolve`, `GET alerts?device_id={d} (filter)`, `GET maintenance/{win}`, `PATCH maintenance/{win}`, `DELETE maintenance/{win}`, `GET maintenance/{wind} (device-scope window)`, `GET escalation_policies/{esc}`, `PATCH escalation_policies/{esc}`, `DELETE escalation_policies/{esc}`
- `AutoInstallApi::device`: `GET {d}/autoinstall`
- `AutoInstallApi::fleet`: `GET software_autoinstall/selectable?client_id={client}`, `PUT software_autoinstall/{pkg} (fleet-wide)`, `PUT software_params/{pkgfix}`, `DELETE software_files/{fileid} (fleet-wide)`
- `ChangeApi::device`: `GET {d}/changes`, `GET {d}/changes/timeline`, `GET {d}/changes/status`
- `ChangeApi::fleet`: `GET changes?device_id={d}`, `GET changes?client_id={client}`, `GET changes/rules/{cr}`, `PATCH changes/rules/{cr}`, `DELETE changes/rules/{cr}`
- `DeployApi::device`: `GET {d}/deployments`, `GET {d}/deployments/history`, `POST {d}/deployments/detect`, `POST {dq}/deployments/run`
- `DeployApi::fleet`: `DELETE software_assignments/{ad} (device assignment)`, `DELETE software_assignments/{ac} (client assignment)`, `POST software_assignments (device scope)`, `POST software_assignments (client scope)`, `GET software_report?client_id={client}`, `PUT software_packages/{pkg} (fleet-wide)`, `DELETE software_packages/{pkg} (fleet-wide)`
- `HypervisorApi::device`: `GET {d}/hypervisor`, `PUT {d}/hypervisor`
- `HypervisorApi::fleet`: `GET hypervisor/vms/{vm}`, `PUT hypervisor/vms/{vm}`, `GET hypervisor/vms?client_id={client}`
- `PatchApi::device`: `GET {d}/patches`, `GET {d}/patches/history`, `POST {dq}/patches/scan`, `POST {d}/patches/install`
- `PatchApi::fleet`: `POST patches/approve`, `POST patches/decline`, `GET patches/compliance?client_id={client}`, `GET patches?client_id={client}`, `PUT patches/rules/{prule}`, `DELETE patches/rules/{prule}`, `PUT patch_policies/{ppolicy} (fleet-wide)`, `DELETE patch_policies/{ppolicy} (fleet-wide)`
- `RemoteApi::device`: `GET {d}/services`, `POST {d}/services/query`, `POST {d}/services/Spooler/start`, `GET {d}/processes`, `POST {d}/processes/query`, `POST {d}/processes/4242/kill`, `GET {d}/remote/mesh`, `GET {d}/remote/jobs/{tooljob}`, `PUT {d}/remote/node`, `POST {dq}/mesh/install`, `POST {dq}/mesh/uninstall`, `GET {d}/files`, `POST {d}/files/download`, `POST {d}/files/upload`, `GET {d}/files/{tid}`, `DELETE {d}/files/{tid}`, `GET {d}/files/{tid}/content`, `GET {dA}/files/{tid}/content (own device, transfer of another client)`, `GET {d}/logs`, `GET {d}/logs/stats`
- `RemoteApi::fleet`: `GET logs?device_id={d}`, `GET logs?client_id={client}`, `GET logs/rules/{lr}`, `PATCH logs/rules/{lr}`, `DELETE logs/rules/{lr}`, `POST logs/rules`, `POST mesh/install (device target)`
- `TechnicianApi::handle`: `GET {d}`, `GET {d}/jobs`, `POST {d}/jobs`, `POST {d}/jobs/{job}/cancel`, `POST {d}/remote`, `POST {d}/remote (terminal)`, `GET {d}/live`, `GET {d}/network`, `GET {d}/policy`, `GET {d}/fields`, `PUT {d}/fields/{fieldid}`, `GET {d}/software`, `POST {d}/software/refresh`, `GET {d}/tags`, `POST {d}/tags`, `GET {d}/checks/cpu_tm/history`, `GET policies/{policy} (fleet-wide read)`, `PUT policies/{policy} (fleet-wide)`, `DELETE policies/{policy} (fleet-wide)`, `POST policies/{policyfix}/assignments (client scope)`, `DELETE policies/{policyfix}/assignments/{pac} (client assignment)`, `DELETE policies/{policyfix}/assignments/{pad} (device assignment)`, `GET scripts/{script} (fleet-wide read)`, `PUT scripts/{script} (fleet-wide)`, `DELETE scripts/{script} (fleet-wide)`, `GET scripts/{script}/runs (runs filtered to the caller's clients)`, `GET approvals/{appr}`, `POST approvals/{appr}/approve`, `POST approvals/{appr}/reject`, `POST approvals/{appr}/cancel`, `GET schedules/{sched}`, `PUT schedules/{sched}`, `DELETE schedules/{sched}`, `GET schedules/{sched}/history?device_id={d}`, `PUT fields/{fieldid}/values/{d}`, `POST runs (device target)`, `POST groups/{groupfix}/devices`, `DELETE groups/{groupfix}/devices/{dgrp}`

## Used by

Not yet adopted: RivetIT adopts first (it already has the tables), then RivetMSP.

## Links

[Design](../design/endpoint-module-extraction.md) | [ADR-010](../architecture/ADR-010-endpoint-agent-module.md) | [Protocol](../rmm/PROTOCOL.md) | [OpenAPI](../rmm/openapi-device.yaml) | [Agent build](../rmm/AGENT_BUILD.md) | [Migration](migration.md) | [Conformance kit](../conformance.md)

## Hypervisor visibility (1.0.0-rc.29)

Migration `0036_rmm_hypervisors` (four tables, nothing altered). Dormant until the **`hypervisor` sub-switch** is on. The agent on a Proxmox VE or Hyper-V host reports guests, storage and cluster; Core validates each field, stores hosts / VMs / storage / a state-change ring, marks missing VMs, raises `hv.*` alerts through the check pipeline and publishes six `rmm.hypervisor.*` events. Services: `RmmModule::hypervisorSettings()` (limits and the signed configuration), `hypervisorService()` (ingest, prune), `hypervisorAlerts()`, `hypervisorReader()`, `hypervisorActions()`, `hypervisorLinker()` (asset suggestions only), `hypervisorApi()` (mounted by `technicianApi()`). Abilities `rmm.hypervisor.view`, `rmm.hypervisor.manage`. Full design and the list of what is unverified: [docs/rmm/HYPERVISORS.md](../rmm/HYPERVISORS.md).

## Per-OS check targeting (1.0.0-rc.24)

The global check schedule is one list, so Linux-only service checks (`svc_cron`, `svc_sshd`, ...) used to reach Windows PCs, report "service X not found" (`fail`) and raise alerts nobody could clear. A check definition (schedule or policy template) now takes an optional `os` (`windows`, `linux`; left out = both). Delivery filters by the device's OS and signs each delivered entry including `os`; the agent ignores a check for another OS; a check that stops being delivered loses its row and its open alert (resolved by the system, reason `not_applicable`, no ticket). A service check also takes `missing` (`fail` default, `warn`, `ignore`). Wire details: [PROTOCOL.md](../rmm/PROTOCOL.md) 3.2.8. Edition steps: [UPGRADING.md](../../UPGRADING.md) "Adopting per-OS check targeting". Code: `Checks\RmmChecks`, `Checks\CheckReconciler`, `CheckEvaluator::removeStale()`, `RmmModule::reconcileChecks()`, `Migration0032CheckSet`; Go: `internal/agent` `checksForOS`, `internal/collect` `checkService`.

## Device type for new assets (1.0.0-rc.28)

A new asset used to be a Laptop unless the OS text said "server". The agent now reports hardware facts (protocol section 3.2.10) and `Rmm\Assets\DeviceTypeClassifier` decides; a technician can also fix the type when the installer is issued.

Labels (the only values): Laptop, Desktop, Server, Virtual Machine, Hypervisor, Tablet, Other. The first row that applies wins; a missing, mistyped or out-of-vocabulary fact never matches.

| # | Condition | Type |
| --- | --- | --- |
| 1 | `role_hints` has `hypervisor_host` (Proxmox, Hyper-V role) | Hypervisor |
| 2 | `is_virtual` true, or `virtualization` is not `none` (VMware, Hyper-V, KVM/QEMU, Xen, VirtualBox, Parallels, LXC, container) | Virtual Machine |
| 3 | `role_hints` has `domain_controller` | Server |
| 4 | `os_version` contains "server" (case-insensitive) | Server |
| 5 | chassis `server`, `rack_server`, `blade` | Server |
| 6 | chassis `tablet` | Tablet |
| 7 | chassis `laptop` | Laptop |
| 8 | chassis `desktop`, `tower`, `all_in_one`, `mini_pc` | Desktop |
| 9 | `has_battery` true | Laptop |
| 10 | Linux, `has_battery` false | Server |
| 11 | Windows, `has_battery` false | Desktop |
| 12 | nothing usable | Server if the OS text says server, else Laptop (the old rule; what an old agent gets) |

Decisions worth knowing: a virtual Windows Server is a **Virtual Machine** (row 2 before row 4); the OS stays readable in the asset's OS field. A desktop chassis beats a battery (Windows reports a UPS as a battery). "Other" is never detected, only chosen.

**Installer option.** `device_type` (`auto` default, or a label) on `InstallerService::issue()`, `issueDownload()`, `RmmAdmin::downloadInstaller()` and `deploymentCommands()` (last parameter). Validated against the fixed list (an unknown value is refused and no token is left), stored in `endpoint_agent_installer_options.device_type` keyed by token (migration 0035), audited in "Installer Created", and listed as `device_type` by `RmmReadModel::tokens()`. It is not part of the installer file, the MSI payload or the deployment commands: nothing changes in those formats.

**What the edition gets.** `RmmAssetsInterface::createForDevice($device, ...)` receives `asset_type_detected` (always) and `asset_type_hint` (only when the installer chose): use the hint, else the detected label, map the label to your own asset type, and use `DeviceTypeClassifier::resolve($label, $yourTypeNames)` for labels you lack. `fillBlanks()` gets an optional `type` and fills it only when the asset's type is blank. A device matched to an existing asset never changes that asset's type. `RmmReadModel::pendingApprovals()` rows carry `suggested_type` (hint, else detected) to prefill the approval screen's type dropdown for "create asset". The type is re-detected on each inventory and stored as `detected_type`.

## Device automation switch (1.0.0-rc.31, retroactive and audited since 1.0.0-rc.38)

`DeviceService::setAutomationDisabled($deviceId, $disabled, $userId)` (the technician action needs `device.manage` for the client) marks a device that another tool already manages, so RivetCore's **own automation** never fights it. While it is on, none of these touch the device: script schedules whose `include_other_rmm` is off (every target type), patch installs by the patch scheduler, the software deployment scheduler (detection, install and uninstall by assignment), the enrollment auto-install and an approval of an app that automation planned. **Not affected:** the Mesh install after approval (the installer's "Also install the MeshCentral agent" tick is an explicit request), check-ins, monitoring, inventory, patch scanning, anything a technician does on purpose to one device (a single script run, an approved run, a manual software or patch action), a script run a person starts on any target, and script schedules whose `include_other_rmm` is on (see below).

Turning it **on** also cancels what automation had already queued for the device and has not started (`state = queued`, `reason = automation_disabled`): jobs of a schedule whose `include_other_rmm` is off, software jobs whose source is `scheduler` or `autoinstall`, and patch jobs whose source is `scheduler`. A running job is left to finish; a technician's queued job stays. The software ledger treats the cancelled job as never run, so the app goes back to waiting. **Every flip, either way, writes an audit row** (`Device Automation Disabled` / `Device Automation Enabled`, with the user); setting the value it already has writes nothing. Editions that expose the switch must route it through `DeviceService::setAutomationDisabled()` (or the technician action) and pass the user id.

### Scripts on computers managed by another RMM

| Started by | Reaches them |
|---|---|
| A person: `runOnTarget()`, `runOnDevice()`, `POST endpoint_devices/runs`, `POST endpoint_devices/{id}/jobs`, an approved run | yes; `include_other_rmm: false` in the body leaves them out |
| A script schedule | when its `include_other_rmm` is on: the default of a new schedule; schedules made before the setting existed stay off |
| Patch policies and installs, software deployment, enrollment auto-install, a bulk Mesh agent install | no, as before |

The setting is part of what a schedule reaches: changing it needs the permission of any schedule change, is audited, and asks for a new approval when the schedule needs one. `PATCH endpoint_devices/schedules/{id}` with `{"include_other_rmm": true}` (or `ScriptActions::setScheduleOtherRmm($who, $id, true)`) changes only that. Like a change of the target it affects the next jobs: jobs the schedule has already queued stay queued.

Counts, always limited to the computers the caller may see: `device_count` (reached), `other_rmm_count` (how many of those another RMM manages) and `skipped_other_rmm` (left out because the setting is off). They are in each schedule of `GET endpoint_devices/schedules` and `GET endpoint_devices/schedules/{id}` (in PHP: `ScheduleService::withReach($rows, $visibleClientIds)`, one query per target type, not per schedule), in the answers of a saved schedule and of a run, and in `POST endpoint_devices/runs/preview` (`ScriptActions::previewTarget()`), which takes the body of a run and queues nothing.

A run request that was waiting for approval before the update reaches what its approver was shown. Storage: `rmm_schedules.include_other_rmm` (migration `0084_rmm_schedule_other_rmm`, additive, idempotent, default 0).

## Installer option: "managed by another RMM" (1.0.0-rc.59)

For machines another RMM or patch tool already manages, an installer (and a bare enrollment token) can say so at issue time. Every device enrolled with that token is created with `device_automation_disabled = 1`, exactly as if an administrator had called `DeviceService::setAutomationDisabled($id, true)` right after enrollment, so Core's own automation never fires on it: patch installs, software deployment, script schedules that leave these computers out, and the enrollment auto-install; the Mesh install the installer asked for still happens. Monitoring, inventory, patch scanning and a technician's deliberate "run now" are unaffected.

| | |
|---|---|
| Suggested label and help text | **Managed by another RMM** - "The computers this installer enrolls are already managed by another RMM or patch tool. RivetIT will monitor them and collect inventory, but will not install patches or deploy software on them; scripts run when you start them, and on a schedule that includes these computers. You can change this per computer later." (off by default) |
| Parameter | optional trailing `bool $managedExternally = false` on `InstallerService::issue()` and `issueDownload()`, `RmmAdmin::downloadInstaller()` and `deploymentCommands()`, `TechnicianActions::createToken()` and `EnrollmentService::createToken()`. An edition's REST body may take it as the optional boolean `managed_externally` and pass it straight through (Core has no issue-installer route of its own); omitting it changes nothing |
| Storage | `endpoint_agent_installer_options.managed_externally` (migration `0049_rmm_installer_managed_externally`, additive, idempotent, guarded with `hasColumn`), by token like the device type. A row is written only when the option is on, so a token without it leaves no trace |
| Installer file and device protocol | **unchanged.** The choice is never embedded in the installer and no device-facing endpoint, member or response shape changed; the token-gated download (`POST agent_installer`) serves the same stamp as before and the option, which lives on the token, applies when a machine enrolls with it |
| At enrollment | a new device, a re-enrollment and a reinstall alike are switched to automation off; one audit row `Device Automation Disabled` names the device and the token. A device whose automation was already off writes no row; enrolling with an ordinary token never switches it back on |
| Audit | `Installer Created` / `Enrollment Token Created` mention the option; `Device Automation Disabled` per device |
| Before the migration | issuing with the option is refused (the token is revoked again, nothing silently ignores the choice); every other path keeps working |

**Existing devices, in bulk.** `TechnicianActions::setAutomationDisabledBulk($who, $deviceIds, $disabled, $clientId = null)` sets or clears the same switch on a selection (or, with `$clientId`, on every device of one client the caller manages). It needs `rmm.device.manage` for each device's own client; a device the caller may not manage, one outside their clients and one that does not exist are all reported as `skipped` and never changed, so the answer leaks nothing across clients. Data: `changed`, `unchanged`, `skipped` (id lists) and `counts`. Capped at `DeviceService::BULK_MAX` (500) devices (422 `too_many`, nothing changed). It calls `DeviceService::setAutomationDisabledBulk()`, which runs the single-device call per device: queued automated jobs are cancelled when the switch goes on, each real flip writes one audit row, a device already in the wanted state writes nothing, so a re-run is harmless.

Edition steps: add the check box to the installer and token dialogs, add the bulk action to the device list, pass the boolean through, run the Core migrations. No new ability: issuing is `rmm.token.manage`.

## Moving a device to another client (completeness fix, 1.0.0-rc.59)

`DeviceService::transfer($deviceId, $clientId, $locationId, $userId)` (and `TechnicianActions::transfer()`, which needs `rmm.device.manage` on the old and on the new client) now moves **everything of the device that carries its own client**, in one transaction: the device row and its asset, open alerts and their `rmm_alert_meta` rows, `endpoint_agent_jobs` (queued, running and finished), `endpoint_agent_transfers`, `rmm_deploy_state`, `rmm_device_apps`, `rmm_package_installs`, `rmm_package_jobs`, `rmm_package_history`, `rmm_patch_available`, `rmm_patch_jobs`, `rmm_patch_history` and `rmm_patch_scans`; the stored logs and change records follow through the hot-store hook as before. Before rc.59 the package, patch, deployment and alert-meta rows kept the old client, so the old client's technicians kept seeing patch and software state of a machine that was no longer theirs.

- Stays put: resolved alerts and audit rows keep the client they were written under; a `panel_ticket_owner` row stays with the ticket's client.
- Follows through the device row alone (no client column of its own): check-ins, check history, hypervisor tables, `rmm_device_software`, `rmm_device_state`, software history, tags and groups.
- The credential (`token_hash`, expiry), `install_id` and the agent link are not touched: the machine keeps checking in with the same device token and never re-enrolls.
- A move to the client the device already belongs to returns `true` and writes nothing, not even an audit row. A retired or revoked device can be moved (its history and asset follow); it stays retired or revoked. `false` only for an unknown device or client.
- A table with `device_id` and `client_id` added later must be added to `DeviceService::CLIENT_CARRYING_TABLES`; `DeviceTransferCompletenessTest::testEveryClientCarryingTableIsHandled()` fails until it is decided.
- An edition's own bulk asset transfer must call `TechnicianActions::transfer()` for an asset that has an endpoint device, otherwise the agent state is orphaned in the old client.

## Remote session policy (1.0.0-rc.68, migration 0050)

What the person at a client's devices is owed when a technician opens a remote session on one of them: RivetMSP's per-client policy. **Policy only**: Core decides and records; it runs nothing on a device, does not hide any session from the person at the device (Mesh's own session indicators are not touched) and never replaces the ability checks (`rmm.remote.launch`, `rmm.remote.manage`) or the switches. The Rivet Console (below) is what shows the notice. (An earlier draft also had a "Background Mode" with its own ability, switch, sessions and events; it was dropped before release and does not exist.)

- **Policy** (`Remote\RemoteSessionPolicy::decide($clientId)`, edition-neutral, reads `Contracts\RemoteSessionPolicyStoreInterface`; answer `Remote\RemoteSessionDecision`): `allow` (nothing extra), `notify` (allowed, `notice = notify`: the console shows a banner to the technician; it does not notify the person at the device) or `approve` (refused, code `approval_required`, until an approval flow exists). **No stored policy and client 0 mean no extra requirement**, exactly as before the policy existed; an unknown or empty stored value and any lookup that throws DENY.
- **Storage.** `DbRemoteSessionPolicyStore` over `rmm_client_remote_policy` (migration `0050_rmm_client_remote_policy`, additive and idempotent; `0045` is absent from the list on purpose, it was reserved for the reporting views that shipped as `0047`). The edition's `rmm_remote_sessions` is not altered (ADR-002). An edition with its own policy storage passes `remote_session_policy` (a `RemoteSessionPolicyStoreInterface`) to `RmmModule` and then changes and audits that policy itself.
- **Changing the policy (audited).** `RmmModule::remoteSessionPolicySettings()` (`Remote\RemoteSessionPolicySettingsService::setClientPolicy($who, $clientId, 'allow'|'notify'|'approve'|null)`): needs `rmm.admin` (the same ability as the remote-tools settings), writes one `Remote Session Policy Changed` row (who, client, old and new value) BEFORE it changes anything and changes nothing if that write fails (the exception propagates); a refused caller gets 403 and a `Remote Session Policy Denied` row, an invalid value 422. `DbRemoteSessionPolicyStore::setClientPolicy()` does not check or audit and is internal to Core. There is no setting that switches the audit off.
- **Where it is used.** The policy is read when a Rivet Console session is issued and again at redeem (see "Rivet Console redeem and events"). RivetIT has no per-client policy and does not need the table.
- **Tests.** `tests/Unit/Rmm/RemoteSession/*` (no database) and `tests/Integration/Rmm/RemoteSessionPolicyTest.php` (scratch database).


## Optional Rivet Console (desktop app): the `remote_console` switch (1.0.0-rc.69)

The Rivet Console is an installed desktop application a technician can use instead of a MeshCentral browser tab. It is **optional**: the switch is off by default and, while it is off, `launchRemote()` and `POST endpoint_devices/{id}/remote` behave exactly as before (a stock MeshCentral login-token URL that opens in a browser tab; the result is `url` and `session_id`, nothing more). Nothing is removed when it is on: the stock URL is still returned as the fallback.

- **Switch.** Sub-switch `remote_console` in `RmmSettings::FEATURES` (`RemoteProtocol::FEATURE_REMOTE_CONSOLE`), stored in `features_json` like `remote_tools`; a NULL `features_json` never turns it on. Set through `RemoteActions::updateSettings()` (`features: {remote_console: true|false}`, administrators only, audited as `Remote Settings Changed`; read back in `settings()` under `features.remote_console`). Unlike `filetransfer` it has **no risk acknowledgement**: it grants nothing (the same abilities, device scope and `remote_tools` rules apply, and the deep link carries no credential).
- **Launch.** `launchRemote($who, $deviceId, $force, $ip, $ua, $view, console: true, consoleKind: null)` (REST body `{"console": true, "console_kind": "terminal-ps", "view": "desktop|terminal|files"}`). The flag is ignored while the switch is off. With the switch on, every existing check still runs first (`rmm.remote.launch`, `rmm.remote.manage` and `remote_tools` for terminal and files, device scope, the offline rule, the audit rows) and the result gains a `console` object:

  ```json
  {"url": "https://mesh.example/?login=...&gotonode=...&viewmode=11", "session_id": "...",
   "console": {"url": "rivetconsole://connect?v=1&origin=https%3A%2F%2Frmm.example.com&code=<43 characters>", "fallback_url": "https://mesh.example/?login=..."}}
  ```

  **Changed in 1.0.0-rc.70** (the rc.69 descriptor `{kind, url, fallback_url}` with `?kind=&node=` never left a release candidate): `console.url` is the deep link `rivetconsole://connect?v=1&origin=<percent-encoded https origin>&code=<code>`, only those three parameters; the kind and the node are not in it, Core stores them with the code. `kind` defaults from `view` (`desktop`, `terminal`, `files`); `terminal-ps` (a PowerShell terminal) is only accepted with `view = terminal`, anything else is a 422. The link carries **no login token and no long-lived secret**: the `code` is single use and valid 60 seconds, see "Rivet Console redeem and events" below (`Remote\ConsoleLink`). Without a configured `console_public_url` the launch is refused (409 `not_configured`, audited, nothing minted); a device whose node id or the Mesh domain does not fit gets 409 `unsupported`. `console.fallback_url` is the stock MeshCentral URL (same value as the top-level `url`, which holds a short-lived login token, so treat it as before: never log it). The audit row of a console launch ends with `(Rivet Console link, <kind>)`; with the switch off the row text is unchanged.
- **What the editions must render** (the UI lives in RivetIT and RivetMSP, not in Core):
  1. On the remote-tools settings page, a toggle labelled **`Use Rivet Console (desktop app)`** bound to `features.remote_console` (save with `updateSettings`, administrators only; no confirmation dialog is required).
  2. Helper text under it: that the console is optional, that it needs the Rivet Console app installed on the technician's PC, and that **stock MeshCentral launch remains available** (a link to the browser session stays on the page, and turning the toggle off restores today's behaviour for everyone).
  3. On the device page, when `features.remote_console` is on, send `console: true` with the launch. The deep link is returned in **`data.console.url`** (REST `console.url`); open it with `window.location = console.url` (or a hidden link click) rather than `window.open`. Offer **`data.console.fallback_url`** as "Open in browser instead" for a PC without the app. When `console` is absent or null, open `url` in a tab as before.
- **Tests.** `tests/Unit/Rmm/ConsoleLinkTest.php` (link shape, no credentials, kind and node validation, switch default and validation), and `tests/Integration/Rmm/RemoteConsoleTest.php` (stock output unchanged with the switch off; descriptor and minted code with it on; scratch database and MockMeshServer).

## Rivet Console redeem and events (1.0.0-rc.70; migration 0051)

The Core side of the contract the Rivet Console desktop app is built against (v1.2). **Optional and off by default:** everything here sits behind the `remote_console` switch; with it off nothing is minted, the launch is byte-identical to the stock one, and the two public routes answer as if no code existed. The audit log is always on: no setting turns any of these rows off. Direct mode of the console is a console-side setting and **not a security control**; real enforcement is a MeshCentral technician account without a usable password.

**Flow.** `launchRemote(..., console: true)` runs every existing check, then the stock Mesh launch, then `Remote\ConsoleSessionService::issue()` mints one code (32 random bytes, base64url, 43 characters) and returns the deep link. The console calls `POST <console_public_url>/api/v1/endpoint_console/redeem` with the code and gets the MeshCentral login for that technician and device; it then reports what it did to `POST .../events` with the per-session report token.

**Settings** (flat keys of `RemoteActions::updateSettings()`, administrators only, validated before anything is written, audited as `Remote Settings Changed`, read back by `RemoteActions::settings()`; table `rmm_console_settings`, class `Remote\ConsoleSettings`):

| Key | Meaning | Default |
|---|---|---|
| `console_public_url` | bare https origin (`https://host[:port]`, no path, query, user info or fragment); the link origin and the events URL, **never** taken from the request Host header. Empty refuses every console launch (409 `not_configured`, audited) | empty |
| `min_console_version` | `x.y.z`; a console reporting less (or no valid version) gets 426 `client_too_old`. Empty enforces nothing | empty |
| `console_log_file_paths` | store the file paths a console reports (capped at 256 characters, control characters stripped) and tell it so (`report.paths`) | off |
| `console_cookie_once` | add a random `once` claim to the cookie the redeem hands out; switch it off for multi-Mesh-server set-ups | on |

New limit `console_session_retention_days` (30 to 3650, default 365) in the remote-tools limits.

**Routes and the classes behind them.** Core keeps no route manifest; an edition mounts exactly two routes, as **public** (no session, no CSRF, no CORS headers), **POST-only**, **JSON-only** routes whose response is sent as given (`Cache-Control: no-store` is set by `RmmResponse`):

| Route | Call |
|---|---|
| `POST /api/v1/endpoint_console/redeem` | `RmmModule::consoleApi($rateLimit)->redeem(RmmRequest)` (class `Http\ConsoleApi`, service `Remote\ConsoleRedeemService`) |
| `POST /api/v1/endpoint_console/events` | `RmmModule::consoleApi($rateLimit)->events(RmmRequest)` (service `Remote\ConsoleEventsService`) |

`ConsoleApi::handle()` routes on `pathSegments[0]` (`redeem` or `events`) for an edition that prefers one entry point. `$rateLimit` is the same `Closure(bucket, limit, windowSeconds): bool` that `deviceApi()` takes. Requirements for the edition: build the `RmmRequest` with the client address from **its trusted-proxy setting only** (never a client header), `secureTransport` from the same rule, `Content-Type` and `Authorization` in `headers`; **never log the request body anywhere** (web server, WAF, application): it holds a login code or a bearer token. Core logs an unexpected failure as its exception class name only.

**Redeem** (`{"code": "...", "client": {"app", "version", "platform"}}`). Order: per-address limit (20 a minute, every request) -> `min_console_version` (426) -> code shape -> look-up -> per-technician limit (10 a minute, only after a valid code, so it does not burn the code) -> **one atomic conditional UPDATE** consumes the code (`used_at IS NULL AND expires_at > now`; of any number of parallel redeems exactly one wins, a second one fails even inside the 60 seconds) -> the **gate re-run at redeem time** for the code's technician -> cookie, report token, session row -> audit row, written before anything is returned.

| Status | Body | When |
|---|---|---|
| 200 | `{ok, session_id, node, kind, technician{username, display}, mesh{server, domain, cookie, userid}, provider: "mesh" (additive; see docs/rmm/REMOTE_PROVIDERS.md), notice, expires_in: 180, report{url, token, paths}, bg_authorization: null}` (`bg_authorization` is a reserved key of contract v1.2, always null; clients ignore it) | success |
| 400 | `{"ok":false,"error":"invalid_or_expired"}` | **identical bytes** for: unknown, expired, used, malformed code or body; the technician revoked, out of scope, lost an ability, a switch off (`remote_console`, `remote_tools` for terminal and files, the module), the device retired, revoked or re-mapped since the launch |
| 403 | `{"ok":false,"error":"approval_required","message":"..."}` | a valid code whose client policy is `approve` (Core cannot arrange approval yet; only possible when the policy changed after the launch, see below); never for an invalid code |
| 405, 415 | `{"ok":false,"error":"method_not_allowed" / "unsupported_media_type"}` | not POST; not `application/json` |
| 403 | `{"ok":false,"error":"tls_required"}` | not over TLS (unless the edition allows insecure http) |
| 426 | `{"ok":false,"error":"client_too_old","min_version":"x.y.z"}` | only when a minimum is set; says nothing about the code |
| 429 | `{"ok":false,"error":"rate_limited"}` + `Retry-After` | per address or per technician |
| 500, 503 | `{"ok":false,"error":"internal" / "unavailable"}` | generic |

`session_id` is the id of the launch (the same id as the `Remote Session` audit row). `node` is `node/<mesh domain>/<id>` and `mesh.domain`, `mesh.userid` (`user/<domain>/<account>`) and the cookie's `u` claim all come from Core's own record (`mesh_domain`, `mesh_account_template`, the technician's id and name) and agree by construction; nothing is taken from the request. `mesh.server` is the configured `mesh_url` reduced to its origin. The cookie is `MeshCookie::login()`-style (`u`, `a: 3`, `time` back-dated 120 s) with a random `once` claim and **no `ip` and no `x` claim**; the `once` claim is only on this cookie, never on the stock `fallback_url` cookie. It is minted per redeem and never stored or logged. `notice` is `"notify"` when the client's policy (the per-client remote session policy) says `notify`, else null; it is a banner for the technician only, not a message to the person at the device. Whether the device is online is checked at launch only.

**Events** (`Authorization: Bearer <report.token>`, `{"session_id", "events": [...]}`). The token is random, bound to the session, stored only as its SHA-256, valid until the session ends plus 5 minutes and never longer than 12 hours. Answers: 200 `{"ok":true,"accepted":N}` (N = events stored); 401 `unauthorized` (identical for a missing, unknown, wrong or expired token); 400 `invalid_request` (bad JSON or types, session id not the token's; nothing is stored); 413 `too_large` (over 100 events or 32 KB); 429 `rate_limited` (60 requests a minute per session). Accepted types: `session_start`, `session_end`, `file_upload`, `file_download`, `file_delete`, `file_rename`, `file_mkdir`, `clipboard_sync_on`, `clipboard_sync_off`; anything else, including the reserved `chat_*` and `background_*` prefixes, is dropped silently and not counted. Every stored event is one audit row marked "reported by console, unverified" with the claimed time and Core's receive time, the technician and device from Core's own session record, control characters stripped; at most 500 per session, then one `Console Events Truncated` row (a `session_end` is always recorded, as `Console Session Ended`). Events are kept **only as audit rows** (there is no events table). Clipboard, chat and file contents, cookies, codes and the token are never present.

**Audit rows** (always on): `Remote Session ... (Rivet Console link, <kind>)` at mint (denied launches keep their existing `Remote Denied` / `Remote Failed` rows, nothing is minted); `Console Link Redeemed`; `Console Link Denied` (throttled to 10 a minute per client address so a flood of bad codes cannot flood the log; no technician is named for an unknown code); `Console Event Reported`; `Console Events Truncated`; `Console Session Ended`. No row, log line, event payload or exception text holds a code, its hash, the cookie, the report token or a URL with a login token.

**Webhook events** (`RmmEvent`, `Webhooks\EventCatalog`; 51 `rmm.*` events in all): `rmm.console.link_redeemed` (session_id, user_id, user_name, kind), `rmm.console.link_denied` (user_id and kind null for an unknown code, reason), `rmm.console.session_ended` (unverified), `rmm.console.events_reported` (counts only: accepted, dropped, truncated). No secrets.

**Storage and retention.** Migration `0051_rmm_console_sessions` (additive, idempotent): `rmm_console_settings`, `rmm_console_codes` (SHA-256 of the code, technician, device, client, node, kind, mode `standard`, session id, hashed client address, created, expires, used), `rmm_console_sessions` (session id, SHA-256 of the report token, technician, device, client, node, kind, started, ended, token expiry, 12 h cap, event count). `Housekeeping` (`Remote\ConsoleRetention`) deletes codes a day after they expired and sessions `console_session_retention_days` after they ended (or, unended, after their token's cap); it never touches the audit log.

**Behind a reverse proxy (`tls_required`).** The console always uses https, so a `403 tls_required` means the edition did not see the request as secure. Set `RmmRequest::secureTransport` from `X-Forwarded-Proto` **only** when the request comes from the edition's configured trusted proxy; otherwise every redeem fails behind the edition's own TLS-terminating proxy. A forged `X-Forwarded-Proto` from an untrusted client must not count as secure. The same trusted-proxy rule gives the client address.

**Mesh address must be https for the console.** The console refuses a non-https `mesh.server`. A console launch is therefore refused at launch with 409 `not_configured` (clear message, audited, nothing minted) when `mesh_url` is `http://`, unless the module's `allow_insecure_http` option is on (loopback test servers only; the same option that lets `MeshService::normalizeUrl()` accept http at all).

**Approval at launch.** With `remote_console` on and the device's client remote session policy `approve`, a console launch is refused at launch: 403 `approval_required` (`This client requires approval before a remote session can start.`), audited as a `Remote Denied` row, no Mesh session and no code minted. The redeem re-checks (a policy changed between mint and redeem). Stock launches (no console flag, or the switch off) are unchanged. `notify` is returned only at redeem.

**Operator notes.** Mesh accounts, groups and rights are created by the operator in MeshCentral: Core does not create them, and contractors and portal users get none. Changing `mesh_url` means technicians approve the new address once in the console. MeshCentral `dns`-domain set-ups are not supported in v1. Cookie use from another IP through a real reverse proxy is **unverified** (the cookie carries no `ip` claim, so it should not matter). Not exercised: a real MeshCentral accepting the `once` claim (the mock does not check it), and the console itself.

**Mint a cookie by hand** (testing only; use a MeshCentral you own): `MESH_LOGIN_KEY=<hex> php scripts/mint-test-cookie.php [domain|-] [account]` prints a once-cookie valid about 58 minutes. The key is read from the environment only and the script refuses it on the command line.

**Tests.** `tests/Unit/Rmm/ConsoleLinkTest.php`; integration (scratch database, MockMeshServer): `ConsoleRedeemTest` (contract body, cookie claims, byte-identical 400 across 16 causes, 403, 426, 429, the parallel-process race, the gate at redeem time, no secret in any log, row, event or table, tenant isolation), `ConsoleEventsTest`, `ConsoleSettingsAndRetentionTest`, `RemoteConsoleTest`; `tests/Support/ConsoleTestCase.php` and `console_consume_worker.php`. `TenantIsolationMatrixTest` is not on this branch: the tenant tests are focused ones.

## Emergency suspension of script execution (unreleased; migration 0057)

An emergency stop for remote script execution that leaves everything else running. Built for incidents (a compromised technician account, a bad script fanning out, a client that asks for "nothing runs on our machines until further notice").

- **Scopes.** `instance` (every device), `client`, `site` (an edition location, always with its client), `group` (a device group: its listed devices and the devices carrying one of its tags) and `device`. A device is suspended while ANY active suspension reaches it (the union of the five); there is no narrower "allow" that undoes a wider suspension. One active suspension per scope; lifted ones stay as history.
- **What stops.** The job types that execute script text on the device: every registered type with `JobType::$requiresScript` (`powershell`, `shell`, `python`). For a device a suspension reaches: (a) no such job is CREATED, whatever the path: a free-form run, the edition's saved scripts (`script_id`), a library run on a device or a target, a bulk run, an approved run, a schedule, an automation rule (they all end in `JobService::create()`, which answers code `suspended` with the `suspension_id`); (b) the ones still QUEUED when the suspension is written are cancelled (`state = cancelled`, `reason = execution_suspended`, sealed secret parameters wiped, the count recorded on the suspension and in its audit event); (c) the agent's job FETCH never returns one: a job that slipped in while the suspension was being written is cancelled at delivery and audited (`Job Cancelled (Execution Suspended)`).
- **What keeps working.** Check-ins and heartbeats, metrics, monitoring and checks, inventory, patch scans, agent updates, every other job type (collect, reboot, remote tools, patch and software jobs), the job fetch itself, and the reports of jobs that were already running (unlike the `jobs` switch, which also drops them). A running script is not stopped (there is no channel for that); its result is accepted.
- **Ruling: cancel, not hold.** Queued script jobs are cancelled, not held for later: a job queued by an attacker must not run the moment the suspension is lifted. After the resume nothing is re-queued; schedules continue from their next slot (a slot that fell inside the suspension is counted in the run's `skipped_gate` and not caught up); a pending approval stays pending.
- **Fail closed.** If the suspensions cannot be read (migration 0057 not applied yet, or a database error) every device counts as suspended: new script jobs are refused (`suspended`, `suspension_id` 0, "could not be read") and queued ones are HELD (left queued, not cancelled) until the state can be read again. Run the migration before deploying the code (UPGRADING).
- **Early answers.** `ScriptActions::runOnDevice()` refuses a run on a suspended device with 409 `suspended` before an approval is asked for; while the whole instance is suspended `runOnTarget()` and approving a run (`decide()`) are refused the same way, so nothing is asked for or used up; a run on a target under a narrower suspension skips the suspended devices (`skipped_suspended` in the result and in `ApprovedRunExecutor`'s result). `TechnicianActions::submitJob()` answers 409 `suspended` and audits `Job Refused (Execution Suspended)`.

**Who may (`Suspension\SuspensionActions`).** Suspend and resume need the new ability **`rmm.exec.suspend`** (`RmmAbility::EXEC_SUSPEND`; not administrative, so `rmm.device.view` is needed as well), asked at the client the scope belongs to. A `group` reaches every client, so it also needs a caller whose access is not limited to some clients; the `instance` also needs `rmm.admin`. A client, site or device outside the caller's clients is the same 404 as a missing one (to suspend, resume or read) and, like every out-of-scope request of the module, writes nothing (tenant matrix); a site must belong to the `client_id` given with it. Reading (`list()`, `get()`, `deviceState()`) needs `rmm.device.view`: a caller limited to some clients sees the instance-wide suspensions and those of his clients, never another client's and never a group's; `deviceState()` of a device he may view lists every suspension that reaches it. An edition must map the new ability in its access policy (a deny-by-default policy denies it to everyone, administrators included, until it does).

**Audit.** Every suspend, resume and attempt refused for a missing grant (403) writes a structured event of the execution audit trail (`Exec\ExecAudit`, lane B3: one writer for every `rmm.exec.*` event) through `Audit\AuditService` (`SuspensionActions::EVENT_SUSPENDED` `rmm.exec.suspended`, `EVENT_RESUMED` `rmm.exec.resumed`, `EVENT_DENIED` `rmm.exec.suspension_denied`; entity `rmm_exec_suspension` and its id; metadata: `scope_type`, `scope_id`, `client_id`, `reason`, `cancelled_jobs`, `actor_user_id`, and for a resume the suspension's own reason and author) and a line through the edition's `RmmAuditInterface` (`Execution Suspended`, `Execution Resumed`, `Execution Suspension Denied`). Pass your own `AuditService` (request context, hash chain) as the `RmmModule` option `audit_service`; without it Core writes the events to `audit_events` itself, unchained and without request facts. A suspension is applied even when its audit cannot be written (stopping execution must not wait for the audit; the record names the actor, time and reason); a resume is not: its audit rows are written first and a failure leaves the suspension in force. Reasons (1 to 500 characters, control characters folded to spaces) are required for both; no script text, parameter or secret is ever written.

**Services.** `RmmModule::suspensionActions()` (`suspend($who, {scope_type, scope_id?, client_id? (sites), reason})` -> 201 `{suspension, cancelled_jobs, delivered_jobs}` (a job already delivered to the agent is not cancelled, is counted in `delivered_jobs` and is refused at its `running` report with 409) or 409 `conflict` with the active `suspension_id`; `resume($who, $id, {reason})`; `list($who, {include_lifted, scope_type}, $limit, $offset)`; `get()`; `deviceState($who, $deviceId)`; `precheck($who, 'suspend'|'resume')` for an HTTP route that must refuse before it reads a body). `RmmModule::executionGate()` (`check($dev)`, `instanceWide()`, `isExecutionType($type)`, `executionTypes()`) is what `JobService` and `ScriptActions` enforce with; `RmmModule::suspensions()` is the raw store (no permission check, no audit: do not call its writers from edition code).

**REST (`Http\SuspensionApi`, mounted by `technicianApi()`).** `GET endpoint_devices/suspensions` (`include_lifted=1`, `scope_type`, `limit`, `offset`; `{data, total}`), `POST endpoint_devices/suspensions` (`{scope_type, scope_id?, client_id?, reason}` -> 201 `{suspension, cancelled_jobs}`; 409 `conflict` with `suspension_id` when the scope is already suspended), `GET endpoint_devices/suspensions/{id}`, `POST endpoint_devices/suspensions/{id}/resume` (`{reason}` -> 200 `{suspension}`; 409 when already lifted) and `GET endpoint_devices/{id}/suspension` (`{device_id, suspended, unreadable, suspensions, job_types}`). The two write routes ask `rmm.exec.suspend` at role level before they read the body (CORE-API-7) and audit that refusal too. `POST endpoint_devices/{id}/jobs` and `POST endpoint_devices/runs` answer `409 {"code": "suspended", "suspension_id": n}` when a suspension stops the run. Described in [openapi-device.yaml](../rmm/openapi-device.yaml) (schemas `ExecutionSuspension`, `SuspendedError`; error code `suspended`).

**Storage.** Migration `0057_rmm_exec_suspensions` (additive, idempotent: one table, `rmm_exec_suspensions`: scope type and id, the scope's `client_id` (0 for instance and group), reason, author, time, cancelled job count, and who lifted it, when and why; `active_scope` is unique while the suspension is in force). It is numbered after `0056`, the execution-context migration of the same hardening programme.

**Relation to the existing switches.** The device flag `device_automation_disabled` keeps its meaning (automation only: a technician's "run now" still works, and patch and software automation stop); a `device` suspension stops every script job on that device, manual ones included, and nothing else. The instance sub-switches keep theirs (`jobs` off stops creating and delivering every job type and drops reports; `scripts` off stops library runs and the scheduler); the `instance` suspension is the one to use in an incident because it keeps monitoring, non-script jobs and reports working and records who did it and why.

## Application vulnerability scanning (unreleased; migration 0064; the `vulnerability_scan` switch, off by default)

Matches the software inventory against OSV advisories (Debian, Ubuntu, Rocky Linux, AlmaLinux, Alpine; Windows applications through an alias table, low confidence) and the CISA Known Exploited Vulnerabilities catalogue, keeps findings with `first_seen_at`, `last_seen_at` and `fixed_at`, supports mute and accept-risk rules with expiry, and answers per device, per client and fleet-wide. The engine, its accuracy limits, privacy rules, offline bundles, settings, REST routes and what an edition has to add are in [docs/rmm/VULNERABILITIES.md](../rmm/VULNERABILITIES.md). Entry points: `RmmModule::vulnerabilities()` (service and nightly step), `vulnerabilityReader()` (read model), `vulnerabilityActions()` (ability-checked reads and writes).
