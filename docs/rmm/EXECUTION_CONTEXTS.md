# Execution contexts: System, Restricted and Current User (server side)

Status: Core 1.0.0, unreleased. This document is the server-side contract: data model, signed job members, strict capabilities, permissions, the approval
chain and the REST surface. The agent side (creating the Restricted account, launching in a user session, refusing what it cannot run) is the endpoint
agent's: the Restricted context is in the agent README ("Restricted execution context", EXEC-B1; Linux `rivet-restricted`, Windows `RivetRestricted`); the
Windows contexts ship behind the agent's `config.json` flag `windows_exec_contexts`, off until they are verified on real machines
([RESTRICTED_CONTEXT_WINDOWS_TEST.md](RESTRICTED_CONTEXT_WINDOWS_TEST.md)).

## 1. The three contexts

| Context | Runs as | Announced capability | Before 1.0.0 |
|---|---|---|---|
| `system` | the agent's own identity: Local SYSTEM on Windows, root on Linux | none (every agent) | the only context; every legacy job, script version, schedule and approval is `system` |
| `restricted` | one fixed, non-administrative local account the agent creates on the device (Linux `rivet-restricted`, no login shell, no sudo) | `exec:restricted` | n/a |
| `current_user` | the interactive user of the device; `user_session` picks one when several are logged on (empty = the single active console user) | `exec:current_user` | n/a |

Only the script job types (`powershell`, `shell`, `python`) take another context than `system` (`JobType::$contexts`); reboot, collect, the remote tools,
patch and software jobs are `system` only.

## 2. The signed job object

A job whose context is not `system` carries two OPTIONAL members, both inside the signed canonical form (PROTOCOL.md 3.3 and 4):

* `execution_context`: `restricted` or `current_user`. **Left out for `system`**, so a System job is byte for byte, and signature for signature, the job of
  before: the golden transcripts and every older vector still hold (`agent_job_context_vectors.json` adds cases, `JobContextSigningTest` pins the identity).
* `user_session`: `current_user` only, and only when a session was named.

The approval request hash (`rmm_approvals.request_sha256`) covers the same two values plus the approval chain and the clients reached, so an approved request
cannot be re-pointed to another context.

## 3. Strict capabilities, never a downgrade

* `JobService::create()` refuses (`code` `context_unsupported`) a non-system job for a device whose agent did not ANNOUNCE the context's capability at
  check-in. Unlike the lenient `job:<type>` rule, an agent that announced nothing (every agent before 1.0.0) is never assumed to have it.
* `JobService::offer()` never sends a queued non-system job to a device that no longer announces the capability (an older agent put back), or whose stored
  context is not one of the three: it fails the job with reason `context_unsupported` and `context_reason` `capability_missing` / `context_invalid`.
  `pendingCount()` does not count such jobs.
* Nothing ever turns a non-system request into a System job. A run on one device (library or free-form) checks the capability BEFORE it creates an
  approval request, so nobody is asked to approve a job that could not run; a run on a target skips, as an error of that device, every device that cannot
  run the context.
* A `current_user` job never carries secret parameters (refused): the logged-on user could read them.

### 3a. What the agent reports it actually ran (lane B3; PROTOCOL.md 3.3)

* A final report whose state means the job started (`succeeded`, `failed`, `timed_out`, `cancelled`) carries `actual_context` (the context the job REALLY ran
  in) and optionally `actual_user` (the account name; never a credential), `actual_user_id` (Linux uid, Windows SID) and `actual_session` (`current_user`: the
  user session it was bound to). All are ignored with `running` and `refused`. Agent (Go `api.JobReport`): `ActualContext` / `ActualUser` / `ActualUserID` /
  `ActualSession`, tags `json:"actual_context,omitempty"` / `json:"actual_user,omitempty"` / `json:"actual_user_id,omitempty"` / `json:"actual_session,omitempty"`.
  The 1.0.0 agent sends them on every report of a job it ran in `restricted` or `current_user` except a refusal (the running one and every final one, also one
  re-sent after a restart), never for a System job (byte-identical reports); a non-system job of a type its platform cannot run is refused
  (`context_unsupported`, cause `unsupported_platform`), never failed. Proven with the real agent against the PHP server:
  `endpoint-agent/e2e/run_exec_context_proof.sh` (restricted and current_user stored as run, forged results flagged, a v1.0.0-rc.79 agent accepted).
* `JobService::report()` compares it with `execution_context_requested` (`ExecutionContext::verifyActual()`). **For a non-system job it is required.** A value that
  differs, is not one of the three (another spelling included) or is missing for a non-system job is never accepted as reported: the job is stored `failed`, reason
  `context_mismatch`, `context_reason` `actual_context_differs` / `actual_context_invalid` / `actual_context_missing`, with the exit code and output kept as evidence;
  `rmm.job.failed` (not `rmm.job.completed`) is emitted, the audit trail gets a `rmm.exec.context_failure` row carrying the reported state and context, the edition a
  "Job Context Mismatch" line, and the agent gets 200 (it must not retry; a retry is an idempotent 200).
* A match is stored in `execution_context_actual`; `actual_user`, `actual_user_id` and `actual_session` only in the job's outcome in the audit trail (control
  characters dropped, at most 128 characters each).
* A report without the members (every agent before 1.0.0, which runs System jobs only) is accepted exactly as before; its actual context stays unknown (null).
* A refusal (`refused`, A1) stores its reason code as `context_reason` too (`context_unavailable`, `context_unsupported`, `session_unavailable`, `identity_failed`,
  `policy`; `start_not_confirmed` is a refusal of a job whose start the server did not confirm, and is not a context reason).

## 4. Permissions (abilities)

| Ability | Grants | Administrative |
|---|---|---|
| `rmm.script.run_system` | run a script (library, free-form or edition-saved) in the System context | no |
| `rmm.script.run_restricted` | run a script in the Restricted context | no |
| `rmm.script.run_current_user` | run a script in the Current User context | no |
| `rmm.script.approve_final` | give the FINAL approval of a run whose chain ends with one (administrators always may) | no |
| `rmm.audit.read` | read the execution audit trail (section 9) for the clients the caller may see; `rmm.admin` reads it too | no |

A run needs the context's ability **besides** its run grant (`rmm.job.run_saved` for a library or edition-saved script, `rmm.job.run_script` for free-form
text), for every client it reaches, with ONE exception: a System run while `exec_approval_enforcement` is off (the default, section 5a) needs its run grant only,
exactly as before 1.0.0. Approving needs `rmm.job.approve` (unchanged); the final stage also needs `rmm.admin` or `rmm.script.approve_final`.

**Adapter contract.** The abilities are asked through the existing `AccessPolicyInterface::can($userId, $ability, 'client', $clientId)`; nothing in that
contract changes. The four (and lane B3's `rmm.audit.read`, which administrators do not need: `rmm.admin` reads the trail too) are in `RmmAbility::all()`. A policy that denies abilities it does not know (RivetIT's `EndpointAccessPolicy`, `default => false`)
denies all four, **administrators included**, until it maps them. While `exec_approval_enforcement` is off that only matters for the new Restricted and Current
User contexts (System runs never ask for `rmm.script.*`); **turn the switch on only after the edition maps them**, or nobody can run a System script.
Recommended mapping (the ability rows of `ExecutionApprovalChainTest`; `tests/Support/RoleMatrixPolicy.php` keeps the legacy mapping of before 1.0.0, which is
what the switch-off tests prove compatible):

| Ability | Recommended mapping |
|---|---|
| `rmm.script.run_system`, `run_restricted`, `run_current_user` | like `rmm.job.run_saved` (whoever could run a script may still ask for one; the approval chain decides when a System run happens). An edition may split them, e.g. Restricted for level 2 and System for level 3. |
| `rmm.script.approve_final` | administrators, plus whoever an administrator grants it to through an edition setting (that is the point of the ability) |
| `rmm.audit.read` (lane B3) | administrators (they read through `rmm.admin` anyway), plus auditors who should not administer |

## 5a. The compatibility switch `exec_approval_enforcement` (default OFF)

Controller ruling of the integration (2026-11-28): the chain below, as first built, made EVERY System script run wait for approvals and needed abilities that
editions deny by default. That broke existing installs and the rule "maintain existing authorized SYSTEM/root behaviour for legacy jobs". So the System chain is
behind an instance switch, `exec_approval_enforcement` (instance row of `rmm_exec_policy`, migration 0056), **off for every install, new ones included**:

| | Switch OFF (default) | Switch ON |
|---|---|---|
| System: ability besides the run grant | none (`rmm.script.run_system` is never asked) | `rmm.script.run_system` |
| System: approvals | as before 1.0.0: none, except a script flagged `requires_approval` or a run over `approval_bulk_threshold`, which waits for ONE other person with `rmm.job.approve` (`chain` `second`) | the chain of section 5 |
| `rmm.script.approve_final` | never needed for System | the final stage |
| `allow_admin_self_approval` | no effect on System (there is no final stage) | section 5 |
| Restricted / Current User | their ability and their per-client policy (they are new: no caller of before can ask for them) | the same |
| Free-form / edition-saved System scripts | queued at once, as before (never an `adhoc` request) | `adhoc` requests when the chain applies |
| Schedules (System) | start at once unless flagged; at run time the creator must still hold `rmm.job.run_saved` on the client | the chain; at run time also `rmm.script.run_system` |
| Approved runs | the requester must still hold the run grant on each client (as before) | also the context's ability |

What does NOT depend on the switch: the execution context contract and capability gate (sections 2, 3), the closed `requires_approval` bypasses (section 7),
the frozen-and-hashed requests, and the rule that a decision never needs FEWER approvals than the request froze: a request asked for while the switch was off
and decided after it was turned on needs the chain of today; one asked for while it was on keeps its chain after it is turned off.

Changing it: `PUT endpoint_devices/exec_policy` `{"exec_approval_enforcement": true|false}` (or `ExecPolicySettingsService::set(..., $execApprovalEnforcement)`),
an instance setting: `rmm.admin` AND access not limited to some clients (a client row cannot carry it, 422). Every change is ONE audit event written before
the change (`rmm.exec.policy_changed`, free-text action `Execution Approval Enforcement Enabled` / `Disabled`, metadata old/new and `enforcement_changed`); a
refused change is audited (`rmm.exec.policy_denied`; a caller without `rmm.admin` is refused by the REST write precheck before the body is read, CORE-API-7).
`GET exec_policy` answers `exec_approval_enforcement` and `system_approval` (`chain` when on, `legacy` when off).

Fail closed: a policy table that cannot be read counts as ON (and as `chain` for the other contexts). A table created by a pre-release copy of 0056 without the
column reads as OFF (nobody can have turned it on), and running 0056 again adds the column.

**Recommendation: turn it on once the edition maps the four abilities** (section 4) and its approval pages show `chain` / `next_stage` / `steps`. That is
when the two-person + administrator rule of Blake's decision takes effect for System runs.

## 5. The approval chain (as it applies while `exec_approval_enforcement` is on)

| Context | Requester | Approvals needed (in order) |
|---|---|---|
| System | not final-level (a technician) | `second` (another person with `rmm.job.approve`), then `final` (a third person with `rmm.admin` or `rmm.script.approve_final`) |
| System | final-level (an administrator, or a holder of `rmm.script.approve_final`, for every client reached) | `final` by another final-level person |
| System | an administrator while `allow_admin_self_approval` is on | none (audited `Execution Self-Approved`) |
| Restricted / Current User | anyone | the clients' policy: `none` (default: the permission is enough), `second`, or `chain` (as System) |
| any | a script flagged `requires_approval`, or a run over `approval_bulk_threshold` | at least `second` (self-approval never satisfies it) |

Rules of every decision (`ScriptActions::decide()`, `ApprovalService::decideStep()`):

* The requester never decides their own request (403 `own_request`), and nobody approves two stages of the same request (403 `own_stage`): a technician's
  System run takes three different people.
* The approver must be inside the clients of every device the request reaches and hold `rmm.job.approve` for each (the frozen clients and the target as it is
  now); the final approver also `rmm.admin` or `rmm.script.approve_final` for each.
* One stage per decision, under the row lock; a decision made against a stage that another approver already passed is refused (409). A rejection at any stage
  ends the request. Nothing runs until the last stage is approved.
* A request freezes its context, session, chain and clients inside its hash. When decided, the chain it needs is recomputed from the policy and the
  requester's CURRENT status and the stricter of the two wins (never fewer approvals than frozen). A request made before 1.0.0 (no frozen chain) is read as one
  approval and then raised: a technician's pending System run now also needs the final approval.
* The row's `execution_context` copy must equal the frozen one (else 409, audited `approval_tampered`); a request that no longer matches its hash is 409 as
  before (also audited now).
* When the request runs, the requester must still hold the run grant and the context's ability for each client (`ApprovedRunExecutor::requesterGrant()`; a
  System request while the switch is off: the run grant only).

**Rulings recorded for this lane.** (1) An administrator's own System run needs another final-level approval unless the instance switch
`allow_admin_self_approval` is on (default off); with it on the run happens at once and is audited as self-approved. (2) Three DIFFERENT people for a
technician's System run: an administrator who gives the second approval does not also give the final one. (3) "Administrator" means `rmm.admin` for every client
reached; a holder of `rmm.script.approve_final` is final-level but never self-approves. (4) The System chain cannot be configured down; Restricted and Current
User can be raised up to the full chain, per client.

## 6. Per-client policy

Table `rmm_exec_policy` (migration 0056): client 0 is the instance default (seeded `none` / `none`, self-approval off, `exec_approval_enforcement` off), a row
per client raises the modes (a NULL mode inherits; a row below the instance default has no effect, the stricter of the two applies). Change it only through `RmmModule::execPolicySettings()` (`ExecPolicySettingsService`): `rmm.admin`; the
instance row and the two instance switches need an administrator whose access is not limited to some clients; a client's row an administrator who can access
that client; one audit event with the old and the new values BEFORE the change (no event, no change); a refused change is audited. A policy that cannot be read
counts as `chain` and enforcement on (fail closed).

REST: `GET endpoint_devices/exec_policy`, `PUT endpoint_devices/exec_policy` `{client_id?, restricted_approval?, current_user_approval?, allow_admin_self_approval?,
exec_approval_enforcement?}` (openapi-device.yaml).

## 7. Where runs come from

* **Library runs** (`runOnDevice`, `runOnTarget`, REST `POST {d}/jobs` with `library_script_id`, `POST runs`): `execution_context` in the body, else the
  version's default context. A version's default is part of the immutable, signed version (`ScriptService::signedMessage` `v` 2 when not `system`): changing it
  publishes a new version. The default never decides who may run what.
* **Free-form and edition-saved scripts** (`TechnicianActions::submitJob`, REST `POST {d}/jobs` with `script` or `script_id`): the same permission and the same
  chain. When approvals are needed the TEXT is frozen in an `adhoc` approval request (with its SHA-256, the job type, the parameters, the device, the context);
  approvers read it through `GET approvals/{id}` (`request`, shown to the requester and to holders of `rmm.job.approve` or `rmm.job.run_script` on the device's client; `rmm.job.run_saved` alone does not read it, and only while the request is pending); what runs is
  exactly that text, whatever the edition's script table says later. The job is checked as `JobService::check()` would before the request is made.
* **Schedules**: `execution_context` (default: the schedule's own, else the pinned version's) and `user_session` are part of what is approved (a change is a
  material change). The creator needs the context's ability for every client the target reaches (none for System while the switch is off); the chain decides
  whether the schedule waits. At run time `ScheduleRunner` queues a device only while the creator still holds `rmm.job.run_saved` and the context's ability on
  its client (System while the switch is off: `rmm.job.run_saved` only; `Schedule Skipped` audit line otherwise).
* **Edition automation** that queues through `POST {d}/jobs` goes through the same gate as the user it acts as.

**Bypasses closed.** Clearing a script's `requires_approval` or `destructive` flag needs `rmm.admin` (403 and audited otherwise; audited when done). A schedule
waiting for its approval is never approved by an edit that is not material (it used to be, once the flag had been cleared): the request must be decided.

## 8. Storage (migration 0056, additive and idempotent)

`endpoint_agent_jobs`: `execution_context_requested` (default `system`), `execution_context_actual` (filled from the agent report's `actual_context`, section 3a;
null for an agent before 1.0.0), `context_reason` (`capability_missing` / `context_invalid` at delivery, the agent's refusal code, or `actual_context_differs` /
`actual_context_invalid` / `actual_context_missing` with reason `context_mismatch`), `user_session`; `run_as` now shows `SYSTEM`, `RESTRICTED` or `CURRENT_USER`. `rmm_script_versions.execution_context`;
`rmm_schedules.execution_context`, `user_session`; `rmm_approvals.execution_context`, `chain` (default `single`), `stage`, `steps_json`. New table
`rmm_exec_policy` (its last column `exec_approval_enforcement`, `tinyint(1) NOT NULL DEFAULT 0`, is also added when missing, for a table a pre-release 0056
created). Every column is the last of its table, with a default that keeps every existing row as it was.

## 9. Audit: the execution audit trail (lanes A2, A3, B3)

**One trail, one writer.** Every event about running a script goes through `Exec\ExecAudit` (`RmmModule::execAudit()`): the module's usual free-text line
(`RmmAuditInterface`, same action names as before) and a structured `audit_events` row of type `rmm.exec.<event>`, written through the `audit_service` option (the
edition's `AuditService`: request facts and the hash chain) or, without it, through an unchained `AuditService` over the module's own database, so the trail exists
on every install. A structured write that fails never fails the action (logged), except a resume, which fails closed, and the outcome reconciliation (below).

| Event | Written when | Entity |
|---|---|---|
| `denied` | a permission is missing: `run_permission` (run grant), `context_permission`, `approve_permission`, `approver_scope`, `final_approval_permission`, `own_request`, `own_stage`, flag lowering, `audit_read_permission` (metadata `reason`, `ability`) | `rmm_job`, `rmm_approval`, `rmm_script`, `rmm_exec_audit` |
| `approval_requested`, `approval_step`, `approval_granted`, `approval_rejected`, `approval_tampered`, `self_approved` | the approval chain (section 5) | `rmm_approval` (or `rmm_job`) |
| `flag_lowered`, `policy_changed`, `policy_denied` | library flags, the execution policy (section 6) | `rmm_script`, `rmm_exec_policy` |
| `run_queued` | a run queued script jobs: a library run on a device or a target, a free-form or edition-saved script, an approved request | `rmm_job`, `rmm_script`, `rmm_approval` |
| `run_refused` | a run the server refused to queue although asked for or approved: suspended, target changed, requester lost the grant, device gone | `rmm_job`, `rmm_approval` |
| `job_finished` | a script job reached a final state (succeeded, failed, timed_out, cancelled, expired, a lost result) | `rmm_job` |
| `job_refused` | the agent refused a script job and executed nothing | `rmm_job` |
| `context_failure` | the server failed a script job for its execution context: `context_mismatch` (section 3a) or `context_unsupported` at delivery | `rmm_job` |
| `suspended`, `resumed`, `suspension_denied` | the emergency suspension (A3) | `rmm_exec_suspension` |

**Shared keys** (`ExecAudit::normalise()`, every row): `v` (1), `client_ids` and the tenant key `client_id` (the one client, else 0: no client, or several),
`device_ids` (when the event concerns devices; at most 200), `approver_ids` (when somebody approved). Content keys (`script`, `params`, `output`, `env`, `request`,
`secret`, `password`, `token`, ...) are dropped at any depth, and AuditService redacts secret-named keys on top: **never a script body, a parameter value (secret or
not), output or a secret**; a script is identified by its id, version and FULL SHA-256.

**One outcome per script job** (`Exec\ExecOutcomes`). The row is self-contained, so it answers after the job and approval rows are pruned: the job (`job_id`,
`job_type`, `attempt`, `destructive`, `timeout_s`), device, client and asset, `requested_by` (the job's creator: technician, schedule creator or requester of the
approved run), the approval (`approval_id`, `approval_kind`, `approval_chain`, `approved_by`: the run's approval, or the schedule's; from the trail's own
`approval_granted` row once the approval row is pruned, `approval_from_trail`), what ran (`source` `library` / `text`, `script_id`, `script_version`, `schedule_id`,
`run_id`, `script_sha256` = SHA-256 of the exact text the job carried, `version_sha256` and `version_match` for a library job), the contexts
(`execution_context_requested`, `execution_context_actual`, `context_reason`, `user_session`, `run_as`, and from the report `actual_user`, `reported_state`,
`reported_context`, `late`), the result (`state`, `reason`, `exit_code`) and the times (`queued_at`, `started_at`, `finished_at` UTC, `duration_s`). It is written
at once when the agent reports the final state; every other way a job ends (expiry, lost result, timeout without result, cancellation by a technician, a suspension
or a retired device, failure at delivery) and an outcome whose first write failed is written by housekeeping (`ExecOutcomes::reconcile()`, after the job sweep and
before any prune; watermark `rmm_storage_state.exec_audit_outcomes`, 120 s grace, at most 2000 per run, idempotent; a write that fails ends the run without moving
past that job, which the next run writes). Non-script jobs (reboot, collect, remote
tools, patch, software) have their own audit and are not in this trail. Schedules write no per-run row; each of their jobs' outcomes carries `schedule_id`, the
creator and the schedule's approvers.

**Reading** (`Exec\ExecAuditReader`, `RmmModule::execAuditReader()`, REST `GET endpoint_devices/exec_audit`): `rmm.audit.read` or `rmm.admin`; filters `device_id`,
`client_id`, `requested_by`, `approver_id`, `context`, `actual_context`, `result`, `event`, `job_id`, `from`, `to`; newest first, 1 to 200 per page. A caller
limited to some clients sees only rows whose tenant key is one of them (for which he holds the ability), never a row of no or several clients; a filter naming a
foreign client, device or job is an empty page (nothing written). A refusal is audited. The trail is read from the module's own database: an edition that passes
`audit_service` must write to the same database (both editions do).

**Retention.** Housekeeping prunes finished jobs after `job_retention_days` and approvals and schedule runs after `max(30, job_retention_days)`; the trail must
outlive them. `RmmModule::execAuditRetentionDays()` is that horizon; pass it to `RetentionService::withAuditFloor()` in the cron that prunes `audit_events` (the
floor applies to the whole trail, which is pruned oldest first so the hash chain stays contiguous). Report fields: docs/reporting/DATA_DICTIONARY.md
("RMM execution audit").

## 10. Edition adoption checklist

The full, ordered guide for RivetIT and RivetMSP (abilities, audit wiring, the edition's own script paths, UI, the Windows flag, the switch rollout) is
[EXEC_EDITION_ADOPTION.md](EXEC_EDITION_ADOPTION.md); the threat model behind it is [EXEC_THREAT_MODEL.md](EXEC_THREAT_MODEL.md). In short:

1. Bump Core and add a DB step that re-runs `CoreMigrations::all()` (migration 0056); update `db.sql`. System runs keep working as before
   (`exec_approval_enforcement` is off).
2. Map the four abilities in the access policy (section 4). Until then nobody can run a Restricted or Current User script, and the switch must stay off.
3. Pass `audit_service` to `RmmModule` (the edition's `AuditService` with its request context and hash chain) so the execution audit trail is chained and carries
   request facts; without it Core writes the trail unchained. Map `rmm.audit.read` (auditors) and show the trail (`GET endpoint_devices/exec_audit`). Pass
   `RmmModule::execAuditRetentionDays()` to `RetentionService::withAuditFloor()` in the audit-pruning cron. Label the job reason `context_mismatch` and show
   `execution_context_actual` / `context_reason` on job pages.
4. UI: a context picker on the script editor (default context), the run dialog, the schedule form; show `chain`, `next_stage` and `steps` on the approval
   pages and the frozen text of an `adhoc` request; an administration page for `exec_policy` with the `exec_approval_enforcement` switch.
5. Then turn `exec_approval_enforcement` on (section 5a). From then on expect 202 `pending_approval` for every System script run from `POST {d}/jobs`, including
   the edition's own automation that queues scripts as a user: decide first how automation should run (Restricted, or an administrator identity with
   `allow_admin_self_approval`).
6. Route the edition's own bypasses (legacy Tactical runs, saved-script paths that do not call Core) through `submitJob()`.

## 11. Agent side: the Current User context (lane B2)

Status: built in the endpoint agent for Linux; Windows written, cross-compiled and unit-tested where possible, **UNVERIFIED on a real Windows
machine** and announced only when the local configuration enables it (`windows_exec_contexts`, section 11.3). The agent keeps running as root / Local SYSTEM: only the
job's process tree changes identity.

### 11.1 Choosing the session

The signed `user_session` (section 2) is the selector (`internal/session.Select`, the same rule on every OS):

| Selector | Chosen session | Refused (`session_unavailable` unless noted) |
|---|---|---|
| absent or `""` | the single active, unlocked, interactive LOCAL CONSOLE session: Linux a logind session of class `user` on a seat (`SEAT` set, not remote); Windows the console session | none (`no_session`); only remote sessions (`remote_session_not_named`); more than one eligible (`ambiguous_session`, never one picked); the console one locked (`session_locked`) or not active (`session_inactive`) |
| a session id | that session, local or remote (it was named) | gone (`session_not_found`), locked, inactive, not interactive (`session_not_interactive`), or an id that is also another session's account name (`ambiguous_session`) |
| an account (Linux exact; Windows `name`, `DOMAIN\name`, `name@DOMAIN`, case-insensitive) | its single eligible local session, else its single eligible remote session (naming the account names it) | not logged on (`session_not_found`), more than one at that level, or every session of it locked / inactive |

Never selected, whatever the selector: a uid 0 or Local SYSTEM / service session (`root_session`, reason `policy`); a greeter, lock-screen,
background or service-manager session; a logind session of type `unspecified` (cron, `systemd-run`, ssh without a terminal); Windows session 0.
An "active" Linux session is `ACTIVE=1` with `STATE=active` (a closing session, whose user logged out, is not). Locked: logind `LockedHint`
(asked from `loginctl`; unknown counts as unlocked), Windows `WTSINFOEX_LEVEL1.SessionFlags`.

Sources: Linux systemd-logind / elogind state files `/run/systemd/sessions/<id>` (what sd-login reads; the directory and each file must be
root-owned and not group/other-writable or they are ignored). Without logind the agent falls back to utmp, which it lists but never selects
from (no active / locked / remote signal it can trust; group-writable): the context is then unavailable (`context_unavailable`,
`no_session_source`). Windows: `WTSEnumerateSessions`, `WTSQuerySessionInformation` (`WTSUserName`, `WTSDomainName`, `WTSClientProtocolType`,
`WTSSessionInfoEx`), `WTSGetActiveConsoleSessionId`.

### 11.2 Running as the session user

The context is established BEFORE the job is recorded `running`; a failure refuses the job (state `refused`, the reason and a fixed cause word,
no exit code, no start time) and nothing runs. It is never run as root / SYSTEM instead.

* **Linux.** Account from passwd (local files, else NSS via `getent passwd <uid>`); its passwd name must be the session's user name
  (`identity_failed`, `account_mismatch`); supplementary groups from NSS (`id -G`, else `/etc/group`). Refused (`policy`): uid 0, a primary
  or supplementary group 0, a root-equivalent group, and an account that can become root without typing a password (`sudo_without_password`, `doas_without_password`, `sudo_timestamp_global`, `sudo_unverifiable`, `doas_unverifiable`, `empty_password`, `password_unverifiable`; see 11.4). The child is created with setgroups / setgid / setuid to the account and **no_new_privs** (set with
  `prctl(PR_SET_NO_NEW_PRIVS)` on a locked OS thread that clones the child and is then discarded; setuid / setgid bits and file capabilities
  of anything the job runs are ignored, so `sudo`, `su`, `pkexec` started by the job itself cannot raise it; a program started through the user's own service manager is not covered by no_new_privs, which is why an account that can reach root without a password is refused, see below), in the job's cgroup (EXEC-A1-6). Environment: the fixed
  PATH, `LANG=C.UTF-8`, `HOME`, `USER`, `LOGNAME`, `XDG_SESSION_ID`, `XDG_SESSION_CLASS`, `XDG_SESSION_TYPE`, and only when they exist and
  belong to the user: `XDG_RUNTIME_DIR` (`/run/user/<uid>`, a real 0700 directory of the user), `DBUS_SESSION_BUS_ADDRESS` (its `bus`
  socket), `WAYLAND_DISPLAY` (a Wayland session with a `wayland-0` socket), `DISPLAY` + `XAUTHORITY` (an X11 session on a local `:N`
  display). Nothing of the agent's environment. The staged script is the user's, mode 0400, in a root-owned 0711 directory (traversable,
  not listable or writable by the user) with a private `tmp/` (the user's, 0700, `TMPDIR`); working directory: the user's home when it is
  a real directory of the user, else that `tmp/`. All removed after the job.
* **Windows** (UNVERIFIED). `WTSQueryUserToken(session)`, `DuplicateTokenEx` to a primary token; refused: session 0 (`policy`,
  `services_session`), a LocalSystem / LocalService / NetworkService token (`policy`, `root_session`), an elevated token (`policy`,
  `elevated_token`: UAC is off or the account is the built-in Administrator), a token of another session or of another account than the
  session's (`identity_failed`). Environment from `CreateEnvironmentBlock` for that token (without the agent's); working directory the
  user's profile. `CreateProcessAsUser` (os/exec with `SysProcAttr.Token`), created suspended and assigned to the job's Job Object
  (EXEC-A1-6). os/exec passes no `lpDesktop`, so the process runs on the user's non-interactive window station: hidden, it cannot show
  windows on the user's desktop. The agent enables its own (held) SeAssignPrimaryTokenPrivilege and SeIncreaseQuotaPrivilege once.
* **Bound to the session.** The job's whole process tree is killed when the job ends (`KillTreeOnExit`, unlike a System job) and when its
  session ends: the session is re-read every 2 s; when it is no longer the same login (gone, another user or another leader in that id) or is
  closing, the job is stopped: state `failed`, local reason `session_ended`, the output ends with a note. Locking or switching away from the
  session does not stop a running job.

### 11.3 Announcing, accepting and reporting the context (EXEC-B2-3)

* **Capability.** The agent announces the strict capability `exec:current_user` in its check-in only while it can run the context right
  now: Linux while systemd-logind (or elogind) keeps session state (`/run/systemd/sessions`, root-owned); Windows while the Terminal Services
  API answers AND the local `config.json` sets `windows_exec_contexts` (default false: the Windows path is UNVERIFIED on real machines; the
  same flag gates `exec:restricted` on Windows); never on other systems. Section 3: the server never queues a `current_user` job for a
  device that did not announce it.
* **Verifier.** The job verifier accepts `current_user` exactly while the capability is announced: one function decides both at every
  check-in (and when the executor starts, so a job fetched before the first check-in of a new process is judged the same way). Otherwise:
  refused, `context_unsupported`. A job accepted while logind was present whose session source is gone when it runs: `context_unavailable`.
* **Actual context and account.** Every report of a job that ran in the context (`running` and the final one) carries `actual_context`
  (`current_user`), `actual_user` (the account name; Windows `DOMAIN\name`), `actual_user_id` (Linux uid, Windows SID) and
  `actual_session` (the session id); the stored job record keeps them for a re-sent report. Never with `refused` (nothing ran) and never
  for a system job, whose report is unchanged byte for byte. Core stores the context as `execution_context_actual` and the account and
  session in the job's outcome in the audit trail (section 3a); a server that predates them ignores them. PROTOCOL.md 3.3,
  `openapi-device.yaml` `JobReport`. (Lane B2 first named them `execution_context`, `context_user`, `context_user_id`, `context_session`;
  the integration renamed them to the server's contract.)
* **One list for both contexts.** `restricted` (agent README, "Restricted execution context") and `current_user` are registered as the same
  kind of runner (`jobs.ContextRunner`) and decided by the same list at every check-in (`agent/contexts.go` `contextsAvailable`): the
  capabilities announced and the contexts the verifier accepts are always the same set. The restricted verdict is cached for two minutes
  (it reads the account files), the current_user one is re-checked at every check-in.

### 11.4 What a current_user job cannot do (EXEC-B2-4)

* **Change the agent.** Only the script types (`powershell`, `shell`, `python`) run in this context. Any other type signed with
  `current_user` (reboot, collect, the remote tools, MeshCentral, patch, software, which act on the machine or the agent as root / SYSTEM by
  design) is refused, reason `policy`, cause `context_job_type`, before anything runs (the server never signs one, `JobType::$contexts`; this
  is the agent's own check).
* **Read or change the agent's credentials and state.** Linux: the state directory is root's 0700 and its files 0600, so the session user
  cannot read `device.token`, `state.json`, `jobs.json`, write `state.json` / `config.json`, list, rename or empty the directory, nor signal
  the agent (root). Tested as a real account in a root container, with a control that loosens the permissions and sees the read succeed
  (`TestCurrentUserJobCannotReadOrChangeTheAgentState`). Windows: the state directory's protected DACL grants SYSTEM and Administrators
  only, and the session token is never elevated (a filtered administrator token holds Administrators for deny only); Windows-unverified.
* **Escalate.** no_new_privs (Linux): a setuid-root copy of `id` run by the job reports the user's uid (the same binary run as that user
  without no_new_privs reports 0: the control), and the job's permitted, effective and ambient capability sets are empty
  (`TestCurrentUserJobCannotEscalate`). A member of a root-equivalent group (docker, dockerroot, lxd, incus, incus-admin, libvirt, libvirtd, disk, or the group that owns the docker, podman, libvirt, lxd or incus control socket) holds root through it, which no_new_privs does not stop: such an account is refused `policy/root_equivalent_group` like gid 0 (`TestCurrentUserRefusesRootEquivalentGroups`). Windows: never an elevated token, never SYSTEM, and (Windows-unverified) never an account whose filtered UAC token has an elevated linked token, `policy/admin_account`.
* **User-manager units outlive the job.** On Linux the job gets the user's session bus (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`), so `systemd-run --user` or any D-Bus-activated service starts a process in the user manager's own cgroup, outside `rivet-job-<id>`: the timeout, the end of the job and the end of the session do not reach it. It is the user's own process with the user's own rights (nothing crosses to another user, and nothing crosses to root unless the account can already reach root without a password, which is refused before the job starts, see the next item), like a cron entry or an autostart file the user could always create; the "whole tree dies" statements here and in EXEC_THREAT_MODEL cover the job's cgroup, not units the job asked the user manager to start. Accepted residual risk (red team 2026-12-06).
* **Reach root through sudo or doas: a best-effort check, not a boundary.** The agent reads what it can see (every setuid sudo's answer, doas's files, the password state of the account) and refuses when it finds a way to root without a password or cannot understand what it sees. That lowers the risk; it does not prove that an account cannot reach root, and nothing here may be read as a guarantee (what is not covered is listed at the end of this item). The rule is: an account may run current_user jobs only when the agent could ask every sudo and read doas's configuration, found nothing that can skip the password, understood every line of the answer, and the account has a password. Anything else is refused (`policy`), before the job starts. **The principle:** the agent first looks at the raw text. Only afterwards does a parser read it, and the parser may only make the answer stricter; it is never the only thing that finds a danger. A refusal with a clear reason that turns out to be a false alarm is accepted; a wrong permission is not.
  * sudo: the agent finds every setuid-root program whose name starts with `sudo` (not `sudoedit`, `sudoreplay`) in the usual directories (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/run/wrappers/bin`, `/run/current-system/sw/bin`, `/usr/lib/cargo/bin`) and on its PATH, with links resolved and duplicates removed (so `sudo` and a second setuid `sudo.ws` or `sudo-rs` beside it are all asked), and runs `sudo -n -l -U <user>` on each as root with a fixed environment (`LC_ALL=C`) and a 10 second limit, so included files and directory-service rules count. The account must pass all of them. Only standard output is read; a warning on standard error (an unresolvable host name, a line sudo-rs dropped) is never evidence for or against.
  * refused as `sudo_without_password` **before anything is split:** the raw listing (white space, line wraps, quotes, backslashes and invisible characters ignored, upper or lower case) contains `NOPASSWD`, `!authenticate` or `exempt_group` **anywhere**: as a tag, in a command argument, inside a quoted value, behind an option such as `CWD=` or `TIMEOUT=`, across a line wrap, on a rule that runs as another user or group, or in a setting limited to a user or command. Real sudo 1.9.17p2 prints `CWD="/tmp/a b"` without its quotes and a quote inside a command argument as it is, which is why the parser alone could not be trusted to find the tag after them.
  * refused as `sudo_timestamp_global`: a listing that shows `timestamp_type=global` or `!tty_tickets`, or, when it says nothing, a sudo whose compiled-in default (from `sudo -V`) is `global`: a password typed in another session could be reused. sudo-rs has no such setting and is not asked about it. Measured with sudo-rs 0.2.16 in a throwaway container: after the password was typed in one terminal, `sudo -n` worked in that terminal and failed (password required) in a second terminal, in a process without a terminal started from the first terminal's shell (also after `setsid`), in a background child, and after the parent exited (reparented). So its tickets belong to the terminal. **Not tested:** a process started by a systemd user service (no systemd in the container).
  * refused as `sudo_unverifiable`: a sudo that cannot be asked, times out, exits with an unexpected status, is not a sudo the agent knows (`sudo -V`), or prints anything that is not understood (an unknown heading, line, option such as `FROBNICATE=`, tag, or Defaults setting, a quote that is not closed in a rule); a setuid sudo that others can write to; a directory that cannot be read. "User x is not allowed to run sudo" is an answer (exit status 0 or 1) and passes. No sudo installed: nothing to ask.
  * doas: the agent reads `/etc/doas.conf`, `/usr/local/etc/doas.conf`, every file in `/etc/doas.d` and `/usr/local/etc/doas.d`, and any `*doas.conf` path it finds inside the installed binary. Comments are cut first (a comment runs to the end of its line, and a backslash in a comment joins nothing), then a backslash at the end of a line joins it to the next. A line that holds `nopass` outside a comment is refused as `doas_without_password` unless it was read completely and is clearly a rule for somebody else; a rule for the account's name or numeric uid, `:group` or `:gid` of a group it is in, or `ALL`, with `nopass`, is refused whatever it runs as. A word with a backslash, a quote, a brace or a character that is not a plain name is not understood: refused (`doas_without_password` when the line says `nopass`, else `doas_unverifiable`). A line that is not blank, a comment, or a `permit`/`deny` rule it understands, and a configuration file that cannot be read, is `doas_unverifiable`; so is doas installed with no configuration and no configuration path in its binary (a build whose path is known and has no file there permits nothing).
  * **An account with no password** is refused as `empty_password`: where PAM allows an empty password (`nullok`, the default on Debian and Ubuntu) sudo for such an account is satisfied by an empty line, so no rule can be relied on. Two checks, both as root. First the hash field: an empty field in `/etc/passwd`, or in `/etc/shadow`, refuses. Second, for an account that has a line in `/etc/shadow` (an account that has none is not asked: the helper would answer "user unknown" and log it on every job; for an account with a line it logs nothing, measured), because a hash of the empty string looks like any other hash (yescrypt, sha512 and the rest have a salt); an account whose passwd field itself holds a real hash (no shadow line) is asked too, the agent asks the system's own helper: `unix_chkpwd <user> nullok` with a single NUL byte on standard input, from a fixed path (`/usr/sbin`, `/sbin`, `/usr/bin`, `/usr/lib`, and `/run/wrappers/bin` for the NixOS setuid wrapper), only when it is a root-owned file that others cannot write, with a clean environment (`LC_ALL=C`, no `HOME`) and a 10 second limit. The answer is decided for every case: exit 0 is an accepted empty password (`empty_password`); exit 7 (a password, a locked or a starred account) passes; exit 9 (what the real helper answers for a name that is not in the local files) and exit 10 pass only for an account that is not in `/etc/shadow` (see below), for one that is in it they are `password_unverifiable`; any other status, a helper that cannot be started, one that is not trustworthy, a timeout or an account name with a control character or a leading dash is `password_unverifiable` (a name such as `DOMAIN\\user` or one with spaces is passed on as the one argument it is). **A system with no helper at all** (Alpine, NixOS, a system without pam_unix) is not refused for that: there is nothing to ask, and only the text check applies. What it cannot see: **an account that is not in `/etc/shadow`** (its password is kept in LDAP, SSSD, a directory service) is not judged and not refused, because every such account would be refused otherwise; the sudo rules are still read, and an empty password in the directory is not found. A missing `/etc/shadow` counts the same way. `/etc/passwd` or `/etc/shadow` that exists and cannot be read is `password_unverifiable`. With `Defaults rootpw`, `runaspw` or `targetpw`, sudo asks for another account's password: the same check runs for root and, with `runas_default`, for that account (`targetpw` alone is not refused; a `runas_default` that is not a plain name is `sudo_unverifiable`).
  * **Groups of the account's user manager.** Before every job the agent reads the `Groups:` line (and the name and uid) of one process: the account's systemd user manager (`user@<uid>.service`, found through `systemctl show --property=MainPID`, or through the cgroup of that unit, `init.scope/cgroup.procs` first and the unit's own cgroup on older systemd), and compares it with the group database (`id -G`). The leader of a logind session is not used (for ssh, login and gdm it is a root process), and no other process of the user is scanned. A group the manager holds but the database no longer lists (the account was taken out of it while logged in) is refused: `policy/root_group` for gid 0, `policy/root_equivalent_group` for a root-equivalent group, else `policy/session_groups_differ`. Nothing is compared when the account has no user manager at all (no systemd, no lingering and no login, a container without `user@.service`). A user manager that exists but cannot be identified, or whose status cannot be read or understood (no `Groups:` line, a group id that is not a number, not a systemd process of that account), is not "nothing": the job is refused as `policy/session_groups_unverifiable`. **Sites that give groups outside the group database will see refusals:** `pam_group`, `SupplementaryGroups=` in a `user@.service` drop-in, or a manager started before a group was added and again after one was removed. The refusal clears when the user's manager is restarted (log out everywhere, or `systemctl restart user@<uid>.service`). Tested against a fake `/proc` and cgroup tree, and against a real systemd user manager in CI (job `linux-session-groups` of the Endpoint agent workflow, a fresh VM: a throwaway account in a throwaway group with lingering on, removed from the group while `user@<uid>.service` runs: refused as `session_groups_differ`; allowed again after the manager is restarted; `TestRealUserManagerGroups`).
  * **Limit: processes that started before a group was removed.** Only the user manager is compared. A process of the same session that began earlier and keeps the group (a `tmux` or `screen` server, a long-running shell) is not seen, and a job started through such a process can still use the group. Restarting the user manager does not end those processes either.
  * **Names with a space.** The password helper gets such a name as one argument, but when a sudo is installed the account is refused earlier as `sudo_unverifiable`: the header of `sudo -l` (`User <name> may run ...`) is read with a pattern that takes the name as one word. It fails closed and the pattern is not widened.
  * `Defaults listpw=...` is a known setting (the list of known settings had a wrong name for it).
  * **doas details.** A backslash directly before a carriage return is not understood either way: the file is refused (`doas_without_password` when it mentions `nopass`, else `doas_unverifiable`). Numeric ids are compared as numbers (`01000` is 1000, `:010` is group 10).
  * **What this check does not cover.** It is best effort. Not covered: per-role options and rules that live only in LDAP or SSSD (sudoers in a directory service are asked through `sudo -l`, but an account's password there is not seen); the real `doas` (the agent reads its files by its own parser, tested against the real program for a set of cases, not proven to agree for every file); sudo-rs (its ticket handling was measured, see above, a systemd user service was not tested; its listing format may differ from sudo's); polkit (`pkexec` and rules that let an active session act as root are not examined); systemd user services (a unit started in the user's own manager); a rule or password changed after the check (the check runs before each job, not during it). Refusal of a doubtful account is intended; an account the check allows is not thereby safe.
  * Belonging to the sudo, wheel or admin group is not a reason to refuse: with a password required, the job cannot become root through sudo or doas by itself (this is the best-effort check described above, not a guarantee). Measured with the real packages of the usual installs (a user in the `sudo` group on Debian and Ubuntu, in `wheel` on Fedora and Rocky, with the distribution's own `/etc/sudoers`, and a user with no rights):

Measured with the real packages of each distribution (one throwaway container each; `admin1` is in the `sudo` or `wheel` group with a password, `plain1` has no rights, `ubuntu` has the cloud-init rule `NOPASSWD:ALL`):

| Image | sudo | admin1 | plain1 | ubuntu (cloud rule) |
|---|---|---|---|---|
| Ubuntu 24.04 | sudo 1.9.15p5 | allowed | allowed | refused (`sudo_without_password`) |
| Ubuntu 26.04 | sudo-rs 0.2.13 as `sudo`, plus classic `sudo.ws` | allowed | allowed | refused (names `/usr/bin/sudo.ws`) |
| Debian stable | sudo 1.9.16p2 | allowed | allowed | refused |
| Fedora latest | sudo 1.9.17p2 (wheel) | allowed | allowed | refused |
| Rocky 9 | sudo 1.9.17p2 (wheel) | allowed | allowed | refused |

No normal desktop install is refused; only accounts with a passwordless rule are.

  * **Where an administrator finds the rule.** The server and the report carry only the fixed cause word. The agent's own log has one line per refusal, `refused job (not executed)` (level WARN, with `job`, `context`, `reason=policy`, `cause=...` and `err=...`), and `err` names the sudo or doas that was asked and the rule, setting or line that caused it, for example `err="sudo_without_password (policy): /usr/bin/sudo: the rule (root) CWD=/tmp NOPASSWD: ALL needs no password"`. On Linux read it with `journalctl -u <the agent's unit>`, or in the agent's log file. To allow the account, require a password on every rule (or remove the rule) and make sure no setting or line the agent does not know is in the listing.
  * Tested against: the listing formats of sudo 1.9.17p2 and sudo-rs 0.2.8 and 0.2.16 (captured in throwaway containers and kept as test data), a run of the real sudo and the real sudo-rs, and the real doas (opendoas 6.8.2) in containers, none of them against an account on a production machine. The raw check, the doas parser and the empty-password check have a mutation test each: one `NOPASSWD` (or `!authenticate`, `exempt_group`, `permit nopass`) with random quotes, backslashes, commas, line wraps, options, tags and unicode around it, 30000 variants, none may be allowed. **Not covered: polkit.** A polkit rule that allows an action without a password (and whether a process in the user's service manager counts as an active polkit session) was not tested; the agent does not look at polkit. Not covered either: a PAM configuration that lets sudo skip the password (the listing cannot show it), `su`, and the account's own later actions (below).
* **Not a security boundary against the same user.** A current_user job runs with everything that user can do: it can change the user's own shell start-up files, autostart entries and user units, so it is not a boundary against that user's later sign-ins. Use it for work that is allowed to act as that person.
* **Outlive its time.** The timeout (and the end of the job, and the end of its session) kills the whole tree, a `setsid` child included:
  the job's cgroup (the job's processes are in `rivet-job-<id>`), else the process group + marker fallback (EXEC-A1-6); Windows: the Job
  Object.
* **Leak secrets through the agent.** The job's output is redacted like a System job's (the device and enrollment token literals,
  credential shapes); a refusal report carries a fixed text only and the agent's log line no script and no parameter value
  (`TestCurrentUserOutputAndRefusalsAreRedacted`). Secret parameters are refused for this context by the server (section 3): the user can
  read its own process environment, and the signed job does not mark which parameters were secret, so the agent cannot refuse them itself.

### 11.5 How it is tested (EXEC-B2-5)

* **Selection rule** (`internal/session`, pure): `TestSelectTable` (41 cases: zero / one / many sessions, locked, inactive, closing, greeter,
  cron-like seatless sessions, remote only, root, named by account and by id, id-vs-account collisions, Windows name forms, utmp never
  selected), the logind state-file reader on real-shaped fixtures (and its root-ownership rule as root), utmp parsing, the `WTSINFOEXW` layout.
* **Through the executor with a stand-in session provider** (`TestCurrentUserSessionTable`): each case ends either refused (state, reason,
  fixed cause, no exit code, no start time, never reported `running`, nothing ran) or run in exactly the selected session (its reports
  name it): zero / one / two sessions, named by account or id, locked, not in the foreground, remote unnamed / named, root on the console /
  named, a named account or id that is gone, only the login screen, utmp only, the session source gone, discovery failing.
  `TestCurrentUserSessionVanishesMidRun`: logged off, the id reused by another login, closing (each stops the job and its background child),
  locked meanwhile (keeps running). Run unprivileged (the test's own account) and as root in a privileged container (real throw-away
  accounts, cgroup mode).
* **Real systems.** `TestCurrentUserRefusedWithoutLogind`: in the Go container (no logind; also as root in a privileged one) nothing is
  available, and a job that arrives anyway is refused `context_unavailable` / `no_session_source` and never runs. `TestRealLogindSession`
  (`endpoint-agent/e2e/run_current_user_proof.sh`: jrei/systemd-ubuntu:24.04 with dbus and systemd-logind, a throw-away user with a real
  logind session): logind's own state file and `loginctl` LockedHint are read, the unnamed selector refuses the seatless session, a named job
  runs as that user with no_new_privs and the real `XDG_RUNTIME_DIR` and session bus, and `loginctl terminate-session` stops a running job;
  the rest of the jobs suite passes there as root.
* **Not tested on real machines:** Windows (every Windows path above; compiled, vetted and unit-tested where pure, `TestCurrentUserWindows*`
  compiled only), a graphical desktop session on a physical seat (X11 `DISPLAY` / `XAUTHORITY`, Wayland), SSSD / LDAP accounts (`getent`
  path), elogind distributions.
