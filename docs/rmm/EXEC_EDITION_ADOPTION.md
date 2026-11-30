# Edition adoption: RMM execution security hardening

Status: Core 1.0.0, unreleased. What RivetIT and RivetMSP must do to adopt the execution contexts (`system`, `restricted`, `current_user`), the
approval chain, the emergency suspension and the execution audit trail. The contract is [EXECUTION_CONTEXTS.md](EXECUTION_CONTEXTS.md); the risks
it addresses and leaves are in [EXEC_THREAT_MODEL.md](EXEC_THREAT_MODEL.md); the generic per-release steps are in
[EDITION_CHECKLIST.md](../EDITION_CHECKLIST.md) and the upgrade notes in [UPGRADING.md](../../UPGRADING.md). Nothing here changes how an existing
System script run behaves until step 9 (the switch) is taken.

Do the steps in this order. Each one is safe to ship on its own.

## 1. Migrations BEFORE the code

Core adds two migrations, both additive and idempotent: **`0056`** (execution context columns on `endpoint_agent_jobs`, `rmm_script_versions`,
`rmm_schedules`, `rmm_approvals`; the table `rmm_exec_policy` with `exec_approval_enforcement` default 0; permission seeds) and **`0057`**
(`rmm_exec_suspensions`). `0058` is the next free number.

- [ ] Add a step at the edition's next database version that runs `MigrationRunner(CoreMigrations::all())`, and run it
      **before** the new code serves traffic. Until 0057 exists Core fails closed: every script job (`powershell`, `shell`, `python`) is refused
      `409 suspended` ("could not be read") and queued ones are held. Until 0056 exists job reports are stored without the new columns.
- [ ] Regenerate `db.sql` for fresh installs.
- [ ] On a scratch copy: run the step twice; the second run applies nothing.

## 2. Map the abilities in the access policy

Both editions' policies deny unknown abilities (RivetIT's `EndpointAccessPolicy` ends in `default => false`), so each new ability needs an arm.

| Ability | `RmmAbility` constant | Who should hold it | What it gates |
|---|---|---|---|
| `rmm.script.run_system` | `SCRIPT_RUN_SYSTEM` | administrators; technicians who run System scripts today | queuing a System script (asked only while `exec_approval_enforcement` is on) |
| `rmm.script.run_restricted` | `SCRIPT_RUN_RESTRICTED` | technicians | queuing a Restricted script (always asked) |
| `rmm.script.run_current_user` | `SCRIPT_RUN_CURRENT_USER` | technicians who support end users | queuing a Current User script (always asked) |
| `rmm.script.approve_final` | `SCRIPT_APPROVE_FINAL` | administrators get it through `rmm.admin`; grant it to a named non-administrator to make him a final approver | the final stage of the System chain |
| `rmm.exec.suspend` | `EXEC_SUSPEND` | administrators; optionally an incident responder | suspending and resuming execution (the instance scope also needs `rmm.admin`) |
| `rmm.audit.read` | `AUDIT_READ` | auditors (administrators read through `rmm.admin`) | `GET endpoint_devices/exec_audit` |

- [ ] Map all six. Until `run_restricted` / `run_current_user` are mapped nobody can run those contexts; until `run_system` is mapped the switch must
      stay off (an `on` switch with an unmapped `run_system` stops every System script run, administrators included:
      `testOnTheChainAppliesAndALegacyPolicyCannotRunSystemScriptsUntilItMapsThem`).
- [ ] Keep the legacy abilities (`rmm.job.run_saved`, `rmm.job.run_script`, `rmm.job.approve`) as they are: they still gate the same actions.
- [ ] Each ability is asked at the client of the device (client-limited users get it per client); `rmm.exec.suspend` on a group and the instance scope
      need a user not limited to some clients.

## 3. Wire the audit trail and its retention

- [ ] Pass the edition's `AuditService` (its request context and hash chain) to `RmmModule` as the option **`audit_service`**. It must write to the
      module's database (the reader and the outcome reconciliation read `audit_events` there). Without it Core writes the `rmm.exec.*` rows itself,
      unchained and without request facts; RivetIT, which mirrors `logAction` into `audit_events`, then sees one structured row besides each mirrored line.
- [ ] In the audit-pruning cron, raise the horizon to the execution trail's floor:
      `(new RetentionService($db))->withAuditFloor($rmm->execAuditRetentionDays())->prune(...)`. The floor is `max(30, job_retention_days)` (default 180);
      without it an edition audit retention below that (the minimum is 90) prunes outcome rows whose job rows still exist.

## 4. Route every script path of the edition through Core

Every way the edition runs a script must end in Core (`ScriptActions::runOnDevice()` / `runOnTarget()`, `TechnicianActions::submitJob()`, or
`POST endpoint_devices/{id}/jobs` / `POST endpoint_devices/runs`), so that abilities, approvals, the suspension, signing with the context and the audit
apply. Known bypasses today:

- [ ] **Tactical legacy runs** (RivetIT and RivetMSP `agent/rmm_script_run.php` and `agent/post/rmm_script_run.php`: `getRmmClient()->runScript()`
      against Tactical RMM). Either remove the path for devices the Core agent manages, or put it behind the same checks: refuse while
      `RmmModule::executionGate()->check($dev)` reports a suspension, require `rmm.script.run_system`, and write an `ExecAudit` event. Tactical cannot run
      Restricted or Current User; never offer those contexts there.
- [ ] **Automation `run_script`** (`includes/automation_functions.php`, `case 'run_script'`): it calls Tactical directly. Queue through Core instead, as the
      rule's owner (the user the automation acts as), so the abilities of that user, the suspension and the chain apply. With the switch on, a System
      automation run waits for approval (202 `pending_approval`): decide first whether automation runs Restricted, or as an administrator identity with
      `allow_admin_self_approval`.
- [ ] **Saved PowerShell scripts** (`src/Core/Adapter/Endpoint/EndpointBridge::savedPowerShellScript()`): Core reads the text through the bridge in
      `TechnicianActions::submitJob()` (REST `POST {d}/jobs` with `script_id`), so that run already goes through the gate. Keep it that way: never execute
      the returned text elsewhere, and pass `execution_context` from the UI.
- [ ] Search the edition for other callers of the agent API, `JobService::create()` with a hand-built job, or `rmm_scripts.script_body` read for execution.

## 5. UI

- [ ] **Context selector** (`system` / `restricted` / `current_user`) on the script editor (default context of a version), the run dialog (device and
      target) and the schedule form; for `current_user` an optional session field (`user_session`: empty = the single console user, else an account
      name or session id). Offer a context only for devices whose agent announced it (`exec:restricted`, `exec:current_user` in the device's
      capabilities); Core refuses the rest (`422 context_unsupported`) and never downgrades.
- [ ] **Approvals chain**: on the approval pages show `chain`, `stage` / `next_stage` and `steps` (who approved which stage), the context, the frozen text
      of an `adhoc` request, and that a final approval needs `rmm.script.approve_final` or `rmm.admin`; a technician cannot approve his own request.
- [ ] **Execution policy** page (instance and per client): `restricted_approval`, `current_user_approval`, `allow_admin_self_approval`, and the instance
      switch `exec_approval_enforcement` (`GET/PUT endpoint_devices/exec_policy`) with the warning of step 9.
- [ ] **Suspension controls**: suspend/resume (`POST endpoint_devices/suspensions`, `POST endpoint_devices/suspensions/{id}/resume`, both need a reason),
      the list (`GET endpoint_devices/suspensions`), a banner on a device page while `GET endpoint_devices/{id}/suspension` says `suspended`, and show
      `409 {"code": "suspended", "suspension_id": n}` on run screens.
- [ ] **Audit view**: the execution trail (`GET endpoint_devices/exec_audit`, filters `device_id`, `client_id`, `requested_by`, `approver_id`, `context`,
      `actual_context`, `result`, `event`, `job_id`, `from`, `to`; paged) for holders of `rmm.audit.read` / `rmm.admin`.
- [ ] **Job states and reasons**: label the state **`refused`** (the agent executed nothing; `reason` one of `context_unavailable`, `context_unsupported`,
      `session_unavailable`, `identity_failed`, `policy`, with a fixed cause word in the output) and the reason **`context_mismatch`** (the agent reported
      another context than the one requested, or none for a non-system job: the result is not trusted). Show `execution_context_requested`,
      `execution_context_actual` and `context_reason` on job pages, and the reasons `execution_suspended` and `session_ended`.

## 6. The agent: Windows contexts and test plans

- [ ] The Linux agent offers `restricted` (root, `useradd` present) and `current_user` (systemd-logind present) by itself. On Windows both are OFF until
      `config.json` sets **`windows_exec_contexts: true`** (read at start). Do not set it on any customer machine before the two Windows test plans pass on
      real machines: [RESTRICTED_CONTEXT_WINDOWS_TEST.md](RESTRICTED_CONTEXT_WINDOWS_TEST.md) (Restricted) and [WINDOWS_VERIFICATION.md](WINDOWS_VERIFICATION.md)
      (the Current User steps). Record the results there.
- [ ] Ship the 1.0.0 agent before offering the contexts: an older agent announces no `exec:` capability and is never sent a non-system job.

## 7. Tests per edition

- [ ] With the switch off, the edition's existing script-run tests pass unchanged (a System run is decided as before).
- [ ] A Restricted and a Current User run need their ability; a client-limited technician cannot run, approve or suspend for another client.
- [ ] A suspension blocks every edition path of step 4 (including automation and Tactical, or the Tactical path is gone).
- [ ] The audit view shows a run's request, approvals and outcome; a refused job and a `context_mismatch` job are labelled.

## 8. Rollout of `exec_approval_enforcement`

Order (per edition, per install):

1. Steps 1 to 4 deployed (migrations, abilities, audit wiring, bypasses routed through Core). The switch is still off: System runs as in rc.79.
2. Step 5 deployed (UI for the chain, the policy page with the switch, suspension, audit view, labels).
3. Decide how automation runs (Restricted, or an administrator identity with `allow_admin_self_approval`), and grant `rmm.script.approve_final` to the
   people who will give final approval.
4. Empty the approval queue (a flip raises pending System requests to the chain; a legacy technician's approved request is then refused at queue time
   until he holds `rmm.script.run_system`).
5. Turn it on as an unrestricted administrator (`PUT endpoint_devices/exec_policy {"exec_approval_enforcement": true}`; audited
   `rmm.exec.policy_changed`). From then on every System script run of a technician needs a second technician and a final approval; an
   administrator's needs one other final approval.
6. If something breaks, turning it off is immediate and audited; requests asked while it was on keep their frozen chain.
