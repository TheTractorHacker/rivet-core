# Execution contexts: System, Restricted and Current User (server side)

Status: Core 1.0.0, unreleased. This document is the server-side contract: data model, signed job members, strict capabilities, permissions, the approval
chain and the REST surface. The agent side (creating the Restricted account, launching in a user session, refusing what it cannot run) is the endpoint
agent's, built in a separate step; the Windows contexts ship behind an agent capability flag that is off until they are verified on real machines.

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

## 4. Permissions (abilities)

| Ability | Grants | Administrative |
|---|---|---|
| `rmm.script.run_system` | run a script (library, free-form or edition-saved) in the System context | no |
| `rmm.script.run_restricted` | run a script in the Restricted context | no |
| `rmm.script.run_current_user` | run a script in the Current User context | no |
| `rmm.script.approve_final` | give the FINAL approval of a run whose chain ends with one (administrators always may) | no |

A run needs the context's ability **besides** its run grant (`rmm.job.run_saved` for a library or edition-saved script, `rmm.job.run_script` for free-form
text), for every client it reaches, with ONE exception: a System run while `exec_approval_enforcement` is off (the default, section 5a) needs its run grant only,
exactly as before 1.0.0. Approving needs `rmm.job.approve` (unchanged); the final stage also needs `rmm.admin` or `rmm.script.approve_final`.

**Adapter contract.** The abilities are asked through the existing `AccessPolicyInterface::can($userId, $ability, 'client', $clientId)`; nothing in that
contract changes. The four are in `RmmAbility::all()`. A policy that denies abilities it does not know (RivetIT's `EndpointAccessPolicy`, `default => false`)
denies all four, **administrators included**, until it maps them. While `exec_approval_enforcement` is off that only matters for the new Restricted and Current
User contexts (System runs never ask for `rmm.script.*`); **turn the switch on only after the edition maps them**, or nobody can run a System script.
Recommended mapping (the ability rows of `ExecutionApprovalChainTest`; `tests/Support/RoleMatrixPolicy.php` keeps the legacy mapping of before 1.0.0, which is
what the switch-off tests prove compatible):

| Ability | Recommended mapping |
|---|---|
| `rmm.script.run_system`, `run_restricted`, `run_current_user` | like `rmm.job.run_saved` (whoever could run a script may still ask for one; the approval chain decides when a System run happens). An edition may split them, e.g. Restricted for level 2 and System for level 3. |
| `rmm.script.approve_final` | administrators, plus whoever an administrator grants it to through an edition setting (that is the point of the ability) |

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
per client overrides the modes (a NULL mode inherits). Change it only through `RmmModule::execPolicySettings()` (`ExecPolicySettingsService`): `rmm.admin`; the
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
  approvers read it through `GET approvals/{id}` (`request`, shown to holders of `rmm.job.approve` or `rmm.job.run_saved` on the device's client); what runs is
  exactly that text, whatever the edition's script table says later. The job is checked as `JobService::check()` would before the request is made.
* **Schedules**: `execution_context` (default: the schedule's own, else the pinned version's) and `user_session` are part of what is approved (a change is a
  material change). The creator needs the context's ability for every client the target reaches (none for System while the switch is off); the chain decides
  whether the schedule waits. At run time `ScheduleRunner` queues a device only while the creator still holds `rmm.job.run_saved` and the context's ability on
  its client (System while the switch is off: `rmm.job.run_saved` only; `Schedule Skipped` audit line otherwise).
* **Edition automation** that queues through `POST {d}/jobs` goes through the same gate as the user it acts as.

**Bypasses closed.** Clearing a script's `requires_approval` or `destructive` flag needs `rmm.admin` (403 and audited otherwise; audited when done). A schedule
waiting for its approval is never approved by an edit that is not material (it used to be, once the flag had been cleared): the request must be decided.

## 8. Storage (migration 0056, additive and idempotent)

`endpoint_agent_jobs`: `execution_context_requested` (default `system`), `execution_context_actual` (filled from the agent's report by the agent lane),
`context_reason`, `user_session`; `run_as` now shows `SYSTEM`, `RESTRICTED` or `CURRENT_USER`. `rmm_script_versions.execution_context`;
`rmm_schedules.execution_context`, `user_session`; `rmm_approvals.execution_context`, `chain` (default `single`), `stage`, `steps_json`. New table
`rmm_exec_policy` (its last column `exec_approval_enforcement`, `tinyint(1) NOT NULL DEFAULT 0`, is also added when missing, for a table a pre-release 0056
created). Every column is the last of its table, with a default that keeps every existing row as it was.

## 9. Audit

Every event is written as the module's usual free-text line (`RmmAuditInterface`) and, when the edition passes Core's `AuditService` as the module option
`audit_service`, as a structured `audit_events` row of type `rmm.exec.<event>`: `denied` (permission, approver scope, final-approval permission, own request,
own stage, flag lowering), `approval_requested`, `approval_step`, `approval_granted`, `approval_rejected`, `approval_tampered`, `self_approved`, `flag_lowered`,
`policy_changed`, `policy_denied`. Metadata carries the requester, the approver(s), the stage and chain, the context, the clients, the device or target, the
script id and version and the FULL SHA-256 of the text; never a script body, a parameter value or a secret.

## 10. Edition adoption checklist

1. Bump Core and add a DB step that re-runs `CoreMigrations::all()` (migration 0056); update `db.sql`. System runs keep working as before
   (`exec_approval_enforcement` is off).
2. Map the four abilities in the access policy (section 4). Until then nobody can run a Restricted or Current User script, and the switch must stay off.
3. Pass `audit_service` to `RmmModule` if the edition wants the structured events.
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
  or supplementary group 0. The child is created with setgroups / setgid / setuid to the account and **no_new_privs** (set with
  `prctl(PR_SET_NO_NEW_PRIVS)` on a locked OS thread that clones the child and is then discarded; setuid / setgid bits and file capabilities
  of anything the job runs are ignored, so `sudo`, `su`, `pkexec` cannot raise it), in the job's cgroup (EXEC-A1-6). Environment: the fixed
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
  same flag will gate `exec:restricted` on Windows); never on other systems. Section 3: the server never queues a `current_user` job for a
  device that did not announce it.
* **Verifier.** The job verifier accepts `current_user` exactly while the capability is announced: one function decides both at every
  check-in (and when the executor starts, so a job fetched before the first check-in of a new process is judged the same way). Otherwise:
  refused, `context_unsupported`. A job accepted while logind was present whose session source is gone when it runs: `context_unavailable`.
* **Actual context and account.** Every report of a job that ran in the context (`running` and the final one) carries `execution_context`
  (`current_user`), `context_user` (the account name; Windows `DOMAIN\name`), `context_user_id` (Linux uid, Windows SID) and
  `context_session` (the session id); the stored job record keeps them for a re-sent report. Never with `refused` (nothing ran) and never
  for a system job, whose report is unchanged byte for byte. Core stores them as the job's actual context (`execution_context_actual`) and
  actual user (lane B3); a server that predates them ignores them. PROTOCOL.md 3.3, `openapi-device.yaml` `JobReport`.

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
  (`TestCurrentUserJobCannotEscalate`). Windows: never an elevated token, never SYSTEM.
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
