# Configuration management (Security module)

## Overview

`RivetCore\Security\Config` manages the configuration of the tools Rivet orchestrates (Wazuh, ClamAV, later others) as a generic, provider-agnostic
lifecycle: profile, validation, immutable revision, approval, schedule, staging, deployment, verification, rollback, drift. It sits on the Security
foundation (`docs/modules/security.md`): providers answer `validate()`, `render()` and `deployPlan()`; Core decides who may do what, audits and records.
Design: `docs/design/security-config/DESIGN.md` (branch `docs/security-config-design`), issues #196 to #201.

- **Owns:** `security_config_profile`, `security_config_revision`, `security_config_approval`, `security_config_deployment`,
  `security_config_deployment_device`, `security_config_applied`, `security_config_drift`, `security_config_setting`, created by migration
  `0069_config_management` (additive, idempotent, writes no row).
- **Off by default:** every service is gated by the `config_management` switch (which needs `security_config`). A service built without a
  `ConfigGate` refuses everything with `ConfigDisabled` and runs no statement. Open it with `ConfigGate::fromSettings($rmmSettings)`.
- **Tenant-scoped:** every table has `client_id` and every statement filters on it.
- **Abilities:** `config.edit` (profiles), `config.approve` (decisions), `config.deploy` (deployments, drift decisions), `security.view` (reads),
  `security.manage` (the approval policy). Agent-side calls (progress, verification, drift reports, `releaseDue`) are system actions of the
  edition's agent endpoint and are audited without a user.
- **Agent side:** the Go agent module `endpoint-agent/internal/secconfig` applies a signed revision and reports back (see "Agent" below). Core refuses to
  call a device `successful` without the agent's verification.

## Lifecycle

1. `ConfigProfileStore::create()` a draft at a layer (`client`, `site`, `group`, `os`, `device`, see `ConfigLayer`), format `xml`, `yaml`, `json` or `native`.
2. `validate()` runs `ConfigValidator`: size (1 MiB), UTF-8, syntax (JSON object; XML well-formed and without DOCTYPE/ENTITY), no field the provider marks
   `secret` in a JSON body (secrets live only in the sealed integration store), then `SecurityProvider::validate()`. For `xml`, `yaml` and `native` the
   provider receives `['format' => ..., 'body' => ...]` and parses its own dialect.
3. `publish($actor, $client, $profileId, $reviewedHash)` makes the next `ConfigRevision` (number, SHA-256 `contentHash` over provider, schema version, format and body).
   Revisions are never updated or deleted by the module; an unchanged body publishes nothing new. The approval record opens in the same transaction.
   `$reviewedHash` is `ConfigProfile::contentHash()` of the draft the publisher looked at; see "Publishing is bound to what was reviewed" below.
4. Approval (`ConfigApprovalService`), then `ConfigDeploymentService::create()`, `start()`, `promote()`, agent progress, `recordVerification()`.
5. `ConfigDriftDetector::report()` compares what the agent runs with what was last verified.

## Approval

Decided by the maintainer: a super admin's revision needs no second approval; a technician's needs approval from a super admin or a manager.
It is configuration, not code: `ApprovalPolicy` (per client, stored in `security_config_setting`, changed with `setPolicy()`, needs `security.manage` and the `super_admin` role, audited).

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | true | false: nothing needs approval |
| `needs` | `technician` | roles whose changes need approval |
| `exempt` | `super_admin` | roles whose changes need none |
| `approvers` | `super_admin`, `manager` | roles that may approve or reject |
| `layers` | none | per-layer override of any of the above |

A role in neither list needs approval (fail closed). Beyond the policy: the author never approves or rejects their own revision, nobody who wrote the body does
either, the approver needs `config.approve`, and a decision is made once. The roles come from the edition (`ConfigActor`); Core does not know who holds a role. A
damaged policy row falls back to the strict default.

**Who changes the policy.** Only a super admin (`ConfigActor` role `super_admin`, plus `security.manage`). A manager may approve, but may not rewrite the rule that
applies to their own and everybody else's changes. The check looks at the actor's role and never at the policy being written, so no policy (nobody exempt, nobody
approving, a layer that shuts everything) can lock the super admin out of changing it again. Any other role gets a `LogicException` (REST `409`).

### Deleted profiles

Deleting a profile keeps its revisions (deployments and the audit trail refer to them) but they can no longer be used: approvals still waiting on them are closed as
rejected ("The profile was deleted.", audited), `approve()` and `reject()` of such a revision throw a `LogicException` (REST `409`), `isDeployable()` is false,
`ConfigDeploymentService::create()` and `start()` refuse it, an already started deployment sends nothing more, and the approvals queue does not list it as pending.

### Publishing is bound to what was reviewed

- **The hash.** `ConfigProfile::contentHash()` is the hash of the draft body ({@see ConfigRevision::hashOf()}); the REST profile object carries it as `content_hash`.
  `publish()` takes it as an optional last argument (REST: `content_hash` in the body). When the draft no longer has that hash nothing is published and a
  `ConfigConflict` (a `LogicException`, REST `409 conflict`) is thrown: reload, review the current body, publish again.
- **The editors.** Every person who wrote the draft (`create()` and `updateBody()`) is recorded with the role they had (`security_config_editor`, migration 0074)
  until the next revision; publishing moves them onto the revision. A revision carries the work of everybody back to the last revision that was approved (or
  needed no approval): a revision that is still waiting, or was rejected, passes its writers on to the next one, so another publish or a whitespace change clears
  nobody. The revision needs approval when the publisher's role OR the role of any of those writers needs it under the policy of its layer, and none of them
  may approve or reject it. A person who only published a revision, and edited none of its content, is not a writer: a super admin who publishes a technician's draft can approve it, and later revisions, afterwards.
- **Publishing as approval.** When approval is needed and the publisher (1) sent the hash of exactly the body they reviewed, (2) has a role that may approve under
  the policy and holds `config.approve`, and (3) wrote no part of the content (is none of those writers, and no writer is unrecorded or recorded with an unknown role), the publish is itself the
  approval: the approval row is `approved`, decided by the publisher at that moment with the reason "Approved by publishing.", audited as
  `security.config.approval_approved` ("Revision approved by publishing", `by_publishing` true). Without the hash it never counts and the revision waits; it never
  counts for somebody who edited any part (nobody approves their own work); a super admin's own draft still needs no approval; a manager's own draft follows the
  policy (pending). `ConfigProfileStore::publishOutcome()` (REST `GET profiles/{id}/publish_outcome`, optional `with_hash=0`) says in advance what a publish would
  do (`not_required`, `pending` or `approved`). Publishing the body of the newest revision creates nothing; while that revision is still waiting it approves it exactly when the outcome says `approved`, and the outcome says `pending` otherwise (also for a rejected one).
- **No hash.** An edition that does not send the hash yet keeps working for a draft only the publisher wrote. When anybody else wrote the draft, or a writer is not
  known, the revision waits for approval whatever the policy says about the publisher (unless the policy is switched off altogether).
- **Before the upgrade.** A draft that was last edited before migration 0074 has no editor rows. Core then reads its recorded updater (and the creator while nothing
  has been published): their role is not known, so it counts as `unknown`, which needs approval; a writer that is not recorded either is user 0, also `unknown`, and
  a publish never counts as approval while a writer is unrecorded. A draft that equals the newest revision has no new writer. A revision from before the upgrade that
  was not approved gets its editor rows (the creator and updater recorded on its profile, role `unknown`) the first time the profile is saved again, before the
  save overwrites the updater; until then they are read from the profile.
- **Editions.** Show the changes (the draft against the newest revision) before the publish, send the `content_hash` of what was shown, and label the button
  "Approve and publish" when `publishOutcome()` says `approved`; "Publish" otherwise (and say that the revision will wait when it says `pending`).

## Deployment states

`DeploymentState` has exactly: draft, awaiting_approval, scheduled, queued, offline, downloading, validating, applying, verifying, successful, failed,
rolled_back, canceled. `canGoTo()` is the transition table; every illegal move throws `LogicException`. Updates are compare-and-set on the previous
state, so a concurrent change is refused instead of overwritten. Every transition is audited with `from` and `to`.

- The **deployment row** holds only the pre-dispatch states (draft, awaiting approval, scheduled, queued, canceled). What is happening on the devices is on
  the device rows; `status()` derives the overall state (applying while any device is working, then failed, rolled back or successful once all settle).
- **Schedule:** `scheduledAt` in the future; `releaseDue()` (cron) moves due deployments to queued.
- **Staging:** `create($actor, $client, $revision, $devices, $testDevices)`: only the test wave is queued by `start()`; `promote()` releases the rest, and
  only when every test device is `successful`.
- **Successful** is reached only by `recordVerification()`: the device must be `verifying`, healthy, and report exactly the revision's hash. A wrong hash
  or an unhealthy service makes it `failed`. `advance()` refuses `successful`.
- **Rollback:** the agent reports its own restore with `recordRollback()` (failed to rolled back; a restored hash that does not match the previous
  revision is noted on the row). A person's `requestRollback()` deploys the previous revision again as a new deployment; the original device row becomes
  `rolled_back` only when that deployment verifies. With no previous revision there is nothing to deploy (restore the agent backup).
- **Cancel** stops what has not reached a device; a device already working finishes and reports.
- Device ids are checked with the `deviceScope` closure the edition passes (Core has no device table).

## Inheritance and explanation

`ConfigInheritance::resolve($revisions, $device)` is pure. Layers are global-to-specific as in `Rmm\Policy\PolicyResolver` with `os` added before `device`
(there is no cross-tenant global layer). For `json` the merge is per key (objects merge, lists and scalars replace) and `sources` / `overridden` say which layer
supplied or lost each dotted key; for other formats the most specific revision wins whole. The result is a preview: deployment moves one approved revision at a time.

## Drift

The agent reports the hash of the effective configuration. `ConfigDriftDetector::report()` compares it with the revision last verified on that device
(`security_config_applied`, written only by a successful verification). A mismatch is kept as an open drift (one row per device and profile); it is never
overwritten and never redeployed automatically. `resolve()` records a person's `accepted` or `ignored`; the same hash stays decided, a new hash reopens it,
a matching hash closes it. No verified baseline means nothing to drift from.

## Agent

The agent half of a deployment (issue #203 and the agent halves of #199 to #201). Two signed jobs in the Rmm job contract, registered only while the
`config_management` switch is on (`ConfigAgentJobs::register($registry, $gate)`; with it off the registry is exactly what it was, no job type exists, nothing
is offered). The wire names are `sec_config_apply` and `sec_config_hash` (the registry limits a name to 20 characters); capabilities `securitycfg:apply` and
`securitycfg:hash`; both run on Windows and Linux and are withdrawn by the agent's `disable_remote` setting like the ClamAV and remote tools.

| Job | Ability | Destructive | Parameters |
|---|---|---|---|
| `sec_config_apply` | `config.deploy` | yes (offered once, never re-sent) | `provider`, `file`, `os`, `revision`, `sha256`, `size`, `body_01`..`body_12` |
| `sec_config_hash` | `security.view` | no | `provider`, `file`, `os` |

Job parameters are flat scalars of at most 1024 bytes, so the file body (printable ASCII, at most 12 KiB) travels as up to twelve chunks inside the signed job:
the job signature already covers it and there is no second download to authenticate. `ConfigAgentJobs::clamAvApplyParams()` renders a ClamAV revision with the
adapter (`ClamAvConfig`) and builds the parameters; a revision with several files is one job per file. The job never names a path: `file` is a logical name.

**What the agent does** (every check is repeated on the device; the server is not trusted for syntax), reporting each state:

1. `downloading`: assemble the chunks, check the size and the SHA-256 the job states (`hash_mismatch` otherwise). Provider and OS must be what the agent is
   (`provider_mismatch`, `os_mismatch` are refused before any state).
2. `validating`: the body may hold only the closed list of ClamAV settings of that file (the same list the server renders): no `Include`, `User`, listener,
   `VirusEvent`/`OnUpdateExecute` hook, or proxy password (a secret is never sent in a job). Then the target is resolved from a closed list of absolute paths
   (Linux `/etc/clamav/clamd.conf`, `/etc/clamd.d/scan.conf`, `/etc/clamd.conf`, `/usr/local/etc/clamd.conf`, and the freshclam equivalents; Windows
   `<ProgramFiles|ProgramData>\ClamAV\clamd.conf` and `freshclam.conf`). The file must exist (`not_installed`), no component of the path may be a symbolic link,
   it must be a regular file not writable by group or others, and (Linux) it and every directory above it must be owned by root and not writable by others
   (`unsafe_path`). The service that reads it must be known to the service manager, otherwise nothing is changed (a change that cannot be verified is not made).
   One job carries one file, so the agent checks and changes one file at a time: everything that can be refused is refused before the file is written (body,
   hash, path, service, and the privilege check below), and a change that fails after the write is restored from the backup. A deployment of several files
   is sequenced by the dispatcher; a body with no setting at all (only the header) is refused (`invalid_config`) without any change, so the dispatcher
   should send only files that have settings.
   The body replaces the whole file, but a directive that makes the program drop its privileges (`User` in clamd.conf, `DatabaseOwner` in freshclam.conf) is
   not something a job may set. If the file being replaced has one and the body has none, the agent keeps that line (the report lists it in `preserved`,
   and the effective hash is the hash of what was written); if it cannot be kept unchanged the job is refused (`privilege_drop_not_kept`) and nothing is written.
   When the job carries the optional parameter `preserve` (`User` for clamd.conf, `DatabaseOwner` for freshclam.conf, Linux only; announced by the capability
   `securitycfg:preserve`; any other value, file or OS is refused as `invalid_params`), the agent appends the last active line of that directive from the file being
   replaced, unchanged, or nothing when there is none; several such lines or a value that is not a plain account name fail the job with `preserve_unreadable`
   before anything is written. The reported `effective_hash` is still the revision's hash while the file is what the agent wrote. `set` and `set_size` are not accepted
   and `securitycfg:set` is not announced.
3. `applying`: back up the current file to `<state dir>/secconfig/backups` (directory 0700, file 0600, newest ten kept per file), write the new file
   atomically (temp file in the same directory, mode and owner of the old file, fsync, rename, directory fsync), restart the one service through the closed
   allowlist (Linux `systemctl restart -- clamav-daemon|clamd@scan|clamd` for clamd.conf, `clamav-freshclam|freshclam` for freshclam.conf; Windows
   `sc.exe stop|start` of `clamd` / `freshclam`). A restart is used because clamd and freshclam read their configuration only at start (`clamdscan --reload`
   re-reads the signature databases, not clamd.conf). No other program, argument or service name can be reached.
4. `verifying`: re-read the file and compare its hash, then poll the service until it is active.
5. `successful`, or on any failure from the write on: `failed`, then the backup is restored the same atomic way, the service restarted and the restored file read
   back, then `rolled_back` with `restored_hash`. If the restore itself fails the report ends at `failed` with `rollback_failed` (never a false `rolled_back`).

**Effective hash.** The agent keeps `<state dir>/secconfig/applied.json` (file, revision hash, file SHA-256) written only after a verified apply. The reported
`effective_hash` is the revision hash while the file is byte for byte what was verified, otherwise the file's own SHA-256, which no revision has. That is what
`recordVerification()` and the drift detector compare with. The output never holds the body.

**Core, applying the reports.** `ConfigDeploymentService::recordAgentReports($client, $deployment, $device, $outputs)` takes the outputs of a device's finished
`sec_config_apply` jobs (the host calls it once all file jobs of the device are done) and walks `downloading, validating, applying, verifying` through `advance()`,
then `recordVerification()` with one effective hash (the revision's only when EVERY file reports it, `ConfigAgentJobs::effectiveHash()`) or `failed` with the
agent's reason, and `recordRollback()` when every failed file was restored. `ConfigDriftDetector::reportAgentFiles()` does the same for the outputs of
`sec_config_hash` jobs and ends in `report()`; a missing file reports a hash no revision has. `ConfigAgentJobs::parseReport()` type checks and clips the output.

**Core, queuing the jobs.** `ConfigAgentDispatcher` (built by `RmmModule::configAgent()`) is the host side: `dispatchDeployment()` queues one `sec_config_apply` job per
managed file (only a file that renders at least one setting line on that device's OS; a revision with none fails the device with that reason) for every `queued` device of a started deployment (called by the start, promote, retry and rollback routes, and by the housekeeping pass through
`dispatchQueued()`), `checkDrift()` / `checkAllDrift()` queue the `sec_config_hash` jobs (a scheduled pass every 6 hours on the `config_drift` slot of
`security_job_run`), and `onJobFinished()` / `sweep()` apply the reports once every job of a device's batch has finished. The ledger is `security_config_job`
(migration 0072). A job that ended without a report of the agent (timed out, expired, cancelled, refused) fails the deployment device with that reason; for a drift
check it reports nothing, because a silent device is not drift. The job output of these two types keeps its 64-digit hashes (the generic redaction of job output masks
them, which would fail every verification); all other redaction rules apply.

<!-- skip: needs a database, a job registry and the edition's job queue -->
```php
ConfigAgentJobs::register($jobTypes, $gate);                       // only when config_management is on
$dispatcher = $module->configAgent();                              // RmmModule builds it; the routes and the scheduler call it
$dispatcher->dispatchDeployment($clientId, $deploymentId, $userId); // one signed sec_config_apply job per file and queued device
// ... the agents report; the finished-job listener (or the housekeeping sweep) then calls
$deploy->recordAgentReports($clientId, $deploymentId, $deviceId, [$clamdJobOutput, $freshclamJobOutput]);
$drift->reportAgentFiles($clientId, $deviceId, $profileId, [$hashJobOutput1, $hashJobOutput2]);
```

**What a deployment may reach.** `ConfigDeploymentService::create()` refuses a device the revision's layer does not reach (`InvalidArgumentException`, REST `422`):
a `device` revision only its device, a `site`, `group` or `os` revision only the devices of that site, group or operating system, a `client` revision any device of the
client. The facts of a device come from the optional last constructor argument `$deviceContext` (`RmmModule` wires it from the device's location, groups and OS);
without it a revision of a `site`, `group` or `os` layer can not be deployed (`LogicException`). A rollback is a deployment too, so it is held to the same rule. The dispatcher asks again right before it queues the jobs of a device (`unreachedDevices()`): a device that moved since (another site, group or OS) is marked failed with the reason and nothing is sent, on start, promote, retry and scheduled runs alike.

**Keeping the privilege drop (ClamAV on Linux).** A managed file replaces the old one whole, and Core never writes `User` (the list of settings refuses it). Core can not
read it off the device either, so the agent must carry it over. The job takes an optional parameter `preserve` (`User` for `clamd.conf`, `DatabaseOwner` for
`freshclam.conf`, absent on Windows) and Core sends a Linux file only to an agent that announced `securitycfg:preserve`; for any other agent the device fails with
"cannot keep the privilege-dropping setting" and nothing is sent. The contract the agent has to meet is in "Agent contract: preserve and sets" below.

Not touched: Wazuh's `ossec.conf` (not on the allowlist, tonight's scope), any file outside the two ClamAV files, and secrets (the proxy password has no job path).

### Agent contract: preserve and sets

What Core sends today (PHP side) and what `endpoint-agent/internal/secconfig` must do for it to work end to end:

1. **`preserve`** (optional string job parameter of `sec_config_apply`, announced by the capability `securitycfg:preserve`). Allowed values are exactly `User` for
   `clamd.conf` and `DatabaseOwner` for `freshclam.conf`, only with `os=linux`; anything else is refused in `validating`. After `validating` and before `applying`, the
   agent reads the file it is about to replace, takes the last non-comment line whose first word is that directive (case-sensitive, one value, a plain account
   name matching `^[a-z_][a-z0-9_-]{0,31}$`) and appends it verbatim to the new body; the managed body may not contain it (it is refused today), so there is no clash.
   If the old file has no such line nothing is appended. The hash the agent reports as `effective_hash` stays the hash of the file Core rendered (the revision's hash),
   not of the file with the kept line, so the drift check keeps comparing like with like (the agent compares the managed part only). A value the agent cannot
   parse (several `User` lines, odd characters) fails the job in `validating` with the detail `preserve_unreadable` and changes nothing.
2. **All or nothing per device.** Core now sends one job per file that has settings, so a profile that only sets clamd no longer causes a header-only
   `freshclam.conf` that the agent rejects after `clamd.conf` was replaced. A revision that manages both files is still two jobs. To make that one unit the agent
   should accept two optional parameters on every job of a set: `set` (32 lower-case hex characters, the same for every job of the device's batch) and `set_size`
   (2). It then runs `downloading` and `validating` for every job of the set before the first `applying`; when any file fails validation it changes none, and when a
   file fails after another was replaced it restores the files of the whole set from their backups and reports `rolled_back` for each. Core does not send `set`
   or `set_size` yet (an agent without this would refuse the unknown parameters); it will once an agent announces `securitycfg:set`. Until then a failure of the second
   file leaves the first applied and is reported per file (`<file>: <detail>`), the device is `failed`, and the rollback route restores the previous revision.

## Audit

Through `SecurityAudit` (the existing audit module): `security.config.profile_created|updated|deleted`, `revision_published`, `approval_requested|approved|rejected`,
`approval_policy_changed`, `deployment_created`, `deployment_state_changed`, `device_state_changed`, `drift_detected`, `drift_resolved`. Metadata holds ids,
hashes, states and roles; never a body or a secret.

<!-- skip: needs a database, a provider registry and an access policy -->
```php
$gate = ConfigGate::fromSettings($rmmSettings);
$approvals = new ConfigApprovalService($sql, $gate, $audit, $policy);
$profiles = new ConfigProfileStore($sql, $registry, $approvals, $gate, $audit, $policy);
$deploy = new ConfigDeploymentService($sql, $profiles, $approvals, $registry, $deviceScope, $gate, $audit, $policy);

$tech = new ConfigActor($userId, 'technician');
$p = $profiles->create($tech, $clientId, 'clamav', 'Workstations', ConfigFormat::Json, ConfigLayer::CLIENT, '', $json);
$rev = $profiles->publish($tech, $clientId, $p->id, $p->contentHash());   // pending: a technician authored it
$approvals->approve(new ConfigActor($managerId, 'manager'), $clientId, $rev->id);
$id = $deploy->create($tech, $clientId, $rev->id, $deviceIds, $testDeviceIds);
$deploy->start($tech, $clientId, $id);                        // test wave queued
```

## Fails how

Bad input throws `InvalidArgumentException`; a refused ability `AccessDenied`; a rule broken (self-approval, a writer deciding on their own change, a policy
change by a role that is not super admin, illegal transition, promote before the test group succeeded, a decision twice, a concurrent change) `LogicException`;
a draft that changed after it was reviewed `ConfigConflict` (a `LogicException`); the switch off `ConfigDisabled`.

## Wiring and REST routes

`RmmModule` builds these services and mounts `security_config/...` (profiles, revisions, validate, publish, approve, deploy, promote, rollback, cancel, drift, approval policy), housekeeping releases due scheduled deployments, and starting, promoting, retrying and rolling back queue the signed agent jobs. The approval role of a caller comes from the edition's `SecurityRoleResolver`. All of it is in [security-api.md](security-api.md).

## Not in this release

UI, an on-demand drift check route (`ConfigAgentDispatcher::checkDrift()` is there for an edition to call; the scheduled check runs every 6 hours), Wazuh `ossec.conf`, a cross-tenant global layer, per-key merge for YAML/XML, and managed-block markers
(an adapter concern). `ConfigInheritance` is not yet wired into a deployment (it explains and previews).

### Policy changes and queued jobs

Tightening the approval policy does not take back approvals already given: a revision that was approved stays approved and deployable. Jobs that are already queued for devices are not recalled when the policy, a profile or a revision changes; stop a deployment to cancel what was not sent yet.

## Company-wide profiles

An edition that runs ONE configuration for the whole company (departments under one company, not tenants) can switch on company-wide profiles. They are off by
default and every edition stays exactly as it was until the host opts in. A multi-tenant MSP edition must never switch them on.

**Switching on.** Pass a `ConfigCompanyScope` as the host option `config_company_scope` of `RmmModule`. It answers `enabled()` (the switch), `holdsAllDepartments($userId)`,
`departmentsOf($deviceIds)` (the CURRENT department of each device) and `devices($limit)`. Without the option, or with `enabled()` false, a company-wide profile cannot
be created, read, approved or deployed, `security_config/company/...` answers `404 disabled`, and a company revision is invisible to every department.

**What it is.** A company-wide profile is owned by `client_id` 0 and has the layer `company` (the least specific: rank 0, empty reference). Client, site, group, OS and
device layers override it in `ConfigInheritance`. The approval rules are the same as for any client (a super admin needs no second approval, a technician's change
needs a super admin or a manager, an author never approves their own), with the approval policy and the editor record of client 0.

**Who may act.** Creating, editing, publishing, approving, deploying, rolling back and reading the text of a company-wide profile needs ALL of: the switch on; the access
policy answering yes to the ability on the subject `('company', 0)`; and `holdsAllDepartments()` true. Core wraps the host's answer in its own look at the tenancy
(`RmmTenancyInterface::visibleClientIds($userId) === null`), so a policy that answers by role only and ignores the subject, as an edition's endpoint policy does, cannot grant it.
A person limited to departments, to an empty list, or to a list that holds only `0` or `-1` (which mean NO department, never "no limit") is refused. Core never asks the
policy about `('client', 0)` for a configuration ability: the owner id 0 is not a department. A department person may at most see THAT a company-wide profile applies
to their devices (`ConfigProfileStore::companyApplies()`, REST `GET security_config/company_applies`): name, provider and revision number, never the text, the hash or anything about another department.

**Rollouts.** A company-wide revision is deployed with `ConfigDeploymentService::createRollout()` (REST `POST security_config/company/rollouts`). It makes ONE deployment per
department (owned by that department, `rollout_id` set, migration 0079), so every device row, the applied record, drift and the department's own lists keep the device's real
department and a department sees only its own part. It is one transaction under a lock on the profile: a double click or two people at once find the devices busy and change
nothing. Test devices are chosen for the whole company; `startRollout()` starts them, a department without one waits, and `promoteRollout()` releases the rest of every department
once every test device still in the group is successful (and at least one is). A test device that cannot report is taken out with `removeTestDevice()` and a recorded reason,
but never the last one: a rollout that asked for test devices keeps at least one (add another with `addTestDevice()` first, or cancel the rollout), and the rollout remembers that it
asked (`security_config_rollout.canary`), so the main wave is never released without one real success by any path (start, the scheduled release, promote, retry). A device taken out
of the group while its job was already sent still reports and the result counts for it; one that was queued but not sent goes back to waiting for the release. Start, promote, cancel, retry and rollback of a department's part by a person who holds the right on that department only are refused
(`409`, a message without any number or name of other departments). A company-wide rollback is `rollbackRolloutDevice()`.

**Deadlocks.** `removeTestDevice()`, `advance()`, `cancel()` and `cancelRollout()` lock the device rows in the dispatcher's order and repeat their transaction up to four times when the database chooses it as the victim of a deadlock (1213, SQLSTATE 40001) or, on MariaDB 11.6 and later with snapshot isolation, refuses a locked read of a row that changed since the snapshot (1020). They repeat it only when they opened the transaction themselves (Core asks the database adapter, which should implement the optional `TransactionAwareInterface`; without it the probe `SET TRANSACTION READ WRITE` is used: error 1568 means a transaction is open, success means none, anything else means unknown and nothing is repeated): inside a transaction the caller already has open the work joins it and the exception goes up (a repeat there would run outside the transaction the database rolled back and report a success that lost the caller's writes). An audit event's fan-out to webhooks, automation rules and chat (`AuditService` with an `afterLog`) runs when the event is written, inside the transaction and once per attempt, inline when the edition has no job queue; an attempt that is rolled back and repeated can therefore announce its events twice.

**While the switch is off.** Nothing new starts (every company route is `404 disabled`, and the dispatcher sends nothing from a company revision), but a person who holds the
company-wide right can still cancel a running rollout and roll a device back (`POST company/rollouts/{id}/cancel` and `.../rollback`); a rollback is sent. A device's report for a job
that was already sent is recorded as before.

**The most specific layer wins at deployment too.** A device that already runs, or has a started and not yet verified deployment of, a more specific profile of the same provider
(client, site, group, OS or device layer) is left out of the rollout and listed in `skipped` with the reason. What is on the device decides, and that is the applied record: a
newer department revision that failed and was restored by the agent, or a person's rollback to an older one, leaves the older revision on the device, so the device stays left alone;
only a device with nothing of the department profile (the first revision failed and was restored) is deployed. The dispatcher checks again right before it sends to a device, so a
department profile started after the rollout was made is not overwritten. A later deployment of a more specific profile still goes through and overrides the company one, as a
later client deployment overrides a device's own profile today. A device that was left alone and whose more specific profile is later removed or rolled back shows in
`uncovered()` with the reason `more_specific_gone`.

**A device that moves, a new device.** `uncovered($actor, $profileId)` lists the devices the company profile does not cover yet: `not_deployed` (new or moved, its applied
record is under the old department), `older_revision`, `more_specific` (covered on purpose), `more_specific_gone`. Deploy the others with `createRollout()`. A deployment of a department
is never sent to a device that moved to another department: the dispatcher fails the device ("no longer in this department. Nothing was sent."); its applied and drift history stay
under the old department. Automatic deployment to new devices is not part of this release.

**Role.** `SecurityRoleResolver::roleOf($userId, 0)` is asked for the role in a company-wide action; an edition answers with the person's company-wide role.

