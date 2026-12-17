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
- **No agent code in this release.** The Go agent module that downloads, applies and verifies is a later piece; this release records what the agent
  reports and refuses to call a device `successful` without it.

## Lifecycle

1. `ConfigProfileStore::create()` a draft at a layer (`client`, `site`, `group`, `os`, `device`, see `ConfigLayer`), format `xml`, `yaml`, `json` or `native`.
2. `validate()` runs `ConfigValidator`: size (1 MiB), UTF-8, syntax (JSON object; XML well-formed and without DOCTYPE/ENTITY), no field the provider marks
   `secret` in a JSON body (secrets live only in the sealed integration store), then `SecurityProvider::validate()`. For `xml`, `yaml` and `native` the
   provider receives `['format' => ..., 'body' => ...]` and parses its own dialect.
3. `publish()` makes the next `ConfigRevision` (number, SHA-256 `contentHash` over provider, schema version, format and body). Revisions are never
   updated or deleted by the module; an unchanged body publishes nothing new. The approval record opens in the same transaction.
4. Approval (`ConfigApprovalService`), then `ConfigDeploymentService::create()`, `start()`, `promote()`, agent progress, `recordVerification()`.
5. `ConfigDriftDetector::report()` compares what the agent runs with what was last verified.

## Approval

Decided by the maintainer: a super admin's revision needs no second approval; a technician's needs approval from a super admin or a manager.
It is configuration, not code: `ApprovalPolicy` (per client, stored in `security_config_setting`, changed with `setPolicy()`, needs `security.manage`, audited).

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | true | false: nothing needs approval |
| `needs` | `technician` | roles whose changes need approval |
| `exempt` | `super_admin` | roles whose changes need none |
| `approvers` | `super_admin`, `manager` | roles that may approve or reject |
| `layers` | none | per-layer override of any of the above |

A role in neither list needs approval (fail closed). Beyond the policy: the author never approves or rejects their own revision, the approver needs
`config.approve`, and a decision is made once. The roles come from the edition (`ConfigActor`); Core does not know who holds a role. A damaged
policy row falls back to the strict default.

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
$rev = $profiles->publish($tech, $clientId, $p->id);          // pending: a technician authored it
$approvals->approve(new ConfigActor($managerId, 'manager'), $clientId, $rev->id);
$id = $deploy->create($tech, $clientId, $rev->id, $deviceIds, $testDeviceIds);
$deploy->start($tech, $clientId, $id);                        // test wave queued
```

## Fails how

Bad input throws `InvalidArgumentException`; a refused ability `AccessDenied`; a rule broken (self-approval, illegal transition, promote before the test
group succeeded, a decision twice, a concurrent change) `LogicException`; the switch off `ConfigDisabled`.

## Wiring and REST routes

`RmmModule` builds these services and mounts `security_config/...` (profiles, revisions, validate, publish, approve, deploy, promote, rollback, cancel, drift, approval policy), and housekeeping releases due scheduled deployments. The approval role of a caller comes from the edition's `SecurityRoleResolver`. All of it is in [security-api.md](security-api.md).

## Not in this release

The Go agent module, UI, the signed-job delivery of `deployPlan()`, a cross-tenant global layer, per-key merge for YAML/XML, and managed-block markers
(an adapter concern). `ConfigInheritance` is not yet wired into a deployment (it explains and previews).
