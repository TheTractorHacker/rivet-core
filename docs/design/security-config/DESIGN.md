# Security and Configuration Management (design, planning only)

Status: proposal, 2026-12-16. Nothing here is built. Release target: 2027 or later, no fixed date. Epic and issues: see the GitHub milestone "Security and Configuration Management (future)".

## Why

Blake wants Rivet to be the management plane for endpoint security and configuration, and to stay current with open-source security tools (Wazuh 5.x, ClamAV) rather than rebuild them. Rivet manages, configures, monitors and orchestrates; Wazuh and ClamAV detect and scan.

## Principles

1. **Modular, off by default.** One parent switch `security_config` (decided by the maintainer 2026-12-16) with sub-switches `security_providers`, `config_management`, `wazuh`, `clamav` in `RmmSettings::FEATURES`; sub-switches do nothing and are not shown while the parent is off; with all of them off, no edition behaviour, menu entry, route, table write, agent capability or cron changes. Turn them on one at a time.
2. **Reuse, do not duplicate.** Core already has the pieces below; new work extends them.
3. **One engine in Core, inherited by RivetIT and RivetMSP.** Editions only add tenant scoping, navigation and adapters.
4. **Honest status.** A deployment is "successful" only after the agent verified the effective configuration and service health.
5. **Stay current, safely.** Supported-version policy per provider (below), tested against each new upstream release before it is declared compatible; never auto-upgrade a major version.

## What already exists (reuse map)

| Need | Existing piece | Plan |
|---|---|---|
| Module switches | `RmmSettings::FEATURES` (+ per-client policy of remote tools) | add parent `security_config` plus `security_providers`, `config_management`, `wazuh`, `clamav`; all default off, dependency-checked like `vulnerability_scan` |
| Provider pattern | `Rmm\Remote\Provider\RemoteAccessProvider`, `RemoteProviderRegistry/Resolver/SettingsService` (REMOTE_PROVIDERS.md) | same shape for `SecurityProvider` (id token, registry, per-client resolver, Core owns authz/audit, provider answers a fixed set of questions) |
| Layered config and inheritance | `Rmm\Policy` (global, client, site, group, device layers with overrides; effective policy; `EffectivePolicy`) | extend with typed provider settings and "which layer supplied this value" explanation; do not write a second inheritance engine |
| Config delivery | policy delivery in check-in, config seq, signed contracts | add revisions, approval, staging on top |
| Agent | Go agent, modular packages (`change`, `deploy`, `patch`, `collect`, `remote`, `update`), signed jobs, outbound HTTPS, revocable device token | add one `security` module (provider adapters inside the existing agent); no second agent |
| Jobs, results | `Rmm\Job`, job states, signed job contract, offline queue | deployment steps run as signed jobs |
| Vulnerabilities | `Rmm\Vuln` (feed, version matching) | Wazuh vulnerability data feeds the same views as links/summaries, not a second store |
| Change monitoring | `Rmm\Change` | overlaps Wazuh FIM: Wazuh FIM is shown, not re-implemented |
| Audit, RBAC, tenant scope | audit chain, abilities, client scope | new abilities `security.view`, `security.manage`, `config.edit`, `config.approve`, `config.deploy`, `wazuh.manager.edit` |
| Secrets | secret box / envelope standard (ADR-011) | provider credentials sealed per client |

## Architecture

```
 Editions (nav, tenant scope, adapters)
   |
 Core: Security\ProviderRegistry -- Provider(Wazuh) -- Provider(ClamAV) -- (future: Defender, YARA, ...)
   |            |
   |        Config\ProfileStore -> Revision (immutable) -> Deployment (states) -> signed Job -> Agent security module
   |                         ^ resolved through Rmm\Policy layers
   |
 Normalised events: Security\Finding (provider, device, severity, kind, ref URL to provider console)
```

### SecurityProvider interface (questions a provider answers)
`id()`, `discover($device)`, `version($device|$integration)`, `health(...)`, `configSchema()`, `validate($config)`, `render($config, $os)` (read-only preview), `deployPlan($revision, $device)`, `actions()`, `events($since)`, `upgradeInfo()`. Core decides who may do anything, audits, and records results; the provider never decides authorization.

### Configuration management (generic, not security-only)
Profile = provider id + schema version + format (XML/YAML/JSON/native) + body, attached at a layer (global, client, site, group, OS, device override). Lifecycle: draft, validated, published (immutable revision, hash), approval (by a super admin or manager when a technician authored it; none for a super admin; configurable), schedule, stage (test group first), deploy, verify, rollback. Drift = agent reports the hash of the effective config; mismatch is drift, never silently overwritten (unmanaged settings are preserved by managed-block markers or per-key merge, per adapter).

Deployment states: draft, awaiting approval, scheduled, queued, offline, downloading, validating, applying, verifying, successful, failed, rolled back, canceled. "Successful" requires the agent's verification step.

### Agent deployment procedure (per revision)
fetch signed revision, verify signature and hash, check provider and OS compatibility, validate, back up current config, apply atomically (write temp, rename), reload or restart, verify service health and effective config, roll back on failure, report. Last approved config keeps being enforced offline. No remote shell is added.

### Wazuh 5.x
Rivet is an admin UI for an existing Wazuh deployment: connection (Manager API and Indexer), version discovery and a compatibility matrix, TLS validation, agent inventory sync mapped to existing Rivet devices (no duplicates), groups, centralised agent config (`agent.conf` per group) where Wazuh supports it, local-only settings via the Rivet agent, manager-level changes behind separate permission and approval. Findings, SCA, FIM and vulnerability data are summarised with deep links to the Wazuh dashboard; no telemetry copy. All endpoints verified against the official 5.x documentation before each build (first task of the Wazuh phase; the paste's "do not rely on 4.x endpoints" rule).

### ClamAV
Provider through external processes (`clamscan`/`clamdscan`, `freshclam`, `clamd` socket), no library linking (licence: GPL-2.0, keep it out-of-process). Detect install and versions, signature age, service health; scan on demand, scheduled, targeted or full; cancel; results; config adapters for `clamd.conf` and `freshclam.conf` with validation; quarantine with metadata, restore, false positive, permanent delete off by default and permission-gated. Linux first (on-access via native ClamOnAcc/fanotify), Windows as supplemental scanning, macOS if practical. No claim of Windows/macOS real-time blocking until validated. Not marketed as EDR.

### Staying current (Blake's requirement)
- A compatibility matrix file per provider (`min`, `tested`, `latest_seen`, `eol`), shown in the UI and used to warn.
- A scheduled, report-only check of upstream releases and advisories (the existing nightly-job pattern): opens a note when a new Wazuh 5.x or ClamAV release or LTS change appears.
- Rule: a new upstream version is "supported" only after the conformance suite passes against it in CI; ClamAV minimum-version policy configurable; end-of-life versions never installed by Rivet.

### Navigation (separate workstream)
One "Security" group visible only when a switch is on; sections: Overview, Endpoints, Providers (Wazuh, ClamAV), Findings, Threats and quarantine, Reports; Configuration: Profiles, Revisions, Deployments, Drift, Approvals. Device page gets one "Security" tab. The wider RMM navigation cleanup (too many tabs) is planned first by both edition chats; this module must fit that structure.

## Phases (from the directive)
0 planning/backlog (this), 1 Core foundation, 2 Wazuh, 3 Agent security module plus ClamAV Linux, 4 UI, 5 RivetIT Beta behind flags, 6 hardening and OS expansion, 7 production in RivetIT then RivetMSP. Dependencies are in the issues; the milestone has no date and does not displace existing priorities.

## Out of scope
Reimplementing a SIEM/EDR, copying the Wazuh index, unrestricted remote shell, automatic major upgrades, advertising EDR-grade protection.

## Open decisions for Blake
1. ~~Switch granularity~~ Decided: one parent switch with sub-switches.
2. **Decided by Blake (2026-12-16):** approval rule for configuration and manager-level Wazuh changes. A change made by a super admin needs no second approval. A change made by a technician needs approval from a super admin or a manager. Whether approval is required, and which roles may approve, is configurable (per setting scope), not hard-coded.
3. When to start: after the 1.0.0 gate (#44) and the agent hardening backlog, per the directive.
