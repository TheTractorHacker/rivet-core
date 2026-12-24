# Security wiring and REST API

## Overview

How the Security module (foundation: [security.md](security.md); providers: [wazuh.md](wazuh.md), [clamav.md](clamav.md); configuration: [config-management.md](config-management.md); dashboard: [security-dashboard.md](security-dashboard.md)) is connected to a running `RmmModule`, and every route an edition builds its UI on. Core has no UI.

- **Owns:** `security_wazuh_link` (agent to device link) and `security_job_run` (when each scheduled task last ran), created by migration `0071_security_wiring`, and `security_config_job` (the ledger of the configuration agent jobs), created by migration `0072_security_config_jobs` (both additive, idempotent, no row written), and `security_wazuh_sync_state` (the result of the last Wazuh sync per connection, see below), created by migration `0073_wazuh_sync_state` (additive, idempotent, no row written). **Editions must run Core's migrations** to get it; until then nothing is stored and the read returns `null`. The editor record `security_config_editor` is created by `0074_config_editors` (see [config-management.md](config-management.md)).
- **This page is the route spec** of the Security routes. `docs/rmm/openapi-device.yaml` describes the device protocol and the base technician device routes only; `tests/Unit/Rmm/OpenApiDocTest.php` does not require the Security families there, so they are not duplicated in it.
- **Off by default.** With every switch off: no route answers (`404 disabled`), `RmmModule::jobs()` has exactly the job types it had, the housekeeping pass reads no security table and the check-in path of a disabled module still costs no query.
- **Edition options** (`RmmModule` `$options`): `security_envelope` (a `RivetCore\Crypto\EnvelopeInterface`; without it integrations and Wazuh answer `501 not_configured`, ClamAV and configuration management are unaffected), `security_roles` (a `SecurityRoleResolver`, see Approval), `wazuh_transport` (a `WazuhTransport`; default `CurlWazuhTransport` over the module's `UrlPolicy`), `audit_service` (existing). The module must also be given an `AccessPolicyInterface` (already required by the technician API).

## What the module does by itself

| Piece | Behaviour |
|---|---|
| Job types | `ClamAvJobTypes::register()` runs on the first lookup of a job type, and only while `clamav` (so `security_config` and `security_providers`) is on |
| Finished jobs | the `onJobFinished` listener hands a finished `clamav_*` job to `ClamAvService::applyJob()`, and a finished `sec_config_apply` / `sec_config_hash` job to `ConfigAgentDispatcher::onJobFinished()` while `config_management` is on (neither at shed level 2) |
| Configuration job types | `ConfigAgentJobs::register()` runs on the first lookup of a job type, only while `config_management` is on |
| Providers | `RmmModule::securityProviders()` registers `ClamAvProvider` when `clamav` is on and `WazuhProvider` when `wazuh` is on and an envelope exists; `ProviderRegistry::enabled()` applies the switch rules again on every use |
| Housekeeping | `Housekeeping::setSecurity(SecurityScheduler)`, see below |
| Wazuh directory | `SqlWazuhDeviceDirectory`: the client's enrolled devices (host name, last address) and the links in `security_wazuh_link`. A device that moves to another client loses its link |

`SecurityScheduler::run()` (called by `RmmModule::housekeeping()`; nothing at all unless `security_config` is on, nothing at shed level 2, no scans queued at shed level 1):

| Step | Needs | When |
|---|---|---|
| `ClamAvService::applyPending(100)` then `ClamAvScheduler::runDue()` | `clamav` | every pass |
| `ConfigDeploymentService::releaseDue()` for clients with a due scheduled deployment, then `ConfigAgentDispatcher::dispatchQueued()` (the signed `sec_config_apply` jobs of every started deployment whose devices are `queued`) and `sweep()` (reports of finished jobs not applied yet) | `config_management` | every pass |
| `ConfigAgentDispatcher::checkAllDrift()`: one `sec_config_hash` job per managed file for every device with a verified baseline | `config_management` | every 21600 seconds (6 hours) |
| `SecurityHealthMonitor::run()` then `SecurityAlerter::run()` | `security_providers` | every 300 seconds |
| `WazuhScheduledSync::run()`: link agents, write findings (`SecurityFindingStore::record()`), resolve findings the summary no longer reports (only after a pass whose health was `ok`) | `wazuh` | every 900 seconds |

The two slow steps claim their slot with one compare-and-set on `security_job_run`, so two cron processes never both run it. A step that throws is logged by class name and the others still run. The scheduled Wazuh sync acts as the explicit system actor `SecuritySystemActor::instance()`: not `null` (which the edition's policy would have to grant) and not a user id. `SecurityAccess` accepts it for `security.manage` alone and refuses it for every other ability; only `SecurityFindingStore::setStatus()` and `WazuhManagement::syncAgents()` take it in their signature, no file under `src/Rmm/Http` mentions it, and its writes are audited without a user. `tests/Unit/Security/SecuritySystemActorTest.php` pins that list of files, so a new use is a reviewed change.

## Conventions

All routes are under the technician API (`endpoint_devices/...`), mounted by `TechnicianApi`; the edition authenticates and passes the principal. Bodies are JSON objects (`Content-Type: application/json`, at most 2 MiB); every response is JSON.

Order of checks, always the same:

1. the switch of the route family (`404`, `{"error": "...", "code": "disabled"}`),
2. `rmm.device.view` (`403 forbidden`),
3. a client: `client_id` in the JSON body or the query (`422 invalid` when missing or not a positive integer),
4. client scope: a client outside the caller's clients is `404 not_found`, the same answer as a client that does not exist; so is any id (finding, device, record, revision, deployment) that is not that client's,
5. the Security ability on the client (`403 forbidden`, `{"error": "Your role cannot do that.", "code": "forbidden"}`),
6. the action.

Errors: `405 method_not_allowed`, `404 not_found`, `413 too_large`, `400 invalid` (body is not a JSON object), `422 invalid` (bad input, a refusal of the service; `problems` lists provider validation problems), `409 conflict` (a rule broken: a decision twice, self-approval, an illegal state move), `502 upstream` (Wazuh unreachable, TLS refused, bad credentials; the message never holds a URL query, header, token or password), `501 not_configured`. Timestamps are RFC 3339 UTC (`2026-12-17T10:00:00Z`).

| Route family | Switch | Abilities |
|---|---|---|
| `security_integrations`, `security_findings`, `security_state` | `security_providers` | `security.view` to read, `security.manage` to write |
| `clamav/...` | `clamav` | `security.view` (status, `scans`, `quarantine` list), `security.manage` (the rest, `findings/{id}/quarantine` included) |
| `wazuh/...` | `wazuh` | `security.view` to read, `security.manage` to sync, `wazuh.manager.edit` for groups |
| `security_config/...` | `config_management` | `security.view`, `config.edit`, `config.approve`, `config.deploy`, `security.manage` (policy) |
| `endpoint_devices/security`, `{id}/security` | `security_config` | existing: [security-dashboard.md](security-dashboard.md) (the dashboard handlers are reused unchanged) |

## Integrations

An integration is one connection of one client to one provider. Fields come from the provider's `configSchema()`: a field the schema marks `secret` goes in `secrets` and nowhere else, any other goes in `settings`; an unknown field is refused. **Secrets are write-only**: no response, audit entry or error ever holds one, only the names (`secret_names`). The provider must be enabled (its switch on), otherwise `404 disabled`.

`GET security_integrations?client_id=1` (`security.view`)

```json
{"items": [
  {"id": 4, "client_id": 1, "provider": "wazuh", "enabled": true,
   "settings": {"manager_url": "https://wazuh.example.test:55000", "api_user": "wazuh-wui"},
   "secret_names": ["api_password", "indexer_password"], "updated_at": "2026-12-17 10:00:00"}
]}
```

**Writes are administrator-only.** `POST`, `PUT|PATCH`, `DELETE` and `POST .../test` below also need the `super_admin` role (module option `security_roles`), for a client's own connection as much as for the company-wide one: `403 {"error": "...", "code": "admin_required"}`. A `PUT` that changes `manager_url`, `indexer_url` or `ca_pem` of an existing connection is refused with `422 {"error": "...", "code": "secrets_required", "required_secrets": ["api_password", "indexer_password"]}` until every secret that was stored is sent again in `secrets` (`null` removes one, and the stored values are never merged into the changed address); a change that is not an address keeps the secrets as before.

`POST security_integrations` (`security.manage`) creates (`201`, the object above; `409 conflict` when the client already has that provider):

```json
{"client_id": 1, "provider": "wazuh", "enabled": true,
 "settings": {"manager_url": "https://wazuh.example.test:55000", "api_user": "wazuh-wui"},
 "secrets": {"api_password": "..."}}
```

`GET security_integrations/{provider}?client_id=1` (`security.view`): one object, `404` when none.

`PUT|PATCH security_integrations/{provider}` (`security.manage`): `settings` (when sent, replaces the settings; omit to keep), `secrets` (a merge: a name with a value is set, a name with `null` or `""` is removed, names not sent are kept), `enabled`. Returns `200` with the object. The merged configuration is checked by the provider's `validate()`; a problem is `422 {"error": "The settings are not valid.", "code": "invalid", "problems": ["Manager API password must be a non-empty text."]}`.

`DELETE security_integrations/{provider}?client_id=1` (`security.manage`): `200 {"deleted": true}`, `404` when none.

`POST security_integrations/{provider}/test` (`security.manage`), body `{"client_id": 1}`: asks the provider for its health now (a network call to the manager) and returns it, never a secret:

```json
{"provider": "wazuh", "status": "ok", "ok": true, "message": "", "checked_at": "2026-12-17T10:00:00Z"}
```

`status` is `ok`, `degraded`, `down` or `unknown`.

### Company-wide connection

One connection can serve every client: send `scope=global` in the **query string** (also for `POST` and `PUT`; no `client_id`). It is stored as the row with `client_id` 0 (one per provider; a second `POST` is `409 conflict`) and applies to every client that has **no row of its own** for that provider. A client row always wins, even a disabled one (that is how a client opts out); deleting the client row falls back to the company-wide one. Existing per-client installs behave exactly as before; nothing changes until a global row is created.

| Request | Needs |
|---|---|
| `GET security_integrations?scope=global`, `GET security_integrations/{provider}?scope=global` | `security.view` at the role level (subject `('client', 0)`) |
| `POST security_integrations?scope=global`, `PUT\|PATCH` and `DELETE security_integrations/{provider}?scope=global`, `POST security_integrations/{provider}/test?scope=global` | `security.manage` at the role level, plus `wazuh.manager.edit` for `wazuh`, **and** the highest role (`super_admin` from `SecurityRoleResolver`, asked with client 0; with no resolver the answer is `403`) |

Anything else is `403 {"code": "forbidden"}`. `allowed_networks` stays super-admin-only (the same rule, unchanged) and is honoured per connection by the Wazuh transport, so the edition's webhook allowed-networks need not list the manager's network (loopback, link-local and cloud-metadata stay refused), and SSRF checks, TLS verification and write-only sealed secrets are unchanged; the global secrets are sealed with context `security_integration:0:<provider>:secrets`, so they open only as the global row. `scope` is `"global"` or `"client"` in every integration object (`client_id` is `0` for the global one). The test route for the global connection probes it through a client it serves (`status: unknown` while no client has an enrolled device).

Reading what a client uses: `GET security_integrations?client_id=1` adds `"inherited": [...]`, the global integrations of providers the client has no row for (the client's own rows stay in `items`); `GET security_integrations/{provider}?client_id=1&effective=1` returns the client's own row, else the global one (`scope` says which; `404` when neither exists). Without `effective=1` only the client's own row counts, as before. A client user sees the global connection's non-secret settings but never its secrets.

What the scheduler does with it: a global Wazuh manager is asked for its health once and its agent list once per pass, the answer being stored for each served client; agents are matched against the devices of **all** served clients and linked only when exactly one client has a single matching device (a host name that fits devices of two clients is `ambiguous` for both and never linked); findings are then imported per client from that client's own linked agents only, so each finding keeps the client of its device and no agent is counted for two clients. `POST wazuh/sync` by a client user under a global connection links only that client's devices and withholds the host names of agents that fit no device (it returns `"unmatched": {"004": ""}`); `GET wazuh/agents` lists only the agents linked to that client's devices. `GET wazuh/groups` of a client under the global connection lists only the groups of that client's own linked agents, with counts over those agents (creating and assigning stay behind `wazuh.manager.edit`). A host name alone does not link an agent under the company-wide connection unless the edition turns on the module option `wazuh_auto_match_by_name`; otherwise it becomes a suggestion (below) and a Wazuh group can be mapped to a client. A client's health under it carries the status and a general sentence only (no totals, no version).

### Last Wazuh sync result

Core stores what the Wazuh sync did, so an edition can show "Computers matched: M of N Wazuh agents, last synced ..." and follow the scheduled runs too. One row per connection in `security_wazuh_sync_state`, keyed by the connection's scope: `client_id` 0 for the company-wide connection, otherwise the client that owns the connection (never one row per served client). It is written by `WazuhScheduledSync::run()` and by the manual `POST wazuh/sync` (`WazuhManagement::syncAgents()`, `syncGlobalAgents()`); each agent is counted once however many clients a company-wide connection serves. A failed run changes `last_attempt_at` and `last_error` only; the counts and `last_success_at` stay those of the last success. Storing never breaks a sync (a failure to write is logged by class name and ignored). `last_error` is a short sentence from the same safe messages the health check shows, with every address, user info, long token and the manager-wide "N of M agents active" sentence removed and cut to 200 characters; never a credential or a response body. The row of a Wazuh connection is removed when that connection is created again, moved to another manager address or deleted (a fresh connection starts without counts).

Read it with `RmmModule::wazuhSyncState(?int $actorUserId, int $clientId): ?array`, or as `sync_state` in `GET security_integrations/wazuh?client_id=1` (also with `effective=1` and `scope=global`), under the same checks as that route (`security.view`, the client scope, the `wazuh` switch). Without a stored result it is `null`:

```json
{"scope": "client", "client_id": 1, "last_attempt_at": "2026-12-20T10:15:00Z", "last_success_at": "2026-12-20T10:15:00Z",
 "agents_total": 4, "agents_matched": 2, "agents_ambiguous": 0, "agents_unmatched": 2, "findings_read": 1, "last_error": null}
```

`scope` is `client` for the client's own connection and `global` for the company-wide one. The counts and `last_success_at` are `null` until a run has succeeded; `findings_read` is the findings of the last run that read them (a manual sync reads none). **A client that uses the company-wide connection never sees company-wide counts**, because they would reveal other clients' numbers: it gets `scope` `global`, `client_id` its own, the company-wide times and `last_error`, `agents_matched` the number of agents linked to its own devices, and `null` for `agents_total`, `agents_ambiguous`, `agents_unmatched` and `findings_read`. The whole company-wide row is read with `client_id` 0 (`scope=global`), which needs `security.view` at the role level exactly like the rest of `scope=global` reads.

## Findings and device state

`GET security_findings?client_id=1&status=open,acknowledged&kind=malware,threat&provider=clamav&min_severity=high&device_id=12&limit=100&offset=0` (`security.view`; all filters optional; `status` and `kind` take one value or a comma-separated list; `provider` is a provider token; `offset` 0 or more; `status` is `open`, `acknowledged`, `resolved` or `ignored`; `min_severity` is `info`, `low`, `medium`, `high` or `critical`; `limit` 1 to 500):

```json
{"total": 1, "limit": 100, "offset": 0, "items": [
  {"id": 7, "client_id": 1, "device_id": 12, "provider": "clamav", "severity": "high", "kind": "malware", "title": "Eicar-Test-Signature in /data/e.com",
   "ref": "", "status": "open", "first_seen": "2026-12-17T09:59:00Z", "last_seen": "2026-12-17T09:59:00Z"}
]}
```

`total` counts every finding the filters match, whatever `limit` and `offset` show (`SecurityFindingStore::page()`); `items` and the older query parameters are unchanged, so an existing caller that only reads `items` keeps working. A `status` that is not one of the four, a `kind` that is not a token (lower-case letters, digits and `_`; at most 20 of them) or an out-of-range `offset` is `422 invalid`; a well-formed kind nobody uses simply matches nothing.

`POST security_findings/{id}/status` (`security.manage`), body `{"client_id": 1, "status": "acknowledged"}` returns `{"id": 7, "status": "acknowledged", "changed": true}` (`changed` is false when it already had that status; audited as `security.finding.status_changed`).

`GET security_state?client_id=1&device_id=12` (`security.view`; `device_id` required, see `security_state/devices` below for the whole client): the state each provider reported for the device (the full tab, with findings, is `GET endpoint_devices/{id}/security`):

```json
{"client_id": 1, "device_id": 12, "items": [
  {"provider": "clamav", "installed_version": "1.4.1", "service_health": "ok",
   "signatures_updated_at": "2026-12-17T09:00:00Z", "signatures_age_seconds": 3600,
   "rules_updated_at": null, "rules_age_seconds": null, "last_seen": "2026-12-17T09:59:55Z"}
]}
```

`GET security_state/devices?client_id=1&provider=clamav&health=down&limit=50&offset=0` (`security.view`, switch `security_providers`): the state every provider reported, across the client's devices, with the dashboard's coverage. All filters are optional; `provider` is a provider token, `health` is `ok`, `degraded`, `down` or `unknown`, `limit` is 1 to 200 (default 50), `offset` 0 or more (anything else is `422 invalid`). Ordered by provider then device id. `total` counts every row the filters match, `coverage` ignores the filters:

```json
{"client_id": 1, "total": 3, "limit": 50, "offset": 0, "items": [
  {"provider": "clamav", "device_id": 12, "hostname": "web01", "installed_version": "1.4.1", "service_health": "ok",
   "signatures_updated_at": "2026-12-17T09:00:00Z", "signatures_age_seconds": 3600,
   "rules_updated_at": null, "rules_age_seconds": null, "last_seen": "2026-12-17T09:59:55Z"}
 ],
 "coverage": {"devices_total": 3, "devices_covered": 2, "devices_uncovered": 1, "percent": 66.7, "by_provider": {"clamav": 2, "wazuh": 1},
   "providers": {"clamav": {"installed_ok": 1, "installed_problem": 1, "not_installed": 1, "never_checked": 0, "unsupported": 0},
                 "wazuh": {"installed_ok": 1, "installed_problem": 0, "not_installed": 2, "never_checked": 0, "unsupported": 0}}}}
```

`coverage` counts the client's enrolled devices (not revoked, retired or panel-only) and how many have a provider **really installed** (a state with an installed version, or for Wazuh a link to an agent); a state row that says "not installed" no longer counts as covered (the meaning of these numbers was corrected, see CHANGELOG). `percent` is `null` with no device. `providers` is additive: per provider, `installed_ok` and `installed_problem` (installed, service ok or not), `not_installed`, `never_checked` (no answer yet) and `unsupported` (the agent does not announce the capability, ClamAV `clamav:status`); they add up to `devices_total`. A device of another client is never listed.

## ClamAV

Scans and quarantine actions are signed jobs; these routes only queue them. The device is the path id and its client is the device's own (a device of another client is `404`). Every queueing answer is `202` with the job id; `skipped: "already_queued"` means a status or scan job of that device is already waiting or running and its id is returned. The result arrives with the agent's report (finding, device state, quarantine record; see [clamav.md](clamav.md)).

`POST clamav/devices/{id}/status` (`security.view`), no body: `202 {"job_id": "9f1c...", "skipped": null}`.

`POST clamav/devices/{id}/scan` (`security.manage`):

```json
{"paths": ["/home", "/srv"], "recursive": true, "max_findings": 100, "max_minutes": 60}
```

`paths` is a list of clean absolute paths (or one string with a path per line); the rest is optional. `422` for a path that is not absolute and clean, `409 unsupported` when the device's agent does not announce `clamav:scan`, `404 disabled` while `clamav` is off.

`POST clamav/jobs/{job_id}/cancel` (`security.manage`): `200 {"cancelled": true, "job_id": "..."}`. Only a scan that has not started is cancelled (`409 not_cancellable` once it runs or finished, `422 invalid` for a job that is not a pending scan of that client).

`GET clamav/quarantine?client_id=1&status=quarantined&device_id=12&limit=100` (`security.view`; `status` is `quarantined`, `restored`, `false_positive` or `deleted`):

```json
{"items": [
  {"id": 3, "client_id": 1, "device_id": 12, "original_path": "/data/e.com", "sha256": "aaaa...", "size_bytes": 68, "threat": "Eicar-Test-Signature",
   "status": "quarantined", "finding_id": 7, "quarantined_at": "2026-12-17T10:00:00Z"}
]}
```

`POST clamav/quarantine/{id}/restore`, `.../false_positive` (restore, recorded as the scanner being wrong) and `.../delete` (`security.manage`), body `{"client_id": 1}`: `202 {"job_id": "...", "skipped": null}`. The record changes status only when the device confirms; `422 invalid` when the item is no longer held.

`POST clamav/findings/{id}/quarantine` (`security.manage`, switch `clamav`), body `{"client_id": 1}`: queues the quarantine of the file a ClamAV finding names: `202 {"job_id": "...", "skipped": null}`. The path is **never** read from the request: the body accepts only `client_id` (any other key, `path` included, is `422 invalid` and nothing is queued). Core takes the path and the threat from the finding itself: a ClamAV finding's title is `<threat> in <path>` and its external id is `ca:` plus the SHA-1 of `<device id>|<path>|<threat>`; the split is used only when that hash matches the stored external id, so a title that was cut at 300 characters or no longer matches yields no path. The path must then pass the job type's own rules (absolute, clean: no `.`, `..` or doubled separators, at most 1024 characters, no control characters), the job is the same signed `clamav_quarantine` job as every quarantine, and the finding is tied to it (when the agent confirms, the finding is resolved and a quarantine record appears). Answers: `404` for a finding that is not this client's or does not exist (or a device that is not the client's), `422 invalid` for a finding of another provider, one without a device, one whose path cannot be proven or is not clean, `409 conflict` for a finding that is already `resolved`, `409 unsupported` when the device's agent does not announce `clamav:quarantine`. A device with a quarantine job in flight is not blocked; each request queues its own job.

`GET clamav/scans?client_id=1&device_id=12&kind=scan&state=succeeded&limit=50&offset=0` (`security.view`, switch `clamav`): the client's ClamAV job history, newest request first. Filters (all optional): `device_id`, `kind` (`scan`, `status` or `quarantine`), `state` (the job's state: `queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled`, `expired`, `refused`), `limit` 1 to 200 (default 50) and `offset`; anything else is `422 invalid`.

```json
{"client_id": 1, "total": 1, "limit": 50, "offset": 0, "items": [
  {"id": "9f1c5a52-0000-4000-8000-000000000001", "device_id": 12, "kind": "scan", "source": "manual", "state": "succeeded", "result": "completed",
   "requested_at": "2026-12-17T09:58:00Z", "started_at": "2026-12-17T09:58:05Z", "finished_at": "2026-12-17T09:59:00Z",
   "scanned_files": 9, "infected_files": 1, "summary": "9 files scanned, 1 infected"}
]}
```

`source` is `manual`, `schedule` and so on as recorded; `state` is the job's state (`null` if the job row is gone); `result` is what the agent's report was applied as (`completed`, `cancelled`, `error`, ... or `null` until it is applied); `scanned_files` and `infected_files` are `null` until a scan report is applied, and `scanned_files` stays `null` when the scanner does not say how many files it looked at (every scan through a running clamd: show "not reported", never 0); `finished_at` is the job's finish time, else the report's end time; `summary` is `"<n> files scanned, <m> infected"` (or `"number of files not reported, <m> infected"`) for an applied scan and otherwise the result or the job state. No path, threat name or scan output is in this list (the findings and the quarantine list hold those).

## Wazuh

`GET wazuh/agents?client_id=1` (`security.view`):

```json
{"items": [
  {"id": "001", "name": "web01", "ip": "10.0.0.5", "status": "active", "version": "Wazuh v5.0.0", "groups": ["default"], "os": "Ubuntu",
   "last_keep_alive": "2026-12-17T09:59:00Z", "device_id": 12}
]}
```

`device_id` is the linked Rivet device or `null`. `GET wazuh/groups?client_id=1`: `{"items": [{"name": "default", "agent_count": 2}]}`. A client with no connection, or a manager that does not answer, is `502 upstream`.

### The agents of many clients in one answer

`GET wazuh/agent_overview` (`security.view` on each client) is what the "Managed agents" page reads instead of calling `GET wazuh/agents` once per client or department. `client_ids=1,2,3` narrows it; without it, every client the caller may see. `refresh=1` asks the managers live (at most once per connection, and not when the stored list is younger than 15 seconds). The manager is asked at most once per connection and, after a sync, not at all: every complete agent read of the sync is stored (`security_wazuh_agent_snapshot`, migration 0080) with its time.

```json
{"connections": [{"scope": 0, "client_ids": [1, 2], "read_at": "2026-12-22T09:00:04Z", "age_seconds": 412, "source": "stored", "error": null, "waiting": 0}],
 "items": [{"client_id": 1, "id": "001", "name": "web01", "ip": "10.0.0.5", "status": "active", "version": "5.0.0", "groups": ["default", "web"], "os": "Ubuntu",
            "last_keep_alive": "2026-12-22T08:59:00Z", "device_id": 12}],
 "groups": [{"name": "default", "agent_count": 40}, {"name": "web", "agent_count": 7}],
 "unlinked": [{"id": "044", "name": "lab-pc", "ip": "10.0.9.4", "status": "active", "version": "5.0.0", "groups": ["lost"], "os": "Ubuntu", "last_keep_alive": null}],
 "all_groups": [{"name": "default", "agent_count": 52}]}
```

`source` is `live` (asked just now), `stored` (the last sync's list; `age_seconds` says how old, `error` says why a live read did not happen) or `none` (nothing stored and the manager did not answer; `items` of that connection are empty). `groups` are the agents' current groups; their counts are over the agents shown, never the fleet's. `unlinked` and `all_groups` are there for administrators only (agents no client's link owns, with name and address, and every group with the fleet's count); for everybody else the keys are absent. The rules per client are those of `GET wazuh/agents` and `groups`: `WazuhLinkStore::readable()` (a waiting, hidden or suspended link shows nothing; `waiting` counts them), a client of the company-wide connection sees only the agents linked to its own computers, a person limited to some clients gets those only, also in the counts and the errors. `WazuhManagement::agentOverview($actor, $clientIds, $refresh)` is the same read.

Also: `POST wazuh/devices/{device_id}/link` refuses a computer whose link is in force (`409`, "Unlink it first"; a hidden or waiting link is what it replaces) and takes the optional `agent_name` the person chose (`409` when the agent with that id has another name now). `PUT security_integrations/{provider}` accepts the `version` the caller read (the connection's `version` is now in every answer); a stale one is `409`. `GET wazuh/suggestions` takes `limit` (1 to 500) and `after_id` and answers `next_after_id` (`null` on the last page).

### Apps that need updating

`GET security_apps` (`security.view`; 404 while the `wazuh` switch is off): per app over the computers the caller may see. Query: `client_id`, `severity` (`low|medium|high|critical`, the minimum), `fix` (`true`: a fix is known or partly known; `false`), `q` (name contains), `sort` (`severity` default, `computers`, `cves`, `score`, `name`), `dir`, `limit` (1 to 100, default 50), `offset`. Sorting and paging are on the server.

```json
{"total": 137,
 "items": [{"key": "<40 hex characters>", "name": "Google Chrome", "type": "msi", "computers": 12, "versions": ["124.0.1", "126.0.2"], "fixed_version": "131.0.6778.86", "fix_state": "known", "fixed_versions": [],
            "cve_count": 41, "cve_count_exact": true, "evaluating_count": 0, "unknown_count": 2, "worst_severity": "critical", "top_score": 9.8, "sources": ["wazuh"], "can_install": false}],
 "data": {"oldest_read_at": "2026-12-22T01:00:04Z", "newest_read_at": "2026-12-22T09:00:11Z", "computers_total": 300, "computers_read": 75, "computers_not_read": 225, "computers_cut": 2, "computers_not_shown": 1, "being_read": true, "held": false, "cut_reason": "not_understood", "cut_text": "The answer of Wazuh was not understood for some computers; their lists are shown as they were."}}
```

`GET security_apps/devices/{device_id}?client_id=1` answers the same rows for one computer (one row per app and installed version; plus `cves_cut`, `detected_at`, `read_at`; `data` is that computer's). `GET security_apps/cves?client_id=1&device_id=12&name=Google%20Chrome&type=msi&version=124.0.1` answers `{"name": "Google Chrome", "type": "msi", "version": "124.0.1", "cve_count": 31, "cves": ["CVE-2026-1"], "cves_cut": true}` (the 25 worst; `404` for a computer or app the caller may not see). `cve_count` of the grouped answer is the number of distinct CVEs when `cve_count_exact`, otherwise "at least" the highest number on one computer. See [wazuh.md](wazuh.md) ("Apps that need updating") for where the data comes from, how fixed versions are found and what `data` means. Names and versions come from the computers: they are stored as plain text and the page must escape them. A list instead of a value (`name[]=a`) or a value longer than 400 characters answers `422`. `key` of a row is the stable, URL-safe key of the app (type and name, no version; the same on every computer). The path segment is `SecurityIntegrationApi::APPS` (`FLEET` is unchanged).

`POST wazuh/sync` (`security.manage`), body `{"client_id": 1}`: links agents to the client's devices by host name (see [wazuh.md](wazuh.md); ambiguous and unmatched agents are listed, never linked, never created as devices):

```json
{"linked": {"001": 12}, "already_linked": ["003"], "ambiguous": {"004": [12, 15]}, "unmatched": {"005": "db09"}}
```

`POST wazuh/sync_now` (`security.manage`), body `{"client_id": 1}` or query `scope=global` (the company-wide connection, administrator only): the scheduler's pass for one connection, now (`WazuhScheduledSync::syncConnection()`). Answers `{"agents": 40, "matched": 12, "findings": 31, "resolved": 2}` and, when findings were not read, `"reason"`: `health_down`, `health_unknown` or `indexer_unavailable` (nothing is resolved then). Under the company-wide connection a client's own call reports that client's matched computers as `agents`.

`POST wazuh/devices/{device_id}/unlink` (`security.manage`), body `{"client_id": 1}`: ends the link and resolves the Wazuh findings imported through it, `200 {"device_id": 12, "unlinked": true}`, `404` when the device is not linked.

Company-wide decisions (administrator only, `403 admin_required` otherwise): `GET wazuh/suggestions` returns `{"items": [{"id": 3, "agent_id": "001", "agent_name": "web01", "client_id": 1, "device_id": 12, "device_hostname": "web01", "state": "pending", "created_at": "..."}]}`; `POST wazuh/suggestions/{id}/confirm` links it (`{"id": 3, "confirmed": true}`, `409 conflict` for a suggestion that is old, replaced or whose agent is gone); `POST wazuh/suggestions/{id}/reject` (`{"id": 3, "rejected": true}`, `404` when it is not pending); `GET wazuh/group_mappings` returns `{"items": {"servers": 1}}`; `PUT wazuh/group_mappings/{group}` with `{"client_id": 1}` maps a Wazuh group to a client, `{"client_id": null}` removes the mapping.

`POST wazuh/groups` (`wazuh.manager.edit`), body `{"client_id": 1, "name": "servers"}`: `201 {"name": "servers"}`; `422` for a name Wazuh does not allow. `POST wazuh/groups/{name}/assign` (`wazuh.manager.edit`), body `{"client_id": 1, "device_id": 12}`: `200 {"device_id": 12, "group": "servers"}`; `422` for a device that is not the client's or not linked to an agent.

## Configuration management

Paths are under `security_config/`; every route needs `client_id` (query for `GET` and `DELETE`, body otherwise). Profile and revision JSON:

```json
{"id": 5, "client_id": 1, "provider": "clamav", "name": "Workstations", "schema_version": 1, "format": "json", "layer": "client", "layer_ref": "",
 "body": "{\"clamd.MaxThreads\": 8}", "content_hash": "cd34...64 hex", "status": "draft", "updated_by": 2, "updated_at": "2026-12-17 10:00:00"}
```

```json
{"id": 9, "client_id": 1, "profile_id": 5, "number": 1, "provider": "clamav", "schema_version": 1, "format": "json", "layer": "client", "layer_ref": "",
 "content_hash": "ab12...", "created_by": 2, "created_by_role": "technician", "created_at": "2026-12-17 10:05:00", "unchanged": false,
 "approval": {"status": "pending", "requested_by": 2, "requested_role": "technician", "decided_by": null, "decided_role": null, "reason": ""},
 "deployable": false}
```

`approval.status` is `pending`, `approved`, `rejected` or `not_required`; `deployable` is true for `approved` and `not_required`. `body` is included on `GET revisions/{id}` only.

| Route | Ability | Request | Response |
|---|---|---|---|
| `GET profiles?provider=clamav&limit=100` | `security.view` | | `{"items": [profile]}` |
| `POST profiles` | `config.edit` | `{"client_id", "provider", "name", "format": "json\|yaml\|xml\|native", "layer": "client", "layer_ref": "", "body": "...", "schema_version": 1}` | `201` profile (draft) |
| `GET profiles/{id}` | `security.view` | | profile |
| `PUT\|PATCH profiles/{id}` | `config.edit` | `{"client_id", "body"}` | `200` profile (a draft again) |
| `DELETE profiles/{id}` | `config.edit` | | `200 {"deleted": true}` (revisions stay) |
| `POST profiles/{id}/validate` | `config.edit` | `{"client_id"}` | `{"valid": true, "problems": []}` |
| `POST profiles/{id}/publish` | `config.edit` | `{"client_id", "content_hash"}` (`content_hash`: the profile's `content_hash` the publisher reviewed; optional, but see below) | `201` revision, or `200` with `"unchanged": true` when the body equals the newest revision; `409 conflict` when the draft no longer has that hash |
| `GET profiles/{id}/publish_outcome` | `config.edit` | optional `with_hash=0` | `{"outcome": "not_required\|pending\|approved", "approves_by_publishing": bool}`: what a publish by the caller would do now |
| `GET profiles/{id}/revisions` | `security.view` | | `{"items": [revision]}` newest first |
| `GET revisions/{id}` | `security.view` | | revision with `body` |
| `POST revisions/{id}/approve` and `/reject` | `config.approve` | `{"client_id", "reason": ""}` | `200` revision |
| `GET revisions?approval=pending&limit=50&offset=0` | `security.view` | | the approvals queue, see below |
| `GET deployments?state=queued&limit=50&offset=0` | `security.view` | | the deployment list, see below |
| `POST deployments` | `config.deploy` | `{"client_id", "revision_id", "device_ids": [12, 15], "test_device_ids": [12], "scheduled_at": "2026-12-18T02:00:00Z"}` (the last two optional) | `201` deployment |
| `GET deployments/{id}` | `security.view` | | deployment |
| `POST deployments/{id}/start`, `/promote`, `/cancel` | `config.deploy` | `{"client_id"}` | `200` deployment |
| `POST deployments/{id}/retry` | `config.deploy` | `{"client_id", "device_id"}` | `200` deployment |
| `POST deployments/{id}/rollback` | `config.deploy` | `{"client_id", "device_id"}` | `201 {"rollback_deployment_id": 8, "deployment": {...}}` |
| `GET drift?status=open\|accepted\|ignored\|resolved\|all` | `security.view` | | `{"items": [{"id", "device_id", "profile_id", "revision_id", "expected_hash", "reported_hash", "status", "first_seen", "last_seen"}]}` |
| `POST drift/{id}/resolve` | `config.deploy` | `{"client_id", "decision": "accepted\|ignored"}` | `200 {"id": 3, "decision": "accepted"}` |
| `GET approval_policy` | `security.view` | | policy |
| `PUT\|PATCH approval_policy` | `security.manage` | any of `{"client_id", "enabled", "needs", "exempt", "approvers", "layers"}` (omitted keys keep their value) | `200` policy |

Deployment JSON (`state` is one of the states in [config-management.md](config-management.md); `counts` is per device state):

```json
{"id": 8, "client_id": 1, "state": "queued", "counts": {"queued": 1, "draft": 1},
 "devices": [{"device_id": 12, "wave": "test", "state": "queued", "error": "", "verified_hash": null, "previous_revision_id": null}]}
```

### Lists: deployments and the approvals queue

Both are `GET`, need `client_id` and `security.view` (the same ability as `GET deployments/{id}`), and run the usual order: switch `404 disabled`, `rmm.device.view` `403`, client scope `404` (another client's id is `404`, never an empty page), ability `403`. Every statement filters on the client. `limit` is 1 to 200 (default 50), `offset` 0 to 1000000 (default 0); a value that is not an integer in range, an unknown `state` or an unknown `approval` is `422 {"error": "...", "code": "invalid"}`. Both are newest first (`created_at`, then `id`, descending) and answer `{"client_id", "total", "limit", "offset", "items"}`; `total` is the number of rows matching the filters.

`GET security_config/deployments?client_id=1&state=queued&limit=2&offset=0`. `state` is one of the thirteen deployment states of [config-management.md](config-management.md) and filters on the state the row reports (the derived one, as on `GET deployments/{id}`: a stored `queued` deployment reports `applying`, `successful`, `failed` ... from its devices), not on the stored column.

```json
{"client_id": 1, "total": 3, "limit": 2, "offset": 0, "items": [
  {"id": 8, "client_id": 1, "revision_id": 9, "revision_hash": "ab12...64 hex", "profile_id": 5, "state": "queued", "rollback_of": null,
   "created_by": 1, "created_at": "2026-12-17 11:00:00", "scheduled_at": null, "promoted_at": null,
   "started_at": "2026-12-17 11:02:00", "finished_at": null, "updated_at": "2026-12-17 11:02:00",
   "counts": {"queued": 1, "draft": 1}}
]}
```

`counts` is the number of devices per device state (an object, `{}` for none). `started_at` is when the first device left `draft`, `null` before; `finished_at` is the time of the last device update once every device is `successful`, `failed`, `rolled_back` or `canceled`, `null` while one is not (the tables have no separate columns for them). `rollback_of` is the deployment this one rolls back, or `null`. The device rows stay on `GET deployments/{id}`.

`GET security_config/revisions?client_id=1&approval=pending&limit=50&offset=0`: every revision of every profile of the client. `approval` is `pending`, `approved`, `rejected` or `all` (default `all`; `not_required` revisions, a super admin's own, appear only under `all`).

```json
{"client_id": 1, "total": 1, "limit": 50, "offset": 0, "items": [
  {"id": 9, "profile_id": 5, "profile_name": "Workstations", "provider": "clamav", "number": 2, "content_hash": "ab12...64 hex",
   "created_by": 2, "created_by_role": "technician", "created_at": "2026-12-17 10:05:00",
   "approval": {"status": "pending", "requested_by": 2, "requested_role": "technician", "decided_by": null, "decided_role": null, "decided_at": null, "reason": ""}}
]}
```

There is no `body` (it stays on `GET revisions/{id}`). `profile_name` is `null` when the profile was deleted (its revisions stay); `approval` is `null` for a revision without an approval record (not deployable).

Policy JSON: `{"client_id": 1, "enabled": true, "needs": ["technician"], "exempt": ["super_admin"], "approvers": ["super_admin", "manager"], "layers": {}}`.

A deployment of a revision that is not yet approved can be created; `start` parks it (`state: "awaiting_approval"`) and nothing reaches a device. `promote` is `409` until every test device is `successful`. A device that is not one of the client's enrolled devices is `422`. `Successful` is only ever reached by an agent's verification report, never by these routes.

### The approval rule

Decided by the maintainer and enforced by `ConfigApprovalService`, not by the route: a **super admin's** change needs **no** second approval; a **technician's** needs approval by a **super admin or a manager**; the **author never approves or rejects their own** revision; a decision is made once. It is configurable per client through `approval_policy` (only a super admin may change it; any other role gets `409`).

Core does not know who holds which role. The edition implements `RivetCore\Security\SecurityRoleResolver::roleOf($userId, $clientId)` and passes it as the `security_roles` option; the role is recorded on the revision (`created_by_role`) and on every audit entry. Without a resolver every caller is `technician` (everything waits for approval, nobody is exempt): it fails closed. Approving still needs the `config.approve` ability, so the rule cannot be reached around by a role name.

Publishing is bound to what the publisher saw and to everybody who wrote it: send the profile's `content_hash` with `publish` (a changed draft is `409`), the revision needs approval when any editor since the last revision needs it, and none of them may approve it. A publish without `content_hash` of a draft somebody else wrote waits for approval. When the publisher may approve, sent the matching hash and wrote no part of the content, the publish is itself the approval (`approval.status` `approved`, reason "Approved by publishing."); `publish_outcome` says so in advance, so the UI can label the button "Approve and publish". See [config-management.md](config-management.md#publishing-is-bound-to-what-was-reviewed). A deployment names only devices the revision's layer reaches (`422` otherwise).

## Audit

Nothing new is invented: the stores and services audit as before (`security.integration.*`, `security.finding.status_changed`, `security.config.*`, `security.wazuh.*`, `clamav.*`), now also `clamav.scan.cancelled` (ids only). Metadata holds ids, provider and secret field names, never a value, a path or a token.

### Configuration jobs (what the module queues by itself)

`POST security_config/deployments/{id}/start`, `.../promote`, `.../retry` and `.../rollback` queue, after the service call succeeded, one signed `sec_config_apply` job per managed file (`clamd.conf`, `freshclam.conf`) for every device of the deployment that is `queued` and has no unfinished jobs for it; `.../cancel` cancels the jobs no agent has fetched. The response is the deployment as before: a device stays `queued` until its agent reports, then moves through the states of [config-management.md](config-management.md). The housekeeping pass does the same for what the scheduled release moved to `queued` and for anything the request path deferred. A device whose revision cannot be sent (a provider the agent does not configure, a body that is not JSON, a secret in the revision, an agent without the `securitycfg:apply` capability) is marked `failed` with the reason; a refusal that may pass (the `jobs` switch is off) leaves it `queued` for the next pass. The jobs are recorded in `security_config_job` before they are created, in one transaction, and the reports of a device are applied once, when its last job has finished (a job that ended without a report of the agent fails the device with that reason). The output of these two job types keeps its 64-digit hashes: the generic redaction of job output masks any such word, and a masked hash would make every deployment fail verification and every drift check report drift; every other redaction rule still applies.

## Fails how

A service refusal is mapped as in Conventions; anything else (a database error) is a `500 internal` from `TechnicianApi` with the details only in the log. A housekeeping step that fails is logged by class and does not stop the others (a missing migration 0071 logs and skips). A scan that already started cannot be cancelled through these routes (the job service cancels queued jobs only).

## Tests

`tests/Integration/Security/ConfigAgentDispatchTest.php` (scratch database): the switch off queues nothing and registers no job type; start queues one signed job per file with the right parameters and applies the reports through the finished-job listener; a failed file fails the device and retry queues new jobs; cancel cancels the unfetched jobs; test wave then promote; an agent without the capability fails the device, the `jobs` switch off defers it; drift checks queue hash jobs once per slot and their reports open or close drift, an unanswered check says nothing; another client's device and jobs are never touched. `tests/Unit/Security/SecuritySystemActorTest.php` and `tests/Unit/Security/Config/ConfigReportRedactionTest.php`.

`tests/Integration/Security/SecurityRoutesRc87Test.php` (scratch database): the three routes of this section onwards (`clamav/findings/{id}/quarantine`, `clamav/scans`, `security_state/devices`): switch off 404 (and `clamav` off with `security_providers` on), tenant isolation (another client's finding, device and rows), ability denial, paging and filters, the path coming from the finding only (a body path refused, a cut or edited title, a relative or `..` path, another provider's finding, a resolved finding).

`tests/Integration/Security/SecurityWiringApiTest.php` (scratch database): every route family with its switch off, the sub-switch rule, secrets write-only, tenant isolation (a user limited to one client, ids of another client), ability denial per route, the ClamAV flow (scan, cancel, status report through the finished-job listener, a missed report applied by housekeeping, quarantine actions), the Wazuh flow against `FakeWazuhServer` (sync, groups, scheduled findings and health, throttling), and the approval rule through the API (super admin exempt, technician needs a manager, author never approves their own, policy change).

## Company-wide routes (off unless the host switches them on)

Only while the host passes a `ConfigCompanyScope` that is enabled; otherwise `404 disabled`. The person needs the Security ability on the company as a whole AND access to all
departments (a person limited to departments, to nothing, or to a list of only `0` or `-1` gets `403`, the same answer for an id that exists and one that does not). No `client_id`.

| Route | Ability | Body | Result |
|---|---|---|---|
| `GET\|POST company/profiles`, `GET\|PUT\|PATCH\|DELETE company/profiles/{id}`, `POST company/profiles/{id}/validate\|publish`, `GET company/profiles/{id}/publish_outcome\|revisions` | as the department routes | as the department routes (layer is always `company`) | as the department routes, `client_id` 0 |
| `GET company/revisions`, `GET company/revisions/{id}`, `POST company/revisions/{id}/approve\|reject` | `security.view`, `config.approve` | | as the department routes |
| `POST company/rollouts` | `config.deploy` | `{"revision_id", "device_ids", "test_device_ids", "scheduled_at"}` | `201 {"rollout_id", "deployments": [{"client_id", "deployment_id", "devices"}], "skipped": [{"device_id", "reason"}], "rollout"}`; `409` when nothing is left to deploy |
| `GET company/rollouts/{id}` | `security.view` | | `{"id", "deployments": [{"client_id", "deployment_id", "state", "counts"}], "open_rollbacks": [{"client_id", "deployment_id", "device_id", "state"}]}` (rollbacks of devices of this rollout that are not finished) |
| `POST company/rollouts/{id}/start\|promote\|cancel` | `config.deploy` | | the rollout; `409` for a promote before the test devices succeeded. Cancel does not end a rollback, which undoes the rollout: what still runs is in `open_rollbacks`, and `POST deployments/{deployment_id}/cancel` (with the `client_id`) ends it, jobs included, for a person with the company-wide right |
| `POST company/rollouts/{id}/retry\|rollback\|remove_test\|add_test` | `config.deploy` | `{"device_id"}`; `remove_test` also `{"reason"}` (the last test device is refused: add another first or cancel) | the rollout (`rollback`: `201 {"rollback_deployment_id", "rollout"}`) |
| `GET company/coverage?profile_id=` | `security.view` | | `{"items": [{"device_id", "client_id", "reason"}]}` |
| `GET\|PUT\|PATCH company/approval_policy` | `security.view`, `security.manage` | | the policy of the company (client 0) |
| `GET company_applies?client_id=` | `security.view` on the department | | `{"items": [{"profile_id", "name", "provider", "revision", "published_at"}]}`: that a company profile applies to the department, no text |

A department's own `start`, `promote`, `cancel`, `retry` and `rollback` of a deployment that belongs to a company-wide revision answer `409`. A company revision id given to a
department route (a revision, an approval, a new deployment) answers exactly like an id that does not exist, and the department's list of deployments shows a company-wide one
without the revision's hash or profile id (`company` is true instead). With the host switch off only `POST company/rollouts/{id}/cancel` and `.../rollback` are answered (for the
person with the company-wide right); every other company route is `404 disabled`.


## Wazuh hardening, round 2

See `docs/modules/wazuh.md` ("Suspended links, binding and what a person decided"). In short: links the migration cannot vouch for are suspended with their findings hidden, not deleted; incomplete agent or Indexer answers change nothing; `GET wazuh/suggestions?state=pending|rejected`; `POST wazuh/sync` and `POST wazuh/sync_now` answer `429 {"code":"busy"}` while another run holds the connection or within the 60 second cooldown; an inherited company-wide connection shows only `scope`, `provider` and `enabled` to non-super-admins.

Round 3 (see `docs/modules/wazuh.md`, "What is hidden, missing or paused"): `GET wazuh/hidden_links` (administrator, `?client_id=`), `POST wazuh/hidden_links/{device_id}/restore` and `.../discard` (body `client_id`), `POST wazuh/accept_rebuild` (body `client_id`, 0 or none = company-wide; answers `adopted` and `waiting`). `GET security_state/devices` and the overview carry `coverage.hidden`, `findings.hidden` and a device `hidden` object; the Wazuh sync state adds `hidden_links`, `findings_hidden`, `missing_agents`, `kinds` and `hold`. Saving a connection with an outdated `version` answers `409 {"code":"conflict"}`. A run result may carry `skipped`.

Round 4: `POST wazuh/devices/{device_id}/link` (administrator; body `client_id`, `agent_id`) links a computer to an agent by hand, the way out when `restore` or `confirm` answers `409`. `GET wazuh/hidden_links` and `GET wazuh/suggestions` add `current_agent_name`, `current_agent_ip` and `current_agent_state` (`same|different|gone|unknown`).

