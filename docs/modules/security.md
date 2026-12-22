# Security (foundation)

## Overview

`RivetCore\Security` is the foundation of the Security and Configuration Management module: how Rivet manages, configures and monitors
endpoint security tools (Wazuh, ClamAV, later others) without rebuilding them. Rivet orchestrates and records; the tool detects.
Design: `docs/design/security-config/DESIGN.md` (branch `docs/security-config-design`), epic #191.

This page describes the foundation (the wiring into `RmmModule` and the REST routes are in [security-api.md](security-api.md)). The foundation release contained only: switches, the provider interface and registry, the data stores, the abilities and the audit
events. There is no Wazuh or ClamAV provider yet, no configuration profiles, no agent module and no UI.

- **Owns:** `security_integration`, `security_finding`, `security_device_state`, created by migration `0066_security_foundation`
  (additive, idempotent, writes no row).
- **Off by default:** every switch is off, and with them off nothing changes (no table is written, no route, no cron).
- **Tenant-scoped:** every statement of every store filters on `client_id`.

## Switches

In `RmmSettings::FEATURES` (the RMM `features_json`), all default off:

| Switch | Needs | Meaning |
|---|---|---|
| `security_config` | none | parent: nothing below counts while it is off |
| `security_providers` | `security_config` | provider integrations, findings, device state |
| `config_management` | `security_config` | configuration profiles and deployment (later phase) |
| `wazuh` | `security_config`, `security_providers` | the Wazuh provider |
| `clamav` | `security_config`, `security_providers` | the ClamAV provider |

`RmmSettings::features()` and `featureOn()` report a sub-switch off whenever its needs are off, whatever is stored, and
`RmmSettings::validateFeatures()` refuses to save one without its needs (as for `vulnerability_scan`). `ProviderRegistry::enabled()` applies the
same rules.

**Scheduled work.** While `security_config` is on, `SecurityScheduler` (called by the housekeeping pass) does the following. With `clamav` on: applies finished ClamAV
reports and queues due scans on every pass, and every 15 minutes (slot `clamav_status` in `security_job_run`, which is the "last status pass") queues a `clamav_status`
job for every device that announced `clamav:status` and has no ClamAV state or one older than 24 hours, at most 200 per pass (see [clamav.md](clamav.md)). The pass
returns a summary (`security_clamav_status_queued`, `_already_waiting`, `_unsupported`, `_refused`, `_capped`) for the edition's cron log.

## Abilities

`SecurityAbility`: `security.view`, `security.manage`, `config.edit`, `config.approve`, `config.deploy`, `wazuh.manager.edit`. The subject is
`('client', $clientId)`. They are new, so an edition policy that denies unknown abilities denies them until it maps them. The stores take an
optional `AccessPolicyInterface`: reads need `security.view`, writes (integration save/delete, secrets, finding status) `security.manage`. **Writing a provider connection (`save()`, `delete()`, `withSecrets()` and the REST test route) additionally needs the `super_admin` role**, answered by the `SecurityRoleResolver` given as the last constructor argument of `SecurityIntegrationStore` (module option `security_roles`); a refusal is `SecurityIntegrationException` (`admin_required`). A changed manager, indexer or CA address drops the stored secrets (see [wazuh.md](wazuh.md)).
The other three are for the configuration phase; Core only names them here. Who needs approval is deliberately not decided in Core.

## Audit

Through the existing `AuditService` (`SecurityAudit`): `security.integration.created`, `security.integration.updated`,
`security.integration.deleted`, `security.finding.status_changed`. Metadata holds ids, the provider and secret field names, never a value.

## Stores

- `SecurityIntegrationStore`: one connection per client and provider, plus an optional **company-wide** one (`client_id` 0, `GLOBAL_CLIENT_ID`; the existing unique key `(client_id, provider)` keeps it to one per provider, no schema change). `forClient()` returns the client's own row else the global one, `listEffective()` and `withSecretsFor()` likewise; `get()`, `list()`, `save()`, `delete()` and `withSecrets()` address exactly one scope. Writing the global row asks the policy at the role level (subject `('client', 0)`): `security.manage`, and `wazuh.manager.edit` for `wazuh`. `servedClients()` lists the clients with an active enrolled device and no own row. The health monitor, the alerter and the overview treat a client without an own row of a provider as using the global one. Non-secret settings are JSON; secret fields are sealed together in one
  ADR-011 envelope (`EnvelopeInterface`) bound to `security_integration:<client>:<provider>:secrets`, so a copied ciphertext does not open on
  another client's row. `get()`/`list()` return `SecurityIntegration` with `secretNames` only. A provider adapter reads values through
  `withSecrets()` for the duration of a callback.
- `SecurityFindingStore`: `record()` (the sync) upserts by client, provider and external id, keeps a person's status, and reopens a
  `resolved` finding the provider reports again; `setStatus()` is a person's decision and is audited. A finding is a summary plus a `ref`
  link to the provider's console, not a copy of its data.
- `SecurityDeviceStateStore`: installed version, service health, signature and rules update times, last seen, per client, device, provider. `coverage()` counts a device as covered only when a provider is really installed on it (see [security-dashboard.md](security-dashboard.md)) and breaks each provider down into `installed_ok`, `installed_problem`, `not_installed`, `never_checked` and `unsupported`.
- `SecurityFindingStore::page($actor, $client, $kinds, $statuses, $severity, $deviceId, $provider, $limit, $offset)` returns `{total, items}` filtered by one or several kinds and statuses.

**Alerts.** `SecurityAlerter::run()` takes a named database lock (`GET_LOCK`), so two overlapping runs cannot open the same alert twice. A provider alert opens only after `FAILURES_BEFORE_ALERT` (3) failed health checks in a row (`security_provider_health.failure_streak`) and not within `REOPEN_COOLDOWN_SECONDS` (1 hour) of the last resolved one; clients that use the company-wide Wazuh connection share one alert under client id 0 whose message carries no fleet numbers or version. ClamAV detections of one device first seen within `GROUP_WINDOW_SECONDS` (15 minutes) share one alert that says how many files there are; every finding still has its own `security_alert_state` row, so none is dropped, and the alert resolves when the last of them clears. The three values are the last constructor arguments of `SecurityAlerter`.

<!-- skip: needs a database and a key ring -->
```php
$integrations = new SecurityIntegrationStore($sql, $envelope, new SecurityAudit($auditService), $policy);
$integrations->save($userId, $clientId, 'wazuh', ['url' => 'https://wazuh.example'], ['api_password' => $password]);
$integrations->get($userId, $clientId, 'wazuh')->secretNames;   // ['api_password'], never the value
```

## Writing a provider

Implement `SecurityProvider` and register it. Core decides who may do what, audits and records results; the provider only answers questions and
never decides authorization. Do not throw for an ordinary "no" (unreachable, not installed): answer null or a `ProviderHealth`.

| Method | Answers |
|---|---|
| `id()`, `label()` | a stable lower-case token (also the switch name for `wazuh` and `clamav`) and a human name |
| `discover($client, $device)` | a `SecurityDeviceState`, or null when unknown |
| `version($client, $device = null)` | installed version, or the integration's (manager's) version |
| `health($client, $device = null)` | `ProviderHealth` |
| `configSchema()` | field name to `['type', 'required', 'secret', 'label']`; `secret` fields are sealed by the store |
| `validate($config)` | list of problems |
| `render($config, $os)` | read-only preview, never contains a secret |
| `deployPlan($revisionHash, $config, $device)` | list of `DeployStep` |
| `actions()` | action id to label |
| `events($client, $since)` | `SecurityFinding`s |
| `upgradeInfo()` | `UpgradeInfo`: min, tested, latest seen, end-of-life versions |

Test it by extending `RivetCore\Testing\SecurityProviderConformanceTestCase` (build the provider with fakes, never against a live service);
`InMemorySecurityProvider` is the reference implementation.

<!-- skip: illustration of wiring -->
```php
$registry = new ProviderRegistry();
$registry->register(new MyProvider());
$active = $registry->enabled($rmmSettings->features());   // [] unless security_config and security_providers are on
```

## Fails how

Bad input (client 0, an id that is not a token, an empty external id) throws `InvalidArgumentException`; a refused ability throws
`AccessDenied`; a duplicate provider id throws `LogicException`. A ciphertext that does not open reads as "no secrets".

## Wazuh hardening, round 2

See `docs/modules/wazuh.md` ("Suspended links, binding and what a person decided"). In short: links the migration cannot vouch for are suspended with their findings hidden, not deleted; incomplete agent or Indexer answers change nothing; `GET wazuh/suggestions?state=pending|rejected`; `POST wazuh/sync` and `POST wazuh/sync_now` answer `429 {"code":"busy"}` while another run holds the connection or within the 60 second cooldown; an inherited company-wide connection shows only `scope`, `provider` and `enabled` to non-super-admins.

Hidden, suspended or missing Wazuh links are counted and shown, never counted as covered; a mass change of agent identities is held until an administrator accepts it. See `docs/modules/wazuh.md`.
