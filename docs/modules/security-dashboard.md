# Security dashboard and alerting

## Overview

Read model, routes and alerting for the Security module (foundation: [security.md](security.md)). Core has no UI: the editions render the JSON below.

- **Owns:** `security_provider_health` (the last health answer per client and provider) and `security_alert_state` (one row per alert episode, the dedupe), created by migration `0070_security_dashboard` (additive, idempotent, no row written).
- **Reads, never calls:** `SecurityOverviewService` aggregates `security_finding`, `security_device_state`, `security_integration` and the stored health. It never calls a provider, so a page is a handful of indexed queries and no network.
- **Off by default:** the routes answer `404` with code `disabled` while `security_config` is off; the monitor and the alerter do nothing (no query) unless `security_providers` (and so its parent) is on.

## Scope and access

`SecurityOverviewService::scope($userId, $visibleClientIds, $clientId)` decides which clients a request covers: `$visibleClientIds` is what `RmmAuthorizer::visibleClientIds()` returns (`null` = all), a requested `client_id` must be in it, and with an `AccessPolicyInterface` a client is dropped unless the user holds `security.view` on it. Every statement filters on `client_id IN (...)`. A client the caller may not see is the same 404 as a missing one; "all clients" for an unrestricted user is the clients that have any Security data. An MSP edition shows the cross-customer view by passing the technician's visible clients; an IT edition passes its single client.

## Routes (technician API, read only)

| Route | Needs | Returns |
|---|---|---|
| `GET endpoint_devices/security` (`client_id` optional) | `rmm.device.view`, `security.view` per client | the overview |
| `GET endpoint_devices/{id}/security` (`limit` 1 to 200, default 50) | `rmm.device.view`, `security.view` on the device's client | the device tab |

`405` for any other method, `403 forbidden` without `rmm.device.view`, `404` for a missing or out-of-scope client or device and `404 disabled` with the switch off. Defined in `docs/rmm/openapi-device.yaml` (`getSecurityOverview`, `getDeviceSecurity`) and listed in docs/PUBLIC-API.md as `Rmm\Http\SecurityApi`.

## Overview JSON

Timestamps are RFC 3339 UTC. Severities, in this order: `critical`, `high`, `medium`, `low`, `info`. "Open" means finding status `open`.

```json
{
  "generated_at": "2026-12-16T10:00:00Z",
  "client_ids": [1],
  "providers": [
    {"client_id": 1, "provider": "wazuh", "enabled": true, "status": "degraded", "message": "slow", "checked_at": "2026-12-16T09:55:00Z", "stale": false}
  ],
  "provider_summary": {"ok": 0, "degraded": 1, "down": 0, "unknown": 0},
  "coverage": {"devices_total": 3, "devices_covered": 2, "devices_uncovered": 1, "percent": 66.7, "by_provider": {"wazuh": 2},
    "providers": {"wazuh": {"installed_ok": 1, "installed_problem": 1, "not_installed": 1, "never_checked": 0, "unsupported": 0}}},
  "findings": {
    "open_total": 3,
    "by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 1, "info": 0},
    "by_provider": {"wazuh": {"total": 3, "critical": 1, "high": 1, "medium": 0, "low": 1, "info": 0}}
  },
  "top_devices": [
    {"client_id": 1, "device_id": 12, "hostname": "alpha", "open_total": 2, "critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
  ],
  "stale": {
    "signatures_threshold_seconds": 259200, "rules_threshold_seconds": 604800,
    "signatures_count": 1, "rules_count": 1,
    "signatures": [{"client_id": 1, "device_id": 13, "hostname": "bravo", "provider": "wazuh", "updated_at": "2026-12-12T10:00:00Z", "age_seconds": 345600}],
    "rules": []
  },
  "recent_threats": [
    {"id": 7, "client_id": 1, "device_id": 12, "provider": "wazuh", "severity": "high", "kind": "threat", "title": "T b", "ref": "https://console/b", "status": "open", "first_seen": "2026-12-16T09:59:00Z", "last_seen": "2026-12-16T09:59:00Z"}
  ],
  "deployments": {"available": false, "items": []}
}
```

- `providers`: one row per integration of the clients in scope. `status` is `ok`, `degraded`, `down` or `unknown` (no health answer yet). `stale` is true when the snapshot is older than `healthStaleSeconds` (6 hours) or missing. Needs `SecurityHealthMonitor::run()` on a cron to be fresh.
- `coverage`: devices are the enrolled endpoint-agent devices that are not revoked, retired or RivetPanel devices. **Covered means a provider is really installed on the device**: a provider state with an installed version (ClamAV and other providers) or, for Wazuh, a link to an agent. A state row that says "not installed" is an answer, not coverage (before this was corrected, any state row counted, so a fleet could show 69 covered devices with 5 installed). `devices_uncovered` is the rest and `percent` is covered over total (`null` with no devices). `by_provider` is an object (`{}` when empty) with the number of devices that have that provider installed (`installed_ok + installed_problem`). `providers` (additive) breaks each provider down into five buckets that add up to `devices_total`: `installed_ok` (installed, service ok), `installed_problem` (installed, service degraded, down or unknown), `not_installed` (the provider answered that it is not there; Wazuh: no agent link), `never_checked` (no answer yet although the device can give one) and `unsupported` (the device's agent does not announce the capability, ClamAV `clamav:status`, so it cannot be asked).
- `top_devices`: by critical, then high, then total open findings; `topDevices` (10) rows.
- `stale`: counts are over everything; the lists are the oldest `listLimit` (50). A device that never reported a time is not stale, it is unknown.
- `recent_threats`: open or acknowledged findings whose `kind` is in `threatKinds` (`threat`, `malware`, `virus`, `detection`, `intrusion`), newest first, `recentThreats` (10) rows. A provider adapter must use one of those kinds for a detection.
- `deployments`: `available` is true only when the configuration lane's table (`deploymentTable`, default `security_config_deployment`) exists; each item is `{id, client_id, device_id, state, created_at}` read from its `id`, `client_id`, `device_id`, `state` (or `status`) and `created_at` columns. Any problem reads as `available: false`; the overview never fails on it.

All thresholds and list sizes are `SecurityOverviewOptions` (an edition may expose them as settings).

## Device tab JSON

`SecurityOverviewService::deviceSecurity($userId, $clientId, $deviceId, $limit)` returns `null` (a 404) for a device not in that client or a client without `security.view`.

```json
{
  "generated_at": "2026-12-16T10:00:00Z",
  "device": {"device_id": 12, "client_id": 1, "hostname": "alpha", "os": "linux"},
  "covered": true,
  "providers": [
    {
      "provider": "clamav", "installed_version": "1.4.1", "service_health": "degraded",
      "signatures_updated_at": "2026-12-06T10:00:00Z", "signatures_age_seconds": 864000, "signatures_stale": true,
      "rules_updated_at": null, "rules_age_seconds": null, "rules_stale": false,
      "last_seen": "2026-12-16T09:59:55Z",
      "connection": {"status": "ok", "message": "", "checked_at": "2026-12-16T09:55:00Z"}
    }
  ],
  "findings": {"open_total": 2, "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 1}, "items": [
    {"id": 7, "client_id": 1, "device_id": 12, "provider": "clamav", "severity": "high", "kind": "vulnerability", "title": "T f1", "ref": "https://console/f1", "status": "open", "first_seen": "2026-12-16T09:59:00Z", "last_seen": "2026-12-16T09:59:00Z"}
  ]},
  "deployments": {"available": false, "items": []}
}
```

`connection` is the integration's health snapshot (null when none). `findings.items` are open and acknowledged findings, most severe first. Assigned profiles, the effective configuration and authorised actions belong to the configuration lane and the editions; this tab carries what Core stores today.

## Alerting

<!-- skip: illustration of wiring, needs a database and an edition bridge -->
```php
// RmmModule::housekeeping() does this every 5 minutes (SecurityScheduler, see security-api.md). By hand: refresh health, then alert.
(new SecurityHealthMonitor($sql, $rmmSettings, $registry, new SecurityProviderHealthStore($sql)))->run();   // ['checked' => n, 'failed' => n]
(new SecurityAlerter($sql, $rmmSettings, $bridge, $eventPublisher))->run();                                 // ['opened' => n, 'resolved' => n, 'failed' => n]
```

`SecurityAlerter` uses the same path as the RMM alerts: the edition's `RmmBridgeInterface::openAlert()` and `resolveAlert()` (so its notification channels, ticketing and auto-close apply) and the event bus.

| Condition | Opens | Resolves |
|---|---|---|
| a finding with status `open`, severity `high` or `critical`, seen in the last 7 days | alert `severity` `error`, asset of the device when it has one | the finding is `resolved` or `ignored`, its severity falls, or it is gone. `acknowledged` keeps the alert open |
| a provider connection whose stored health is `down` (`error`) or `degraded` (`warning`) | alert for the client and provider | the stored health is `ok` or `unknown`, or the integration is gone or disabled |

Exactly one alert per condition: `security_alert_state` has a unique key on `(client_id, dedupe_key, episode)` and the row is written before the bridge is called, so a second run or a second process does nothing. A condition that clears and returns opens a new episode (a new alert). If the bridge throws, the row is removed and the next pass retries; a row whose alert id never arrived is dropped after 10 minutes. At most 200 alerts open and 200 resolve per run. Events `rmm.security.alert_opened` (`kind`, `provider`, `severity`, `alert_id`, `dedupe_key`, `title`) and `rmm.security.alert_resolved` (`kind`, `provider`, `alert_id`, `dedupe_key`) are in the event catalog, with a device payload for a finding and the client-scoped payload (device 0) for a provider.

Not alerted yet: stale signatures, failed deployments, drift and unsupported versions (they need the provider and configuration lanes).

## Fails how

The overview with no client in scope is an empty overview, not an error. A provider that throws during the monitor pass is stored as `down` with a fixed message (the exception text can hold a host or a credential and is never stored). Nothing here logs or returns a secret.

## Alert keys and flapping

A grouped alert key includes the finding's episode, so a new detection after a resolved one opens a new alert (an edition's `openAlert()` that returns the old id for a known key no longer reopens the old one). Findings hidden by `suspended_at` neither open nor resolve alerts. A provider that fails on and off opens its alert after `flapFailures` (constructor argument of `SecurityAlerter`, default 5) failed checks within 6 hours (`window_failures`, `window_started_at`) and holds it until the window is quiet.

`coverage.hidden` (`hidden_links`, `findings_hidden`, `missing_agents`) and `findings.hidden` count what is suspended or whose agent is missing; these devices and findings are not counted as covered or as resolved. A user who sees one client gets the numbers only.
