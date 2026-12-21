# Wazuh provider

## Overview

`RivetCore\Security\Wazuh` is the Wazuh 5.x provider of the Security module (epic #191; issues #204 research, #205 connection, #206 agent sync and groups,
#208 findings). Rivet is an admin and reporting layer over an existing Wazuh deployment: it connects, checks version and health, maps Wazuh agents to
Rivet devices, manages groups, and summarises findings with links to the Wazuh dashboard. Wazuh detects; Rivet never copies the Wazuh index.

- **Owns:** one small table, `security_wazuh_sync_state` (the result of the last sync per connection, migration 0073; see [security-api.md](security-api.md)). The connection lives in `security_integration` (provider `wazuh`, secrets sealed); the agent-to-device link is kept through
  `WazuhDeviceDirectory` (`security_wazuh_link` for the default `SqlWazuhDeviceDirectory`, migration 0071). Migration id 0067 is reserved and unused.
- **Off by default:** the `wazuh` switch (needs `security_config` and `security_providers`); with it off the registry does not return the provider.
- **TLS verification is always on.** There is no setting that turns it off; a private CA is pinned with `ca_pem`. Plain `http://` is refused.

## Verified against the official 5.x sources (2026-12-16)

Sources: the Wazuh Manager API OpenAPI specification at the `v5.0.0` tag of github.com/wazuh/wazuh
(`https://raw.githubusercontent.com/wazuh/wazuh/v5.0.0/api/api/spec/spec.yaml`, the file the documentation reference is rendered from), and the pages at
documentation.wazuh.com listed below. "Verified" means read in those sources on that date. Re-verify before raising `tested` in the matrix.

### Manager API (default port 55000)

| What | Verified endpoint | Source |
|---|---|---|
| Login | `POST /security/user/authenticate` with HTTP Basic; `?raw=true` returns the JWT as plain text; default lifetime 900 s; changing `PUT /security/config` revokes all tokens | spec.yaml (`/security/user/authenticate`); https://documentation.wazuh.com/current/user-manual/api/getting-started.html |
| Use of the token | `Authorization: Bearer <token>` on every other call | same |
| Logout | `DELETE /security/user/authenticate` revokes **all** tokens of the user. Rivet never calls it | spec.yaml |
| API info and version | `GET /` returns `data.api_version` (the docs show `5.0.0`; the spec's example string still reads `v4.5.0`, so Rivet accepts an optional leading `v`) | spec.yaml (`/`); getting-started page |
| Agents | `GET /agents` (`limit`, `offset`, `sort`, `q`, `status`, ...) with `affected_items[]` of `id`, `name`, `ip`, `registerIP`, `status` (`active`, `pending`, `never_connected`, `disconnected`), `version`, `group[]`, `os{}`, `lastKeepAlive`, `dateAdd`; agent `000` is the manager | spec.yaml (`/agents`, schema `Agent`, `AgentStatus`) |
| Status summary | `GET /agents/summary/status` returns `data.connection{active, disconnected, never_connected, pending, total}` | spec.yaml |
| Groups | `GET /groups` (`affected_items[]` of `name`, `count`, `mergedSum`, `configSum`); `POST /groups` body `{"group_id": ...}`, name `a-z A-Z 0-9 _ - .`, max 128, not `.`/`..` | spec.yaml (`/groups`, `CreateGroupBody`) |
| Assign an agent to a group | `PUT /agents/{agent_id}/group/{group_id}` | spec.yaml |
| Also present in 5.0.0 (not used yet) | `GET /groups/{group_id}/configuration`, `GET/PUT /groups/{group_id}/files/{file_name}` (central `agent.conf`), `PUT /agents/group`, `DELETE /agents/{id}/group/{group}`, `PUT /agents/scan/vulnerability`, `GET /cluster/local/info`, `/cluster/healthcheck`, `/cluster/status` | spec.yaml |
| **Removed or absent in 5.0.0** (do not use) | There is no `/manager/info`, `/manager/status`, `/syscheck/...`, `/sca/...` or `/vulnerability/...` path in the 5.0.0 spec. Rivet uses none of them. | spec.yaml path list; 4.8.0 release notes (the `/vulnerability` API removal) |

### Indexer (default port 9200, HTTP Basic over HTTPS)

| What | Verified | Source |
|---|---|---|
| Index names | `wazuh-states-vulnerabilities`, `wazuh-states-sca`, `wazuh-states-fim-files`, `wazuh-states-fim-registry-keys`, `wazuh-states-fim-registry-values` | https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html |
| Agent id field | `wazuh.agent.id` (keyword) in the vulnerability, SCA and FIM state indices | https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/state-vulnerabilities.html, `state-sca.html`, `state-fim.html` |
| Vulnerability severity | field `vulnerability.severity` (keyword) | `state-vulnerabilities.html` |
| SCA result | field `check.result` (keyword) | `state-sca.html` |
| Authentication | HTTPS with HTTP Basic, port 9200 | the indices page |

### Not verified (not coded against, or coded as marked)

- The Indexer's `POST /<index>/_search` request shape (a `size: 0` terms aggregation) is the standard OpenSearch API; the Wazuh page for the Indexer API
  was not retrieved. Rivet's `WazuhIndexerClient` uses only that call, and the fake server mirrors it. Confirm against a real 5.x Indexer in CI or by hand.
- The literal values of `vulnerability.severity` (Rivet lower-cases them and counts `critical|high|medium|low`) and of `check.result` (matched
  case-insensitively as `failed`).
- Dashboard deep-link URL patterns. Rivet links to the configured `dashboard_url`, or to `dashboard_link_template` (with `{agent_id}` and `{kind}`) when the
  administrator supplies the pattern of their install. No dashboard path is hard-coded.
- The hardware id of an agent (the inventory index fields were not verified), so agents are matched by host name and address only.
- Whether `api_version` equals the manager release in every 5.x build (assumed from the documentation example).
- Which Wazuh role (RBAC policy) the API user needs; the docs were not walked through. A 403 is reported as "the API user is not allowed".
- Licence notes for Wazuh itself (the API reports `GPL 2.0`); no Wazuh code is linked or copied.
- A real 5.x manager was never contacted (hard rule of this lane); the CI integration proof required by #205 is still open.
- Which agent configuration can be set remotely: central `agent.conf` per group exists in the 5.0.0 spec (`/groups/{id}/files/...`); Rivet does not write it yet.

## Compatibility matrix

`src/Security/Wazuh/compatibility.json` (`min`, `tested`, `latest_seen`, `eol`) is read by `WazuhCompatibility`, which `WazuhProvider::health()` uses and
`upgradeInfo()` returns.

| min | tested | latest_seen | eol |
|---|---|---|---|
| 5.0.0 | 5.0.0 | 5.0.0 | none |

A manager below `min` (any 4.x) is `down` with a message to upgrade; above `tested` it is `degraded` (works at your own risk); an `eol` version is `down`.
`tested` only moves after the conformance suite passed against that release in CI.

## Contracts an edition must implement

| Contract | Purpose |
|---|---|
| `WazuhDeviceDirectory` | the client's existing devices (`candidates`), the stored agent-to-device links (`links`) and `link()`; Core never creates a device. `RmmModule` wires `SqlWazuhDeviceDirectory` (enrolled endpoint devices, links in `security_wazuh_link`, migration 0071); the scheduled sync and the REST routes are described in [security-api.md](security-api.md) |
| `WazuhConnectionResolver` | the client's connection; `StoreWazuhConnectionResolver` reads `SecurityIntegrationStore` (secrets unsealed for the call only) |
| `WazuhTransport` | HTTP; `CurlWazuhTransport` is the real one (https only, SSRF guard through `UrlPolicy`, connection pinned to the vetted addresses, TLS verified, no redirects, 8 MiB cap) |

An internal manager (the usual case) needs its network in the connection's own `allowed_networks`, and only there: `CurlWazuhTransport` extends whatever `UrlPolicy` the edition injected with that list for the connection's requests (`UrlPolicy::withAllowedNetworks()`), so the edition's webhook allowed-networks setting does not have to list the Wazuh network. A company-wide connection uses its own list, a client's connection its own; an empty list changes nothing; loopback, link-local and cloud-metadata addresses are never allowed. Only a super admin (the `super_admin` role from `SecurityRoleResolver`) may change `allowed_networks`; anyone else gets 403.

## Settings (`configSchema`)

`manager_url`, `api_user`, `api_password` (secret), `indexer_url`, `indexer_user`, `indexer_password` (secret), `dashboard_url`, `dashboard_link_template`,
`ca_pem`, `allowed_networks`. A connection per client (each MSP client brings its own credentials), or one **company-wide** connection (see below).

## Company-wide connection

The same settings can be saved once for every client: the row with `client_id` 0 (`SecurityIntegrationStore::GLOBAL_CLIENT_ID`, REST `scope=global`, see
[security-api.md](security-api.md)). `StoreWazuhConnectionResolver` returns the client's own row when it has one (enabled or not: a disabled own row means "no
Wazuh for this client"), else the global row. Writing it needs `security.manage` and `wazuh.manager.edit` at the role level (`('client', 0)`) and, in the REST
layer, the highest role; `allowed_networks` stays super-admin-only.

One manager then serves several clients, which changes three things (resolver implements `WazuhGlobalScope`):

- **Polling.** `WazuhScheduledSync` reads health once and the agent list once per pass (`WazuhManagement::syncGlobalAgents()`), and the health monitor stores that one answer for each served client (`SharedHealthProvider`). Clients with an own Wazuh row keep their own connection and are polled as before. Agent ids are per manager, so only links under the same connection are compared.
- **Matching.** An agent is linked only when exactly one served client has exactly one matching device (host name, address not contradicting). A name that fits devices of two clients is ambiguous for both and is never linked; each client sees only its own candidate device ids.
- **Findings.** Findings are written per client from that client's own links, with the client and device id of the linked device; an unlinked agent produces none.

A client user's `syncAgents()` under a global connection links only that client's devices and hides the names of agents that fit no device; `agents()` lists only agents linked to that client's devices. Not filtered per client: the manager's group list (`groups()`, `createGroup()`, `assignDeviceToGroup()`), which is manager-level and behind `wazuh.manager.edit`.

## Agent sync and groups

`WazuhManagement::syncAgents()` (needs `security.manage`) lists the agents and maps them with `WazuhAgentMatcher`:

- A device is linked only when exactly one device has the agent's host name (case-insensitive, trailing dot ignored) and no address contradicts it.
- A match by address alone, two devices with the name, a name match whose addresses point at another device, or a device already linked to another agent is
  **ambiguous**: reported for review, never linked. An agent with no candidate is **unmatched**: listed, never created as a device.
- Running it again changes nothing (`alreadyLinked`). Per-client scope: only that client's candidates and links are read.

`createGroup()` and `assignDeviceToGroup()` need `wazuh.manager.edit` (manager-level, separate from device configuration) and are audited
(`security.wazuh.group_created`, `security.wazuh.group_assigned`; ids and names only). Assignment is by device, and the device must be linked to an agent of
that client. Who needs approval for these is configuration of the edition (a super admin's change needs none, a technician's needs a super admin or
manager, configurable); Core only names the ability.

## Findings

`WazuhFindingsSummary` turns counts into at most one `SecurityFinding` per linked agent and kind: `vulnerability` (severity is the worst present),
`sca` (failed checks, medium) and `fim` (files under monitoring, info). A finding holds a count in its title and a `ref` to the dashboard; no
vulnerability, check or file record is requested (`size: 0`) or stored. Only the 60 second in-memory cache of the version and agent list exists in Core;
the finding rows are written by the caller through `SecurityFindingStore::record()`. A kind that drops to zero produces no finding, so the caller resolves
the stale one. External ids: `agent:<id>:<kind>`.

<!-- skip: needs a database, a key ring and a Wazuh manager -->
```php
$resolver = new StoreWazuhConnectionResolver($integrationStore);
$provider = new WazuhProvider($resolver, new CurlWazuhTransport(), $directory);
$registry->register($provider);
$provider->health($clientId);            // down/degraded/ok, never throws
$management = new WazuhManagement($resolver, new CurlWazuhTransport(), $directory, new SecurityAudit($audit), $policy);
$result = $management->syncAgents($userId, $clientId);   // WazuhSyncResult
```

## Testing

`RivetCore\Testing\FakeWazuhServer` is an in-process fake of the Manager API and Indexer (a `WazuhTransport`; no socket). `InMemoryWazuhDeviceDirectory` and
`StaticWazuhConnectionResolver` complete the fakes. `WazuhProviderConformanceTest` runs `SecurityProviderConformanceTestCase`; `CurlWazuhTransportTest` runs
the real transport against a throwaway local TLS server (untrusted certificate refused, pinned CA accepted).

## Fails how

The provider never throws for an ordinary "no": unreachable, TLS refused or bad credentials answer `ProviderHealth` `down`, an unconfigured client
`unknown`, `events()` an empty list. `WazuhManagement` and the clients throw `WazuhException` (codes `UNREACHABLE`, `TLS`, `AUTH`, `REFUSED`, `PROTOCOL`;
messages never hold a URL query, header, token or password), `InvalidArgumentException` for a bad group name or unlinked device, and `AccessDenied` for a
refused ability.

## Security notes

Credentials are only read through the sealed store and held in `WazuhConnection` (hidden from `var_dump`, not serialisable). The configured URL is vetted
(SSRF guard, https only) at every call and the connection is pinned to the vetted addresses.
