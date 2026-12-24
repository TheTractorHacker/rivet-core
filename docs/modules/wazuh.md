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

### Who may change a connection

Creating, changing, deleting and **testing** a provider connection (the client's own row or the company-wide one) is administrator-only, enforced in Core for every route: `SecurityIntegrationStore::save()`, `delete()` and `withSecrets()` and the REST `POST/PUT/DELETE security_integrations` and `.../test` routes need the `super_admin` role of the edition's `SecurityRoleResolver` (module option `security_roles`; with an access policy and no resolver every write is refused). The refusal is `SecurityIntegrationException` (`ADMIN_REQUIRED`), REST `403 {"code":"admin_required"}`. Reading stays with `security.view`.

When `manager_url`, `indexer_url` or `ca_pem` changes, the stored secrets are never sent to the new address. The store drops them (`save()` with `$secrets === null`; the audit entry says `address_changed` and `secrets_dropped`); the REST update refuses with `422 {"code":"secrets_required","required_secrets":["api_password", ...]}` until every stored secret is sent again in `secrets` (`null` removes one). `SecurityIntegrationStore::addressChanged()` is the comparison (case, a trailing slash and a trailing dot do not count as a change).

## Company-wide connection

The same settings can be saved once for every client: the row with `client_id` 0 (`SecurityIntegrationStore::GLOBAL_CLIENT_ID`, REST `scope=global`, see
[security-api.md](security-api.md)). `StoreWazuhConnectionResolver` returns the client's own row when it has one (enabled or not: a disabled own row means "no
Wazuh for this client"), else the global row. Writing it needs `security.manage` and `wazuh.manager.edit` at the role level (`('client', 0)`) and, in the REST
layer, the highest role; `allowed_networks` stays super-admin-only.

One manager then serves several clients, which changes three things (resolver implements `WazuhGlobalScope`):

- **Polling.** `WazuhScheduledSync` reads health once and the agent list once per pass (`WazuhManagement::syncGlobalAgents()`), and the health monitor stores that one answer for each served client (`SharedHealthProvider`). Clients with an own Wazuh row keep their own connection and are polled as before. Agent ids are per manager, so only links under the same connection are compared.
- **Matching.** An agent is linked only when one client is clearly the owner, in this order: (1) the agent's Wazuh group is mapped to a client (`setGroupClient()`), and exactly one device of that client has the agent's host name; (2) the module option `wazuh_auto_match_by_name` is on (the `WazuhManagement` constructor argument `$autoMatchByName`) and exactly one computer in the **whole company** has that host name. The count includes computers of clients that have a connection of their own. By default (option off) a host name alone is only a **suggestion**: it is recorded and shown to an administrator, who confirms or rejects it (see "Suggestions and group mapping"). A name that fits two computers is ambiguous and is never linked. A single-company edition that wants automatic matching turns the option on; a multi-tenant edition leaves it off.
- **Findings.** Findings are written per client from that client's own links, with the client and device id of the linked device; an unlinked agent produces none.

A client user's `syncAgents()` under a global connection links only that client's devices and hides the names of agents that fit no device; `agents()` lists only agents linked to that client's devices. `groups()` lists, for a client under the global connection, only the groups of that client's own linked agents with counts over those agents. `syncGlobalAgents()` by a user needs the administrator role (the scheduler passes `SecuritySystemActor`).

A client that uses the company-wide connection never sees the manager's fleet: its health (`WazuhProvider::health()`, the stored snapshot, alerts and the tickets made from them) carries the status and a general sentence, with no agent totals, no server version and no address. The full answer is `WazuhProvider::sharedHealth()` (interface `DetailedSharedHealthProvider`), stored once under client 0 and shown by the administrator's connection test.

### Link identity

A link belongs to the connection that made it: `security_wazuh_link.connection_key` is the row id of the connection and a hash of its normalised manager address (`WazuhConnectionIdentity`). Links of another connection are ignored by the provider, management and sync. They are ended (and the open Wazuh findings of those agents resolved) when a connection is created, removed or moved to another manager address, and links to agents the manager no longer lists are pruned on a complete agent read. The sync-state row of a removed or moved connection is deleted. `WazuhManagement::unlinkDevice($actor, $clientId, $deviceId)` ends one link (REST `POST wazuh/devices/{id}/unlink`).

### Suspended links, binding and what a person decided

- **Suspended, not deleted.** Links that migration 0075 cannot vouch for get `suspended_at`; their findings are hidden (`security_finding.suspended_at`) but keep status, alert and ticket, and are never resolved or counted. A sync that finds the same agent for the same computer restores both. Without auto-match the pair is a pending suggestion; confirming restores it.
- **Binding.** A link stores the agent's name and registration date; if the manager reuses the id for another machine the link ends (a new agent).
- **Pruning.** `WazuhManagerClient::agents()` fails on `error`, `failed_items`, a missing or changing total or a short read. An empty list never prunes. A link ends only after 3 complete reads without the agent over at least one day.
- **Decisions stay.** `unlinkDevice()` records a rejected pair; no sync, mapped group or auto-match links it again until an administrator confirms it (`GET wazuh/suggestions?state=rejected`). Agents sharing a normalised name are ambiguous and never linked by name.
- **Resolving.** Findings are resolved only when the manager health is `ok` and the read was complete (`WazuhProvider::lastReadWasComplete()`); an Indexer 404 is `WazuhException::NOT_FOUND` and resolves nothing.
- **Ignored findings** reopen when severity rises; a connection change resolves them.
- **Shared manager.** A client sees only `scope`, `provider`, `enabled` of an inherited connection and no manager version; only a super admin assigns a group that is mapped to a client; a client's sync returns `unmatched: {}`.
- **One at a time.** A named lock per connection is shared by the scheduler and "sync now"; a manual run within 60 seconds (`wazuh_sync_cooldown`) or during another run gives `WazuhException::BUSY` (REST 429 `busy`).
- **Flapping.** `security_provider_health.window_failures` counts failed checks in 6 hours; 5 raise the provider alert, which holds until the window is quiet.

### What is hidden, missing or paused (round 3)

Rule: nothing that is hidden, suspended, missing or not imported is counted as covered or as healthy; it is counted and shown as such, and every state that hides something has a way back.

- **Hidden counts.** `WazuhManagement::hiddenCounts($actor, $clientId)` (and `hidden_links`, `findings_hidden`, `missing_agents` in `syncState()`, the overview `coverage.hidden`, `findings.hidden` and the device page `hidden`) report the links that are suspended, the open findings behind them and the agents that are missing. A client user who sees only one client gets the numbers, never the list. Coverage counts a Wazuh link only when it is active and its agent is present (`suspended_at IS NULL`, `missing_count = 0`).
- **Way back.** `GET wazuh/hidden_links` (administrator, `?client_id=`), `POST wazuh/hidden_links/{device_id}/restore` and `.../discard` (body `client_id`), for the company-wide and for a client's own connection. Restore brings link and findings back; discard ends the link, keeps the findings visible and stores a rejection so the pair is not linked again without a person.
- **Agent deleted and computer re-enrolled under a new id.** While an agent is missing, its findings are not resolved and the device is not covered; the device page shows `agent_missing_since`. With auto-match on the new agent is linked to the same device at once (the old link is replaced and audited as `security.wazuh.link_replaced`); with it off the pair is suggested at once. Findings of the old agent are resolved only after the new link is at least one day old and the device is linked to a present agent.
- **Binding compares instants.** `dateAdd` is compared as a parsed instant (`WazuhLinkStore::instant()`), never as text, so `+00:00`, `Z` and fractional seconds are the same moment. A changed instant suspends the link (hidden, audited as `link_suspended`) instead of purging it. A rename with the same registration only updates the stored name.
- **Mass change hold.** When at least 3 links and more than 20 % of a connection's active links change in one sync (restored or rebuilt manager), nothing changes: the last state is kept, the connection gets a `hold` (`reason`, `since`, `count`) in `syncState()`, the admin is told once (`security.wazuh.connection_held`), and `POST wazuh/accept_rebuild` (body `client_id`, 0 = company-wide) accepts the new state in one action (`rebuild_accepted`) and answers `{client_id, accepted, adopted, waiting}`. A changed link is taken over only when the agent's normalised name equals the name stored in the link (a link without a stored name is never guessed); for the company-wide connection no other computer of any client may carry that name. Every other changed link is hidden and waits for a person, so ids that a rebuilt manager hands out again to other clients' computers are not taken over by id (a computer with no known address, or automatic matching by name, leaves the name alone to decide: see known limits), and a new date for the whole fleet with the same names is accepted in one click. Every run, also one for a single client of the company-wide connection, judges the whole connection (the changed identities and what "many" is measured against), so a client's `sync_now` after a rebuild holds the connection too and imports nothing of another client's computers. A hold with no remaining changes clears itself.
- **Per-kind pause.** Findings are read per kind (sca, vulnerability, fim). A missing index or a failed read pauses resolving of that kind only; `syncState().kinds` stores `index_missing`, `read_failed` or `manager_degraded` for each kind, visible to the admin. Resolving also needs a healthy, complete read, an agent that is present with an active link, and the kind read this run.
- **Audit.** Every end of a link writes `security.wazuh.links_ended` (client, reason, count, the first 50 agent ids, findings resolved) through `WazuhLinkPurger`; also `link_suspended`, `link_replaced`, `link_restored`, `link_discarded`, `connection_held`, `rebuild_accepted`.
- **Rejections.** A rejected pair is matched by agent id and by normalised name plus device, so re-enrolling does not bypass it. Unlinking a suspended or migration-suspended link stores the rejection too. A company-wide sync deletes only the pending suggestions of its own connection; rejections and other connections' rows are never touched. A rejected pair of a client's own connection can be confirmed again by an administrator.
- **Saving a connection.** `SecurityIntegrationStore::save()` takes `?int $expectedVersion` (`SecurityIntegration::$version`, column `row_version`); the REST update sends the version it read and answers `409 conflict` if another save came first, so an old address is never stored with a new secret.
- **Locks.** The sync lock exists per connection and per client; a global run skips a client that is busy and reports it as `skipped`, not as failed.

### The `dateAdd` research (agent identity)

Findings, from the Wazuh 4.9 and 5.0.0 sources (read from source, not from a running 5.0.0 server):

- The API field `dateAdd` is the database column `date_add`, written once when the agent is inserted (`wdb_global_insert_agent` binds it); no update path exists, and restarts, keepalives and version updates do not change it. https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/src/wazuh_db/wdb_global.c
- The framework turns it into a UTC-aware datetime (`get_date_from_timestamp`) and the API serialiser writes it with `isoformat(sep='T', timespec='seconds')`, so the text ends in `+00:00`, not `Z`. https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/framework/wazuh/core/agent.py, https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/framework/wazuh/core/utils.py, https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/api/api/util.py
- A restore from a backup keeps the stored value; a rebuilt manager registers the agents again with a new date. That is why a mass change is held for a person instead of purging. Reference: https://documentation.wazuh.com/current/user-manual/api/reference.html

- **Device transfer.** When a device moves to another client, `DeviceService::moveCarriedRows()` ends its Wazuh link (also a suspended one) and its pending suggestions; findings that are hidden (suspended Wazuh findings) are not moved: they stay with the old client, hidden and counted in its `findings_hidden`, so nothing hidden reaches the new client or disappears uncounted. Shown findings move as before.
- Wazuh 5.0.0 (same reading, base https://raw.githubusercontent.com/wazuh/wazuh/v5.0.0/): `src/wazuh_db/schemas/schema_global.sql` has `agent.date_add INTEGER NOT NULL`; in `src/wazuh_db/src/wdb.c` (line 41) only the INSERT statement writes `date_add`, the other mentions (lines 65-66) only read it, and no UPDATE writes it; it is bound in `wdb_global_insert_agent` (`src/wazuh_db/src/wdb_global.c`, line 102); `framework/wazuh/core/agent.py` maps `dateAdd` to `date_add` (line 748) and converts it to a timezone-aware UTC datetime (lines 1537-1538). So the value is set once at registration in 5.0.0 too.
- Not confirmed: the exact text a 5.0.0 server returns. The API specification's example shows `Z`, 4.9 writes `+00:00`. The comparison parses both as instants and tests cover both spellings (`WazuhDoubtTest`, same instant with another offset), so the difference does not matter.


### Known limits

- The provider keeps the manager's agent list for 60 seconds. A page or a query inside that window may use an older list; when the check finds a mismatch it re-reads once, but an agent that was replaced inside the window can still be read as the old one until it expires.
- A held connection imports nothing, including new critical findings; the page must show the hold prominently (`syncState().hold`).
- Small fleets (1 or 2 links) are never held: the hold needs at least 3 changed links.
- A slow drift (a few links a day) stays below the limit and is hidden one by one instead.
- A replaced agent's finding stays open without a link after an unlink; a person closes it.
- A degraded newer manager pauses resolving (`manager_degraded`) and there is no way out other than a tested manager version.
- The hidden findings of a moved device stay with the old client with no audit entry and no discard of their own yet.
- Accepting by name: when the computer has no known address, or automatic matching by name is on, the name alone decides. A computer that has not enrolled again when accept is pressed can then be taken over by another client's computer of the same name that is the only one on the manager.
- The address an agent reports is not stored with the link, so it is compared with the computer's known addresses at accept time only.

### Readers that go by the linked agent id

`WazuhLinkStore::readable($client, $connectionKey, $agents)` is the one function that says which agents of a client may be read now: its active links minus those whose agent on the manager is not the one the link was made with (read-only; no adopt, no hold, no change). `waiting` counts the rest. Used by:

- `WazuhManagement::agents()` (the client's agent list, REST `GET wazuh/agents`) and `groups()` (`GET wazuh/groups`): the other computer is not listed or counted.
- `WazuhManagement::assignDeviceToGroup()` (`POST wazuh/groups/{name}/assign`): refused with `REFUSED` while the device's agent waits.
- `WazuhManagement::syncAgents()` and `syncGlobalAgents()`: `WazuhSyncResult::$waiting` and the `waiting` key of the run result; the held result lists only readable agents.
- `WazuhProvider::queryEvents()` / `events()` (the Indexer queries for vulnerability, configuration and file-integrity findings), `discover()`, `version()` and `health()` for a device (device pages, `SecurityOverviewService::deviceSecurity()`): `agentFor()` and `queryEvents()` go through `readableLinks()`; `lastWaiting()` names what was skipped.
- `WazuhScheduledSync::importFindings()`: findings of a waiting agent or computer are neither updated nor resolved, and the read is not complete for that computer.
- `syncState().waiting_for_full_sync`: how many of the client's computers are not shown for this reason (stored in `security_wazuh_sync_state.waiting_count`, migration 0075).

Accepting a rebuild also requires that the manager lists that name exactly once. With automatic matching by name off, the address the agent reports must be one the computer is known by when the computer has a known address.

### Taking an agent over: one check, and the way out

Accepting a rebuild, restoring a hidden link (`POST wazuh/hidden_links/{device_id}/restore`) and confirming a suggestion (`POST wazuh/suggestions/{id}/confirm`) all use `WazuhManagement::bindProblem()`: the agent's normalised name equals the name that was stored (the link's `agent_name`, the suggestion's `agent_name`; for a suggestion without one the computer's host name; a restore with no stored name is refused), the manager lists that name exactly once, no other computer of the company-wide connection carries that name (two clients can both have a `dc01`), and, with automatic matching by name off, the address the agent reports is one the computer is known by (no known address: not checked). A refusal changes nothing, is audited (`security.wazuh.link_refused`, with `action` and `reason` `no_name`, `name`, `duplicate`, `shared_name` or `address`), answers `409` and says how to go on.

The way out is a person's choice of the agent: `POST wazuh/devices/{device_id}/link` with `client_id` and `agent_id` (`WazuhManagement::linkDevice()`; administrator; audited as `security.wazuh.link_manual`). The agent must be on the manager and not linked to another computer, the computer one of the client's; it clears an earlier rejection of the pair.

`GET wazuh/hidden_links` and `GET wazuh/suggestions` (administrators only) add `current_agent_name`, `current_agent_ip` and `current_agent_state` (`same`, `different`, `gone`, `unknown`) next to the stored values, so a person sees what is there now. A person limited to one client gets `403` on both lists and on every confirm, restore and link; for such a person the pages show only counts, or that an agent is a different computer now. Pending suggestions whose agent changed its name, or whose name the manager lists twice, are dropped on every run and when a rebuild is accepted; a rejected pair is never dropped.

### Suggestions and group mapping

For administrators (`super_admin`): `WazuhManagement::suggestions()`, `confirmSuggestion($actor, $suggestionId)` (links that agent to that device; throws `WazuhException` `REFUSED` for an old or unknown suggestion), `rejectSuggestion($actor, $suggestionId)`, `setGroupClient($actor, $group, $clientId|null)` and `groupClients()`; REST `GET wazuh/suggestions`, `POST wazuh/suggestions/{id}/confirm` and `/reject`, `GET wazuh/group_mappings`, `PUT wazuh/group_mappings/{group}` (`{"client_id": 7}` or `null`). A rejected suggestion is not offered again. A suggestion row is `{id, agent_id, agent_name, client_id, device_id, device_hostname, state, created_at}`.

### Sync this connection now

`WazuhScheduledSync::syncConnection($actor, $clientId)` (client 0 is the company-wide connection) does what the scheduler does for one connection: agents, links, findings. It returns `{agents, matched, findings, resolved, reason?}`; `reason` is `health_down`, `health_unknown` or `indexer_unavailable` when findings were not read. A user needs `security.manage` (and the administrator role for client 0); the scheduler passes `SecuritySystemActor`. `RmmModule::wazuhSync()` builds it; REST `POST wazuh/sync_now` with `client_id` (or `scope=global`).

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

`WazuhScheduledSync` imports findings when the manager's health is `ok` **or `degraded`** (for example a manager newer than the tested version); it skips the import, and resolves nothing, when the health is `down` or `unknown`, when there is no Indexer, or when a read was incomplete (`WazuhIndexerClient` throws `PROTOCOL` for a timed-out search or one with failed shards).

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
(SSRF guard, https only) at every call and the connection is pinned to the vetted addresses: `CurlWazuhTransport` requests the vetted host text
(`WebhookDispatcher::pinnedUrl()`, so a trailing dot cannot send curl to a different name), checks the address curl reached (`CURLINFO_PRIMARY_IP`) and
never uses `http_proxy`, `https_proxy` or `all_proxy` from the environment.

## The stored agent list and the "Managed agents" page

Every complete agent read of a sync (the scheduled one and the manual ones) is stored per connection in `security_wazuh_agent_snapshot` (migration 0080; `WazuhAgentSnapshotStore`; a list nobody refreshed for 30 days is dropped). `WazuhManagement::agentOverview($actor, $clientIds, $refresh = false)` answers for several clients at once from it: one manager call at most per connection, none when a list is stored, a live read only without a stored list or on `$refresh` (and then at most every 15 seconds; a manager that does not answer leaves the stored list with its age and an `error`). Per client it applies the same rules as `agents()` and `groups()` ({@see WazuhLinkStore::readable()}, `security.view`, only the agents linked to the client's own computers under a company-wide connection). Administrators also get the agents nobody owns and the fleet's groups. REST: `GET wazuh/agent_overview` (see security-api.md).

`linkDevice()` takes an optional last argument, the agent name the person chose, and refuses a computer whose link is in force. `WazuhManagement::suggestions()` takes `$limit` and `$afterId`; `WazuhLinkStore::suggestions()` takes `$afterId`.

### Time limit for page requests

What a **page request** asks of the manager and the Indexer is limited by `BudgetedWazuhTransport`. Every manager or Indexer **address** has its own budget for everything together, connect, sign-in and answers: module option `wazuh_request_timeout` in seconds (bounds 0.2 to 30, default 5; not per connection). The request as a whole has a cap over all addresses, `wazuh_request_total` (default 20, at least the per-address limit, at most 60). Each call gets what is left of its own budget and of the cap, whichever is smaller; so a slow connection can never use up the time of the others.

Results (`WazuhException`): `TIMEOUT` (the address did not answer in the time it had; REST `504 {"code":"timeout"}`) and `SKIPPED` (the cap was already used up: the address was **not asked**, nothing is known about it; `GET wazuh/agent_overview` shows its stored list with its age and says so). An address is remembered as slow (`wazuh_slow_memory` seconds, 0 to 600, default 60; 0 = no memory; table `security_wazuh_slow_origin`, scheme, host and port only) only when its first call of the request had its full share and gave no answer at all: a manager that answers but is slow for a long list is not marked, and an address that did not get a turn never is.

How big a list fits: the agent list is read in pages of 500 agents plus the sign-in. At 100 ms per answer a fleet of 5000 agents takes about 1.2 seconds (tested); at 0.5 s per answer the 5 seconds allow about 4000 agents. A fleet that does not fit is read by the sync (which has the longer limit and stores the list), and the page shows the stored list with its age; a live read that runs out of its budget fails like any failed live read (below). The stored list holds at most 20,000 agents; above that the page says the list is not complete (`complete: false`, `agents_total`).

A wait that the request's overall time cut short (the connection got less than its own share) is not a failure of that connection: nothing is marked and nothing is paused (`WazuhException::$fullShare` is false). After a failed live read of a connection's list the manager is not asked again for 60 seconds, and after a refused sign-in for 5 minutes (so a wrong password is not tried again and again, which could make the manager block our address); the answer says so (`error`, `paused_until`) and shows the stored list. A successful read ends the wait. Two people pressing refresh at the same time cause one live read (a lock per connection); the other gets the stored list. If the last sync of the connection failed, `error` says so next to the stored list. Removing or moving a connection deletes its stored list.

Not budgeted (they keep the transport's own, longer limit, because a person or the scheduler waits for them on purpose): the scheduled sync, `POST wazuh/sync_now`, `POST wazuh/sync`, `POST wazuh/accept_rebuild` and `POST wazuh/devices/{id}/link` (it must read the whole agent list). Linking by hand replaces a link whose agent is gone from the manager (the computer enrolled again) without resolving its findings or storing a rejection; a link whose agent is still on the manager is refused ("Unlink it first").

## Apps that need updating (vulnerable packages)

A person who looks at a computer wants to know which **apps** to update, not how many CVEs there are. Core stores one row per computer, package and installed version (never one per CVE) from the Indexer's vulnerability index and answers it per app over many computers, or per computer. It needs the `wazuh` switch; with it off nothing is read or written and the routes answer 404. Migration 0081 adds `security_wazuh_package` (the rows) and `security_wazuh_package_state` (how far the last read of each computer got).

**Where the data comes from (Wazuh 5.0.0).** Index `wazuh-states-vulnerabilities` (index template `plugins/setup/src/main/resources/templates/states/vulnerabilities.json` of `wazuh-indexer-plugins` v5.0.0, strict mapping): `wazuh.agent.id`; `package.name`, `package.version`, `package.type` (keywords; a row of category `OS` has no `package.*`); `vulnerability.id`, `vulnerability.severity` (`Critical`, `High`, `Medium`, `Low`, `-` when unknown), `vulnerability.score.base`, `vulnerability.category` (`Packages` or `OS`), `vulnerability.detected_at`, `vulnerability.under_evaluation`, `vulnerability.scanner.condition`. There is **no field for the fixed version**. The only hint is `vulnerability.scanner.condition`, which the scanner writes (`wazuh` v5.0.0 `src/wazuh_modules/vulnerability_scanner/src/scanOrchestrator/factory/eventDetailsBuilder.hpp`, `buildScannerCondition`, and `docs/ref/modules/vulnerability-scanner/api-reference.md`) as `Fixed in <version>` for a "less than" rule and as `Affected version X only; no fixed version yet`, `Affected up to X; no fixed version yet` or `All versions affected; no fixed version yet` otherwise. Core never invents a fix: `PackageText::fixedIn()` takes only the exact form `Fixed in <version>` (at most 100 characters of letters, digits and `.+:~_-`), anything else stores nothing, and then the page says "update to a newer version". The wording of Wazuh 4.x was not verified and is not parsed.

**Filling.** Only the scheduled sync and "sync now" fill it (`PackageSync`, called from `WazuhScheduledSync` before the findings are imported so their text can name the apps); a page load never asks the manager or the Indexer. A run reads at most 25 computers of a client, the ones read longest ago first (never-read first), one computer at a time with a composite aggregation in pages of 500 package buckets (`WazuhIndexerClient::vulnerablePackagesPage()`), within a time budget of 90 seconds per run (`WazuhScheduledSync::PACKAGE_BUDGET_SECONDS`) and at most 10,000 package rows per computer. 300 computers are therefore read completely after 12 runs (3 hours at one run every 15 minutes); `data.computers_read` / `computers_total` says how far it is ("read for 75 of 300 computers") and a computer that has not been read is "not read", never "nothing to update". A computer's rows are replaced only by a **complete** read. A read cut off by the time (`budget`), the row limit (`cap`) or an error such as a lost shard (`read_failed`) changes only the state (`security_wazuh_package_state.cut_reason`, `data.computers_cut`) and keeps the rows as they were: nothing is marked fixed from missing data. A computer with more than 10,000 vulnerable packages is cut every time; its rows stay as last read.

**Same identity rules as the findings.** Only agents that may be read now (`WazuhLinkStore::readable()`: the links in force of the current connection, not waiting for a person, not hidden or suspended) are read. The rows of a computer whose link waits for a person are removed by the next run; every read joins to the links in force, so a hidden or suspended link shows nothing at once. Rows are bound to client and computer; they are deleted when the link ends (unlink, replaced, the agent gone), when the computer moves to another client (`DeviceService::moveCarriedRows()`), when the connection is removed or moved, and orphans are pruned by every run. Until the next run a manager that was rebuilt may show the old rows for a computer whose agent id was handed out again (the link is not yet waiting): at most one run.

**What a row says.** `name`, `type` (`os` for the one row per computer "Operating system updates"), installed `version`, `cve_count`, the ids of the 25 worst CVEs (`cves_cut` when there are more), `worst_severity` and `top_score` over the CVEs that are evaluated and have a known severity, `evaluating_count` (still under evaluation) and `unknown_count` (severity `-`): these two are counted and shown apart and never make an app critical, `fix_state` (`known`, `partial`, `none`) and `fixed_version`. A fixed version is given only when every CVE row of the package says `Fixed in` and the highest is found with the package type's own ordering (`src/Rmm/Vuln/Version`: dpkg, rpm, apk, windows, semver; a type that is not mapped, or a value the scheme does not read exactly, makes the state `partial` and the values are listed in `fixed_versions`).

**Grouped answer.** `computers` counts the computers in scope. `cve_count` is the number of **distinct** CVEs over the stored lists when none of them was cut (`cve_count_exact` true); otherwise it is the highest number on one computer and `cve_count_exact` is false ("at least"). The group's `fix_state` is `known` when every computer's rows are known and comparable, `partial` when some are or the values cannot be compared, `none` otherwise. Every row has `sources` (a list: `["wazuh"]` now; a later merge with Rivet's own vulnerability engine and the patch module adds sources without changing the shape) and `can_install` (false: Wazuh only reports).

**Reading.** `AppsToUpdateSource` (`byApp()`, `byDevice()`, `cves()`; implemented by `WazuhPackageReader`) and REST `GET security_apps` (`client_id`, `severity` = minimum, `fix` true/false, `q`, `sort` = `severity|computers|cves|score|name`, `dir`, `limit` up to 100, `offset`), `GET security_apps/devices/{device_id}?client_id=` and `GET security_apps/cves?client_id=&device_id=&name=&type=&version=`. Access is the access of the findings: `security.view` on the client and the caller's visible clients; a limited person gets their clients only, also in the counts and in `data`. `data` carries `oldest_read_at`, `newest_read_at`, `computers_total`, `computers_read`, `computers_not_read`, `computers_cut`, `cut_reason` and `held` (a connection held for a rebuild). **Package names and versions come from the computers: they are cleaned (control characters removed) and cut (190 and 100 characters) but the page must escape them.**

**Not understood, failures, order (second round).** A bucket of the Indexer's answer that cannot be read is counted. A computer's read with any such bucket is **not complete**: nothing is replaced, the stored rows stay, `security_wazuh_package_state.cut_reason` is `not_understood` and `data.cut_text` says "The answer of Wazuh was not understood for some computers" (a different index mapping would otherwise make every package look patched). A computer whose read fails (`read_failed`, `not_understood`, `cap`, `identity`) waits before it is tried again (10 minutes after the first failure, doubling, at most 12 hours; `failures`, `retry_at`) and never holds up the others; a read that only ran out of time (`budget`) does not count. The clients of one company-wide connection share one time budget (`WazuhScheduledSync::PACKAGE_BUDGET_SECONDS`) and **one order** (`PackageSync::runAll()`): never-read computers first, alternating between the clients, then the oldest read first over all clients, so no client is always last. Right before a computer's rows are replaced the link is looked at again: the replace runs in one transaction that locks the link row and writes nothing when the link ended, was suspended or moved, and the scheduled sync asks `WazuhProvider::packageSource()` again (`WazuhProvider::stillReadable()` asks the manager for that one agent, `GET /agents?agents_list=<id>`, fresh and never from the short cache, and compares it with the link: one small call per computer replaced, one sign-in per run, no full agent list). For an id the manager does not know, Wazuh 5.0.0 answers `GET /agents?agents_list=<id>` with 200, `error` 1, no affected items and the id in `failed_items` with code 1701 (`WazuhResourceNotFound`; `framework/wazuh/agent.py` `get_agents` adds it for every id of `agent_list` that is not a system agent; v5.0.0). That is read as "gone", not as a failure: the stored rows stay, no failure is counted, `cut_reason` is `gone` and `data.cut_text` says "not on the manager any more". Another failed item code, or an answer that is not understood, is `unknown` and stores nothing. `FakeWazuhServer` answers like this. Linking by hand reads the full agent list, not a single agent, so it has no such case whether the agent is still the computer the link was made with (a manager rebuilt during the read hands ids out again; the computer is then cut with `identity`).

**Page requests.** "Sync now" from a page (`POST wazuh/sync_now`) does not read packages: it returns at once and the next scheduled run reads them. `data.being_read` is true while computers were never read, the page says "is being read". `data.computers_not_shown` counts the linked computers of the caller's clients that are not in the list because their link is suspended or their agent is missing from the manager. When one app has more stored rows than the 5000 looked at for its versions and CVE list, `cve_count_exact` is false.

**Plain text.** Names, versions and CVE ids come from the computers and from the Indexer. Core stores them as **plain text**, cleaned of control characters and cut to length, and does **not** escape HTML. Everything that shows them (pages, ticket bodies, alert mails, finding titles, `openAlert()` messages) must escape or sanitise them for its own output.

**The computers behind a row (`kind=wazuh`).** `WazuhPackageReader` also implements `RivetCore\Rmm\Read\AppDeviceSource` for `GET endpoint_devices/app_devices?kind=wazuh&key=<key of a security_apps row>`. An edition hands it over as the module option `app_device_sources` (`['wazuh' => fn () => $module->wazuhPackageReader()]`; the reader is null while the `wazuh` switch is off, and Core checks the switch and `security.view` before it asks). Rows only for computers whose link is in force (not waiting, hidden, suspended or missing) and that are active (as `ActiveSelection`), of the clients handed in; a null list is refused and a key nobody the caller may see has is 404. Spelling: an app is its exact spelling. `security_apps` groups by name and type byte for byte ("Chrome", "chrome", "chrome " with a trailing space and "Chr\u00f4me" are four rows) and the `key` is the SHA-1 of exactly that type and name, so it does not change with the order of the rows; the grouping and the lookup compare as binary, whatever the collation of the database. `security_apps/cves` and `security_apps/devices/{id}` answer 404 for a retired computer, and `computers_not_shown` counts active computers only. The number of the list is the row's `computers`: `security_apps` and this list both count active computers only. `state` is `available` (a fix is known or partly known) or `no_fix`, `target_version` the highest known fixed version, `blocked_by` as for the other kinds. Each item has `read_at` (the age of its data) and `note`: `not_on_manager` (the manager has no such agent any more, the rows are shown as they were) or `not_read_completely`; a computer that was never read has no rows and is not listed, `data` says how many are "not read yet" (`computers_not_read`, `being_read`) or not shown (`computers_not_shown`).

**Findings text.** The vulnerability finding of a computer whose list was read says "12 apps need updating, 3 critical: Chrome, 7-Zip, Edge" (and "(and operating system updates)") instead of the total number of CVEs; a computer not read yet keeps the count of the index. **Merging with Rivet's own engine** (`rmm_vuln_finding`, `rmm_patch_available`) is the next step: one row per computer and normalised app name, `sources` listing every source, `can_install` from the patch module.

