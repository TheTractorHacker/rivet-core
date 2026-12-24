# Remote access providers

Core can give a technician remote access to a device through more than one tool. The tool is a **provider**. Today there is one, `mesh` (MeshCentral), and it is
the default for every client. This page says what a provider is, what Core keeps for itself, and how to add one.

Nothing here changes how MeshCentral behaves. With no provider chosen, no switch turned on and no new setting touched, every launch and every Rivet Console redeem
does exactly what it did before; the only visible difference is one extra field, `provider: "mesh"`, in the redeem answer (existing consoles ignore it).

## What Core keeps, whatever the provider

A provider never decides **whether** a technician may connect. Core runs all of this first, for every provider:

- the abilities (`rmm.device.view`, `rmm.remote.launch`, plus `rmm.remote.manage` for terminal and files) and the `remote` / `remote_tools` / `remote_console` switches;
- the client scope (a device outside the technician's clients is the same 404 as a missing one);
- the client session policy (`allow`, `notify`, `approve`);
- the single-use redeem code, its rate limits and the redeem-time re-check of the gate;
- the session record and the audit rows (`Remote Session`, `Console Link Redeemed`, `Remote Denied`, `Remote Failed`).

A provider only answers the seven questions of `RivetCore\Rmm\Remote\Provider\RemoteAccessProvider`.

## The interface

| Method | Question it answers | Mesh |
|---|---|---|
| `id()` | Its stable token, `^[a-z][a-z0-9_]{0,31}$`, not one of `RemoteProviderRegistry::RESERVED` | `mesh` |
| `launch($dev, $username, $userId, $force, $view)` | The technician's grant for one device: `{ok, code, message, url?, session_id?}` | `MeshService::launch()` unchanged |
| `redeem($userId, $userName, $once)` | The provider block for a redeemed console code: `{ok:true, technician, block}` or `{ok:false, code}` | `MeshService::consoleCredentials()`; the block is the existing `mesh` object |
| `capabilities($dev)` | `{desktop, terminal, files, audio, privacy}` booleans | all three views once the node is mapped |
| `ready($dev)` | `{ready, code, message}` ignoring whether the device is online | configured, not retired, node mapped |
| `install($dev)` | `{ok, code, message}`: can the provider's own component be installed here? Nothing is queued in this phase | `MeshAgentService::installRefusal()` |
| `end($sessionId)` | `{ok, code, message}`: end a session from Core | `unsupported` (the Mesh relay logs are the record) |
| `evidence($sessionId)` | `{provider, session_id, source, provenance, events[]}` | `source: mesh_relay_logs`, `provenance: not_held_by_core` |

Rules: expected refusals are returned, not thrown; a refusal never carries a grant (`url`, `block`); `launch()` and `redeem()` results are the grant itself and are never
stored or logged by Core.

## Choosing the provider

- **Per client**, table `rmm_client_remote_provider` (migration `0058_rmm_client_remote_provider`). No row means `mesh`. Change it with
  `RmmModule::remoteProviderSettings()->setClientProvider($admin, $clientId, 'mesh'|<id>|null)`: administrators only, a registered id only, the old and new value
  audited (`Remote Provider Changed`) before anything is written.
- **Feature flag** `remote_providers`, default **off**, set with the other remote switches (`RemoteActions::updateSettings(['features' => ['remote_providers' => true]])`).
  Any provider other than `mesh` is unusable while it is off. `mesh` is never gated by it.

## Fail closed

`RemoteProviderResolver::resolve()` is the only place a provider is chosen. It refuses, writes one `Remote Provider Denied` audit row, and throws
`RemoteProviderUnavailable` (code `provider_unavailable`) when:

- the stored id is not registered (an unknown id never falls back to Mesh), or
- the provider is not `mesh` and the `remote_providers` switch is off (or cannot be read).

Callers turn that into 409 `provider_unavailable` (launch) or 409 `{"ok":false,"error":"provider_unavailable","message":...}` (console redeem, after the code was consumed
and the gate passed, so it reveals nothing to a guesser). Nothing is launched, no console code is minted, no session row is written.

One deliberate exception: if the stored choice cannot be **read** (for example migration 0058 has not been applied yet) the client reads as `mesh`, which is the behaviour
before providers existed.

## Adding a provider

1. Implement `RemoteAccessProvider` (in your edition, or in Core for a built-in).
2. Register it before the first launch: `$module->remoteProviders()->registry()->register(new MyProvider(...));`.
3. Extend `RivetCore\Tests\Support\RemoteAccessProviderConformanceCase` (see `tests/Unit/Rmm/RemoteProvider/FakeRemoteProviderConformanceTest.php` and
   `tests/Integration/Rmm/RemoteProvider/MeshRemoteProviderConformanceTest.php`): implement `provider()`, `readyDevice()`, `notReadyDevice()`. It checks the id, every
   answer's shape, that refusals carry no grant, and that nothing throws for an unknown session.
4. Turn the `remote_providers` switch on and choose the provider for one client.

Not in this phase: the Rivet Console link is Mesh-only (a launch with `console: true` on a client whose provider is not `mesh` is refused, 409 `unsupported`); the Mesh
install job, node mapping and control client still live in the Mesh classes and `RemoteActions`; no provider other than `mesh` ships.
