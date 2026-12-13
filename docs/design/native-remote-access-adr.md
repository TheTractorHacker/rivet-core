# ADR: Native remote access as a provider behind a Core interface

Status: **Accepted 2026-12-07 (maintainer decisions above, recorded in "Decision" below).**
Supersedes: the draft ADR in the Phase 1 assessment (2026-12-07, not in the repo).
Related: [native-remote-access-threat-model.md](native-remote-access-threat-model.md), [native-remote-access-licences.md](native-remote-access-licences.md), docs/rmm/PROTOCOL.md, docs/rmm/EXECUTION_CONTEXTS.md.

Evidence labels: **[repo]** read in this repository, **[assessment]** stated in the Phase 1 assessment and not re-checked here, **[unverified]** reasoning or knowledge, not tested.

## Context

Remote desktop, terminal and file access go through a self-hosted MeshCentral server [repo: src/Rmm/Mesh/*, src/Rmm/Remote/*]. That brings a second server, a second agent, Mesh accounts and login cookies, and node mapping. Three consequences matter:

1. Mesh cannot honour a client session policy of `approve`. `RemoteSessionPolicy` treats `approve` as a refusal because Core cannot arrange the approval [repo: src/Rmm/Remote/RemoteSessionPolicy.php, ConsoleSessionService.php].
2. Core has no authoritative session evidence. Console events are recorded as "reported by console (unverified)" and Mesh relay logs live in Mesh [repo: ConsoleEventsService.php].
3. The endpoint agent (Go, no cgo, outbound HTTPS only, Ed25519-signed jobs, key pinned at enrollment) has no media plane: no screen capture, input injection, PTY or WebRTC [repo: endpoint-agent, PROTOCOL.md section 3.3 and 4].

Core already has most of the control plane: abilities `rmm.remote.launch` and `rmm.remote.manage`, per-client session policy, single-use redeem (`ConsoleRedeemService`), a session table, an events endpoint, rate limits, audit rows and a signed-job state machine.

## Options considered

| # | Option | Verdict |
|---|---|---|
| 1 | Keep Mesh, add a companion (consent and evidence through a Mesh plugin or sidecar) | Rejected. Still two agents and Mesh account/cookie plumbing; consent stays bolted on. |
| 2 | Native media plane in our agent behind a provider interface; Mesh stays a selectable provider | **Chosen.** |
| 3 | Native only, remove Mesh | Rejected. No fallback while native is unproven; customers use Mesh today; macOS reach is only via Mesh. |
| 4 | Adopt an open-source remote engine (RustDesk, Guacamole, Breeze) as the media plane | Rejected. Extra moving part and licence/control problems (Breeze is AGPL-3.0 with a commercial `ee/` directory [assessment]; others unchecked). Breeze is a design reference only; no code is copied. |

## Decision

Option 2. The maintainer decisions below are binding:

1. **Secure desktop.** Control of the lock screen, UAC prompt and sign-in screen is allowed only behind a separate ability `remote.secure_desktop` (full name `rmm.remote.secure_desktop`) AND a per-client opt-in (default off). Every such session and every secure-desktop attach is audited.
2. **Consent and step-up are policy, per organization and per client.** Consent mode is `allow`, `notify` or `approve`; per-session MFA step-up is on or off. Secure defaults: `approve` and MFA on. Administrators (`rmm.admin`) can edit these settings at instance level and per client; every change is audited with old and new values, written before the change is applied (no audit row, no change), and a refused change is audited too. This follows the existing `ExecPolicySettingsService` pattern [repo: docs/rmm/EXECUTION_CONTEXTS.md section 6]. A setting that cannot be read counts as the secure default.
3. **Viewer** is the existing Electron Rivet Console (GPL-3.0). Its installer is not code-signed today; SmartScreen warnings are accepted for now and SignPath Foundation signing is being applied for separately. No viewer rewrite (no Tauri) in this programme.
4. **Video**, in this order: (a) pure-Go tiles over a WebRTC data channel; (b) VP8 via libvpx in a SEPARATE helper process, so the agent stays no-cgo; (c) Windows Media Foundation hardware H.264. No bundled H.264 encoder (no x264, no self-built or bundled OpenH264).
5. **v1 OS scope:** Windows and Linux X11. Linux Wayland and macOS are out of v1. Server Core, Nano and headless hosts get terminal and files only.
6. **Relay:** coturn, with REST (time-limited HMAC) credentials. The sizing table and capacity model in the assessment (section 7.7) are estimates and must be load-tested before anything is promised to customers.
7. **MeshCentral stays a selectable provider and the default** until native passes the lab exit criteria (below). Nothing is removed.

### Staged delivery (from the assessment roadmap)

P0 docs (this change). P1 provider seam and Mesh wrapped as a provider, no behaviour change. P2 signalling, TURN profile, session table, lease, step-up hook, signed `remote_session` job. P3 native terminal and files. P4 Windows desktop view-only. P5 Windows input and clipboard. P6 secure desktop. P7 Linux X11. P8 audio and privacy. P10 pilot, then default where capable.

### Exit criteria before native can become the default (decision 7)

100 sessions on a staging TURN host without agent crashes; 24 h soak; consent and revocation proven by tests; a clean security review including the threat-model tests; antivirus allow-listing verified on at least two products; the Windows paths verified on real Windows machines (the helper, token and session code is UNVERIFIED on real Windows today [repo: endpoint-agent README, EXECUTION_CONTEXTS.md section 11]). These are the assessment's criteria [assessment]; the maintainer may tighten them.

## Provider interface contract

Namespace `RivetCore\Rmm\Remote`. Seven methods, each corresponding to a thing the Mesh implementation does today. Signatures are PHP-style and indicative; the exact types are fixed in P1. Semantics are the contract.

<!-- skip: interface sketch, not runnable -->
```php
interface RemoteProviderInterface
{
    public function id(): string;                                   // 'mesh' | 'native'  (a stable identifier, stored in the session row)

    // 1
    public function launch(Principal $who, Device $device, string $kind): SessionGrant;
    // 2
    public function redeem(RemoteSession $session): array;
    // 3
    public function capabilityOf(Device $device): RemoteCapabilities;
    // 4
    public function readiness(Device $device): Readiness;
    // 5
    public function installOnEnroll(EnrollmentToken $token): InstallerOptions;
    // 6
    public function endSession(RemoteSession $session, string $reason): EndResult;
    // 7
    public function evidence(RemoteSession $session): iterable;     // of EvidenceEvent
}
```

1. **`launch(who, device, kind): SessionGrant`.** `kind` is `desktop`, `terminal`, `terminal-ps` or `files` (the Console's existing kinds [repo: ConsoleLink.php:22]). Called only AFTER the shared gate has passed: ability, module and sub-switches, client scope (same-404 rule), client session policy, concurrency caps, step-up when the policy requires it. The provider MUST NOT re-implement or skip any of those. It creates provider-side state and returns a `SessionGrant` (session id, kind, effective mode, consent requirement, expiry). Mesh builds its login cookie material; native creates the `remote_sessions` row, the one-time code and the signed job. Must be idempotent per `(session id)`; failure leaves no live grant.
2. **`redeem(session): array`.** Called by `ConsoleRedeemService` after the single-use code is consumed and the gate has been re-run for the device's CURRENT client. Returns the provider block of the redeem response: `mesh{...}` for Mesh (unchanged shape), `webrtc{signal_url, token, session_id, ice_servers, expires_in}` for native, with the response top level gaining `provider`. TURN credentials are per session, HMAC-derived, 5 to 10 minute TTL. The Console refuses a response with neither a valid block. Additive wire change only; the Console link version stays 1.
3. **`capabilityOf(device): RemoteCapabilities`.** `{desktop, terminal, files, audio, privacy, secure_desktop, input}` booleans. Mesh derives them from node mapping; native from the agent's announced capability strings (`remote:native:desktop`, `remote:native:terminal`, `remote:native:files`, `remote:native:audio`, `remote:native:secure_desktop`). A capability the agent did not announce is false (strict, never assumed [repo: PROTOCOL.md section 3.2.1]). Reflects the agent's local `disable_remote` switch.
4. **`readiness(device): Readiness`.** `{ready: bool, reason: string}` with a user-presentable reason (for Mesh: node unmapped or Mesh unreachable; for native: agent offline, no `remote:native`, module sub-switch off). Cheap, no network call that can block a page render.
5. **`installOnEnroll(token): InstallerOptions`.** Mesh returns the Mesh agent block for the stamped installer; native returns none (it ships in our agent). Called at installer stamp time and must not change an installer that did not ask for the provider.
6. **`endSession(session, reason): EndResult`.** Native ends the session server-side at once (revokes the signalling token, cancels the signed job, tells the agent at the next lease renewal) and returns `ended`. Mesh cannot end a session it does not control and returns `not_supported`; the caller must treat that as "revoked for future redeems only" and show it. Idempotent. Called on technician logout, policy change, suspension (`rmm.exec.suspend`), lease failure and max-duration expiry.
7. **`evidence(session): iterable<EvidenceEvent>`.** Events with a **provenance** field: `core` (authoritative: start, end, consent decision as recorded by Core), `agent` (agent-signed with a per-session MAC, still labelled agent-reported), `console` (unverified, as today), `mesh` (relay logs, as available). Never fabricates a Core event for something only an agent reported.

Registry: `mesh` and `native`. Setting `remote_provider` (`auto`, `native`, `meshcentral`) globally with a per-client override. `auto` selects native only when the device announced `remote:native`, the sub-switch is on and `readiness()` is true; otherwise Mesh. While decision 7 stands, the shipped default is Mesh. Editions call only `launchRemote()` and never learn which provider ran.

Conformance: a provider test suite (P1) is run against both implementations and a fake provider; it asserts the gate is not bypassable (a provider whose `launch` is called without a passed gate fails the suite), `redeem` is single-use, and `endSession` is idempotent.

## Consequences

Positive: one agent for native customers; `approve` becomes real; Core-authoritative session audit; no Mesh account or cookie plumbing for native; Mesh can be retired later if ever wanted. All schema additions are additive and flags default off, so switching the sub-switch off returns to Mesh with no data loss.

Negative:
- We own a screen-capture and input-injection component that runs as SYSTEM on Windows. It is the highest-risk code in the product and needs its own review and a Windows lab.
- Antivirus and EDR friction (a SYSTEM service that records the screen and injects input resembles a RAT). Signing is needed; the Console installer is unsigned today and SmartScreen warnings are accepted for now (decision 3). This is a business risk, not a control.
- A coturn service to operate, and a signalling service (a small Go service, or long-poll HTTP in PHP; chosen in P2).
- Start latency of roughly 1 to 10 s because the agent learns of a job at check-in or within the 5 s long poll [repo: PROTOCOL.md section 3.3]. No always-on push channel in v1.
- Tile video over a data channel is bandwidth-heavy compared with VP8/H.264; acceptable as the first step, not the end state.
- Per-organization editable policy adds an admin surface that must itself be audited and protected (threat 15 in the threat model).
- Windows hardware H.264 (decision 4c) has an unresolved patent/licensing question; see the licence inventory. Maintainer decision 2026-12-07: do not wait for a legal opinion. It ships behind a feature flag that is off by default, uses only the encoder the operating system provides (no H.264 code of ours is bundled), and the residual patent risk is accepted by the maintainer. This is not legal advice; revisit if a vendor or licensing party objects.

Neutral: Mesh code moves behind the interface; both editions need a provider selector, status text, and the policy editor.

## What is explicitly not decided here

- Signalling transport (Go service versus PHP long-poll), decided in P2.
- coturn host placement and final sizing (load test first).
- Wayland and macOS (own projects).
- Recording of sessions (not proposed; would need its own decision).
