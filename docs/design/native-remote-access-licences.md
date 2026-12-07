# Native remote access: licence inventory

Status: Accepted 2026-12-07 with the ADR. Target: GPL-3.0 for RivetCore, the Rivet Console (GPL-3.0) and the agent. Not legal advice.

Labels. **VERIFIED (tool)**: reported by `go-licenses` on a real dependency graph today. **VERIFIED (read)**: confirmed by reading a source page today. **UNVERIFIED**: from general knowledge or from the Phase 1 assessment; re-check against the project's LICENSE file before adopting. Anything UNVERIFIED must be checked before the phase that adopts it.

## 1. The Go spike (done)

Method. A throwaway module outside the repo (`/home/sysadmin/scratch-native-p0`, not committed), Go 1.27.4 in a `golang:1.27.4` container (the version in endpoint-agent/go.mod), `go mod tidy`, then `go-licenses` v1.6.0 installed with `go install github.com/google/go-licenses@latest`. It imports the Pion modules we would use plus the candidate websocket, PTY, ConPTY, X11 and no-cgo-loader libraries, then ran `go-licenses report .` and `go-licenses check .` for GOOS=linux and GOOS=windows. `CGO_ENABLED=0 go build` succeeded for both targets with these imports. The containers were run with `--rm` and are gone.

Result: 30 third-party packages on Linux, 29 on Windows (the sets differ only in creack/pty and jezek/xgb on Linux, and UserExistsError/conpty on Windows). Every one resolved to an OSI permissive licence. `go-licenses check` with an allow-list of MIT, BSD-2-Clause, BSD-3-Clause, ISC and Apache-2.0 flagged only the throwaway module "spike" itself (no licence file, expected). There were warnings that `golang.org/x/sys` and `golang.org/x/crypto` contain assembly the tool cannot inspect for further dependencies; these are Go's own BSD-3-Clause files.

go-licenses output, sorted, columns module, licence (the Windows set; the Linux set is identical except as noted above):

```
github.com/UserExistsError/conpty        MIT          (windows only)
github.com/coder/websocket               ISC
github.com/creack/pty                    MIT          (linux only)
github.com/ebitengine/purego             Apache-2.0
github.com/google/uuid                   BSD-3-Clause
github.com/gorilla/websocket             BSD-2-Clause
github.com/jezek/xgb                     BSD-3-Clause (linux only)
github.com/pion/datachannel v1.6.4       MIT
github.com/pion/dtls/v3 v3.1.16          MIT
github.com/pion/ice/v4 v4.4.10           MIT
github.com/pion/interceptor v0.1.53      MIT
github.com/pion/logging v0.2.4           MIT
github.com/pion/mdns/v2 v2.2.2           MIT
github.com/pion/randutil v0.1.0          MIT
github.com/pion/rtcp v1.2.20             MIT
github.com/pion/rtp v1.10.6              MIT
github.com/pion/sctp v1.12.2             MIT
github.com/pion/sdp/v3 v3.0.20           MIT
github.com/pion/srtp/v3 v3.1.3           MIT
github.com/pion/stun/v3 v3.1.7           MIT
github.com/pion/stun/v4 v4.0.1           MIT
github.com/pion/transport/v4 v4.1.0      MIT
github.com/pion/transport/v5 v5.1.5      MIT
github.com/pion/turn/v4 v4.1.4           MIT
github.com/pion/turn/v5 v5.1.3           MIT
github.com/pion/webrtc/v4 v4.2.29        MIT
github.com/wlynxg/anet v0.0.5            BSD-3-Clause
golang.org/x/crypto v0.48.0              BSD-3-Clause
golang.org/x/net v0.50.0                 BSD-3-Clause
golang.org/x/sys v0.50.0                 BSD-3-Clause
golang.org/x/time/rate v0.14.0           BSD-3-Clause
spike                                    Unknown      (the throwaway module itself)
```

Notes from the spike.
- `go get` resolved `pion/webrtc/v4 v4.2.29`. Pion pulls two major versions of `transport`, `stun` and `turn` (v4 and v5 coexist in the graph). Harmless for licensing, relevant for binary size and for which major we pin; decide when P2 starts.
- `github.com/stretchr/testify` and `go.yaml.in/yaml/v3` were downloaded as test or indirect modules; they are not in the compiled package set go-licenses reports. Test-only deps do not ship. Re-run go-licenses on the real agent module after the first real use; the spike graph is not the final graph.
- **`github.com/pion/mediadevices` v0.10.1** (MIT) was tried and dropped: it compiles C (cgo headers appeared in the tool's warnings), which breaks the agent's no-cgo rule. Not used.
- The agent's current only dependency is `golang.org/x/sys` (BSD-3-Clause) [repo: endpoint-agent/go.mod].

## 2. Dependency table

Proposed GPL-3.0 compatibility: "Yes" means the licence permits inclusion in a GPL-3.0 combined work. Apache-2.0 is compatible with GPL-3.0 (not GPL-2.0-only), which matters only for purego.

| Dependency | Use | Licence | How verified | GPL-3.0 | Notes |
|---|---|---|---|---|---|
| pion/webrtc v4 and sub-modules (ice, dtls, srtp, sctp, rtp, rtcp, sdp, stun, turn, transport, interceptor, datachannel, logging, mdns, randutil) | WebRTC peer in the agent and in a Go signalling/test peer | MIT | VERIFIED (tool), versions above | Yes | Pure Go; no cgo in the compiled set (cgo-off build passed). |
| golang.org/x/sys, x/crypto, x/net, x/time | syscalls (Windows token/session/desktop APIs), crypto, net | BSD-3-Clause | VERIFIED (tool) | Yes | x/sys already used. |
| github.com/google/uuid, github.com/wlynxg/anet | Pion indirect deps | BSD-3-Clause | VERIFIED (tool) | Yes | |
| coder/websocket | Signalling socket (preferred) | ISC | VERIFIED (tool) | Yes | |
| gorilla/websocket | Signalling socket (alternative) | BSD-2-Clause | VERIFIED (tool) | Yes | Pick one; do not ship both. |
| UserExistsError/conpty | Windows ConPTY terminal | MIT | VERIFIED (tool) | Yes | Pure-Go syscalls; unproven on Windows by us. A thin in-house wrapper over x/sys is the fallback. |
| creack/pty | Linux PTY terminal | MIT | VERIFIED (tool) | Yes | cgo-off build passed on Linux. |
| jezek/xgb | Linux X11 capture and input in pure Go | BSD-3-Clause | VERIFIED (tool) | Yes | Maintenance state and XShm/XTest coverage UNVERIFIED (not assessed). |
| ebitengine/purego | Load a DLL or .so without cgo (only if a codec is loaded in-process; not planned, see libvpx) | Apache-2.0 | VERIFIED (tool) | Yes (GPL-3.0 only) | Not needed under decision 4 unless the helper design changes. |
| coturn | TURN/STUN relay, separate process and container | BSD-3-Clause | UNVERIFIED (the assessment could not read it on the coturn page; check coturn's `LICENSE` and the licences of the OpenSSL and libevent builds in the image) | Yes (separate program; mere aggregation) | Pin an image digest. OpenSSL 3 is Apache-2.0 [UNVERIFIED]. |
| libvpx (VP8) | Video encode in a SEPARATE helper process | BSD-3-Clause plus Google's patent grant | UNVERIFIED (knowledge); verify the LICENSE and PATENTS files of the exact release | Yes | Decision 4b. The helper is a C program and a separate binary, so the Go agent stays no-cgo. The helper binary is part of what we distribute, so its build, source offer and the notice file belong in the release procedure. |
| Windows Media Foundation hardware H.264 | Hardware encode via the OS | Part of Windows; no code of ours bundled | UNVERIFIED. Whether H.264 encode through the OS or a GPU vendor's MFT puts any patent obligation on us as a distributor is an open **legal question**; decision 4c does not bundle an encoder, which is the safe posture, but needs a legal opinion before it ships. | n/a (not distributed) | Decision 4c. Not before P5. |
| x264, any bundled or self-built OpenH264 | H.264 software encode | GPL-2.0-or-later (x264) / BSD-2-Clause (OpenH264 source) | UNVERIFIED | Compatible by licence; **excluded by decision 4** because of H.264 patent exposure | Do not add. |
| Opus | Audio (later phase) | BSD-3-Clause | UNVERIFIED | Yes | Only when audio is built (P8); Pion has Opus packetizers [assessment, UNVERIFIED]. |
| xterm.js (and its addons) | Terminal widget in the Console | MIT | UNVERIFIED here; the Console is stated to use it [assessment] | Yes | Re-check addon licences when added. |
| Electron | Viewer shell (Rivet Console) | MIT | UNVERIFIED | Yes | See note below. |
| Chromium (inside Electron) | WebRTC peer, `<video>`, canvas in the viewer | BSD-3-Clause for Chromium, plus many bundled third-party licences (LGPL FFmpeg parts, etc.) | UNVERIFIED | Yes with attribution | See note below. |
| Rivet Console itself | Viewer | GPL-3.0 | VERIFIED (read) via the assessment's reading of the repo landing page today [assessment] | n/a | Stated GPL-3.0. |
| Breeze (reference only) | Design reference | AGPL-3.0 core, commercial `ee/` directory | VERIFIED (read) on the repo landing page [assessment] | We copy nothing | Keep design notes, never code, from it. Any code from `ee/` is off limits. |
| Cisco OpenH264 prebuilt binary | Would be a legal route to H.264 | BSD-2-Clause code; Cisco binary distribution terms carry the patent licence | UNVERIFIED | Only for Cisco's own downloaded binaries | **Not used.** Listed so nobody re-adds it by accident; decision 4 says no bundled H.264 encoder. |
| noVNC, Tauri, kbinani/screenshot, go-vgo/robotgo, NVENC/AMF/QuickSync SDKs | Rejected alternatives | MPL-2.0, MIT or Apache-2.0, MIT, Apache-2.0, vendor terms | UNVERIFIED | n/a | Not used. robotgo and screenshot use cgo, so they are out for the agent regardless. |

### Electron and Chromium note

The Console already ships Electron, so no new licence enters the product for the viewer. Electron bundles Chromium and its own third-party notices file (`LICENSES.chromium.html`); a distributed Console must keep that file with the package. Chromium's WebRTC stack and codec set depend on how Electron is built; **whether the Electron build we ship has VP8 decode and H.264 decode enabled was not checked**. VP8 decode is expected in Chromium WebRTC [UNVERIFIED]; the first native video step is tiles on a canvas, which needs no codec. Electron's own installer licence screens are not part of this decision. Code signing of the Console is out of scope here (SignPath Foundation application under way, decision 3).

## 3. Anything incompatible with GPL-3.0

Nothing in the compiled Go set is incompatible. Specifically:

- All 30 verified packages are MIT, BSD-2/3, ISC or Apache-2.0. Apache-2.0 code (purego) can sit in a GPL-3.0 work; it could not in a GPL-2.0-only work, which RivetCore is not.
- The only licences flagged for avoidance are policy, not incompatibility: x264 (GPL, brings H.264 patent exposure) and any bundled or self-built H.264 encoder; Breeze `ee/` code (commercial); cgo-based screen libraries (break the no-cgo rule).
- **Accepted risk (maintainer, 2026-12-07):** the patent/licensing position of Windows Media Foundation H.264 (decision 4c) is not blocking. **Still unverified:** the coturn and libvpx licence files (UNVERIFIED above).

## 4. Actions before adoption

1. P2: re-run `go-licenses` against the real agent module after the first Pion import, and again at every Pion bump; make `go-licenses check --allowed_licenses=MIT,BSD-2-Clause,BSD-3-Clause,ISC,Apache-2.0` a CI step on the agent.
2. P2: read coturn's LICENSE and the image's package licences; record the digest and result here.
3. Before decision 4b work: read libvpx LICENSE and PATENTS for the pinned version; add the helper and its notices to the release procedure.
4. Decision 4c (Windows MF H.264): the maintainer decided on 2026-12-07 not to wait for a legal opinion. Ships behind an off-by-default flag, OS-provided encoder only; residual risk accepted by the maintainer. Not legal advice.
5. Before the Console ships native video: check the Electron build's codec set and ship its Chromium licence file.
