# RMM endpoint agent (Windows and Linux)

The endpoint agent of the RivetCore RMM module ([rivet-core issue #59](https://github.com/TheTractorHacker/rivet-core/issues/59), moved here from RivetIT, where it lived as `endpoint-agent/`;
history of the Go tree is preserved separately, see `docs/rmm/AGENT_BUILD.md`). The tree lives in this repository at `endpoint-agent/`, has its own CI
(`.github/workflows/endpoint-agent.yml`) and is released with tags `agent-v*` **of this repository**. Editions (RivetIT, RivetMSP) download the binaries from the
Core release and upload them to their server; they never build the agent. Product and identifier names (`rivetit-agent`, `RivetIT Agent`, `RIVETIT-EMBED-v1`, Go module `rivetit-agent`)
are kept on purpose: a self-updating agent replaces itself by name, so renaming them would break enrolled devices.

A single static Go binary (`rivetit-agent`, no CGO, no runtime) that runs as a Windows service or a Linux systemd service and:

- enrolls with a short-lived enrollment token and receives a unique per-device credential,
- reports inventory, health metrics and check results to the server (`/api/v1/agent_checkin`), together with its platform, architecture and capabilities,
- executes **signed** maintenance jobs (`powershell` on Windows, `shell` on Linux, `reboot`, `collect`) fetched from `/api/v1/agent_jobs`,
- updates itself from a **hash- and signature-verified** manifest, with automatic rollback,
- backs off cleanly when the server's RMM module is switched off (`503 module_disabled`),
- reads an existing MeshCentral agent's node id, and can OPTIONALLY install the MeshCentral agent from the customer's own Mesh server (opt-in, never bundled, never able to fail the install; see the MeshCentral section).

> **Read this first: verification status.** The Linux agent is verified by unit tests and an end-to-end run as root in an `ubuntu:24.04` container (details in
> `docs/rmm/AGENT_BUILD.md`), and the unit has run under a real systemd inside a privileged container; it has not yet run on a physical host. The Windows agent was built on Linux without any Windows host. The portable
> core (enrollment, transport, check-in/seq/buffering, job verification and state machine, updater, checks logic,
> redaction, CLI) is unit/integration-tested on Linux and exercised end-to-end against a fake server. The thin
> Windows layers were first **run on a real Windows 11 Pro machine (amd64) on 2026-10-14**: service and self-update, PowerShell jobs, the service and process
> tools, file transfer, the event-log reader and the checks all work there, and the run found and fixed eight defects (see [docs/rmm/WINDOWS_VERIFICATION.md](../docs/rmm/WINDOWS_VERIFICATION.md)).
> Still never executed: Windows Server, Windows on ARM (arm64), the MSI, the exe installer on a clean machine and the `disruptive` library scripts: see
> [What is Windows-only and UNVERIFIED](#what-is-windows-only-and-unverified). Pilot on a few real machines before a fleet rollout.

## Supported platforms

Product support target (to be confirmed by a Windows pilot, see above):

| OS | Architectures |
|---|---|
| Windows 10 21H2 and later | amd64, arm64 |
| Windows 11 | amd64, arm64 |
| Windows Server 2019 / 2022 / 2025 | amd64 (arm64 where Microsoft ships it) |

What the toolchain guarantees (verified against Go's own documentation, not guessed):

- The Go wiki *MinimumRequirements* page states: "For Go 1.21 and later: Windows 10 and higher or Windows Server 2016 and higher."
  The agent is built with Go 1.27.5, so the hard floor is Windows 10 / Server 2016. The product target above is intentionally narrower
  (Server 2016 is not claimed or tested).
- The Go 1.27 release notes (go.dev/doc/go1.27) list no Windows-specific changes or new minimum OS requirement; the only minimum-OS change
  in 1.27 is for macOS (13+), which this project does not build for.
- The produced PE files report subsystem version 10.0 (`file dist/*.exe`), consistent with the above.
- arm64 binaries target baseline ARMv8.0 (`GOARM64` default `v8.0`).

Linux (systemd), supported:

| Distribution family | Architectures | Package |
|---|---|---|
| Any systemd distribution with glibc or musl (static binary): Debian/Ubuntu, RHEL/Rocky/Alma/Fedora, SUSE, Arch | amd64, arm64 | tarball, `.deb`, `.rpm`, `install-linux.sh` |

macOS is not built (deferred). Linux specifics are in [Linux](#linux).

## Linux

**Install (root).** From the release tarball (`rivetit-agent-linux-<arch>.tar.gz` contains `rivetit-agent` and `install-linux.sh`) or with a package:

```
sudo ./install-linux.sh --server https://rmm.example.com --token-file /root/enroll.token [--ca ca.pem]      # plain agent + token
sudo ./install-linux.sh --binary ./rivetit-agent-sales                                                      # per-department stamped installer
sudo ./install-linux.sh --url https://mirror/rivetit-agent-linux-amd64 --sha256 <64 hex> --server ... --token-file ...
sudo ./install-linux.sh --fetch-installer --server https://rmm.example.com --token-file /root/enroll.token  # server must offer a Linux installer
sudo ./install-linux.sh --uninstall [--purge]
```

The script picks the CPU build, verifies the binary (SHA-256 for downloads, ELF header and CPU, and a `version` run), works on a private 0700 copy, and runs
`rivetit-agent setup --silent` (stamped installer) or `rivetit-agent install` (plain). `rivetit-agent install|setup|uninstall` can also be run directly as root
(`--no-service` installs and enrolls without creating the unit). The token is only read from `--token-file`, `RIVETIT_ENROLL_TOKEN` or the stamped payload, never from
a URL, and the script never puts it on a command line. Exit codes: the `setup` table below plus 64 (usage) and 65 (download/verify failure).

**Layout.**

| Item | Location |
|---|---|
| Binary | `/opt/rivetit-agent/rivetit-agent` (root, 0755; the previous version is kept as `.prev` after a self-update) |
| State (config, `device.token` 0600, buffers, `jobs.json`, `install.log`) | `/var/lib/rivetit-agent` (0700); override with `--state-dir` or `RIVETIT_AGENT_STATE_DIR` |
| Unit | `/etc/systemd/system/rivetit-agent.service` (written by `install`; `systemctl status rivetit-agent`, `journalctl -u rivetit-agent`) |

**The unit** runs as `User=root` on purpose (administrator-signed jobs run as root, like SYSTEM on Windows) with `Restart=always`, `RestartSec=10`, `KillMode=control-group`,
`StateDirectory=rivetit-agent` (mode 0700, default state dir only), `LimitCORE=0` and `LockPersonality=yes`. `ProtectSystem`, `NoNewPrivileges`, `PrivateTmp`, `ProtectHome` and
syscall filters are deliberately **not** set: they would silently break arbitrary maintenance jobs while giving a false impression of containment. The real protections are
the root-owned binary and unit, the 0700 state directory and the signed-job model. The exit code 75 after a self-update or rollback is simply restarted by systemd.

**Jobs.** Job type `shell`: the script is written to a 0700 file in a fresh 0700 temp directory and run as `bash <file>` (`sh` when bash is missing) in its own process group with
a minimal environment (`PATH`, `LANG`, `HOME`), `RIVETIT_JOB_PARAMS` holding the JSON params, a hard timeout (the whole tree is killed: a per-job cgroup, see Jobs below), the same output cap and redaction as on Windows,
and the file removed afterwards. The script never appears in argv (visible to all users in `/proc`) and is not fed through stdin (so `apt`/`ssh` cannot swallow it). A job type this OS cannot run
(`powershell` on Linux, `shell` on Windows) is reported `failed` with output beginning `unsupported_platform:` and nothing is executed.
Job type `python` (Linux, Python 3): the same file-in-a-private-directory model with `python3 -I -B -u <file>`; the capability `job:python` is announced only when `python3` is installed.
**Parameters** (the signed `params` object) reach a script as `RIVETIT_JOB_PARAMS` (the JSON), one environment variable `RIVETIT_PARAM_<name>` per scalar value (byte for byte), and,
for a lower-case name that is not a reserved word (`path`, `home`, `if`, `error`, ...), a script variable of the same name defined by a few generated lines at the top of the script.
A string is NEVER written into those lines (the generated code reads it from the environment: `name="${RIVETIT_PARAM_name-}"` in bash, `$name=$env:RIVETIT_PARAM_name` in PowerShell,
`os.environ` in Python), so no quoting rule exists to get wrong; an integer or boolean is re-formatted from its parsed value (digits, `true`/`false`, `True`/`False`). A value with a NUL byte
or more than 20 parameters is not exposed. On Windows `$Params` (the parsed JSON) stays as before; the PowerShell path runs with Windows PowerShell 5.1 in CI, not as SYSTEM
through the service. `reboot` uses a transient systemd timer
(`systemd-run --on-active=Ns systemctl reboot`, which survives an agent restart) and falls back to `shutdown -r +N`.

**Inventory and metrics** (all from `/proc`, `/sys`, `statfs`, no helper programs): `/etc/os-release`, CPU model (`/proc/cpuinfo`, device tree on ARM boards), memory, mounted block
file systems (bind mounts of one device counted once, `\040`-escaped paths decoded), non-virtual network interfaces (loopback, docker, veth, bridges excluded from the rate counters),
uptime, logged-in users (`/var/run/utmp`), manufacturer/model/serial from `/sys/class/dmi/id` with fallbacks (board and chassis serial, device tree) and placeholders such as
"To Be Filled By O.E.M." turned into `null`, `/etc/machine-id`, pending reboot (`/var/run/reboot-required` with its package list, `needs-restarting -r` where installed).
Checks: `service` (`systemctl show`: active state and enablement), `disk`, `pending_reboot`, `script` (signed, same runner as jobs).

**Updates.** The same signed-manifest flow as Windows: download to `rivetit-agent.new`, size/SHA-256/ed25519 checks, ELF machine check, `selftest`, permission bits copied from the
installed binary, atomic `rename` swap (a running executable can be renamed on Linux), exit 75, systemd restarts the new binary, probation (health deadline / 3 start attempts) with
automatic rollback to `.prev`.

**MSI (1.0.0-rc.16).** `make msi VERSION=X` builds a Windows Installer template for windows/amd64 on Linux (`packaging/msi`); the server appends the per-client payload to a copy of it and the package runs `rivetit-agent.exe setup --silent --from-msi --payload-from "[OriginalDatabase]"`. Public properties `SERVER`, `ENROLL_TOKEN`, `ENROLL_TOKEN_FILE`, `CA_PEM_FILE` replace the payload for managed deployment; `REMOVE_MESHAGENT=1` also removes the Mesh agent on uninstall. No arm64 MSI (wixl cannot build it). **Never run on Windows**; see `docs/rmm/MSI_VERIFY.md`.

**Packages.** `make packages VERSION=X` builds `.deb` and `.rpm` for amd64 and arm64 with nfpm in Docker (`packaging/nfpm.yaml`). They install the binary only; enrolling is still
`rivetit-agent install ...`. Removal stops and disables the unit and deletes the unit file; `purge` also deletes the state directory.

**Policies.** The agent announces the capability `policies`. When the server offers the feature (`features` contains `policies`) it also sends `config.policy {version, applied, features}`; the checks and intervals that policy produced are already in the ordinary config fields. The agent keeps the block in its state, shows it in `status` and, as a second line behind the server, does not run script checks or any check when the policy's `script_checks` / `checks` toggle is false. A response without the block clears it.

**Check-in additions.** Every check-in carries `platform` (`windows|linux`), `arch` and `capabilities` (`job:shell`, `check:disk`, `policies`, ...). They are additive: servers that do not know them ignore
them. Agents older than 0.1.0-beta.2 never send them.

**Server switched off.** On `503` with code `module_disabled` (or `feature_disabled`) the agent keeps its credential, the in-flight check-in and the ring buffer, does not count it as a failure,
polls no jobs and no updates, and waits the server's `Retry-After` (floor 15 min, 24 h cap; without a header 15 min doubling per consecutive answer) with +/-20 % jitter, logging the state at most once an hour.
A `403` from a server that predates the switch keeps the old handling. Check-in intervals carry +/-10 % jitter so a fleet does not synchronise.

## Architecture

```
main.go / cmd_*.go           CLI: run install uninstall enroll rotate status version selftest
internal/agent               orchestration: enroll, sample + check-in loop, jobs poll, update, dormant state
internal/api                 wire types, HTTPS client (TLS verify, SPKI pin, caps, no redirects), backoff/jitter, Retry-After
internal/store               config.json, state.json, device token (DPAPI/0600), atomic writes, cross-process lock
internal/buffer              bounded on-disk ring of unacknowledged samples
internal/collect             Platform interface; Collector (null-never-zero), checks; collector_windows.go / collector_linux.go
internal/jobs                canonical JSON + ed25519 verify, durable job state, executor, bounded exec, redaction
internal/update              version rules, download+verify, stage/swap/rollback, probation (health check)
internal/svc                 Windows service wrapper (service_windows.go) / stubs
internal/logx                size-rotated log file
e2e/fakeserver, e2e/run_e2e.sh   contract-shaped test server and the end-to-end harness
scripts/install-windows.ps1  unattended deployment script (GPO / Intune / RMM)
```

Loop (one goroutine; jobs run on separate workers):

1. Every `collect_interval_s` (default 60 s): sample metrics + run due checks, append the sample to the on-disk ring.
2. Every `next_check_in_s` (default 300 s, server-controlled, clamped 10 s - 1 h): build **one** request from the newest sample
   (+ up to 100 older unacknowledged samples as `buffered`, oldest first), allocate `seq`, persist the exact request body, send it.
   On any failure the identical bytes (same `seq`) are re-sent after backoff; the ring keeps filling (bounded) meanwhile.
3. On success: drop the acknowledged samples, apply server config (checks, intervals), poll `agent_jobs` when `jobs_pending > 0`
   (plus a safety poll every 10th check-in), consider the update manifest.

### Identity and enrollment

- `install_id` (UUIDv4) is generated once, stored in `state.json`, and can never be overwritten by later code paths.
- `machine_guid` = `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`; serial/manufacturer/model from one bounded
  `Get-CimInstance Win32_BIOS/Win32_ComputerSystem` call (fixed text, 25 s cap, cached); MACs from the OS interface list.
  Anything that cannot be determined is `null`; placeholder values such as "To be filled by O.E.M." are treated as unknown.
- Re-enrolling (`rotate`/`enroll`/`install --token`) sends the **same** `install_id`, replaces the device credential and keeps `seq`.
- `status` = `pending_approval` / `ambiguous`: the credential is stored, the agent checks in at a low rate (>= 300 s) and `rivetit-agent status`
  explains what an administrator must do. `linked` = normal rates.
- **Revoked** (`401` with `code: revoked`, on check-in, jobs poll or job report): job execution is halted (running jobs are killed),
  the device token is overwritten and deleted, the local ring/in-flight data are dropped, `state.json` records `dormant`, a single clear
  ERROR is logged, and the agent makes **no further network calls** (it re-reads local state once a minute so a human `enroll` revives it).
- `invalid_token`/`expired` on a device credential: logged, long backoff, credential **not** wiped (it may be a server-side glitch);
  re-enroll with a new token.

## Build

```
make vet test                       # go vet (linux + windows/amd64 + windows/arm64) and go test -race ./...
make build VERSION=1.0.0            # dist/rivetit-agent-windows-{amd64,arm64}.exe and dist/rivetit-agent-linux-{amd64,arm64}
make tarballs                       # reproducible dist/rivetit-agent-linux-<arch>.tar.gz (binary + install-linux.sh)
make dist VERSION=0.1.0             # clean dist/: Windows exes, Linux binaries, tarballs, install-linux.sh and SHA256SUMS (what CI builds)
make packages VERSION=0.1.0         # .deb/.rpm in dist/packages/ (nfpm in Docker; added to SHA256SUMS after `make dist`)
make msi VERSION=0.1.0              # dist/rivetit-agent-windows-amd64.msi (msitools wixl in Docker, built twice and compared; then `make checksums`)
make checksums                      # dist/SHA256SUMS only
make syso                           # regenerate rsrc_windows_*.syso (needs goversioninfo; see winres/gen.sh)
make fuzz                           # FuzzCanonical (job canonical JSON/signature path), FuzzDecoders (check-in/jobs/enroll decoders)
make e2e                            # self-contained end-to-end run against e2e/fakeserver (Linux, unprivileged)
./e2e/run_linux_container_e2e.sh    # Linux end-to-end as root in ubuntu:24.04 (install script, unit, update swap, offline buffering, module_disabled); needs Docker only
./e2e/run_linux_systemd_e2e.sh      # optional: the same unit under a REAL systemd (privileged container; run the previous script first)
```

No Go on the host? Everything runs in Docker: `docker run --rm -v "$PWD":/src -w /src golang:1.27.5 make vet test dist VERSION=...` (see `docs/rmm/AGENT_BUILD.md`).

Needs Go >= the version in `go.mod` (built and tested with 1.27.5) and network access for `golang.org/x/sys` on first build
(`go.sum` is committed). Only one third-party module is used: `golang.org/x/sys` (Windows registry/service/DPAPI/ACL APIs).
If your network does TLS inspection, point `SSL_CERT_FILE` at a bundle that includes the inspection CA for `go mod download`.

**Reproducible build notes.** `-trimpath -buildvcs=false`, `CGO_ENABLED=0`, version/commit injected with `-ldflags -X`, `-s -w` stripping,
no timestamps. Two builds with the same Go toolchain, source and `VERSION`/`COMMIT` produced byte-identical Windows executables on this machine
(checked with `sha256sum`). Pin the toolchain version in your release pipeline; a different Go version produces different bytes.

**CI.** `.github/workflows/endpoint-agent.yml` (repository root) runs vet, `go test -race`, a short fuzz, the fake-server e2e and the `make dist` builds on every push/PR touching
`endpoint-agent/`, checks a second `make dist` is byte-identical, builds the packages, runs the Linux container e2e, uploads the artifacts for 30 days, and on tags `agent-v*` attaches them to a GitHub Release of this repository. Its Authenticode step is present but disabled.

**Signing (documented, NOT performed here).** Authenticode-sign the Windows executables in your release pipeline *before* computing the
checksums/ed25519 signature, e.g.:

```
signtool sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com /a dist\rivetit-agent-windows-amd64.exe
signtool verify /pa /v dist\rivetit-agent-windows-amd64.exe
```

`install-windows.ps1 -RequireSignature` refuses an exe without a valid Authenticode signature. **Self-update artifacts are authenticated
by the instance ed25519 key, not by Authenticode** (see Updates). Unsigned binaries trigger SmartScreen/EDR reputation friction;
code signing is strongly recommended before production.

## Install, uninstall, retirement

### Install (Windows, run as Administrator/SYSTEM)

```
set RIVETIT_ENROLL_TOKEN=<short-lived token>
rivetit-agent.exe install --server https://rivetit.example.com [--ca internal-ca.pem] [--pin-spki <hex sha256 of server SPKI>] [--department "Sales"]
```

`install` is unattended and idempotent: it saves the config (CA is copied into the protected state dir), enrolls (skipped when already
enrolled and no new token is given), copies the binary to `%ProgramFiles%\RivetIT\Agent\rivetit-agent.exe`, creates/updates the
service `RivetITAgent` ("RivetIT Agent", LocalSystem, automatic delayed start), sets recovery actions (restart after 5 s / 30 s / 60 s,
reset after 24 h, also on non-crash exits so update restarts work), and starts it.
If the machine is offline during install the one-shot enrollment token is kept (DPAPI-protected) and the service finishes enrollment,
deleting the token afterwards. A *rejected* token (invalid/expired) fails the install with exit code 3.
Prefer `RIVETIT_ENROLL_TOKEN` or `--token-file` over `--token` (command lines are visible to other processes).

`scripts/install-windows.ps1` wraps this for GPO / Intune / RMM: picks the right architecture, downloads over TLS, **verifies the SHA-256**
(required parameter) and optionally the Authenticode signature before running anything, passes the token through the environment, and
cleans up. MSI packaging is a documented follow-up; the script approach needs no WiX.

### Self-installing per-department installer

A RivetIT administrator downloads `rivetit-agent-<department>.exe` from the server. It is the same agent exe with a small payload appended by the
server at download time; double-clicking it (or running it from a GPO/Intune/RMM task) installs the agent for that department with no
arguments to type. `install --server --token` and `scripts/install-windows.ps1` keep working and share the same code path (`performInstall`).

**File format (fixed contract, `internal/embed`).**

```
stamped_exe = <original exe bytes> || payload || footer
payload     = UTF-8 JSON, at most 16384 bytes:
              {"version":1,"installer_id":"<uuid>","server_url":"https://host[/prefix]","enrollment_token":"rvte1.<selector>.<secret>",
               "department":"<name>","ca_pem":null|"<PEM text>","created_at":"RFC3339 UTC","expires_at":"RFC3339 UTC"}
footer      = 52 bytes: uint32 big-endian payload length || 32-byte raw SHA-256 of the payload || 16 ASCII bytes "RIVETIT-EMBED-v1"
```

The agent reads only the **last 52 bytes** of its own exe (`os.Executable()`), checks the magic, bounds the length (`<= 16384` and `<= file size - 52`),
verifies the SHA-256, then validates the JSON strictly: `version == 1`, `installer_id` a UUID, `server_url` `https` only (plain `http` to loopback only in
`-tags agenttest` builds), no userinfo/query/fragment, token shape `rvte1.<selector>.<secret>`, department 1-255 characters without control characters,
`ca_pem` (when present) only valid PEM certificates, `created_at`/`expires_at` RFC3339 with expiry after creation. Unknown fields are ignored. An expired
payload is a specific error. Bytes appended after the footer (for example by a tool that re-signs the file) make the file read as "not stamped". The server's
shared test vectors (`tests/fixtures/agent_installer_trailer_vectors.json`, copied to `internal/embed/testdata/`) run in `go test`; `FuzzEmbedded` fuzzes the parser.
The enrollment token is never printed or logged: `Payload.String()` redacts it, error values never contain payload text, and every log line passes through a
`rvte1.*` scrubber.

**Commands and exit codes.**

```
rivetit-agent.exe                 # no arguments: runs setup when a payload is present (double-click), prints help otherwise
rivetit-agent.exe setup [--silent] [--state-dir D] [--install-dir D] [--no-service]
```

| Exit | Meaning |
|---|---|
| 0 | installed and enrolled (or already enrolled on this server: identity kept) |
| 2 | embedded configuration missing, invalid or expired (also bad flags) |
| 3 | the server rejected the token (invalid, expired or used up); nothing is installed |
| 4 | network/transient: the agent **is installed and running**, enrollment is pending (the one-shot token is kept DPAPI-protected and the service retries); re-running is safe |
| 5 | install or service failure (or enrollment failed locally) |
| 6 | not elevated and cannot elevate |

`--silent` never shows UI, never relaunches and reports only through the exit code and the log: run it elevated (GPO startup script, Intune, RMM run as SYSTEM).
Interactive runs print short progress text and end with a MessageBox (success or failure, with the log path; the token is never shown).
`--no-service` skips service registration and the Add/Remove Programs entry (tests and e2e). The Linux default install directory is `/opt/rivetit-agent`; pass `--install-dir` to stage elsewhere (non-root test runs also need `RIVETIT_AGENT_ALLOW_NONROOT=1`).

**Elevation.** The manifest says `asInvoker`, so the service (SYSTEM), the CLI and the updater's selftest are unaffected. When `setup` (or `uninstall`)
runs without elevation on Windows it validates the payload first (a bad installer fails before any prompt), then relaunches itself with
`ShellExecuteEx` verb `runas`, waits and returns the child's exit code. The child command line is rebuilt from the *parsed* options only
(allowlist: `setup --elevated [--no-service] [--no-mesh-agent]`; `uninstall --elevated [--purge] [--remove-meshagent]`), each argument quoted with CommandLineToArgvW rules.
`--silent` is never forwarded, `--elevated` stops a child that is still not elevated from relaunching again (exit 6), and a custom `--state-dir`/`--install-dir`
is refused with exit 6 unless the process is already elevated, so an unelevated user cannot aim an administrator-approved process at a path of their choosing.

**What setup leaves behind.** `%ProgramData%\RivetIT\Agent\` (config, `ca.pem` when embedded, device credential DPAPI-protected, `install.log`, `agent.log`),
`%ProgramFiles%\RivetIT\Agent\rivetit-agent.exe`, the `RivetITAgent` service, and an Add/Remove Programs entry
(`HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\RivetITAgent`: DisplayName, DisplayVersion, Publisher, InstallLocation, DisplayIcon,
`UninstallString` = `"...\rivetit-agent.exe" uninstall`, NoModify, NoRepair). `uninstall` removes the entry (and elevates itself, because Add/Remove Programs starts
it unelevated). `install.log` is redacted and rotated at 1 MiB. Not-elevated runs and payload errors detected before elevation cannot write it (only the console and
MessageBox show the reason).

**Idempotence.** Running the same installer twice upgrades the binary (old one kept as `.old` until the next run) and keeps the device identity: a device that is already
enrolled on the same server skips the enrollment exchange (a used-up one-shot token would otherwise fail the re-run).

**The installed copy never contains the token.** `setup` copies only the original exe bytes (everything before the payload) to the program directory through a
temporary file, verifies the result is exactly that length and carries no footer, and refuses to install a copy that still does (or to run from an installed path
that is itself stamped). Nothing has to be overwritten because the token is never written there. **The downloaded installer is different:** a stamped exe left in
Downloads (or on a share, or attached to a ticket) still contains the enrollment token until it expires or is used up. Treat the file as a credential, use short lifetimes
and limited uses when creating the token on the server, and delete the installer after the rollout. `setup` does not delete itself.

**Signing caveat.** The server appends the payload to the exe after any Authenticode signature, so the signature covers the original bytes only; some
tools and policies (for example the Windows `EnableCertPaddingCheck` strictness) treat data after the signature as tampering. Test that on a pilot before relying on signing.

**TEST/DEV ONLY stamp tool.** `go build -tags devtools` adds `rivetit-agent stamp --in EXE --out F --server U --token T --department D [--ca PEM] [--ttl 1h]`. It is compiled
out of every `make dist` / CI release build. `e2e/run_e2e.sh` uses it to stamp the Linux binary and run `setup --silent --no-service` against the fake server
(enrollment, strip-token, idempotence, exit 2 for an unstamped exe); set `RIVETIT_E2E_STAMPED_TOKEN` to repeat that against a real scratch server.

**Windows-only and UNVERIFIED** (compiled and vetted for windows/amd64 and windows/arm64, **never run on Windows**): the `ShellExecuteEx` relaunch and exit-code
propagation (`elevate_windows.go`), the MessageBox, the Add/Remove Programs registry writes (`arp_windows.go`), the manifest/version resources (`rsrc_windows_*.syso`: the Go linker
accepted them and the strings are present in the PE, but no Windows loader has read them), UAC behaviour with a double-clicked exe, and the service/DPAPI parts described elsewhere. The
Linux-tested portion is everything else: payload parsing, the install flow, exit codes, idempotence, the strip-token copy and argument quoting.

### Uninstall and retirement ownership policy

| Thing | `uninstall` | `uninstall --purge` | `uninstall --remove-meshagent` |
|---|---|---|---|
| RivetIT agent service + binaries | removed | removed | removed |
| Local state (`%ProgramData%\RivetIT\Agent`: config, token, buffers) | **kept** | deleted | kept (unless `--purge`) |
| Separately managed MeshCentral agent | **untouched** | untouched | removed via its own uninstaller (explicit opt-in only) |
| Other RMM / AV / EDR / backup agents | never touched | never touched | never touched |

Device retirement in RivetIT is a **server-side** operation: it should revoke the device credential (the next check-in gets
`401 revoked` and the agent goes dormant), cancel pending jobs for the device, and stop monitoring. The agent does not call the server
on uninstall. Uninstalling the agent without retiring the device in RivetIT leaves a device that simply stops checking in (it will show
stale/offline).
`uninstall` stops the service, deletes it, removes `.prev/.new/.failed/.old` leftovers and the binary; because the running exe cannot delete
itself, a detached `cmd.exe` removes it a few seconds after exit.

### Coexistence

The agent does not install, configure, update or remove any other RMM, antivirus/EDR or backup software, and has no
code path that does so. The only actions on another product are the two explicit MeshCentral opt-ins: installing the Mesh agent from the customer's own Mesh server (stamped-installer option or `--install-mesh-agent`) and `--remove-meshagent`. Default schedule: one HTTPS request
every 5 minutes plus a 60 s local sample; checks default to 5 minutes. Heavy collectors (WMI/CIM) run at most once per process life
for static data. Add the agent exe/service to your EDR allow-listing by publisher (after signing) rather than path.

## Files and configuration

State directory: `/var/lib/rivetit-agent` on Linux (0700); `%ProgramData%\RivetIT\Agent` on Windows (protected DACL: SYSTEM + Administrators full control, inheritance removed).
On Linux the default is `/var/lib/rivetit-agent` (override with `--state-dir DIR` or `RIVETIT_AGENT_STATE_DIR`); directory `0700`, files `0600`.

| File | Contents |
|---|---|
| `config.json` | operator config (also `disable_change`, `change_extra_roots`): `server_url`, `ca_file`, `pin_spki_sha256`, `department`, `mesh_node_id` (override), `max_concurrent_jobs` (default 1), `disable_jobs`, `disable_script_checks`, `disable_update`, `require_signed_config`, `allow_unsigned_checks` (undo the learned signed-checks rule), `checks_block_private` (network checks also refuse loopback and private addresses), `update_hosts`, `buffer_max_samples` (100), `buffer_max_bytes` (1 MiB), `software_store_apps` (Windows: also list Microsoft Store apps in the software inventory; default off), `windows_exec_contexts` (Windows: turn on the execution contexts other than System, `restricted` and `current_user`, which are Windows-unverified; default off; read at start; ignored on Linux) |
| `state.json` | `install_id`, `device_id`, status, `seq`, pinned `signing_public_key`, server config (checks/intervals), last check-in/error, update failure |
| `device.token` | the device credential: `v1:dpapi:<base64>` on Windows (`CryptProtectData`, machine scope + entropy), `v1:plain:<token>` `0600` on Linux |
| `enroll.token` | one-shot enrollment token, only between an offline install and the first successful enrollment |
| `inflight.json` | the exact unacknowledged check-in (replayed byte for byte with the same `seq`) |
| `buffer.json` | bounded ring of unacknowledged samples |
| `jobs.json` | durable job table (`job_id`, attempt, state, reason, unreported terminal output) |
| `update.json` | update probation state |
| `software.json` | the installed-software list the server last acknowledged (software inventory, PROTOCOL 3.2.1); re-hashed against `state.json` on load, a mismatch means "send a full list" |
| `agent.log`, `agent.log.1` | service log (5 MiB x 2, rotated); no secrets or job output are logged |
| `restricted.secret` | Windows only, with `windows_exec_contexts`: the password of the local account `RivetRestricted` the restricted execution context runs jobs as, `v1:dpapi:<base64>` like `device.token`; never logged |

Local kill switches (set in `config.json` by an administrator of the endpoint): `disable_jobs` (never execute server jobs) and
`disable_script_checks`, plus (RMM Phases 6 and 8) `disable_remote` (the service, process and file tools fail with `disabled_locally`, and the agent stops announcing
`remote:*` and `job:svc_*`, `job:proc_*`, `job:file_*`) `disable_software` (software_detect and software_install fail with `disabled_locally`; `software:detect`, `software:install` and `job:software_*` are not announced), `disable_patching` (patch_scan, patch_install and patch_configure fail with `disabled_locally`; `patch:scan`, `patch:install`, `patch:configure` and `job:patch_*` are not announced) and `disable_logs` (never collect or ship logs; `logs:collect` and `logs:presets` are not announced) and `disable_instant` (no waiting connection for instant job delivery; `instant:jobs` is not announced) and `disable_change` (never watch the registry, files, groups or tasks, and forget what was kept; `change:monitor` is not announced). `change_extra_roots` (a list of absolute folders) adds file roots a signed change-monitoring file watch may read; the server can never widen that list and an extra root never unlocks a credential file. `disable_update` stops self-update entirely, and `require_signed_config` refuses unsigned check definitions and log configurations even from a server that does not sign them.

**Monitoring-only profile.** A device that must never run anything the server sends needs THREE switches together: `disable_jobs` alone still lets the
server (or anyone holding its signing key) replace the agent binary through self-update and run script checks (red team 2026-11-21, Chain C). Set:

```json
{ "disable_jobs": true, "disable_script_checks": true, "disable_update": true }
```

(merged into the existing `config.json`, then restart the service), and add `"require_signed_config": true` so injected unsigned http/port checks are
refused too. Such a device is updated by hand (reinstall or package upgrade). Every other switch above only narrows what `disable_jobs` already blocks.

**Trust anchors of a build.** `rivetit-agent version --trust` prints `release_keys=<n> trust_keys=<m> release_build=<true|false>`: how many offline
release public keys (`RELEASE_KEYS`, CORE-DS-26) and installer trust keys (`TRUST_KEYS`, CORE-DS-20) the binary has compiled in, and whether it is a
release-stamped build. A release build with `release_keys=0` refuses every self-update. Key generation, rotation and the release gate:
[docs/rmm/AGENT_BUILD.md](../docs/rmm/AGENT_BUILD.md), "Release signing key".

## Patch management (RMM Phase 4)

Two job types, `patch_scan` and `patch_install`, announced as `patch:scan` / `patch:install` (and `job:patch_*`) on Windows and Linux; `disable_patching` in
`config.json` withdraws both. The agent never reboots: it reports `reboot_required` and the server queues a separate, confirmed `reboot` job.

- Windows runs the two fixed scripts `internal/patch/scripts/scan.ps1` (strictly read-only) and `install.ps1` through the same safe path as a `powershell` job
  (`-EncodedCommand`, job environment). Filters travel as `RIVETIT_PATCH_*` environment variables, never in script text. `scan.ps1` also works standalone as a
  plain `powershell` job. The Go side validates and re-encodes the one JSON line the script prints.
- Linux finds apt, dnf, yum or zypper at a fixed absolute path and starts it from an argument list (`--` before every package name). A simulation always runs
  first; a transaction that would remove packages is skipped. Locks are reported as `locked`, never broken.
- Ids are re-validated agent-side: Windows UpdateID GUIDs (lower case) or Linux package ids; unknown parameters, duplicates, more than 40 ids or 1000 characters
  are refused before any command runs.

## Software deployment (RMM Phase 5)

Two job types, `software_detect` (read only) and `software_install` (install or remove one package), announced as `software:detect` / `software:install` (and `job:software_*`) on Windows and Linux; `disable_software` in
`config.json` withdraws both. Code: `internal/deploy`. The parameters are strict allow-lists, checked again here, and replayed against the shared vectors
`testdata/vectors/agent_software_deploy_vectors.json` (the agent must be exactly as strict as the file). The agent never reboots: it reports `reboot_required`.

- Linux drives apt or dnf/yum from the machine's own configured repositories only: a fixed absolute path, an argument list, `--` before the package name, a simulation first (a
  transaction that would remove another package is refused), never `--allow-unauthenticated`, `--force-yes`, `--nogpgcheck`, a URL, a file path, purge or autoremove (a test asserts it over every command built). Locks are reported as `locked`, never broken. zypper is not supported.
- Windows (MSI and EXE): downloads over https only from the host the signed job names (a redirect to another host or to http is refused), reads at most `size` bytes, stages into a fresh private
  directory under the agent's state folder (0700, file 0600, fixed name, removed afterwards whatever happens), runs the file only if its SHA-256 equals the pin (checked again just before it runs),
  starts `msiexec /i|/x ... /qn /norestart` or the exe from an argument list (no shell), maps exit codes 3010 and 1641 to `needs_reboot` and 1618 to `locked`, and verifies by detection afterwards.
- Detection: Linux `dpkg-query` or `rpm -q`; Windows the Uninstall registry keys (64 and 32 bit views) by MSI product code or exact display name; a minimum version compares dotted numbers with epoch, `~` and release suffixes.
- **Windows has never been run on a real machine.** The Windows flow is unit-tested on Linux with a fake registry, a fake runner and a local TLS server. Linux apt is proven end to end by `e2e/run_software_proof.sh`.

## Monitoring and checks

Metrics: `cpu_pct` (delta of GetSystemTimes), `mem_pct` (GlobalMemoryStatusEx), `disk[].used_pct` (GetDiskFreeSpaceEx, fixed drives),
`net_rx_bps`/`net_tx_bps` (IP Helper `GetIfEntry2` octet deltas, **bits** per second). A metric that cannot be collected, or whose
rate needs a previous sample or hit a counter reset, is `null` — never `0`. Every collector call has a hard timeout (15 s; a hung
collector is abandoned and further calls fail fast until it returns, so goroutines cannot pile up).

Checks come from the server config (`config.checks[]`: `key`, `type`, `params`, `interval_s`, default 300 s, min 30 s). The latest result of
every check is included in every check-in. A failing collector gives `unknown`, not a crash or a fake `ok`.

| type | params | result |
|---|---|---|
| `service` | `name`, `expected` (default `running`), optional `startup` | ok / fail (wrong state or missing service) / warn (startup mismatch) |
| `disk` | optional `mount` (all fixed disks when omitted), `warn_free_pct`, `fail_free_pct`, `warn_free_gb`, `fail_free_gb` (defaults 20% / 10% free) | worst matching mount |
| `pending_reboot` | none | warn when CBS `RebootPending`, WU `RebootRequired` or `PendingFileRenameOperations` is set |
| `script` | `script`, `timeout_s` (<= 120, default 30), `max_output_bytes` (<= 4096) | exit 0 ok, 1 warn, other fail, timeout/launch error unknown |
| `cpu` | `window_s` (1-30, default 3), `warn_pct` 90, `fail_pct` 98 | busy percent over the window; `value` = percent |
| `memory` | `metric` (`mem_used_pct`, `swap_used_pct` and `psi_some_avg10` on Linux), `warn_pct` 85, `fail_pct` 95 | `value` = percent |
| `process` | `name`, `min_count` (default 1), `max_count` (0 = no maximum) | fail outside the count range; `value` = count (Linux: `/proc/*/comm`, Windows: `tasklist`) |
| `port` | `host`, `port`, `timeout_ms` (3000), `warn_ms` | TCP connect from the device; fail when it does not connect; `value` = connect ms |
| `ping` | `host`, `count` (3), `timeout_ms`, `warn_ms`, `fail_ms`, `warn_loss_pct` (1), `fail_loss_pct` (100) | system `ping` output parsed (iputils, busybox, Windows); `value` = average ms |
| `http` | `url`, `method`, `expect_min`/`expect_max` (200-399), `timeout_ms`, `warn_ms`, `contains`, `verify_tls` (true), `follow_redirects`, `cert_warn_days` (14), `cert_fail_days` (3) | status, latency, text and the server certificate's days left; the detail never shows the query string; `value` = ms |
| `cert` | exactly one of `paths` (files or directories of PEM/DER certificates), `store` (Windows, `LocalMachine\\My`), `host`+`port`; `warn_days` 30, `fail_days` 7 | soonest expiry; `value` = days left (negative when expired) |
| `ntp` | `server` (`pool.ntp.org`), `timeout_ms`, `warn_ms` 1000, `fail_ms` 5000 | SNTP offset of this clock; `value` = absolute offset ms |
| `smart` | optional `devices` (`/dev/sda`) | Linux `smartctl -H -j` (unknown when not installed), Windows `Get-PhysicalDisk` health |
| `av` | `max_signature_age_days` (7), `require_realtime` (true) | Windows only: Defender service, real-time protection, signature age (`value` = days) |
| `systemd_failed` | `ignore` (unit names, `prefix*`), `max_failed` (0) | Linux only: failed units; `value` = count |
| `inodes` | optional `mount`, `warn_pct` 85, `fail_pct` 95 | Linux only: worst inode use of the mounts that have an inode table; `value` = percent |

**Destination policy of the network checks (CORE-AGENT-2).** The `http`, `port` and `cert` (`host`) checks never connect to a link-local or cloud
metadata / host-agent address: `169.254.0.0/16`, `fe80::/10`, `168.63.129.16` (Azure WireServer), `100.100.100.200` (Alibaba), `fd00:ec2::254` (AWS),
`fd20:ce::254` (GCP), also written as IPv4-mapped or NAT64 IPv6. The decision is made in the dialer on the RESOLVED address of every connection, so a
name that resolves (or is re-bound) to such an address and every redirect hop are covered; redirects stop after 5; a literal address in the URL is
refused before any request; behind an `HTTP(S)_PROXY` the target name is also resolved by the agent first (best effort, the proxy resolves it again).
A refused check reports `unknown` ("destination refused ..."), never ok/fail, so it cannot be used as a yes/no oracle. Loopback and private addresses
stay allowed (monitoring internal services is the point); `"checks_block_private": true` in `config.json` refuses loopback, RFC 1918, CGNAT,
unique-local and unspecified addresses too. `ntp` (UDP, which reads back nothing but a time, and must keep reaching Amazon Time Sync at
169.254.169.123) and `ping` (the system tool) are not filtered. The server's `CheckCatalog` refuses the literal forms up front.

The extended types (everything from `cpu` down) are the RMM Phase 3 additions: the agent announces `check:<type>` for the ones that exist on its platform, the server offers a type only to an agent that announced it, and the result may carry a numeric `value` for the server's threshold tiers (`params.thresholds`, `params.flap`, `params.ignore_parent` are read by the server and ignored here). Parsers have fixture tests (`internal/collect/testdata/checks`); the Windows commands (`powershell.exe`, `tasklist`, `ping`) are cross-compiled and vetted, not run in CI.

`agent_update` is always reported: `ok` ("agent 1.0.0") or `fail` with the last update failure.

Script checks run with the same machinery and restrictions as jobs (bounded time and output, redaction, same account) and are treated as code
execution: **a `script` check is only run when its definition carries a `signature`** (detached ed25519 over the canonical JSON of the check object
minus `signature`, the same rule as jobs; vector `check_definition` in the server fixture) that verifies with the pinned key. Unsigned or badly signed
script checks, and any other check whose signature is present but invalid, report `unknown` ("refused") and are never executed. `disable_script_checks`
in `config.json` is a local kill switch. Note that a server holding the signing key can still sign malicious script checks: the server's signing key is
the root of trust for script execution (jobs and checks alike).
Other check types are refused unsigned once the server announces `config.signed_config` or `require_signed_config` is set, and (CORE-AGENT-4) as soon
as this server has delivered one non-empty check list in which EVERY check verified: Core signs every check type whatever `signed_config` says, so an
unsigned check after that can only have been added on the way (a TLS-inspecting proxy, Chain G) and reports `unknown` ("unsigned check refused").
The learned requirement is kept in `state.json` (`checks_signed_seen`), forgotten by a new enrolment, and turned off (only it) by
`"allow_unsigned_checks": true` in `config.json`; a server that never signed everything (an older one, the e2e fake server) keeps the old behaviour.

## Jobs

Types: `powershell` (Windows) or `shell` (Linux) (`script`, `params`), `reboot` (`params.delay_s`, 5-3600, default 30), `collect` (returns the inventory as output).

**Verification before anything runs** (`internal/jobs/verify.go`): ed25519 signature over the canonical JSON of the job (keys sorted
lexicographically at every level, no insignificant whitespace, `signature` excluded, numbers as written, no HTML escaping; duplicate keys
and trailing data are rejected) using the `signing_public_key` pinned at enrollment; then `expires_at` (against the skew-corrected clock),
`issued_at` not in the future, `device_id` match when the job carries one, a known `type`, size limits, and last the execution context.
Timeout is clamped to 1-3600 s, output cap to <= 1 MiB.

**Strict decoding** (EXEC-A1-2). A job object has a closed member set (`job_id, device_id, attempt, type, script, params, timeout_s,
max_output_bytes, issued_at, expires_at, signature`, plus `execution_context` / `user_session`), decoded with exact, case-sensitive names, each
at most once. Any other member, another spelling (`Script`) or a wrong type makes the job refused after its signature is checked. This agent runs
the `system` context, `restricted` (EXEC-B1) and `current_user` (EXEC-B2), on Linux, and on Windows only with `windows_exec_contexts`. It
announces `exec:restricted` / `exec:current_user` in the check-in only while that context can be used now, and its job verifier accepts exactly
the contexts of that same list (one list, refreshed at every check-in; restricted: root/SYSTEM, the account sound or creatable, the launch
helper usable, no failure in the last 10 minutes, re-checked at most every 2 minutes and right after a restricted job could not be established;
current_user: systemd-logind / the Terminal Services API present, re-checked at every check-in). A job with any other `execution_context` is
refused (`context_unsupported`), never run as root/SYSTEM; the reason a context is not announced is logged when it changes. Only a script job
(`shell`, `python`, `powershell`) runs in a non-system context: any other type is refused (`policy`, `execution_context_job_type`) by the
verifier and again by the executor (one shared rule, `jobs.contextJobType`).

**Refusals are reported** (EXEC-A1-1). A job that is not run (bad or missing signature, expired, another device, undecodable, an execution
context this agent cannot run, `disable_jobs`) is logged once and reported as state `refused` with a reason (`policy`, `context_unsupported`;
the contract also has `context_unavailable`, `session_unavailable`, `identity_failed`) and a fixed text naming the cause (`signature_invalid`,
`expired`, `wrong_device`, `malformed`, `disabled_locally`, `execution_context_unsupported`); never job data. A refusal of a job whose signature
verified is recorded in `jobs.json` first (that job_id is then never executed, and an unacknowledged report is re-sent by the flush); a job
whose signature did not verify is reported once per offer and not recorded, so a forged object cannot block the real job. A server that
predates `refused` answers 422 and the agent drops that report.

**At most once.** A `running` record is fsynced to `jobs.json` *before* the process is launched. A job found `running` after a restart is
reported `failed` (`agent_restarted`) and never re-run. A known `job_id` is never executed again whatever its `attempt` number; if its final
report was not acknowledged the stored result is re-sent. Terminal state is persisted before reporting; reports retry on transient failure
(5 attempts, jittered backoff) and are re-flushed after each check-in.

**Child environment** (EXEC-A1-5, `internal/childenv`). No program the agent starts inherits the agent's own environment. A script job gets
the fixed PATH, `LANG=C.UTF-8` and `HOME` (Linux) or the curated Windows set (`SystemRoot`, `PATHEXT`, `COMPUTERNAME`, the profile and
processor variables) plus its parameters; remote tools, package listers, package managers, installers and system tools get the same
allow-list (Linux adds `HOME`, `TMPDIR`, `TZ`, `USER`, `LOGNAME` and the locale variables when set), and only package managers and the
MeshCentral installer also get the proxy variables (`http_proxy`, `https_proxy`, `no_proxy`, `all_proxy`, either case). The enrollment token,
`RIVETIT_*`, systemd's `STATE_DIRECTORY`, `LD_PRELOAD` and any credential set for the service never reach a child.

**Reboot** persists `succeeded`, reports it, and only then schedules `shutdown.exe /r /t <delay>`; it is never retried.

**Execution** (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <base64 UTF-16LE>`): the absolute
`System32\WindowsPowerShell\v1.0` path is used, the script travels inside the encoded command and `params` (as a `$Params` object) in the environment, so no
server text is ever interpolated into a command line; minimal environment; stdin closed; no console window. Timeout kills the
process tree (EXEC-A1-6, `internal/proctree`): on Linux a per-job cgroup v2 under the agent's own cgroup, entered at clone time
(`CLONE_INTO_CGROUP`) and killed with `cgroup.kill`, so a child that left the process group with `setsid` or was orphaned dies too; where
the agent cannot create a cgroup (cgroup v1, read-only cgroup file system, not root) the process group, every descendant and every process
carrying the job's `RIVET_JOB_SCOPE` marker are stopped and killed; on Windows a Job Object with `KILL_ON_JOB_CLOSE` (child created
suspended, assigned, resumed; UNVERIFIED), else `taskkill /T /F` as before. The remote tools, package managers and installers run in the
same kind of container. A job that ends normally keeps what it deliberately left running (as before; `ExecSpec.KillTreeOnExit` turns that
off for the restricted and user contexts). The unit file does not set `Delegate=yes`: the job cgroups enable no controller, which systemd
tolerates, and `KillMode=control-group` still kills them with the agent. stdout+stderr are merged and capped at `max_output_bytes` with a
truncation marker. Concurrency is `max_concurrent_jobs` (default 1 = strictly serial). A script that does not fit `-EncodedCommand`
(command line limit, about 11,000 characters with the parameters), or that starts with a `param` block, `using` or a begin/process/end block (after comments and attributes; elsewhere in the script they mean nothing here), travels in
the process environment (`RIVETIT_JOB_SCRIPT_1`, `_2`, ...) like the parameters: no file is written, the command line only puts the parts together, removes them from the environment
and runs the text, unchanged, as a script block of its own. Job parameters are passed to a `param` block by name. The exit code is the same in both forms: `exit N` is N, otherwise 1
when the last command failed, also before a top-level `return` or `break`, and 0 when it did not. **Constrained language mode**
(WDAC, AppLocker): ordinary scripts run as before. One that starts with `param`, `using` or such a block is started by a second PowerShell as its whole command; with job parameters it
is refused, because they cannot be handed over there, and so are one with a process block of its own (it would run zero times, on the empty standard input) and a script that does not fit a command line. A refused script ends with exit code 1 and a line that says why; nothing of it runs.
Output that is not ASCII may be garbled there, because the output encoding cannot be set.
A script has no file: `$PSScriptRoot`, `$PSCommandPath` and `$MyInvocation.MyCommand.Path` are empty (use the working directory or full paths), and other parts of `$MyInvocation` can differ between
the two forms. `$PSBoundParameters` holds the job parameters that the `param` block names, not its defaults. `#requires` lines are not checked, as with any script text given to `powershell.exe`. A byte order mark at the start is taken off.

**Redaction** (`internal/jobs/redact.go`) removes, before output leaves the machine: `Bearer`/`Basic` credentials, `password|secret|token|api key|...=value`
assignments (also with a prefix such as `DB_PASSWORD=`; an unquoted value after a password-like name, `password`, `passwd`, `passphrase`, is masked to the
end of the line, other names stop at the first space), JWTs, GitHub/Slack/AWS/OpenAI/Stripe (`sk_live_`, `sk_test_`, `rk_live_`) tokens, private key blocks,
the password of `scheme://user:pass@` and `scheme://:pass@` URLs, `Cookie:`/`Set-Cookie:` header lines, the `sig=` of a URL query (Azure SAS), the path of a
`hooks.slack.com/services/` webhook, `net use \\host\share <password>` and `/user:<name> <password>`, `--pass`/`--password <value>`, `-p <value>` for
mysql/mariadb/sshpass/mongo (not psql, where `-p` is the port), and the literal device and enrollment tokens. The same function masks log lines and change
text. The server's `Rmm\Crypto\Redactor` masks the same shapes: both are checked against the one vector file `src/Rmm/Crypto/redaction-vectors.json`.
It is a safety net, not a guarantee: every rule needs a marker (a name, a header, a switch, a URL shape), so a secret printed bare, a cookie on a line that
does not start with the header name, a `net use` with a quoted user name, or a URL password containing `/` stays visible. Scripts must not print secrets.

**Trust files and job code** (EXEC-A1-4). A job runs as root/SYSTEM, so it can rewrite `state.json` (the pinned signing key, the device id,
the learned release keys) and `config.json`; file permissions cannot stop root. What holds: the file tools' path policy never touches the
state directory or the agent's program files (CORE-AGENT-6); the running agent pins its trust settings in memory when it adopts a state
(start, enrolment) or changes them itself (a verified rollover) and never adopts a different value read back from the file: jobs and signed
configuration are verified with the in-memory key, and self-update and rollovers are refused while `state.json` disagrees (logged once per
value, not recorded as a failed version). A restart adopts the file again, and a root job can restart the agent, replace its binary or its
unit: **only a non-root job identity protects the trust files**, and it does, because the state directory is root-only (0700) and its files
0600 (`TestANonRootJobCannotChangeOrReadTheAgentState`, run as root). That is what the restricted execution context relies on; a System job
is trusted with the device by definition.

**Restricted execution context, Linux** (EXEC-B1, `internal/restricted`, `internal/jobs/context.go`). A script job (`shell`, `python`) whose
signed `execution_context` is `restricted` runs as the system user **`rivet-restricted`**, which the agent (root) creates on the first such job
with `useradd --system --user-group --no-create-home --home-dir /var/lib/rivet-restricted --shell <nologin>`: no login shell, a locked
password, its own primary group and no other, no sudo rule. Before every restricted job the agent re-reads `/etc/passwd`, `/etc/group`,
`/etc/shadow` and the sudoers files: it repairs a login shell (`usermod --shell`), an unlocked or empty password (`usermod --lock`) and
membership of other groups (`usermod --groups ""`), and it **never uses and never edits** an account that has uid or gid 0, shares its uid with
another entry, has another primary group, or is named (by name, `%group`, `#uid` or `%#gid`) in a sudoers file. How the job starts:

* Only a script job (`shell`, `python`; `powershell` on Windows) can run in a non-system context. Every other type (reboot, collect, the remote
  tools including `file_put`, MeshCentral install/uninstall, patching including `patch_configure`, software deployment) is carried out by the
  agent itself, as root/SYSTEM, so such a job with `execution_context` `restricted` (or `current_user`) is refused after its signature is
  checked (`policy`, cause `execution_context_job_type`; EXEC-B1-4) and nothing is established or run: a restricted job can never change the
  agent's configuration, updates or trust through an in-agent job type.
* The context is established BEFORE the job is marked running. If it cannot be (the agent is not root; the account cannot be created or is
  unsafe; the launch helper or the work directory is unusable) the job is **refused** with `identity_failed` or `context_unavailable` (fixed
  cause words such as `restricted_account_unsafe`, `restricted_helper_unusable`; details only in the agent log) and nothing runs. It is never
  run as root instead.
* The script is written into a fresh private work directory `/var/lib/rivet-restricted/job-<random>` (created by root inside the root-owned
  `/var/lib/rivet-restricted`, `root:rivet-restricted 0710`, then handed to the account, mode 0700). It is the job's working directory, `HOME`
  and `TMPDIR`; it is outside the agent's state and program directories and is removed after the job.
* The process is the agent's own binary started as a launch helper (`rivetit-agent __rivet-restricted-exec v1 -- <interpreter> ...`). The
  kernel switches the child to the account at fork time (`SysProcAttr.Credential`: `setgroups` to none, `setgid`, `setuid`), so not one
  instruction of the helper runs as root. The helper checks that no uid or gid slot is 0, that there is no supplementary group and no
  capability in any set, and that `setuid(0)` fails; sets **`no_new_privs`** (no setuid/setgid program and no file capability can raise the
  job: `sudo`, `su`, `pkexec`, `crontab`, `at` all stay unprivileged), lowers its limits (core 0, processes 1024, open files 1024/4096, file
  size 4 GiB) and the umask (077), then executes the interpreter. When it gives up it says why on a pipe the job never inherits; the job is
  then refused (`context_unavailable`, `restricted_helper_failed`). The helper must be executable by the account and changeable only by root
  (the installed `/opt/rivetit-agent/rivetit-agent`, 0755 root, is).
* The report says which context ran and as whom: a job that ran as the restricted account carries `"actual_context": "restricted"`,
  `"actual_user": "rivet-restricted"` (Windows `COMPUTER\RivetRestricted`) and `"actual_user_id"` (uid / SID) on its running and every final
  report (EXEC-B1-6, PROTOCOL.md 3.3, the server's contract); a System job's report and a refusal carry nothing new.
* Output and logs: a restricted job's output goes through exactly the redaction of a System job (`RunBounded`: the device and enrollment
  token literals and the credential-shaped patterns, see **Redaction**), and its parameters and output are never logged, whether it ran or was
  refused (EXEC-B1-5); the server's exact scrub of secret library parameters applies to every report whatever the context.
* The environment is an allow-list narrower than a System job's: `PATH` (fixed), `LANG=C.UTF-8`, `TZ` when set, `HOME`/`TMPDIR` (the work
  directory), `USER`/`LOGNAME` (`rivet-restricted`), plus the job's parameter variables.
* The job runs in its own cgroup (EXEC-A1-6) that it cannot leave (the cgroup files are root's), and **nothing of the account outlives the
  job**: restricted jobs run one at a time, and when one ends every process of the account is killed (also one that left the cgroup tree,
  started a new session or cleared its environment), and every file the account owns in `/tmp`, `/var/tmp` and `/dev/shm` is removed (links
  are removed, never followed).
* What the account cannot do (root-run test `TestRootRestrictedJobCannotTouchTheAgent`, each attempt with a root control): read
  `device.token`, write `state.json` or `config.json`, list the state directory, write into the program directory or replace the binary,
  signal the agent, read its environment or open its memory (ptrace), list its file descriptors, become root through `su`, `sudo` or a
  setuid-root program, leave its cgroup, write into `/var/lib/rivet-restricted` or `/etc`, read another job's directory. The agent has no IPC
  endpoint (no listening socket, no named pipe) for a job to talk to.
* Windows (EXEC-B1-2, **Windows-unverified, off unless `windows_exec_contexts` is true**): the local standard user `RivetRestricted` (created with
  `NetUserAdd`; a random 40-character password kept only DPAPI-protected in `restricted.secret`, never logged; denied interactive, Remote Desktop,
  network and service logon; an explicit deny on the agent's program and state directories; refused while it is in any local group but Users,
  disabled, or not a local standard user). Each job: `SeBatchLogonRight` granted only around `LogonUser(LOGON32_LOGON_BATCH)`, the token restricted
  with `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`, the job started with it (`CreateProcessAsUser`) suspended inside a REQUIRED Job Object, in
  `%ProgramData%\RivetRestricted\job-<random>` (SYSTEM, Administrators and the account only); at the end every process of the account is terminated.
  Details and the test plan: [RESTRICTED_CONTEXT_WINDOWS_TEST.md](../docs/rmm/RESTRICTED_CONTEXT_WINDOWS_TEST.md).
* Limits: the account shares the machine like any local user (it can read world-readable files, use the network, consume CPU and memory up to
  the job timeout; no memory or CPU controller is set on the job cgroup). A restricted job runs in the agent's session, so it can send SIGCONT
  (only) to the agent's processes, which does nothing to a running process.

**Current User execution context** (EXEC-B2, `internal/session`, `internal/jobs/currentuser*.go`; docs/rmm/EXECUTION_CONTEXTS.md section 11).
A script job signed with `execution_context: current_user` runs as the user of one interactive session; the agent itself stays root / SYSTEM.
The context is established BEFORE the job is recorded as running; if it cannot be, the job is refused and reported (`session_unavailable`,
`context_unavailable`, `identity_failed` or `policy`, with a fixed cause word such as `no_session`, `ambiguous_session`, `session_locked`,
`root_session`) and nothing runs: never as root / SYSTEM instead.
- *Announced only when it can run.* The strict capability `exec:current_user` is in the check-in only while the context is available
  (Linux: systemd-logind / elogind keeps session state; Windows: the Terminal Services API and `windows_exec_contexts` in `config.json`,
  off by default), and the job verifier accepts the context exactly while it is announced (both decided at every check-in, by the one list
  that decides `exec:restricted` too). Every report of a job that ran in it carries `actual_context: current_user`, `actual_user`,
  `actual_user_id` (uid / SID) and `actual_session` (PROTOCOL.md 3.3); a system job's and a refusal's reports are unchanged.
- *Which session.* The signed `user_session` selector: empty = the single active, unlocked, local console session (Linux: a logind session
  on a seat; Windows: the console session); a session id or an account name (Linux exact; Windows `name`, `DOMAIN\name`, `name@DOMAIN`) names
  one, and only a named session may be remote (ssh, RDP). No eligible session, several and none named, a named one that is gone, locked,
  inactive (another session holds the seat, closing, disconnected) or not interactive (greeter, cron, `systemd-run`): refused. A root (uid 0)
  or Local SYSTEM session is never selected.
- *Linux.* Sessions come from systemd-logind's state files (`/run/systemd/sessions`, root-owned or ignored; `LockedHint` from `loginctl`).
  Without logind (utmp only) the context is unavailable. The account comes from passwd (local files, else NSS via `getent`), its groups from
  NSS (`id -G`); uid 0, gid 0 as primary or supplementary group, or a passwd name that is not the session's user is refused. The job runs
  with setgroups/setgid/setuid to that account and `no_new_privs` (set on a locked, discarded thread the child is cloned from: setuid
  binaries such as sudo cannot raise it), inside its cgroup; environment: the fixed PATH, `LANG=C.UTF-8`, `HOME`, `USER`, `LOGNAME`,
  `XDG_SESSION_ID/CLASS/TYPE`, and only when they exist and are the user's: `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `WAYLAND_DISPLAY`
  (Wayland), `DISPLAY` + `XAUTHORITY` (X11 on a local display); nothing of the agent's. The staged script becomes the user's (0400) in a
  root-owned 0711 directory with a private `tmp/` (0700, the user's, `TMPDIR`); the working directory is the home directory (else that
  `tmp/`). Everything is removed after the job.
- *Windows* (UNVERIFIED on a real machine): `WTSQueryUserToken` for the session, `DuplicateTokenEx` to a primary token, the user's
  environment from `CreateEnvironmentBlock`, `CreateProcessAsUser` (os/exec with `SysProcAttr.Token`) suspended into the job's Job Object, on
  the user's non-interactive window station (the script runs hidden). Session 0, a SYSTEM / LocalService / NetworkService token, an elevated
  token (UAC off), a token of another session or account: refused.
- *Bound to the session.* The job's whole process tree is killed when it ends (`KillTreeOnExit`) and when its session ends (checked every
  2 s; state `failed`, local reason `session_ended`, a note in the output).
- *What it cannot do* (EXEC-B2-4). Only a script job runs as the user: a `reboot`, `collect`, remote-tool, MeshCentral, patch or software job
  signed with `current_user` is refused (`policy`, `context_job_type`), never carried out as root. As the session user the job cannot read
  the device token, `state.json` or `jobs.json`, write `state.json` or `config.json`, list or rename the state directory, or signal the agent
  (root-only 0700 directory, 0600 files; Windows: the SYSTEM + Administrators DACL, and a non-elevated token holds Administrators for deny
  only); it cannot climb back (no_new_privs: a setuid-root binary keeps the user's uid; no capabilities); its timeout kills the whole tree,
  `setsid` escapees included (the job cgroup, else the marker fallback); its output is redacted like a System job's, and a refusal report
  or log line never carries its script or parameter values. Secret parameters are refused for this context by the server (the user could
  read its own environment); the signed job does not mark them, so the agent cannot.

**Account and privilege.** Jobs run as the service account, `LocalSystem`. That is a **high-privilege capability**: anyone who can submit a
`powershell` job runs code as SYSTEM on the endpoint. It must be gated server-side by its own permission, separate from inventory viewing and
remote access (rivet-core #59), and every submission audited. Least-privilege options: run the service as a dedicated virtual account
(`NT SERVICE\RivetITAgent`, enable with `sc config RivetITAgent obj= "NT SERVICE\RivetITAgent"`) and grant it only what your jobs need — then
inventory/service/pending-reboot checks work but most maintenance does not; or split a low-privilege collector from an on-demand elevated
executor (follow-up). The default is SYSTEM because maintenance jobs generally need it. Since 1.0.0 a script can instead be signed for the
**Restricted** or **Current User** execution context (above): the agent stays SYSTEM / root and runs only that job's process tree as the
restricted account or the session's user. What a System job can still do (read the agent's credentials, rewrite its files) is listed with the
other residual risks in [EXEC_THREAT_MODEL.md](../docs/rmm/EXEC_THREAT_MODEL.md).

## Remote tools and log collection (RMM Phases 6 and 8)

Six job types, signed and verified like every other job (`internal/jobs/verify.go` allows them without a script): `svc_list`, `svc_control`, `proc_list`, `proc_kill`, `file_get`,
`file_put`. The agent announces `remote:services`, `remote:processes` and `remote:files` (and the matching `job:<type>`); the server only queues them for an agent that did. The
wire contract is `docs/rmm/PROTOCOL.md` 3.6 and 3.7, the operator guide `docs/rmm/REMOTE_AND_LOGS.md`. Code: `internal/remote`.

* **Storage scan** (`storage.go`, `storage_unix.go`, `storage_windows.go`; RMM Storage tab, issue #149). `storage_scan` (capability `remote:storage`, withdrawn by `disable_remote`) walks the local volumes on one file system, never follows links, skips network volumes and every path `PathPolicy.Denied` refuses, under a time/entry/duty-cycle budget on a low CPU/IO priority thread with a stall watchdog, and reports the largest directories and files (sizes and paths only). Windows-unverified. Contract and rulings: `docs/rmm/STORAGE_TAB.md`.
* **Services** (`services.go`, `systemd.go`, `svc_windows.go`). Linux: `systemctl list-units`/`list-unit-files` and `systemctl <verb> -- <unit>` with an argument list (the `--` makes an option-shaped name harmless),
  names matched against `^[A-Za-z0-9:_.@-]{1,200}$`, never starting with `-` or `.`, `.service` added, any other unit type refused. Windows: the service control manager API (`x/sys/windows/svc/mgr`), no command string.
  The agent refuses to stop, restart or disable its own service (`refused_self`) and a short list of critical ones (`refused_protected`).
* **Processes** (`procs.go`, `proc_linux.go`, `proc_windows.go`). A list from two snapshots about 500 ms apart (CPU percent of one core, resident memory, no command lines). A kill needs the pid AND the name as listed: the agent
  re-reads the name at the moment of the kill (`name_mismatch`), refuses itself and its parent, kernel threads and a never-kill list (init, systemd, lsass, csrss, ...).
* **Files** (`pathpolicy.go`, `xfer.go`). `file_get` streams a file to `agent_transfer` in chunks of at most 1 MiB with a running SHA-256 sent on the last chunk, resumes where the server says (at most 3 resyncs) and retries transient
  failures; `file_put` downloads ranges into a temporary file (`.rivetit-xfer-<id>.tmp`, created exclusively, mode 0600) next to the destination, checks the byte count and the SHA-256 against the signed job and the server's headers,
  then renames it into place (an existing file is replaced only with `overwrite`, and a symlink destination is refused). The path policy is pure and tested for both operating systems on any host: absolute path only, no `..`, no
  alternate data streams, short names or reserved device names on Windows, symbolic links resolved before the decision, whole-element comparison against the signed allow list, and an always-on deny list (shadow, sudoers, SSH host keys,
  private keys and certificates, credential stores, SAM and NTDS, the agent's own state folder, and (CORE-AGENT-6) the agent's own binary, its `.new`/`.prev`/`.failed`
  siblings, its install folder found from the running executable, its systemd unit and drop-ins, and the Mesh agent's install and identity files) that wins over the allow list.
  Self-update does not go through this policy. `file_put` remains root/SYSTEM-equivalent: anything the list does not name can be replaced.
* **Results** are one compact JSON document per job; lists are shortened to fit `max_output_bytes` (`"truncated": true`) and never cut mid-text; strings inside the document are redacted one by one so it stays valid JSON.

**Log collection** (`internal/logs`). Off until a check-in response offers the feature `logs:collect` together with `config.logs`; the agent stops the moment a response does not. Linux: `journalctl --output=json` with
`--after-cursor` (the first run starts five minutes back), `--priority` from the source's `min_level`, `_SYSTEMD_UNIT=` / `SYSLOG_IDENTIFIER=` matches, all as an argument list with every name validated; a phrase filter runs in the
agent. Windows: `wevtutil qe <channel> /f:xml /rd:false /c:<n> /q:<XPath>` where the query is built only from validated integers, the first run starts at the newest record (no backfill), and the message is made from the event's data
values (the localized rendered text is not used). Batches of at most 200 entries and 200,000 bytes, at most `rate_per_min` entries per minute (the rest is dropped and counted in `dropped`), shipped about every `interval_s`
seconds on a goroutine of their own. The bookmark (journal cursor, event record id; `logs_state.json`, mode 0600, nothing sensitive) moves only after the server answered 200; a refused batch (other 4xx) is dropped so the loop
cannot wedge; `feature_disabled` pauses for at least 15 minutes; a bookmark that fails three reads in a row is dropped and the source restarts.

**Windows**: the service manager, process APIs, the `wevtutil` reader and the Windows path rules are cross-compiled and `go vet` clean for windows/amd64 and windows/arm64 and have **never run on a Windows host**; the
pure parts (path policy, XML parsing, query building) are tested on Linux with the Windows syntax.

## Updates and rollback

Check-in response `update` = `{version, url, sha256, signature, min_version}`. The agent:

1. validates (no network): version parses and is **strictly newer** (equal = no-op, older = refused as downgrade); the running version is
   >= `min_version` (else "intermediate update required"); URL is `https`, no credentials, host is the RivetIT host or listed in `update_hosts`;
   `sha256` is 64 hex; **ed25519 signature over the lower-case sha256 hex string verifies with the pinned key**;
2. downloads (<= 128 MiB, TLS, no redirects; the bearer token is only sent to the RivetIT host) into the fixed path `rivetit-agent.exe.new`
   beside the binary (never a path derived from the manifest/URL), checks SHA-256 (constant time); the file is deleted on any failure;
3. checks it is a PE (Windows) executable for this CPU (`debug/pe` Machine field) and runs `rivetit-agent.exe selftest`, which must report
   `version=<manifest version>` (this also binds the unsigned `version` field to the signed binary: a replayed old binary cannot claim a newer version);
4. writes `update.json` (probation, deadline 10 min), renames `current -> .prev` and `.new -> current` (Windows allows renaming a running exe),
   and exits with code 75; the service wrapper turns this into a non-zero service exit so the SCM recovery action restarts the *new* binary.

Health check and rollback: the new process increments a start counter in `update.json`. It is **confirmed** by its first successful
check-in (`.prev` stays as the last known good). If it restarts more than 3 times without confirming, or the 10-minute deadline passes without
a successful check-in (watchdog in the running process, or on the next start), it swaps `.prev` back, records the failure, and exits 75; the
restored binary reports the failure once, which appears as check `agent_update` = `fail` ("update to X failed: ..."). A failed version is not retried.
Residual risk: a new binary that cannot even start the Go runtime cannot roll itself back (the pre-swap `selftest` makes this unlikely);
SCM recovery restarts it but does not downgrade it. Mitigation: pilot rings (server-side staged rollout) and keeping `.prev`.

The Windows rename dance and SCM restart are exercised only by the Linux equivalent (pure functions on paths, tested).

## Server contract details (reconciled with the RMM protocol docs (`docs/rmm/`))

- `device_id` is a JSON **integer** on the real server (enroll response, and inside signed jobs where the canonical JSON keeps it as written);
  the agent accepts a number or a string everywhere and compares by text. Number and string forms are not interchangeable under the signature.
- `signing_key_id` (enroll and check-in responses) is stored; if a check-in reports a different id the agent logs an error and shows
  "signing key rotated; re-enroll required" in `status` (jobs and updates are refused until it re-enrolls, as designed).
- Every check-in response carries `status` and `matched_asset_id`; the agent applies them, so a pending device leaves low-rate mode once approved.
- The optional check-in field `update_result {version, state ok|failed|rolled_back, detail}` is sent once after an update attempt and cleared on acknowledgement.
- `426 tls_required` is treated as a configuration error: the in-flight check-in is kept and retried with a long backoff (use the https URL).
- Reboot jobs: `params.delay_s` 5-3600 (default 30; smaller values are raised to 5).
- Config checks carry `signature`; script checks require a valid one (see Monitoring).
- Testing against a real scratch server: the Linux agent reports `os=linux`; a server that predates Linux support (RivetIT before the RMM module) needs `EA_ALLOW_NON_WINDOWS = true` in
  `config.php` (scratch only, never in production). `rivetit-agent run` also has TEST-ONLY flags `--pending-interval SECONDS` and `--min-interval SECONDS` (shorten the pending re-check
  rate, default 300 s, and the 10 s interval clamp). `e2e/run_e2e.sh` documents the approval step and supports `E2E_APPROVE_CMD`.

## Transport and security model

- **TLS verification is always on.** There is no insecure flag. `https` is mandatory (plain `http` is accepted only in builds made with
  `-tags agenttest`, loopback hosts only, for developer scratch servers). TLS >= 1.2. Optional extra CA (`--ca`, added to the system pool) and
  optional SPKI pin (`--pin-spki`, checked after normal chain validation). Redirects are never followed. System proxy variables are honoured.
- Request <= 1 MiB, response <= 4 MiB, timeouts on dial/TLS/headers/total. Backoff is exponential with **full jitter** (5 s base, 15 min cap);
  `Retry-After` (seconds or HTTP date, capped at 1 h) is a floor; 4xx payload rejections drop the poisoned in-flight request rather than wedging.
- Ring buffer: <= 100 samples and <= 1 MiB of JSON, oldest dropped first (the newest sample is always kept); persisted atomically.
- Clock skew: the offset to `server_time` is applied to `collected_at` and to job expiry decisions.
- Device token: DPAPI (machine scope, entropy) inside a directory whose DACL only admits SYSTEM and Administrators; the token is never
  logged or placed on a command line, and is added to the job-output redaction list. Linux: `0600` file in a `0700` directory (re-tightened on read).
- Enrollment tokens are not persisted unless an offline install needs them (protected, deleted after use).
- No shell string is ever built from server-provided fields (see Jobs); `shutdown.exe`, `taskkill.exe`, PowerShell are invoked by absolute path with fixed argv.
- Update path traversal: staged/previous/failed names are derived only from the installed binary path; manifest version strings are strictly parsed
  (no separators). The agent downloads a raw executable; there is no archive extraction and therefore no zip-slip surface.
- The signing key is trusted on first use at enrollment over validated TLS (or the pinned SPKI/CA); rotating it requires re-enrollment.

## MeshCentral

By default the agent never installs or configures MeshCentral. Two things are optional and explicit:

**Reading the node id** (always, only on a machine that has a Mesh agent). The agent reports `inventory.mesh_node_id` (the older field) and, since 1.0.0-rc.12, the
`mesh_agent` check-in member and the capability `mesh:nodeid` (docs/rmm/PROTOCOL.md 3.2.5). Order: `config.json` `mesh_node_id`; a `mesh_node_id.txt` file in the
state dir (for deployment tooling); `"<Program Files>\Mesh Agent\MeshAgent.exe" -nodeid` / `/usr/local/mesh_services/meshagent/meshagent -nodeid` (10 s cap, once a day),
then a `.msh` beside it that records a `NodeID`, then (Windows) a `NodeId` value under `HKLM\SOFTWARE\Open Source\MeshAgent2`. The result is normalised to `node//<id>`.
Evidence and limits: MeshCentral's agent documentation (docs.meshcentral.com/meshcentral/agents) documents `C:\Program Files\Mesh Agent\` with `MeshAgent.exe`,
`meshagent.msh`, `meshagent.db` and `meshagent.log`, but **does not document where the node id is stored**; `-nodeid` is known from the MeshAgent README only as summarised
by a web search; the registry key is a guess. A standard `.msh` holds the server and the *mesh (device group) id*, not the node id. None of this was run against a real Mesh agent.
If nothing works the field stays absent (safe) and the override file/config keys remain.

**Installing it from your own Mesh server** (opt-in, off by default). A stamped installer built with "also install the MeshCentral agent" carries the Mesh server address, the
device group id, an optional certificate pin and the agent-id and argument tables (`install_mesh_agent` / `mesh` members, PROTOCOL.md section 6); `install` takes
`--install-mesh-agent --mesh-url U --mesh-group-id HEX [--mesh-cert-pin HEX]`; `install-linux.sh` passes them through and has `--no-mesh-agent`. After the RivetIT agent is installed the
agent downloads `<mesh>/meshagents?id=<N>&meshid=<group>&installflags=0` over https only (system roots, or exactly the pinned SHA-384/256 of the server certificate; redirects only
within the host; 64 MiB cap; an HTML page or a wrong file type is refused), runs it from a private 0700 directory (`MeshAgent.exe -fullinstall` / `./meshagent -install`,
5 minute limit) and records the outcome in `mesh_agent.json` (never the group id), reported at the first check-in. **It can never fail the RivetIT install**: every failure is a
warning, the exit code is unchanged. An existing Mesh agent is left alone. The agent ids (Windows ARM64 = 36 is the least certain), the flags and the download address are
**unverified against a real MeshCentral**; the ids and arguments can be corrected from the server without a new agent. The Windows layer was never run on Windows.
`uninstall` leaves Mesh alone; `uninstall --remove-meshagent` (Windows and, since rc.12, Linux) runs the Mesh agent's own uninstaller (`-fulluninstall` / `-uninstall`).

## What is Windows-only and UNVERIFIED

(The Linux layers are covered by the Linux section above and its tests; they have not run under a real systemd on a physical host.)

Everything below compiles and vets for windows/amd64 and windows/arm64. **On 2026-10-14 the amd64 build ran on a real Windows 11 Pro machine** (service, self-update,
jobs, remote tools, file transfer, event-log reader, checks; [WINDOWS_VERIFICATION.md](../docs/rmm/WINDOWS_VERIFICATION.md)); what has still never run is the **arm64** build, Windows Server,
the installer paths (exe and MSI on a clean machine, Add/Remove Programs, elevation and the manifest), `reboot_windows.go` and the delayed self-delete. The list names every Windows-only file:

- `internal/svc/service_windows.go` (service handler, create/update/start/stop/delete, recovery actions, non-crash failure actions)
- `internal/collect/collector_windows.go` (registry reads: MachineGuid, OS version, CPU name, pending-reboot keys; GetSystemTimes, GlobalMemoryStatusEx,
  GetDiskFreeSpaceEx/GetVolumeInformation, GetIfEntry2Ex, GetTickCount64; `mgr` service state; the PowerShell CIM identity query; MeshAgent dir lookup)
- `internal/store/perm_windows.go` (directory DACL via SDDL `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, DPAPI protect/unprotect)
- `internal/jobs/exec_windows.go`, `shell_windows.go` (PowerShell `-EncodedCommand` execution, minimal environment) and `internal/proctree/proctree_windows.go`
  (Job Object with `KILL_ON_JOB_CLOSE`, suspended start and resume through the toolhelp thread list, `taskkill /T /F` fallback; EXEC-A1-6, never run on Windows:
  `go test ./internal/proctree/` on the test machine runs `TestJobObjectKillsDetachedChildrenOnTimeout` and `TestJobObjectNormalExitKeepsChildren`)
- `internal/agent/reboot_windows.go` (`shutdown.exe /r /t`), `cmd_install_windows.go` (install/uninstall, self-copy, delayed self-delete, `MeshAgent.exe -fulluninstall`)
- `scripts/install-windows.ps1`
- `internal/remote/svc_windows.go`, `proc_windows.go`, `resolve_windows.go` (file open and junction-safe path resolution, since 0.7.0) and the Windows branches of the path policy (service manager, toolhelp and process APIs, file handling), and the `wevtutil` event-log reader in `internal/logs` (RMM Phases 6 and 8)
- The self-installing installer's elevation, MessageBox, Add/Remove Programs entry and manifest (see "Self-installing per-department installer")
- The update rename/restart sequence on a real SCM, and the whole system under EDR/AV
- Authenticode signing (not performed), MSI packaging (not built)
- `internal/restricted/restricted_windows.go`: the restricted execution context (EXEC-B1-2; account `RivetRestricted` via `NetUserAdd`, LSA user rights,
  deny ACEs on the agent's directories, `LogonUser` batch logon + `CreateRestrictedToken` + `CreateProcessAsUser`, window station/desktop ACE, process sweep by
  token user). Off unless `windows_exec_contexts` is true; test plan: [RESTRICTED_CONTEXT_WINDOWS_TEST.md](../docs/rmm/RESTRICTED_CONTEXT_WINDOWS_TEST.md)

Windows 11 detection from the registry (`ProductName` still says "Windows 10") uses build >= 22000 and is likewise untested.

## Testing

`go test -race ./...` (see `docs/rmm/AGENT_BUILD.md` for counts and measurements). Highlights: enroll flow (new/pending/ambiguous/invalid/expired/revoked/429),
install_id stability and credential rotation, seq idempotency across restart, null-never-zero, ring bounds/replay order, backoff bounds, TLS/CA/pin/redirect/caps,
job signature (valid/tampered/wrong key/expired/wrong device/unsigned), crash-mid-job and lost-ack (no re-execution), reboot-reports-before-acting,
process-tree kill on timeout, output cap + redaction, concurrent job serialisation, updater (hash mismatch, bad signature, downgrade, min_version, selftest failure,
crash-loop and deadline rollback, last good kept, fixed staging path), credential file permissions, revoked dormancy (no traffic), and fuzzing of the canonical-JSON/signature parser and the check-in/jobs/enroll decoders.

Linux additions: table tests of every `/proc`/`/sys`/systemd parser (they run on any host), the platform against a fake root tree and shim programs, the unit file and systemd
calls (with a recording `systemctl`), the whole install/uninstall path against the real service layer, the shell runner (file modes, no script in argv, process-group kill, cleanup),
`unsupported_platform`, reboot scheduling, `module_disabled` back-off, jitter bounds and the platform/capabilities block.

Restricted execution context (EXEC-B1): the root-only tests of `internal/restricted` create real accounts with `useradd` and run real jobs; run them
on a throwaway machine or in the Go container as root (`docker run -u 0 --privileged --cgroupns=private --init ... go test ./internal/restricted/`; as a
normal user they skip). `e2e/run_restricted_e2e.sh` (real binary installed by `install-linux.sh`, as root in ubuntu:24.04; `PRIVILEGED=1` for the
per-job cgroup mode) checks the capability, a restricted job's identity and lockdown, what it cannot reach, the reported actual context, the cleanup,
a refused non-script type, that no file the account can read holds a credential, that the agent has no listening socket, and an unsafe account.

End-to-end: `e2e/run_linux_container_e2e.sh` (Linux as root in a container, see above) and `e2e/run_e2e.sh` (self-contained against `e2e/fakeserver`, or against a real scratch server with `RIVETIT_E2E_SERVER_URL`/`RIVETIT_E2E_TOKEN`/`RIVETIT_E2E_CA`).

Current User context (EXEC-B2): the session rule and the executor tables run anywhere; the tests that switch to a real account need root (`docker run -u 0`,
plus `--privileged --cgroupns=private` for cgroup mode); `e2e/run_current_user_proof.sh` runs the jobs suite as root in a real systemd + logind container
with a real user session (`TestRealLogindSession`). See `docs/rmm/EXECUTION_CONTEXTS.md` 11.5.

## Change monitoring (RivetCore 1.0.0-rc.22)

Announced as `change:monitor` (and `logs:presets`); code in `internal/change`. Only runs while a check-in response offers the feature with a `config.change` whose Ed25519 signature (domain line `rivetit-change-config-v1`) verifies against the key pinned at enrolment; a configuration that does not verify is refused and the last good one stays. The agent then applies its own copy of the watch policy (never the SAM/SECURITY hives or the LSA boot-key parts, never shadow files, private keys or other credential stores; `internal/change/policy.go`, kept in step with the server by `testdata/vectors/agent_change_monitor_vectors.json`) and clamps every number. It keeps one redacted snapshot per watch in `change_state.json` (0600), the first reading is a silent baseline, and it reports only the difference to `agent_changes`: registry values (Windows), the local Administrators group (`net localgroup`), the scheduled task definitions (Windows), and files and folders (hash, lines added and removed, permission changes; symlinks are never followed). Values whose name looks like a secret are never read. Bounds: 5,000 items per watch, 500 changes per poll per watch, 2,000 records waiting, 1 MiB hashed per file, polling no faster than every 60 seconds. `disable_change` in `config.json` withdraws the capability and wipes the state.

**Never run on a Windows host:** `registry_windows.go`, `notify_windows.go` (registry change notification: it only makes a poll run sooner), the `net.exe` and `wevtutil.exe` calls and the task reader are cross-compiled and vetted (`GOOS=windows go vet ./...`) and unit-tested with fakes and fixtures. The Linux file half is proven by `e2e/run_change_proof.sh`.
