# Agent security scanning

The endpoint agent (`endpoint-agent/`, Go, Windows and Linux) is scanned for known vulnerabilities with `govulncheck`. It reports only vulnerabilities whose vulnerable function the agent can actually reach, so a failure is real work, not noise. Most findings are standard-library fixes: the cure is a newer Go patch release, then a rebuilt and re-released agent.

## What runs automatically

| Where | When | What |
|---|---|---|
| `.github/workflows/agent-vuln-scan.yml` | daily (05:17 UTC), on every push/PR touching `endpoint-agent/**`, on demand | Builds the four binaries with the newest patch of the `go.mod` Go minor, checks the toolchain floor, runs govulncheck in source mode for `linux` and `windows`, then in binary mode on the fresh binaries. Any reachable finding fails the job. |
| same workflow, `report` job | scheduled runs and manual runs from `main` | Opens or updates ONE open issue labelled `security` with the findings, and closes it when a later run is clean. Permissions: `contents: read`; only this job has `issues: write`. Uses the built-in `GITHUB_TOKEN`; no other secrets. |
| `.github/workflows/endpoint-agent.yml`, release guard | releases only (an `agent-v*` tag, or a dispatch from `main`) | Refuses to publish when any built binary was compiled with a Go older than the `go` line in `endpoint-agent/go.mod`, or govulncheck finds a reachable vulnerability in a shipped binary. Applies to the main build job and to the MSI job. |

Dependabot (`.github/dependabot.yml`) separately opens PRs for Go modules weekly. The daily scan exists because an advisory can appear against code you already shipped, with no commit to trigger anything.

## Run the same scan locally

Needs Go at or above the `go` line of `endpoint-agent/go.mod`. With Docker and no local Go: prefix with `docker run --rm -v "$PWD":/src -w /src golang:1.27.5 ...` (use the current patch tag).

```bash
cd endpoint-agent
make build VERSION=0.0.0-scan COMMIT=local     # dist/ gets the 4 binaries
./scripts/check-agent-vulns.sh all dist        # toolchain floor + source (linux, windows) + binary
```

Pieces: `check-agent-vulns.sh source`, `toolchain [dir]`, `binary [dir]`. The script installs a pinned govulncheck (`GOVULNCHECK_VERSION`, bump on purpose). Exit 0 is clean, 1 is a finding or a stale toolchain, 2 is a tool or usage failure. Set `VULN_REPORT=/path/file` to also collect the text.

Every agent now prints the Go toolchain that built it:

```
$ rivetit-agent version
rivetit-agent 1.4.0 (a1b2c3d) linux/amd64 go1.27.5
```

(`selftest` prints `go=...` too.) `go version -m <binary>` also works on any agent binary, Windows included, and `govulncheck -mode=binary <binary>` scans one file.

## How an edition checks what it serves

An edition serves binaries it downloaded from a Core release (or built itself). Before pointing devices at a binary, and on a schedule:

1. `sha256sum` the served file against the release `SHA256SUMS`.
2. `go version <file>` must show a Go at or above the Core floor; `govulncheck -mode=binary <file>` must be clean. (Install: `go install golang.org/x/vuln/cmd/govulncheck@v1.11.0`.)
3. Compare `rivetit-agent version` of an installed device with the served version.

A fixed binary must be rebuilt and re-released from Core (`docs/rmm/AGENT_BUILD.md`); an edition cannot patch a binary in place, and the release key signs the new build.

## Proposal (no code): flag stale agents in the RMM UI

Not implemented. Idea for the editions, in order of cost:

- Check-in already carries the agent version. Add the Go toolchain version (the agent knows it via `runtime.Version()`), stored next to the agent version on the device row.
- Two edition settings: `min_agent_version` and `min_agent_go_version`. Defaults come from a small `agent-security.json` published beside the release assets by Core CI (the lowest version without a known reachable vulnerability); an admin may raise them.
- A device below either minimum gets a warning badge in the device list and asset page ("agent below minimum, Go 1.27.4 < 1.27.5"), a filter, and a count on the RMM dashboard. Devices that do not report a Go version (old agents) count as below the minimum.
- The existing self-update path then does the fix: raising the served version for a policy is the remediation, the badge clears on the next check-in.
- Alert, not block: a stale agent keeps working; only an admin-configured alert rule or a ticket rule should act on the flag. Compare versions with a proper semver/Go-version comparison, never string order.
