#!/usr/bin/env bash
# Vulnerability and toolchain gate for the endpoint agent. Used by .github/workflows/agent-vuln-scan.yml, by the release job in
# .github/workflows/endpoint-agent.yml, and by hand (docs/rmm/AGENT_SECURITY_SCANNING.md). Run from endpoint-agent/ (or anywhere: it cd's there).
#
#   check-agent-vulns.sh source               govulncheck in source mode for GOOS=linux and GOOS=windows (reachable vulnerabilities only)
#   check-agent-vulns.sh toolchain [DIR]      the local Go, and the Go that built every agent binary in DIR, must be >= the `go` line of go.mod
#   check-agent-vulns.sh binary [DIR]         govulncheck in binary mode on every rivetit-agent-{linux,windows}-* binary in DIR (default dist)
#   check-agent-vulns.sh all [DIR]            toolchain, source and binary
#
# Exit 0 clean, 1 findings or a stale toolchain, 2 usage or a tool failure. The full text of every run is also appended to $VULN_REPORT when set
# (the scheduled workflow turns it into a GitHub issue). govulncheck is pinned: bump GOVULNCHECK_VERSION on purpose.
set -uo pipefail

GOVULNCHECK_VERSION="${GOVULNCHECK_VERSION:-v1.11.0}"
cd "$(dirname "$0")/.." || exit 2

die() { echo "check-agent-vulns: $*" >&2; exit 2; }
say() { echo "$*"; [ -z "${VULN_REPORT:-}" ] || echo "$*" >>"$VULN_REPORT"; }

gomin() { awk '/^go [0-9]/{print $2; exit}' go.mod; }
# at_least MIN GOT: true when GOT >= MIN by version order (go1.27.5 and 1.27.5 both accepted).
at_least() { local m=${1#go} g=${2#go}; [ "$(printf '%s\n%s\n' "$m" "$g" | sort -V | head -1)" = "$m" ]; }

ensure_govulncheck() {
  command -v go >/dev/null || die "go is not installed"
  if ! command -v govulncheck >/dev/null || ! govulncheck -version 2>/dev/null | grep -q "$GOVULNCHECK_VERSION"; then
    GOBIN="${GOBIN:-$(go env GOPATH)/bin}" go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION" || die "cannot install govulncheck $GOVULNCHECK_VERSION"
    export PATH="${GOBIN:-$(go env GOPATH)/bin}:$PATH"
  fi
}

binaries() { local f n=0
  for f in "$1"/rivetit-agent-linux-amd64 "$1"/rivetit-agent-linux-arm64 "$1"/rivetit-agent-windows-amd64.exe "$1"/rivetit-agent-windows-arm64.exe; do [ -f "$f" ] && { echo "$f"; n=$((n+1)); }; done
  [ "$n" -gt 0 ] || { echo "check-agent-vulns: no agent binaries in $1 (run make build)" >&2; return 2; }; }

run_vc() { # label, args...
  local label=$1 out rc; shift
  out=$(govulncheck "$@" 2>&1); rc=$?
  say "### govulncheck $label (exit $rc)"; say "$out"
  case $rc in 0) return 0 ;; 3) return 1 ;; *) echo "check-agent-vulns: govulncheck failed to run for $label (exit $rc)" >&2; return 2 ;; esac
}

cmd_toolchain() {
  local dir=${1:-dist} min got f list bad=0; min=$(gomin); [ -n "$min" ] || die "no go line in go.mod"
  got=$(go env GOVERSION); at_least "$min" "$got" || { say "FAIL: local Go $got is older than the go.mod floor go$min"; bad=1; }
  if [ -d "$dir" ]; then
    list=$(binaries "$dir") || exit 2
    while IFS= read -r f; do
      got=$(go version "$f" 2>/dev/null | awk '{print $2}')
      if [ -z "$got" ]; then say "FAIL: cannot read the Go version of $f"; bad=1
      elif at_least "$min" "$got"; then say "ok: $(basename "$f") built with $got (floor go$min)"
      else say "FAIL: $(basename "$f") was built with $got, older than the go.mod floor go$min"; bad=1; fi
    done <<<"$list"
  fi
  return $bad
}

cmd_source() { ensure_govulncheck; local rc=0 os
  for os in linux windows; do GOOS=$os GOARCH=amd64 run_vc "source $os/amd64" ./... || rc=1; done
  # build tags that compile extra files are not shipped; the shipped targets are the two above (arm64 differs only in assembly-free stdlib paths, covered by the binary scan).
  return $rc; }

cmd_binary() { ensure_govulncheck; local dir=${1:-dist} rc=0 f list
  list=$(binaries "$dir") || exit 2
  while IFS= read -r f; do run_vc "binary $(basename "$f")" -mode=binary "$f" || rc=1; done <<<"$list"
  return $rc; }

case "${1:-}" in
  source) cmd_source ;;
  toolchain) cmd_toolchain "${2:-dist}" ;;
  binary) cmd_binary "${2:-dist}" ;;
  all) rc=0; cmd_toolchain "${2:-dist}" || rc=1; cmd_source || rc=1; cmd_binary "${2:-dist}" || rc=1; exit $rc ;;
  *) die "usage: $0 source | toolchain [DIR] | binary [DIR] | all [DIR]" ;;
esac
