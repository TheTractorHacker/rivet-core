#!/usr/bin/env bash
# The restricted execution context end to end (EXEC-B1): builds the agent and the Go fake server in a golang container, then runs
# linux_restricted_scenario.sh as ROOT in ubuntu:24.04 against it (install script, real binary, a real rivet-restricted account). Needs only
# Docker. PRIVILEGED=1 also gives the container a private writable cgroup v2 (the agent's per-job cgroup mode); without it the agent uses the
# fallback (process group, descendants, scope marker) plus the restricted context's account-wide sweep.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
WORK="${RIVETIT_E2E_WORK:-$ROOT/e2e/work-restricted}"
GOVER="$(sed -n 's/^go \([0-9.]*\).*/\1/p' "$ROOT/go.mod" | head -1)"
GOIMG="${GO_IMAGE:-golang:$GOVER}"
UBUNTU="${UBUNTU_IMAGE:-ubuntu:24.04}"
NAME="${CONTAINER_NAME:-rivetit-e2e-restricted}"
rm -rf "$WORK"; mkdir -p "$WORK/bin" "$WORK/gocache" "$WORK/gomod"

echo "== building in $GOIMG"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e CGO_ENABLED=0 -e GOCACHE=/w/gocache -e GOMODCACHE="${GOMODCACHE_DIR:-/w/gomod}" ${GO_EXTRA:-} \
  -v "$ROOT":/src -v "$WORK":/w -w /src "$GOIMG" sh -ec '
  go build -trimpath -ldflags "-s -w -X main.version=1.0.0 -X main.commit=e2e" -o /w/bin/rivetit-agent .
  go build -trimpath -o /w/bin/fakeserver ./e2e/fakeserver
'
cp "$ROOT/scripts/install-linux.sh" "$WORK/install-linux.sh"
PRIV=""
[ "${PRIVILEGED:-0}" = 1 ] && PRIV="--privileged --cgroupns=private"
echo "== running the scenario as root in $UBUNTU ${PRIV:+(privileged, private cgroup namespace)}"
# shellcheck disable=SC2086
docker run --rm --init --name "$NAME" $PRIV -v "$WORK":/w -v "$ROOT":/src:ro -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$UBUNTU" \
  bash /src/e2e/linux_restricted_scenario.sh 2>&1 | tee "$WORK/scenario.out"
grep -q '^SCENARIO PASS' "$WORK/scenario.out"
