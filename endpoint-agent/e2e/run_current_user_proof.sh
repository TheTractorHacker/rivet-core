#!/usr/bin/env bash
# REAL-logind proof of the current_user execution context (lane B2). Boots jrei/systemd-ubuntu:24.04 (privileged, cgroup v2, like
# run_linux_systemd_e2e.sh), starts dbus and systemd-logind, creates a throw-away user and gives it a real logind session (`su -` under
# `script`, which pam_systemd registers as a seatless local tty session), then runs the jobs package's tests as root inside it with
# RIVET_B2_LOGIND_USER set: TestRealLogindSession reads logind's own state files and LockedHint, checks that the unnamed selector refuses a
# seatless session, runs a named current_user job as that user (no_new_privs, XDG_RUNTIME_DIR, the session bus) and stops a running one when
# `loginctl terminate-session` ends its session; the rest of the suite runs as root on a real systemd host.
#
#   e2e/run_current_user_proof.sh            (needs only docker; the image is pulled when missing)
#
# Prints the test lines and a final "CURRENT USER PROOF PASS" or "CURRENT USER PROOF FAIL".
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
IMG="${SYSTEMD_IMAGE:-jrei/systemd-ubuntu:24.04}"
NAME="${CONTAINER_NAME:-rivetit-current-user-proof}"
GOVER="$(sed -n 's/^go \([0-9.]*\).*/\1/p' "$ROOT/go.mod" | head -1)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rivetit-cuproof.XXXXXX")"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT; cleanup; mkdir -p "$WORK"

echo "== building the jobs test binary in golang:$GOVER"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e CGO_ENABLED=0 -e GOCACHE=/tmp/gocache -v "$ROOT":/src:ro -v "$WORK":/w -w /src \
  "golang:$GOVER" go test -c -o /w/jobs.test ./internal/jobs || { echo "CURRENT USER PROOF FAIL (build)"; exit 1; }

echo "== booting $IMG"
docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /tmp --tmpfs /run --tmpfs /run/lock "$IMG" >/dev/null
for _ in $(seq 1 60); do docker exec "$NAME" systemctl is-system-running 2>/dev/null | grep -Eq 'running|degraded' && break; sleep 0.5; done
docker exec "$NAME" sh -c 'systemctl start dbus.socket dbus.service systemd-logind.service && useradd -m -s /bin/bash cuproof &&
  (setsid script -qfc "su - cuproof -c \"sleep 900\"" /dev/null >/dev/null 2>&1 &) && sleep 2 && loginctl list-sessions --no-legend' ||
  { echo "CURRENT USER PROOF FAIL (no logind session)"; exit 1; }
docker exec "$NAME" mkdir -p /src/internal/jobs
docker cp "$ROOT/testdata" "$NAME:/src/testdata"
docker cp "$WORK/jobs.test" "$NAME:/usr/local/bin/jobs.test"

echo "== jobs tests as root on real systemd + logind"
docker exec -w /src/internal/jobs -e RIVET_B2_LOGIND_USER=cuproof "$NAME" /usr/local/bin/jobs.test -test.count=1 -test.v 2>&1 | tee "$WORK/out.txt" |
  grep -E '^(--- (FAIL|SKIP)|FAIL|PASS|ok|panic)|TestRealLogind|logind session|named run'
if grep -q -- '--- PASS: TestRealLogindSession' "$WORK/out.txt" && ! grep -qE '^(--- FAIL|FAIL|panic)' "$WORK/out.txt"; then
  echo "CURRENT USER PROOF PASS"
else
  echo "CURRENT USER PROOF FAIL"; exit 1
fi
