#!/usr/bin/env bash
# REAL-agent proof of the execution-context RESULT contract (Wave B integration; PROTOCOL.md 3.3, EXECUTION_CONTEXTS.md 3a):
#
#   the Linux agent (built with the agenttest tag, whose only extras are plain http to loopback and a test clock) running as ROOT in a
#   privileged container with a REAL systemd + systemd-logind (jrei/systemd-ubuntu:24.04, a throw-away user with a real logind session)
#     <--http, 127.0.0.1 in the container (a TCP forwarder built here)-->  `php -S` on the docker bridge serving RivetCore\Rmm
#     (e2e/php_scratch/router.php) on a SCRATCH database
#
# Checked through the server's own tables (endpoint_agent_jobs, audit_events), never through the agent's word alone:
#   1. a restricted shell job runs as rivet-restricted and is stored succeeded, execution_context_actual = restricted, with actual_user and
#      actual_user_id in the job's outcome in the execution audit trail;
#   2. a current_user job (named session) runs as the logged-on user and is stored succeeded, execution_context_actual = current_user, with
#      actual_user, actual_user_id and actual_session in the outcome;
#   3. a System job of the same agent is stored succeeded with no actual context (its report is the report of before);
#   4. a FORGED result (sent with the device's own token after the agent was stopped: a restricted job reported as run by SYSTEM, another
#      with no actual_context at all) is stored failed / context_mismatch (actual_context_differs / actual_context_missing) and audited;
#   5. a LEGACY agent (default: the v1.0.0-rc.79 agent, built from that tag; it has no actual_* member at all), on another machine (its own
#      ubuntu container: a second install on the first machine would wait for approval as a re-install), enrols, is never sent a non-system
#      job (422, never downgraded), and its System job's result, without the members, is accepted exactly as before.
#
#   RIVETCORE_TEST_DB_HOST/PORT/USER/PASS/NAME=... (NAME must contain "scratch": it is DROPPED and recreated)
#   [LEGACY_REF=v1.0.0-rc.79] [LEGACY_AGENT_BIN=<agenttest build of an older agent>] [GOMODCACHE_DIR=<Go module cache, for offline builds>]
#   [AGENT_BIN=<agenttest build to test instead of this tree's agent; e.g. one that sends other members, to see the proof fail>]
#   [GO_IMAGE=golang:<go.mod>] [SYSTEMD_IMAGE=jrei/systemd-ubuntu:24.04] [UBUNTU_IMAGE=ubuntu:24.04] [PROOF_NAME=rivetit-exec-context-proof]
#   [PHP_PORT=<free port>]
#   e2e/run_exec_context_proof.sh
#
# Needs docker (privileged), php (mysqli), curl, git. Prints "ok:"/"FAIL:" lines and a final "EXEC CONTEXT PROOF PASS" or "EXEC CONTEXT PROOF FAIL".
# Windows is not exercised (its contexts are off by default and Windows-unverified).
# shellcheck disable=SC2034  # variables are read inside the eval-ed check strings
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; REPO="$(cd "$ROOT/.." && pwd)"
case "${RIVETCORE_TEST_DB_NAME:-}" in *scratch*) ;; *) echo "Refusing: RIVETCORE_TEST_DB_NAME must name a scratch database"; exit 2;; esac
IMG="${SYSTEMD_IMAGE:-jrei/systemd-ubuntu:24.04}"
NAME="${PROOF_NAME:-rivetit-exec-context-proof}"; NAME2="$NAME-legacy"
UBUNTU="${UBUNTU_IMAGE:-ubuntu:24.04}"
LEGACY_REF="${LEGACY_REF:-v1.0.0-rc.79}"
GOVER="$(sed -n 's/^go \([0-9.]*\).*/\1/p' "$ROOT/go.mod" | head -1)"
GO_IMAGE="${GO_IMAGE:-golang:$GOVER}"
GATEWAY="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || echo 172.17.0.1)"
freeport() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1])"; }
PHPPORT="${PHP_PORT:-$(freeport)}"
SERVER="http://$GATEWAY:$PHPPORT"          # the server as this host (and the technician API calls) reach it
AGENT_SERVER="http://127.0.0.1:$PHPPORT"    # the server as the agent in the container reaches it (through the forwarder)
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rivetit-ctxproof.XXXXXX")"
fail=0
ok()  { echo "ok: $*"; }
bad() { echo "FAIL: $*"; fail=1; }
chk() { if eval "$2"; then ok "$1"; else bad "$1  [$2]"; fi; }
wait_for() { local t=$1 c=$2 i=0; while ! eval "$c"; do i=$((i+1)); [ $i -ge $((t*2)) ] && return 1; sleep 0.5; done; return 0; }
PHPPID=""
cleanup() { docker rm -f "$NAME" "$NAME2" >/dev/null 2>&1 || true; [ -n "$PHPPID" ] && kill "$PHPPID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT
docker rm -f "$NAME" "$NAME2" >/dev/null 2>&1 || true
dbq() { php -r 'mysqli_report(MYSQLI_REPORT_OFF); $m = new mysqli(getenv("RIVETCORE_TEST_DB_HOST") ?: "127.0.0.1", getenv("RIVETCORE_TEST_DB_USER") ?: "root", getenv("RIVETCORE_TEST_DB_PASS") ?: "", getenv("RIVETCORE_TEST_DB_NAME"), (int) (getenv("RIVETCORE_TEST_DB_PORT") ?: 3306)); $r = $m->query($argv[1]); if ($r instanceof mysqli_result) { $row = $r->fetch_row(); echo $row[0] ?? ""; } elseif (!$r) { fwrite(STDERR, $m->error . "\n"); }' "$1"; }
jget() { php -r '$d=json_decode(stream_get_contents(STDIN), true); $v=$d; foreach (explode(".", $argv[1]) as $k) { if (is_array($v) && array_key_exists($k, $v)) { $v=$v[$k]; } else { $v=null; break; } } echo is_bool($v) ? ($v ? "true" : "false") : (is_scalar($v) ? $v : json_encode($v));' "$1"; }
api() { # api METHOD path [json-body] -> body on stdout, status in $WORK/code (technician API, the fixture's administrator)
  local m=$1 p=$2 b="${3:-}" out
  if [ -n "$b" ]; then out="$(curl -s -w '\n%{http_code}' -X "$m" -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' --data "$b" "$SERVER/api/v1/endpoint_devices/$p")"
  else out="$(curl -s -w '\n%{http_code}' -X "$m" -H "Authorization: Bearer $ADMIN" "$SERVER/api/v1/endpoint_devices/$p")"; fi
  printf '%s' "${out##*$'\n'}" >"$WORK/code"; printf '%s' "${out%$'\n'*}"
}
A() { R="$(api "$@")"; CODE="$(cat "$WORK/code")"; }
jobcol() { dbq "SELECT COALESCE($2, '<null>') FROM endpoint_agent_jobs WHERE job_id = '$1'"; }
final() { # final JOBID [seconds]: waits for a final state of the job and prints it
  local j=$1 t="${2:-120}" i=0 st=""
  while [ $i -lt $((t*2)) ]; do st="$(jobcol "$j" state)"; case "$st" in succeeded|failed|timed_out|cancelled|expired|refused) echo "$st"; return 0;; esac; i=$((i+1)); sleep 0.5; done
  echo "$st"; return 1
}
outcome() { # outcome JOBID key: a member of the job's latest outcome in the execution audit trail
  dbq "SELECT COALESCE(JSON_VALUE(metadata_json, '\$.$2'), '<null>') FROM audit_events WHERE entity_type = 'rmm_job' AND entity_id = '$1' AND event_type LIKE 'rmm.exec.%' ORDER BY audit_id DESC LIMIT 1"
}
q() { docker exec "$NAME" "$@"; }

echo "== building the agent (agenttest: plain http) and the legacy agent ($LEGACY_REF) in $GO_IMAGE"
MODS="${GOMODCACHE_DIR:-$WORK/gomod}"; mkdir -p "$MODS" "$WORK/gocache"
gob() { # gob <source dir> <output name>
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e CGO_ENABLED=0 -e GOCACHE=/w/gocache -e GOMODCACHE=/gomod -e GOFLAGS=-mod=mod ${GOMODCACHE_DIR:+-e GOPROXY=off} \
    -v "$1":/src:ro -v "$WORK":/w -v "$MODS":/gomod -w /src "$GO_IMAGE" go build -trimpath -tags agenttest -o "/w/$2" .
}
if [ -n "${AGENT_BIN:-}" ]; then cp "$AGENT_BIN" "$WORK/rivetit-agent"; else gob "$ROOT" rivetit-agent || { echo "cannot build the agent"; exit 2; }; fi
# the agenttest build speaks plain http only to loopback: inside the container 127.0.0.1:<port> is forwarded to the server on the docker bridge
mkdir -p "$WORK/fwd"
cat >"$WORK/fwd/go.mod" <<'GOMOD'
module fwd

go 1.22
GOMOD
cat >"$WORK/fwd/main.go" <<'GOSRC'
// fwd LISTEN TARGET: a plain TCP forwarder (test fixture of run_exec_context_proof.sh).
package main

import (
	"io"
	"net"
	"os"
)

func main() {
	l, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		panic(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			u, err := net.Dial("tcp", os.Args[2])
			if err != nil {
				return
			}
			defer u.Close()
			go func() { _, _ = io.Copy(u, c); u.(*net.TCPConn).CloseWrite() }()
			_, _ = io.Copy(c, u)
		}(c)
	}
}
GOSRC
gob "$WORK/fwd" fwd-bin || { echo "cannot build the forwarder"; exit 2; }
if [ -z "${LEGACY_AGENT_BIN:-}" ]; then
  # the legacy tree is checked out through a throw-away index into the work directory: the repository's own index and work tree are untouched
  mkdir -p "$WORK/legacy"
  GIT_INDEX_FILE="$WORK/legacy.index" git -C "$REPO" read-tree "$LEGACY_REF" && GIT_INDEX_FILE="$WORK/legacy.index" git -C "$REPO" checkout-index -a --prefix="$WORK/legacy/" ||
    { echo "cannot check out $LEGACY_REF"; exit 2; }
  gob "$WORK/legacy/endpoint-agent" rivetit-agent-legacy || { echo "cannot build the legacy agent"; exit 2; }
  LEGACY_AGENT_BIN="$WORK/rivetit-agent-legacy"
fi
chk "the 1.0.0 agent knows the contract members (actual_context, actual_user_id, actual_session)" 'grep -qa actual_context "$WORK/rivetit-agent" && grep -qa actual_user_id "$WORK/rivetit-agent" && grep -qa actual_session "$WORK/rivetit-agent"'
chk "the legacy agent ($LEGACY_REF) has no actual_context member at all" '! grep -qa actual_context "$LEGACY_AGENT_BIN"'

echo "== scratch database and server ($SERVER)"
php -r 'mysqli_report(MYSQLI_REPORT_OFF); $n = getenv("RIVETCORE_TEST_DB_NAME"); $m = new mysqli(getenv("RIVETCORE_TEST_DB_HOST") ?: "127.0.0.1", getenv("RIVETCORE_TEST_DB_USER") ?: "root", getenv("RIVETCORE_TEST_DB_PASS") ?: "", "", (int) (getenv("RIVETCORE_TEST_DB_PORT") ?: 3306));
  $m->query("DROP DATABASE IF EXISTS `$n`"); $m->query("CREATE DATABASE `$n` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"); exit($m->error ? 1 : 0);' || { echo "cannot reset the scratch database"; exit 2; }
mkdir -p "$WORK/state"
SETUP="$(RMM_GOLDEN_ALLOW_LINUX=1 php "$HERE/php_scratch/setup.php" "$WORK/state" "https://$GATEWAY:$PHPPORT")" || { echo "setup failed: $SETUP"; exit 2; }
TOKEN="$(printf '%s' "$SETUP" | jget token)"; ADMIN="$(printf '%s' "$SETUP" | jget admin_api_token)"
RMM_PROOF_INSECURE=1 RMM_GOLDEN_ALLOW_LINUX=1 PHP_CLI_SERVER_WORKERS=4 RMM_GOLDEN_STATE="$WORK/state" php -d display_errors=0 -d log_errors=1 -d "error_log=$WORK/php.log" -S "$GATEWAY:$PHPPORT" "$HERE/php_scratch/router.php" >/dev/null 2>&1 &
PHPPID=$!
wait_for 15 "curl -s -o /dev/null $SERVER/api/v1/nothing" || { bad "php -S did not start"; exit 1; }

echo "== real systemd + logind container ($IMG), a logged-on user, the agent as root"
docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /tmp --tmpfs /run --tmpfs /run/lock "$IMG" >/dev/null
for _ in $(seq 1 60); do q systemctl is-system-running 2>/dev/null | grep -Eq 'running|degraded' && break; sleep 0.5; done
q sh -c 'systemctl start dbus.socket dbus.service systemd-logind.service && useradd -m -s /bin/bash ctxproof &&
  (setsid script -qfc "su - ctxproof -c \"sleep 3000\"" /dev/null >/dev/null 2>&1 &) && sleep 2' || { bad "no logind session"; exit 1; }
SID="$(q loginctl list-sessions --no-legend | awk '$3 == "ctxproof" {print $1; exit}')"
UIDU="$(q id -u ctxproof)"
chk "a real logind session of ctxproof ($SID)" '[ -n "$SID" ]'
q sh -c 'mkdir -p /opt/rivetit-agent && chmod 0755 /opt/rivetit-agent'
docker cp "$WORK/rivetit-agent" "$NAME:/opt/rivetit-agent/rivetit-agent"
q sh -c 'chown root:root /opt/rivetit-agent/rivetit-agent* && chmod 0755 /opt/rivetit-agent/rivetit-agent*'
printf '%s' "$TOKEN" | docker exec -i "$NAME" sh -c 'umask 077; cat >/root/enroll.token'
docker cp "$WORK/fwd-bin" "$NAME:/usr/local/bin/proof-fwd"
docker exec -d "$NAME" /usr/local/bin/proof-fwd "127.0.0.1:$PHPPORT" "$GATEWAY:$PHPPORT"
chk "the loopback forwarder reaches the server" 'wait_for 15 "q bash -c \"exec 3<>/dev/tcp/127.0.0.1/$PHPPORT\" 2>/dev/null"'
start_agent() { # start_agent <container> <binary> <state dir>
  docker exec "$1" /opt/rivetit-agent/"$2" enroll --state-dir "$3" --server "$AGENT_SERVER" --token-file /root/enroll.token >"$WORK/enroll-$2.out" 2>&1 ||
    { bad "$2 enroll: $(cat "$WORK/enroll-$2.out")"; return 1; }
  docker exec -d "$1" sh -c "echo \$\$ >/root/$2.pid; exec /opt/rivetit-agent/$2 run --state-dir $3 --no-update --min-interval 2 --pending-interval 2 >/root/$2.log 2>&1"
}
stop_agent() { # stop_agent <container> <binary>: stops the agent and waits until its process is gone
  docker exec "$1" sh -c "p=\$(cat /root/$2.pid) && kill \$p && for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 \$p 2>/dev/null || exit 0; sleep 0.5; done; exit 1"
}
lastevent() { dbq "SELECT event_type FROM audit_events WHERE entity_type = 'rmm_job' AND entity_id = '$1' ORDER BY audit_id DESC LIMIT 1"; }

start_agent "$NAME" rivetit-agent /var/lib/rivetit-agent
wait_for 60 "[ \"\$(dbq 'SELECT COUNT(*) FROM endpoint_agent_devices')\" = 1 ]"
DEV="$(dbq 'SELECT device_id FROM endpoint_agent_devices ORDER BY device_id LIMIT 1')"
chk "the 1.0.0 agent enrolled and is device $DEV" '[ -n "$DEV" ]'
[ -n "$DEV" ] || { docker exec "$NAME" tail -n 20 /root/rivetit-agent.log; echo "EXEC CONTEXT PROOF FAIL"; exit 1; }
chk "it announced exec:restricted and exec:current_user (one list: verifier and capabilities)" 'wait_for 60 "dbq \"SELECT capabilities_json FROM rmm_device_state WHERE device_id = $DEV\" | grep -q exec:current_user" && dbq "SELECT capabilities_json FROM rmm_device_state WHERE device_id = $DEV" | grep -q exec:restricted'

echo "== 1. restricted"
A POST "$DEV/jobs" '{"type":"shell","script":"echo \"ran-as=$(id -un) uid=$(id -u)\"","timeout_s":60,"execution_context":"restricted"}'
J1="$(printf '%s' "$R" | jget job_id)"
chk "queued (201)" '[ "$CODE" = 201 ] && [ -n "$J1" ]'
ST="$(final "$J1")"; RU="$(q id -u rivet-restricted 2>/dev/null)"
chk "stored succeeded" '[ "$ST" = succeeded ]'
chk "ran as rivet-restricted (output)" '[ "$(jobcol "$J1" output)" = "ran-as=rivet-restricted uid=$RU" ]'
chk "execution_context_actual = restricted (requested restricted, no context_reason)" '[ "$(jobcol "$J1" execution_context_actual)" = restricted ] && [ "$(jobcol "$J1" execution_context_requested)" = restricted ] && [ "$(jobcol "$J1" context_reason)" = "<null>" ]'
chk "audit outcome: actual_user rivet-restricted, actual_user_id $RU, no session" '[ "$(outcome "$J1" actual_user)" = rivet-restricted ] && [ "$(outcome "$J1" actual_user_id)" = "$RU" ] && [ "$(outcome "$J1" actual_session)" = "<null>" ]'

echo "== 2. current_user (named session)"
A POST "$DEV/jobs" '{"type":"shell","script":"echo \"ran-as=$(id -un) uid=$(id -u)\"","timeout_s":60,"execution_context":"current_user","user_session":"ctxproof"}'
J2="$(printf '%s' "$R" | jget job_id)"
chk "queued (201)" '[ "$CODE" = 201 ] && [ -n "$J2" ]'
ST="$(final "$J2")"
chk "stored succeeded" '[ "$ST" = succeeded ]'
chk "ran as ctxproof (output)" '[ "$(jobcol "$J2" output)" = "ran-as=ctxproof uid=$UIDU" ]'
chk "execution_context_actual = current_user" '[ "$(jobcol "$J2" execution_context_actual)" = current_user ] && [ "$(jobcol "$J2" context_reason)" = "<null>" ]'
chk "audit outcome: actual_user ctxproof, actual_user_id $UIDU, actual_session $SID" '[ "$(outcome "$J2" actual_user)" = ctxproof ] && [ "$(outcome "$J2" actual_user_id)" = "$UIDU" ] && [ "$(outcome "$J2" actual_session)" = "$SID" ]'

echo "== 3. System job of the same agent"
A POST "$DEV/jobs" '{"type":"shell","script":"id -un","timeout_s":60}'
J3="$(printf '%s' "$R" | jget job_id)"
ST="$(final "$J3")"
chk "a System job: succeeded as root, no actual context, no actual_user (its report is the report of before)" '[ "$ST" = succeeded ] && [ "$(jobcol "$J3" output)" = root ] && [ "$(jobcol "$J3" execution_context_actual)" = "<null>" ] && [ "$(outcome "$J3" actual_user)" = "<null>" ]'

echo "== 4. forged results (the agent stopped; the device's own token)"
chk "the agent stopped" 'stop_agent "$NAME" rivetit-agent'
DTOK="$(q cat /var/lib/rivetit-agent/device.token | sed -n 's/^v1:plain://p')"
dev() { # dev METHOD [json-body]: the device API with the device token (never printed)
  if [ -n "${2:-}" ]; then curl -s -o /dev/null -w '%{http_code}' -X "$1" -H "Authorization: Bearer $DTOK" -H 'Content-Type: application/json' --data "$2" "$SERVER/api/v1/agent_jobs"
  else curl -s -H "Authorization: Bearer $DTOK" "$SERVER/api/v1/agent_jobs"; fi
}
forge() { # forge <extra report members as json fragment> -> job id
  local j
  A POST "$DEV/jobs" '{"type":"shell","script":"id -un","timeout_s":60,"execution_context":"restricted"}'
  j="$(printf '%s' "$R" | jget job_id)"
  dev GET | grep -q "\"$j\"" || { echo "not-offered"; return; }
  [ "$(dev POST "{\"job_id\":\"$j\",\"attempt\":1,\"state\":\"running\"}")" = 200 ] || { echo "running-refused"; return; }
  [ "$(dev POST "{\"job_id\":\"$j\",\"attempt\":1,\"state\":\"succeeded\",\"exit_code\":0,\"output\":\"root\"$1}")" = 200 ] || { echo "final-refused"; return; }
  echo "$j"
}
F1="$(forge ',"actual_context":"system","actual_user":"root"')"
chk "a restricted job reported as run by SYSTEM: stored failed / context_mismatch / actual_context_differs (actual system kept as evidence)" '[ "$(jobcol "$F1" state)" = failed ] && [ "$(jobcol "$F1" reason)" = context_mismatch ] && [ "$(jobcol "$F1" context_reason)" = actual_context_differs ] && [ "$(jobcol "$F1" execution_context_actual)" = system ]'
chk "audited as rmm.exec.context_failure with the reported state and context" '[ "$(lastevent "$F1")" = rmm.exec.context_failure ] && [ "$(outcome "$F1" reported_state)" = succeeded ] && [ "$(outcome "$F1" reported_context)" = system ]'
F2="$(forge '')"
chk "a restricted job reported without actual_context: stored failed / context_mismatch / actual_context_missing" '[ "$(jobcol "$F2" state)" = failed ] && [ "$(jobcol "$F2" reason)" = context_mismatch ] && [ "$(jobcol "$F2" context_reason)" = actual_context_missing ]'
F3="$(forge ',"actual_context":"Restricted"')"
chk "another spelling (Restricted): stored failed / context_mismatch / actual_context_invalid" '[ "$(jobcol "$F3" reason)" = context_mismatch ] && [ "$(jobcol "$F3" context_reason)" = actual_context_invalid ]'

echo "== 5. legacy agent ($LEGACY_REF), on another machine"
docker run -d --name "$NAME2" "$UBUNTU" sleep 3000 >/dev/null
docker exec "$NAME2" sh -c 'mkdir -p /opt/rivetit-agent && chmod 0755 /opt/rivetit-agent'
docker cp "$LEGACY_AGENT_BIN" "$NAME2:/opt/rivetit-agent/rivetit-agent-legacy"
docker cp "$WORK/fwd-bin" "$NAME2:/usr/local/bin/proof-fwd"
printf '%s' "$TOKEN" | docker exec -i "$NAME2" sh -c 'umask 077; cat >/root/enroll.token'
docker exec -d "$NAME2" /usr/local/bin/proof-fwd "127.0.0.1:$PHPPORT" "$GATEWAY:$PHPPORT"
wait_for 15 "docker exec $NAME2 bash -c \"exec 3<>/dev/tcp/127.0.0.1/$PHPPORT\" 2>/dev/null" || bad "the legacy machine cannot reach the server"
start_agent "$NAME2" rivetit-agent-legacy /var/lib/rivetit-agent-legacy
wait_for 60 "[ \"\$(dbq \"SELECT COUNT(*) FROM endpoint_agent_devices WHERE link_state = 'linked'\")\" = 2 ]"
DEV2="$(dbq "SELECT device_id FROM endpoint_agent_devices WHERE device_id <> $DEV ORDER BY device_id DESC LIMIT 1")"
chk "the legacy agent enrolled as device $DEV2 (linked) and checked in without any exec: capability" '[ "$(dbq "SELECT link_state FROM endpoint_agent_devices WHERE device_id = $DEV2")" = linked ] && wait_for 60 "dbq \"SELECT capabilities_json FROM rmm_device_state WHERE device_id = $DEV2\" | grep -q job:shell" && ! dbq "SELECT capabilities_json FROM rmm_device_state WHERE device_id = $DEV2" | grep -q "exec:"'
A POST "$DEV2/jobs" '{"type":"shell","script":"id -un","timeout_s":60,"execution_context":"restricted"}'
echo "   restricted request for the legacy device: $CODE $R" | cut -c1-300
chk "a restricted job for the legacy agent is refused at the server (422 context_unsupported), never downgraded" '[ "$CODE" = 422 ] && printf "%s" "$R" | grep -q context_unsupported && [ "$(dbq "SELECT COUNT(*) FROM endpoint_agent_jobs WHERE device_id = $DEV2")" = 0 ]'
A POST "$DEV2/jobs" '{"type":"shell","script":"id -un","timeout_s":60}'
J5="$(printf '%s' "$R" | jget job_id)"
ST="$(final "$J5")"
echo "   legacy System job $J5: $ST, reason $(jobcol "$J5" reason), actual $(jobcol "$J5" execution_context_actual)"
chk "its System job's result, without any actual_* member, is accepted exactly as before (succeeded, actual NULL, no context_reason)" '[ "$ST" = succeeded ] && [ "$(jobcol "$J5" output)" = root ] && [ "$(jobcol "$J5" execution_context_actual)" = "<null>" ] && [ "$(jobcol "$J5" context_reason)" = "<null>" ] && [ "$(jobcol "$J5" reason)" = "<null>" ]'
stop_agent "$NAME2" rivetit-agent-legacy >/dev/null 2>&1

if [ "$fail" = 0 ]; then echo "EXEC CONTEXT PROOF PASS"; else
  echo "--- agent logs"; docker exec "$NAME" tail -n 20 /root/rivetit-agent.log; docker exec "$NAME2" tail -n 20 /root/rivetit-agent-legacy.log
  echo "--- php log"; tail -n 20 "$WORK/php.log"
  echo "EXEC CONTEXT PROOF FAIL"; exit 1
fi
