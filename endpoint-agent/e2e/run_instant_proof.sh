#!/usr/bin/env bash
# REAL-agent proof of instant job delivery (docs/rmm/INSTANT_JOBS.md) on Linux:
#
#   the Linux agent (release build, unprivileged, its own state directory)
#     <--TLS-->  a private nginx of this user (self-signed CA), with docs/rmm/templates/instant/nginx-location.conf
#        |-- /api/v1/agent_instant --(Unix socket)--> scripts/rmm-instant-hub.php
#        `-- everything else --------> `php -S` serving RivetCore\Rmm on a SCRATCH database
#
# The check-in interval is 300 s while the times are taken, so a job that starts within seconds was started by the signal. Shows: queue-to-start times of 20 jobs queued
# through the technician REST API; the fallback with the service stopped (the job runs at the next check-in); the recovery; repeated signals; a revoked device.
#
# Nothing here touches a real database: RIVETCORE_TEST_DB_NAME must contain "scratch" and is DROPPED AND RECREATED. Needs nginx, php (mysqli), curl, openssl.
#
#   RIVETCORE_TEST_DB_HOST/PORT/USER/PASS/NAME=... AGENT_BIN=path e2e/run_instant_proof.sh
#
# Prints "ok:"/"FAIL:" lines and a final "INSTANT PROOF PASS" or "INSTANT PROOF FAIL".
# shellcheck disable=SC2034  # variables are read inside the eval-ed check strings
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; CORE="$(cd "$ROOT/.." && pwd)"
freeport() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1])"; }
PHPPORT="$(freeport)"; TLSPORT="$(freeport)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rivetit-instantproof.XXXXXX")"
case "${RIVETCORE_TEST_DB_NAME:-}" in *scratch*) ;; *) echo "Refusing: RIVETCORE_TEST_DB_NAME must name a scratch database"; exit 2;; esac
[ -x "${AGENT_BIN:-}" ] || { echo "Set AGENT_BIN to a Linux agent build"; exit 2; }
export RIVETIT_AGENT_ALLOW_NONROOT=1
fail=0
ok()  { echo "ok: $*"; }
bad() { echo "FAIL: $*"; fail=1; }
chk() { if eval "$2"; then ok "$1"; else bad "$1  [$2]"; fi; }
wait_for() { local t=$1 c=$2 i=0; while ! eval "$c"; do i=$((i+1)); [ $i -ge $((t*10)) ] && return 1; sleep 0.1; done; return 0; }
PHPPID=""; NGINXPID=""; HUBPID=""; AGENTPID=""
cleanup() {
  for p in $AGENTPID $NGINXPID $HUBPID $PHPPID; do kill "$p" 2>/dev/null || true; done
  if [ -n "${KEEP:-}" ]; then echo "kept: $WORK"; elif [ -n "$WORK" ]; then rm -rf "${WORK:?}"; fi
}
trap cleanup EXIT

echo "== scratch database and server"
php -r '
  mysqli_report(MYSQLI_REPORT_OFF);
  $n = getenv("RIVETCORE_TEST_DB_NAME");
  $m = new mysqli(getenv("RIVETCORE_TEST_DB_HOST") ?: "127.0.0.1", getenv("RIVETCORE_TEST_DB_USER") ?: "root", getenv("RIVETCORE_TEST_DB_PASS") ?: "", "", (int) (getenv("RIVETCORE_TEST_DB_PORT") ?: 3306));
  $m->query("DROP DATABASE IF EXISTS `$n`"); $m->query("CREATE DATABASE `$n` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"); exit($m->error ? 1 : 0);' || { echo "cannot reset the scratch database"; exit 2; }
mkdir -p "$WORK/state" "$WORK/tls" "$WORK/run" "$WORK/agent" "$WORK/marks"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=rivetit-instantproof" -addext "subjectAltName=IP:127.0.0.1" -keyout "$WORK/tls/key.pem" -out "$WORK/tls/ca.pem" >/dev/null 2>&1
chmod 644 "$WORK/tls/key.pem"
export RMM_GOLDEN_ALLOW_LINUX=1 RMM_PROOF_INSTANT_DIR="$WORK/run"
SETUP="$(php "$HERE/php_scratch/setup.php" "$WORK/state" "https://127.0.0.1:$TLSPORT")" || { echo "setup failed: $SETUP"; exit 2; }
TOKEN="$(printf '%s' "$SETUP" | php -r 'echo json_decode(stream_get_contents(STDIN), true)["token"];')"
ADMIN="$(printf '%s' "$SETUP" | php -r 'echo json_decode(stream_get_contents(STDIN), true)["admin_api_token"];')"
dbq() { php -r 'mysqli_report(MYSQLI_REPORT_OFF); $m = new mysqli(getenv("RIVETCORE_TEST_DB_HOST") ?: "127.0.0.1", getenv("RIVETCORE_TEST_DB_USER") ?: "root", getenv("RIVETCORE_TEST_DB_PASS") ?: "", getenv("RIVETCORE_TEST_DB_NAME"), (int) (getenv("RIVETCORE_TEST_DB_PORT") ?: 3306)); $r = $m->query($argv[1]); if ($r instanceof mysqli_result) { $row = $r->fetch_row(); echo $row[0] ?? ""; } elseif (!$r) { fwrite(STDERR, $m->error . "\n"); }' "$1"; }
interval() { dbq "UPDATE endpoint_agent_settings SET check_in_interval_s = $1"; }
interval 300
PHP_CLI_SERVER_WORKERS=4 RMM_GOLDEN_STATE="$WORK/state" php -d display_errors=0 -d log_errors=1 -d "error_log=$WORK/php.log" -S "127.0.0.1:$PHPPORT" "$HERE/php_scratch/router.php" >/dev/null 2>&1 &
PHPPID=$!
start_hub() { php "$CORE/scripts/rmm-instant-hub.php" --dir="$WORK/run" --max-connections=20 2>>"$WORK/hub.log" & HUBPID=$!; wait_for 5 "[ -s $WORK/run/status-0.json ]"; }
stop_hub() { kill "$HUBPID" 2>/dev/null; wait "$HUBPID" 2>/dev/null; HUBPID=""; }
chmod 0750 "$WORK/run"
start_hub || bad "the service did not start"
sed "s#/run/rivetit-instant/#$WORK/run/#" "$CORE/docs/rmm/templates/instant/nginx-location.conf" >"$WORK/instant.conf"
cat >"$WORK/nginx.conf" <<NG
pid $WORK/nginx.pid; error_log $WORK/nginx.log; daemon off; worker_processes 1;
events {}
http {
  access_log off;
  client_body_temp_path $WORK/tmp; proxy_temp_path $WORK/tmp; fastcgi_temp_path $WORK/tmp; uwsgi_temp_path $WORK/tmp; scgi_temp_path $WORK/tmp;
  server {
    listen 127.0.0.1:$TLSPORT ssl;
    ssl_certificate $WORK/tls/ca.pem; ssl_certificate_key $WORK/tls/key.pem;
    client_max_body_size 4m;
    include $WORK/instant.conf;
    location / { proxy_pass http://127.0.0.1:$PHPPORT; proxy_set_header X-Forwarded-Proto https; proxy_set_header Host \$host; proxy_http_version 1.1; }
  }
}
NG
mkdir -p "$WORK/tmp"
"${NGINX_BIN:-nginx}" -p "$WORK" -e "$WORK/nginx.log" -c "$WORK/nginx.conf" & NGINXPID=$!
wait_for 15 "curl -s --cacert $WORK/tls/ca.pem -o /dev/null https://127.0.0.1:$TLSPORT/api/v1/nothing" || { bad "TLS proxy did not start"; exit 1; }
chk "the service opened no network port" '! ss -ltnpH 2>/dev/null | grep -q "pid=$HUBPID," && [ "$(stat -c %a $WORK/run/agents.sock)" = 770 ]'
chk "without a ticket the public address answers 401" '[ "$(curl -s -o /dev/null -w "%{http_code}" --cacert $WORK/tls/ca.pem https://127.0.0.1:$TLSPORT/api/v1/agent_instant)" = 401 ]'

echo "== the agent"
printf '%s' "$TOKEN" >"$WORK/token"; chmod 600 "$WORK/token"
"$AGENT_BIN" enroll --state-dir "$WORK/agent" --server "https://127.0.0.1:$TLSPORT" --ca "$WORK/tls/ca.pem" --token-file "$WORK/token" >/dev/null || { bad "enroll"; exit 1; }
start_agent() { "$AGENT_BIN" run --state-dir "$WORK/agent" --no-update --min-interval 5 >>"$WORK/agent.out" 2>&1 & AGENTPID=$!; }
stop_agent() { kill "$AGENTPID" 2>/dev/null; wait "$AGENTPID" 2>/dev/null; AGENTPID=""; }
start_agent
DEV="$(dbq "SELECT MAX(device_id) FROM endpoint_agent_devices")"
connected() { grep -hq "\"devices\":\[$DEV\]" "$WORK"/run/status-*.json 2>/dev/null; }
chk "device $DEV is connected to the service after its first check-in" 'wait_for 60 connected'
queue() { # queue NAME -> the job writes the time it started to marks/NAME
  curl -s -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d "{\"type\":\"shell\",\"script\":\"date +%s%N > $WORK/marks/$1\"}" "http://127.0.0.1:$PHPPORT/api/v1/endpoint_devices/$DEV/jobs"
}
R="$(queue warm)"; wait_for 20 "[ -s $WORK/marks/warm ]" || bad "the first job did not run: $R"
checkins() { dbq "SELECT last_seq FROM endpoint_agent_devices WHERE device_id = $DEV"; }

echo "== queue to start, check-in interval 300 s"
SEQ="$(checkins)"; : >"$WORK/times"
for i in $(seq 1 20); do
  sleep "${GAP:-6}"
  T0="$(date +%s%N)"; queue "j$i" >/dev/null; T1="$(date +%s%N)"
  if wait_for 20 "[ -s $WORK/marks/j$i ]"; then
    S="$(cat "$WORK/marks/j$i")"; echo "$(( (S - T0) / 1000000 )) $(( (S - T1) / 1000000 ))" >>"$WORK/times"
  else bad "job $i did not start within 20 s"; fi
done
sort -n "$WORK/times" | awk '{a[NR]=$1; b[NR]=$2} END {printf "queue to start of %d jobs, from sending the request: median %d ms, longest %d ms (shortest %d ms)\n", NR, a[int((NR+1)/2)], a[NR], a[1]}'
awk '{print $2}' "$WORK/times" | sort -n | awk '{a[NR]=$1} END {printf "  from the answer of the web request: median %d ms, longest %d ms\n", a[int((NR+1)/2)], a[NR]}'
chk "every one of the 20 started within 2 s" '[ "$(wc -l <$WORK/times)" = 20 ] && [ "$(sort -n $WORK/times | tail -1 | cut -d" " -f1)" -lt 2000 ]'
chk "no check-in happened meanwhile (sequence $SEQ)" '[ "$(checkins)" = "$SEQ" ]'

echo "== ten jobs at once"
T0="$(date +%s%N)"; for i in $(seq 1 10); do queue "b$i" >/dev/null; done
chk "all ten ran" 'wait_for 40 "[ \$(ls $WORK/marks | grep -c ^b) = 10 ]"'
L="$(cat "$WORK"/marks/b* | sort -n | tail -1)"; echo "the last of ten started after $(( (L - T0) / 1000000 )) ms"

echo "== repeated and forged signals"
N0="$(dbq "SELECT COUNT(*) FROM endpoint_agent_jobs")"
php -r 'require $argv[1] . "/vendor/autoload.php"; for ($i = 0; $i < 300; ++$i) { $s = stream_socket_client("udg://" . $argv[2] . "/signal-0.sock"); fwrite($s, json_encode(["jobs" => [(int) $argv[3]], "at" => (int) (microtime(true) * 1000)])); usleep(10000); }' "$CORE" "$WORK/run" "$DEV"
sleep 2
chk "300 forged signals run nothing (no job, none repeated) and the agent still works" '[ "$(dbq "SELECT COUNT(*) FROM endpoint_agent_jobs")" = "$N0" ] && [ "$(dbq "SELECT COUNT(*) FROM endpoint_agent_jobs WHERE offered_count > 1")" = 0 ] && queue after >/dev/null && wait_for 30 "[ -s $WORK/marks/after ]"'

echo "== fallback: the service is stopped"
interval 20
stop_agent; start_agent   # it learns the shorter interval at its first check-in; wait until that is over and it is connected again
chk "the restarted agent is connected" 'wait_for 60 "[ \$(grep -c \"instant job delivery is active\" $WORK/agent.out) -ge 2 ]"'
sleep 2; stop_hub; SEQ="$(checkins)"
chk "the service is gone" '[ -z "$(ls $WORK/run/*.sock 2>/dev/null)" ]'
T0="$(date +%s%N)"; queue fb >/dev/null; T1="$(date +%s%N)"
chk "queueing works without the service and takes no longer ($(( (T1 - T0) / 1000000 )) ms)" '[ $(( (T1 - T0) / 1000000 )) -lt 2000 ]'
chk "the job runs, and only after the next check-in (sequence $SEQ)" 'wait_for 60 "[ -s $WORK/marks/fb ]" && [ "$(checkins)" -gt "$SEQ" ]'
S="$(cat "$WORK/marks/fb")"; echo "fallback: started after $(( (S - T0) / 1000 / 1000 )) ms with a 20 s interval"
start_hub
T0="$(date +%s)"; chk "the agent comes back by itself" 'wait_for 120 connected'; echo "reconnected after $(( $(date +%s) - T0 )) s"

echo "== a revoked device"
php -r 'require $argv[1] . "/vendor/autoload.php"; (new RivetCore\Tests\Support\GoldenEdition($argv[2], false))->module->deviceService()->revoke((int) $argv[3], "proof", 1);' "$CORE" "$WORK/state" "$DEV"
chk "the server revoked it" '[ -n "$(dbq "SELECT revoked_at FROM endpoint_agent_devices WHERE device_id = $DEV")" ]'
chk "its connection ends and the agent goes dormant without waiting for a check-in" 'wait_for 8 "grep -q REVOKED $WORK/agent.out" && wait_for 8 "! connected"'
chk "no ticket, device token or script text in the logs of the service" '! grep -qE "it1\.|rvtd|date \+" "$WORK/hub.log"'
sed 's/^/   hub: /' "$WORK/hub.log" | tail -5
chk "polls and reports of one device did not deadlock" '! grep -qi deadlock "$WORK/php.log" 2>/dev/null'
[ -s "$WORK/php.log" ] && { echo "   php.log:"; tail -5 "$WORK/php.log"; }
if [ "$fail" = 0 ]; then echo "INSTANT PROOF PASS"; else echo "INSTANT PROOF FAIL"; tail -20 "$WORK/agent.out"; exit 1; fi
