#!/usr/bin/env bash
# Runs INSIDE the ubuntu container as root. See run_restricted_e2e.sh. The restricted execution context end to end with the real agent binary
# (EXEC-B1): install, the capability in the check-in, a signed restricted job run as rivet-restricted (identity, no_new_privs, limits, work
# directory, environment), what it cannot do to the agent, the actual context in the report, nothing left behind, a non-script type refused,
# no readable file holding a credential, no IPC endpoint, and an unsafe account refused. Prints "ok:"/"FAIL:" lines and a final verdict.
# Variables such as R1, R2, BG are read inside the eval'd chk strings (single-quoted, so shellcheck cannot see the use).
# shellcheck disable=SC2034
set -uo pipefail
W=/w; BIN=$W/bin; OUT=$W/out
trap 'chown -R "${HOST_UID:-0}:${HOST_GID:-0}" /w 2>/dev/null || true' EXIT
rm -rf "$OUT" /var/lib/rivetit-agent /opt/rivetit-agent /etc/systemd/system/rivetit-agent.service
mkdir -p "$OUT" /etc/systemd/system
fail=0
ok()   { echo "ok: $*"; }
bad()  { echo "FAIL: $*"; fail=1; }
chk()  { if eval "$2"; then ok "$1"; else bad "$1  [$2]"; fi; }
wait_for() { local t=$1 c=$2 i=0; while ! eval "$c"; do i=$((i+1)); [ $i -ge $((t*5)) ] && return 1; sleep 0.2; done; return 0; }
ctl() { local a; a="$(cat "$OUT/ctl")"; exec 3<>"/dev/tcp/${a%:*}/${a#*:}"; printf 'GET /_ctl?%s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null; exec 3>&-; }
agentpid() { local d c; for d in /proc/[0-9]*; do c="$({ tr '\0' ' ' <"$d/cmdline"; } 2>/dev/null)"; case "$c" in "/opt/rivetit-agent/rivetit-agent run"*) echo "${d#/proc/}"; return;; esac; done; }
uidprocs() { local d; for d in /proc/[0-9]*; do awk -v u="$1" '/^Uid:/{if($2==u||$3==u)f=1} /^State:/{if($2=="Z")z=1} END{exit !(f&&!z)}' "$d/status" 2>/dev/null && echo "${d#/proc/}"; done; }
final() { grep "JOB-REPORT job=$1 state=" "$OUT/events.log" | grep -v "state=running" | tail -1; }
pushwait() { wait_for "${2:-150}" "grep -Eq \"JOB-REPORT job=$1 state=(succeeded|failed|refused|timed_out)\" \$OUT/events.log"; }

echo "== container: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), uid=$(id -u), cgroup: $(cat /proc/self/cgroup)"
chk "running as root" '[ "$(id -u)" = 0 ]'
cat >/usr/local/bin/systemctl <<'SH'
#!/bin/sh
echo "$*" >> /w/out/systemctl.log
exit 0
SH
chmod +x /usr/local/bin/systemctl
chk "no rivet-restricted account before the first restricted job" '! getent passwd rivet-restricted >/dev/null'

echo "== fake server and install"
"$BIN/fakeserver" -dir "$OUT" -interval 3 -collect 3 -token rvte1.e2esel.E2Esecret123 -ctl-listen 127.0.0.1:0 >"$OUT/fakeserver.stdout" 2>&1 &
wait_for 10 '[ -s "$OUT/url" ] && [ -s "$OUT/ctl" ]' || { bad "fake server did not start"; cat "$OUT/fakeserver.stdout"; exit 1; }
SERVER="$(cat "$OUT/url")"
printf 'rvte1.e2esel.E2Esecret123' >"$OUT/enroll.token"; chmod 600 "$OUT/enroll.token"
bash "$W/install-linux.sh" --binary "$BIN/rivetit-agent" --server "$SERVER" --token-file "$OUT/enroll.token" --ca "$OUT/ca.pem" >"$OUT/install.out" 2>&1; rc=$?
chk "install exit 0" '[ $rc = 0 ]'
[ $rc = 0 ] || cat "$OUT/install.out"
chk "binary installed root:755 (usable as the launch helper)" '[ "$(stat -c %a:%U /opt/rivetit-agent/rivetit-agent)" = 755:root ] && [ "$(stat -c %a:%U /opt/rivetit-agent)" = 755:root ]'
sed -n 's/^ExecStart=//p' /etc/systemd/system/rivetit-agent.service >"$OUT/execstart"
cat >"$OUT/supervise.sh" <<'SV'
#!/bin/bash
while :; do eval "$(cat /w/out/execstart) --min-interval 3 --log-level debug" >>/w/out/agent.log 2>&1; echo "agent exited $?" >>/w/out/agent.log; sleep 1; done
SV
chmod +x "$OUT/supervise.sh"
"$OUT/supervise.sh" & SUPER=$!
wait_for 90 'grep -q "CHECKIN #2 " "$OUT/events.log"' || bad "agent never checked in"
chk "the check-in announces exec:restricted (root, helper usable, useradd present)" 'grep "CHECKIN #2 " $OUT/events.log | grep -q "exec:restricted"'
chk "and not exec:current_user (not this lane)" '! grep "CHECKIN #2 " $OUT/events.log | grep -q "exec:current_user"'

echo "== a setuid-root program, and the control: it does make the account root WITHOUT no_new_privs"
cp /usr/bin/id /usr/local/bin/suid-id && chmod 4755 /usr/local/bin/suid-id

echo "== a restricted shell job"
cat >"$OUT/probe.sh" <<'PROBE'
echo "ids=$(id -u):$(id -g) user=$(id -un) groups=$(id -G | tr ' ' ,)"
grep -E '^(NoNewPrivs|CapEff|CapPrm):' /proc/self/status | tr -d '\t ' | sed 's/^/status:/'
echo "umask=$(umask) core=$(ulimit -c) nproc=$(ulimit -u) cwd=$(pwd) home=$HOME"
echo "envkeys=$(env | cut -d= -f1 | sort | tr '\n' ,);"
cat /var/lib/rivetit-agent/device.token 2>/dev/null && echo X-READ-TOKEN
ls /var/lib/rivetit-agent >/dev/null 2>&1 && echo X-LISTED-STATE
echo x > /var/lib/rivetit-agent/state.json 2>/dev/null && echo X-WROTE-STATE
echo x > /var/lib/rivetit-agent/config.json 2>/dev/null && echo X-WROTE-CONFIG
touch /opt/rivetit-agent/planted 2>/dev/null && echo X-WROTE-PROGRAM-DIR
cp /bin/true /opt/rivetit-agent/rivetit-agent 2>/dev/null && echo X-REPLACED-BINARY
echo x >> /etc/systemd/system/rivetit-agent.service 2>/dev/null && echo X-WROTE-UNIT
for d in /proc/[0-9]*; do case "$(tr '\0' ' ' <"$d/cmdline" 2>/dev/null)" in "/opt/rivetit-agent/rivetit-agent run"*) p=${d#/proc/}
  kill -0 "$p" 2>/dev/null && echo X-SIGNALLED-AGENT
  cat "/proc/$p/environ" >/dev/null 2>&1 && echo X-READ-AGENT-ENVIRON
  (exec 9<"/proc/$p/mem") 2>/dev/null && echo X-OPENED-AGENT-MEM
  ls "/proc/$p/fd" >/dev/null 2>&1 && echo X-LISTED-AGENT-FDS;; esac; done
[ "$(/usr/local/bin/suid-id -u 2>/dev/null)" = 0 ] && echo X-SETUID-ROOT
[ "$(su -c 'id -u' root </dev/null 2>/dev/null)" = 0 ] && echo X-SU-ROOT
command -v sudo >/dev/null 2>&1 && [ "$(sudo -n id -u </dev/null 2>/dev/null)" = 0 ] && echo X-SUDO-ROOT
echo x > /var/lib/rivet-restricted/planted 2>/dev/null && echo X-WROTE-BASE
echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null && echo X-LEFT-CGROUP
setsid sh -c 'exec sleep 300' </dev/null >/dev/null 2>&1 &
echo "bg=$!"
echo left > /tmp/rrt-leftover; echo left > /dev/shm/rrt-leftover; echo left > /var/tmp/rrt-leftover
echo probe-done
PROBE
ctl "ctx_job=shell&ctx=restricted&script_file=$OUT/probe.sh"
pushwait ctx-push-1 || bad "the restricted job never finished"
R1="$(final ctx-push-1)"
echo "   report: $R1" | cut -c1-2000
UIDR="$(id -u rivet-restricted 2>/dev/null)"; GIDR="$(id -g rivet-restricted 2>/dev/null)"
chk "it ran and succeeded, reported with actual_context=restricted, actual_user=rivet-restricted and its uid" 'echo "$R1" | grep -q "state=succeeded" && echo "$R1" | grep -q "actual=restricted" && echo "$R1" | grep -q "actual_user=rivet-restricted" && echo "$R1" | grep -q "actual_user_id=$UIDR " && echo "$R1" | grep -q probe-done'
chk "the running report also carried actual=restricted" 'grep "JOB-REPORT job=ctx-push-1 state=running" $OUT/events.log | grep -q "actual=restricted"'
chk "as rivet-restricted (non-zero uid and gid), no supplementary group" '[ -n "$UIDR" ] && [ "$UIDR" != 0 ] && echo "$R1" | grep -qF "ids=$UIDR:$GIDR user=rivet-restricted groups=$GIDR\\n"'
chk "no_new_privs set, no capability" 'echo "$R1" | grep -q "status:NoNewPrivs:1" && echo "$R1" | grep -q "status:CapEff:0000000000000000" && echo "$R1" | grep -q "status:CapPrm:0000000000000000"'
chk "umask 0077, no core dumps, process limit 1024" 'echo "$R1" | grep -q "umask=0077 core=0 nproc=1024"'
chk "private work directory outside the agent's, HOME is it" 'echo "$R1" | grep -Eq "cwd=/var/lib/rivet-restricted/job-[0-9a-f]+ home=/var/lib/rivet-restricted/job-[0-9a-f]+"'
chk "allow-listed environment only" 'echo "$R1" | grep -q "envkeys=HOME,LANG,LOGNAME,PATH," && ! echo "$R1" | sed -n "s/.*envkeys=\\([^;]*\\);.*/\\1/p" | tr , "\\n" | grep -vxE "HOME|LANG|LOGNAME|PATH|PWD|RIVETIT_JOB_PARAMS|SHLVL|TMPDIR|USER|_|TZ|OLDPWD|RIVET_JOB_SCOPE|" | grep -q .'
chk "nothing of the agent was reachable (no X- marker)" '! echo "$R1" | grep -Eq "X-[A-Z]"'
chk "control: the setuid-root program run as the account WITHOUT no_new_privs gives euid 0" '[ "$(setpriv --reuid="$UIDR" --regid="$GIDR" --clear-groups /usr/local/bin/suid-id -u)" = 0 ]'
chk "the agent's files are unchanged" 'grep -q "\"server_url\"" /var/lib/rivetit-agent/config.json && grep -q "signing_public_key" /var/lib/rivetit-agent/state.json && [ ! -e /opt/rivetit-agent/planted ] && /opt/rivetit-agent/rivetit-agent version | grep -q rivetit-agent'
BG="$(echo "$R1" | sed -n 's/.*bg=\([0-9]*\).*/\1/p')"
chk "what it left running is gone, no process of the account" 'wait_for 10 "[ -z \"\$(uidprocs $UIDR)\" ]" && { [ -z "$BG" ] || ! kill -0 "$BG" 2>/dev/null || grep -q "^State:.Z" /proc/$BG/status; }'
chk "its temp files are gone, the work directory removed" '[ ! -e /tmp/rrt-leftover ] && [ ! -e /dev/shm/rrt-leftover ] && [ ! -e /var/tmp/rrt-leftover ] && [ -z "$(ls -A /var/lib/rivet-restricted)" ]'

echo "== the account"
PW="$(getent passwd rivet-restricted)"; SH="$(getent shadow rivet-restricted | cut -d: -f2)"
echo "   passwd: $PW"
chk "system account, nologin shell, home the base directory" 'echo "$PW" | grep -Eq "^rivet-restricted:x:[0-9]+:[0-9]+:RivetIT restricted jobs:/var/lib/rivet-restricted:(/usr/sbin/nologin|/sbin/nologin)$" && [ "$UIDR" -lt 1000 ]'
chk "password locked" 'case "$SH" in "!"*|"*"*) true;; *) false;; esac'
chk "member of no other group" '! grep -E "^[^:]*:[^:]*:[0-9]+:.*\brivet-restricted\b" /etc/group | grep -v "^rivet-restricted:"'
chk "base directory root:rivet-restricted 0710" '[ "$(stat -c %U:%G:%a /var/lib/rivet-restricted)" = root:rivet-restricted:710 ]'
chk "its shell refuses a login (su to it, even as root, fails)" '! su rivet-restricted -c true </dev/null >/dev/null 2>&1'

echo "== a non-script job type in the restricted context is refused, nothing runs"
ctl "ctx_job=svc_list&ctx=restricted"
pushwait ctx-push-2 || bad "no answer"
R2="$(final ctx-push-2)"
chk "svc_list (restricted): refused, reason policy, execution_context_job_type, no actual context or account" 'echo "$R2" | grep -q "state=refused" && echo "$R2" | grep -q "reason=policy" && echo "$R2" | grep -q "execution_context_job_type" && echo "$R2" | grep -q "actual=<nil> actual_user=<nil>"'

echo "== no file readable by the account holds a credential; the agent has no IPC endpoint"
TOK="$(sed -n 's/^v1:plain://p' /var/lib/rivetit-agent/device.token)"
chk "device token present (control)" '[ ${#TOK} -ge 16 ]'
setpriv --reuid="$UIDR" --regid="$GIDR" --clear-groups env T1="$TOK" T2="E2Esecret123" sh -c 'grep -rlsF -e "$T1" -e "$T2" / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=w --exclude-dir=src 2>/dev/null' >"$OUT/creds-found" || true
chk "the account can read no file containing the device or enrollment token" '[ ! -s "$OUT/creds-found" ]'
[ -s "$OUT/creds-found" ] && head "$OUT/creds-found"
AP="$(agentpid)"
INODES="$(ls -l /proc/"$AP"/fd 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\].*/\1/p' | tr '\n' ' ')"
LISTEN=""
for i in $INODES; do LISTEN="$LISTEN$(awk -v i="$i" '$7==i && $4=="00010000"' /proc/net/unix)$(awk -v i="$i" '$10==i && $4=="0A"' /proc/net/tcp /proc/net/tcp6 2>/dev/null)"; done
chk "the agent (pid $AP) has no listening socket (sockets: ${INODES:-none})" '[ -n "$AP" ] && [ -z "$LISTEN" ]'

echo "== an unsafe account is refused and the context withdrawn"
mkdir -p /etc/sudoers.d && echo "rivet-restricted ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/zz-rivet-test && chmod 440 /etc/sudoers.d/zz-rivet-test
echo 'touch /tmp/should-not-run' >"$OUT/probe2.sh"
ctl "ctx_job=shell&ctx=restricted&script_file=$OUT/probe2.sh"
pushwait ctx-push-3 || bad "no answer"
R3="$(final ctx-push-3)"
chk "refused identity_failed (restricted_account_unsafe), nothing ran" 'echo "$R3" | grep -q "state=refused" && echo "$R3" | grep -q "reason=identity_failed" && echo "$R3" | grep -q "restricted_account_unsafe" && [ ! -e /tmp/should-not-run ]'
N="$(grep -c "CHECKIN #" $OUT/events.log)"
chk "exec:restricted is no longer announced" 'wait_for 90 "[ \$(grep -c \"CHECKIN #\" $OUT/events.log) -gt $((N+1)) ]" && ! grep "CHECKIN #" $OUT/events.log | tail -1 | grep -q "exec:restricted"'
if [ "$(grep -c "CHECKIN #" $OUT/events.log)" -le $((N+1)) ]; then AP="$(agentpid)"; echo "   check-ins stalled; goroutine dump of $AP:"; kill -QUIT "$AP" 2>/dev/null; sleep 2; tail -c 20000 "$OUT/agent.log"; fi
rm -f /etc/sudoers.d/zz-rivet-test
chk "the agent log names the reason, never job data" 'grep -q "restricted_account_unsafe" $OUT/agent.log && ! grep -q "should-not-run" $OUT/agent.log'

kill "$SUPER" 2>/dev/null; AP="$(agentpid)"; [ -n "$AP" ] && kill "$AP" 2>/dev/null
if [ "$fail" = 0 ]; then echo "SCENARIO PASS"; else echo "SCENARIO FAIL"; fi
