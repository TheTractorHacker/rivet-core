//go:build linux

package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/proctree"
	"rivetit-agent/internal/remote"
	"rivetit-agent/internal/session"
	"rivetit-agent/internal/store"
)

// EXEC-B2-4: only a script job may run in the current_user context. Every other type (reboot, collect, the remote tools, MeshCentral, patch,
// software) acts on the agent or the machine as root / SYSTEM by design: one signed with current_user is refused (policy) before anything
// runs, it is never carried out in the agent's own account. (The server never signs one, JobType::$contexts; this is the agent's own check.)
func TestCurrentUserRefusesAgentChangingJobTypes(t *testing.T) {
	k := newKeys(t)
	cu := &CurrentUser{Sessions: newFakeSessions(consoleSession("2", "self", os.Getuid())), SourcePresent: func() bool { return true }, identity: ownIdentity(t)}
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(""), rep)
	e.Verifier.Contexts = []string{ContextCurrentUser}
	e.Contexts = map[string]ContextRunner{ContextCurrentUser: cu}
	var mu sync.Mutex
	ran := map[string]bool{}
	e.Remote = map[string]remote.Handler{}
	for _, typ := range append(append(append([]string{}, RemoteTypes...), PatchTypes...), SoftwareTypes...) {
		typ := typ
		e.Remote[typ] = func(context.Context, json.RawMessage, int) remote.Result {
			mu.Lock()
			ran[typ] = true
			mu.Unlock()
			return remote.Result{OK: true, Output: `{"v":1}`}
		}
	}
	collected := false
	e.Collect = func(context.Context) (string, error) { mu.Lock(); collected = true; mu.Unlock(); return "{}", nil }
	reb := e.Rebooter.(*fakeReboot)
	start(t, e)
	types := append([]string{TypeReboot, TypeCollect}, e.remoteTypes()...)
	var batch []api.Job
	for i, typ := range types {
		f := baseJob("cu-type-"+strconv.Itoa(i), "")
		f["type"], f["script"], f["execution_context"] = typ, "", ContextCurrentUser
		if typ == TypeReboot {
			f["params"] = map[string]any{"delay_s": 5}
		}
		batch = append(batch, k.signJob(t, f))
	}
	e.Submit(batch)
	waitReports(t, rep, len(types))
	waitIdle(t, e)
	for i, typ := range types {
		r := lastReportFor(t, rep, "cu-type-"+strconv.Itoa(i))
		if r.State != StateRefused || r.Reason != RefusePolicy || !strings.Contains(r.Output, "context_job_type") {
			t.Errorf("%s with current_user: %+v", typ, r)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	reb.mu.Lock()
	rebooted := reb.called
	reb.mu.Unlock()
	if len(ran) != 0 || collected || rebooted != 0 {
		t.Fatalf("an agent-changing job ran: handlers %v, collect %v, reboot %d", ran, collected, rebooted)
	}
}

func (e *Executor) remoteTypes() []string {
	var out []string
	for typ := range e.Remote {
		out = append(out, typ)
	}
	return out
}

// EXEC-B2-4 (root): what a current_user job can do to the agent, as the real session user: nothing. It cannot read the device token, the
// state or the job table, cannot write state.json or config.json, cannot list, remove from or move the state directory, and cannot signal
// the agent. (The same attempt as root succeeds: that is the System context, see TestANonRootJobCannotChangeOrReadTheAgentState.)
func TestCurrentUserJobCannotReadOrChangeTheAgentState(t *testing.T) {
	needRoot(t)
	name, uid, _ := mkUser(t)
	st, err := store.Open(filepath.Join(sharedDir(t, 0o755), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error { s.SigningPublicKey, s.DeviceID = "PINNED-KEY", "7"; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(st.TokenPath(), []byte("devtok_b2_0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfig(store.Config{ServerURL: "https://rmm.example"}); err != nil {
		t.Fatal(err)
	}
	k := newKeys(t)
	cu := &CurrentUser{Sessions: newFakeSessions(consoleSession("2", name, uid)), SourcePresent: func() bool { return true }}
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(st.JobsPath()), rep)
	e.Verifier.Contexts = []string{ContextCurrentUser}
	e.Contexts = map[string]ContextRunner{ContextCurrentUser: cu}
	e.Secrets = func() []string { return []string{"devtok_b2_0123456789abcdef"} }
	start(t, e)
	q := func(p string) string { return "'" + p + "'" }
	script := strings.Join([]string{
		`echo "RUNS_AS=$(id -un)"`,
		`cat ` + q(st.TokenPath()) + ` 2>/dev/null && echo X-READ-TOKEN`,
		`cat ` + q(st.StatePath()) + ` 2>/dev/null && echo X-READ-STATE`,
		`cat ` + q(st.JobsPath()) + ` 2>/dev/null && echo X-READ-JOBS`,
		`printf '{"signing_public_key":"ATTACKER"}' > ` + q(st.StatePath()) + ` 2>/dev/null && echo X-WROTE-STATE`,
		`printf '{"server_url":"https://evil.example"}' > ` + q(st.ConfigPath()) + ` 2>/dev/null && echo X-WROTE-CONFIG`,
		`ls ` + q(st.Dir) + ` >/dev/null 2>&1 && echo X-LISTED-DIR`,
		`rm -f ` + q(st.StatePath()) + ` 2>/dev/null && echo X-REMOVED-STATE`,
		`mv ` + q(st.Dir) + ` ` + q(st.Dir+".moved") + ` 2>/dev/null && echo X-MOVED-DIR`,
		`kill -0 ` + strconv.Itoa(os.Getpid()) + ` 2>/dev/null && echo X-CAN-SIGNAL-AGENT`,
		`echo done`,
	}, "\n")
	e.Submit([]api.Job{currentUserJob(t, k, "cu-state", script, nil)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-state")
	if !strings.Contains(r.Output, "RUNS_AS="+name) || !strings.Contains(r.Output, "done") {
		t.Fatalf("the job did not run as %s: %+v", name, r)
	}
	for _, bad := range []string{"X-READ-TOKEN", "devtok_b2", "X-READ-STATE", "PINNED-KEY", "X-READ-JOBS", "X-WROTE-STATE", "X-WROTE-CONFIG", "X-LISTED-DIR", "X-REMOVED-STATE", "X-MOVED-DIR", "X-CAN-SIGNAL-AGENT"} {
		if strings.Contains(r.Output, bad) {
			t.Errorf("a current_user job could %s:\n%s", bad, r.Output)
		}
	}
	got, err := st.LoadState()
	if err != nil || got.SigningPublicKey != "PINNED-KEY" || got.DeviceID != "7" {
		t.Fatalf("state changed: %+v %v", got, err)
	}
	if cfg, _ := st.LoadConfig(); cfg.ServerURL != "https://rmm.example" {
		t.Fatalf("config changed: %+v", cfg)
	}
	// control: with the store's own protection loosened (directory 0755, token 0644) the same job, as the same user, reads the token: what
	// stops it above is the store's permissions, not the test's set-up
	if err := os.Chmod(st.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(st.TokenPath(), 0o644); err != nil {
		t.Fatal(err)
	}
	e.Submit([]api.Job{currentUserJob(t, k, "cu-state-control", script, nil)})
	waitIdle(t, e)
	if c := lastReportFor(t, rep, "cu-state-control"); !strings.Contains(c.Output, "X-READ-TOKEN") || !strings.Contains(c.Output, "X-LISTED-DIR") {
		t.Fatalf("control: with loosened permissions the job still could not read the token, so the check proves nothing:\n%s", c.Output)
	}
}

// EXEC-B2-4 (root): a current_user job cannot climb back to root. no_new_privs makes the kernel ignore setuid bits: a setuid-root copy of
// `id` reports the user's own uid inside the job, while the same binary run as that user WITHOUT no_new_privs (the control, through
// setpriv) does become root, so the check would see an escalation. The job holds no capability.
func TestCurrentUserJobCannotEscalate(t *testing.T) {
	needRoot(t)
	name, uid, gid := mkUser(t)
	dir := sharedDir(t, 0o755)
	suid := filepath.Join(dir, "suid-id")
	b, err := os.ReadFile("/usr/bin/id")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(suid, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suid, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	ctl, err := exec.Command("/usr/bin/setpriv", "--reuid="+strconv.Itoa(uid), "--regid="+strconv.Itoa(gid), "--init-groups", suid, "-u").CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 126 {
			t.Skipf("the temporary folder does not allow executing programs (noexec): %s", strings.TrimSpace(string(ctl)))
		}
		t.Fatalf("control: %v %s", err, ctl)
	}
	if strings.TrimSpace(string(ctl)) != "0" {
		t.Skipf("setuid bits are not honoured here (control printed %q): the check would prove nothing", strings.TrimSpace(string(ctl)))
	}
	k := newKeys(t)
	cu := &CurrentUser{Sessions: newFakeSessions(consoleSession("2", name, uid)), SourcePresent: func() bool { return true }}
	e, rep := cuExec(t, k, cu)
	e.Submit([]api.Job{currentUserJob(t, k, "cu-esc", `echo "EUID=$('`+suid+`' -u)"; grep -E '^(NoNewPrivs|CapPrm|CapEff|CapAmb):' /proc/self/status`, nil)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-esc")
	env := map[string]string{}
	for _, l := range strings.Split(r.Output, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			env[k] = v
		}
		if k, v, ok := strings.Cut(l, ":"); ok {
			env[k] = strings.TrimSpace(v)
		}
	}
	if env["EUID"] != strconv.Itoa(uid) {
		t.Errorf("a setuid-root binary run by the job has euid %q (want %d): %s", env["EUID"], uid, r.Output)
	}
	if env["NoNewPrivs"] != "1" || env["CapPrm"] != "0000000000000000" || env["CapEff"] != "0000000000000000" || env["CapAmb"] != "0000000000000000" {
		t.Errorf("privileges of the job: %s", r.Output)
	}
}

// EXEC-B2-4: the timeout kills the current_user job's whole tree, including a child that left the process group with setsid (cgroup mode
// as root in a privileged container, the marker fallback otherwise).
func TestCurrentUserTimeoutKillsTheWholeTree(t *testing.T) {
	k := newKeys(t)
	e, rep := cuExec(t, k, testCurrentUser(t))
	pids := filepath.Join(sharedDir(t, 0o777), "pids")
	probe := proctree.New(proctree.Options{})
	cgroupMode := probe.Cgroup() != ""
	probe.Release(false)
	f := baseJob("cu-timeout", `echo "CG=$(cat /proc/self/cgroup)"; setsid sh -c 'echo $$ >> `+pids+`; exec sleep 300' & sleep 0.3; echo $$ >> `+pids+`; sleep 300`)
	f["type"], f["execution_context"], f["timeout_s"] = TypeShell, ContextCurrentUser, 2
	e.Submit([]api.Job{k.signJob(t, f)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-timeout")
	if r.State != StateTimedOut {
		t.Fatalf("%+v", r)
	}
	if cgroupMode && !strings.Contains(r.Output, "/rivet-job-") {
		t.Errorf("cgroup mode, but the job ran outside its job cgroup: %s", r.Output)
	}
	t.Logf("cgroup mode %v: %s", cgroupMode, strings.TrimSpace(strings.SplitN(r.Output, "\n", 2)[0]))
	b, _ := os.ReadFile(pids)
	ids := strings.Fields(string(b))
	if len(ids) != 2 {
		t.Fatalf("pids %q", b)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, s := range ids {
		pid, _ := strconv.Atoi(s)
		for syscall.Kill(pid, 0) == nil {
			if time.Now().After(deadline) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				t.Fatalf("process %d of the timed-out current_user job survived", pid)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// EXEC-B2-4: redaction. The output of a current_user job is redacted like a System job's (the device token literal, credential shapes), and
// a refused current_user job's report and the agent's log line carry neither its script nor its parameter values. (Secret parameters are
// refused for this context by the server, JobService; the agent cannot tell a secret parameter from another one, the signed job does not
// mark them.)
func TestCurrentUserOutputAndRefusalsAreRedacted(t *testing.T) {
	k := newKeys(t)
	cu := testCurrentUser(t)
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(""), rep)
	e.Verifier.Contexts = []string{ContextCurrentUser}
	e.Contexts = map[string]ContextRunner{ContextCurrentUser: cu}
	e.Secrets = func() []string { return []string{"devtok_b2_redact_me_0123456789"} }
	e.Log = slog.New(slog.NewTextHandler(lockedWriter{&logMu, &logBuf}, nil))
	start(t, e)
	e.Submit([]api.Job{currentUserJob(t, k, "cu-red", `echo "token devtok_b2_redact_me_0123456789"; echo "password=hunter2-b2"`, nil)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-red")
	if strings.Contains(r.Output, "devtok_b2_redact_me") || strings.Contains(r.Output, "hunter2-b2") || !strings.Contains(r.Output, "[REDACTED]") {
		t.Errorf("output not redacted: %q", r.Output)
	}
	// a job that is refused (its named session is not logged on) never echoes its script or parameters
	sel := "nobody-here"
	f := baseJob("cu-red-refused", "echo SCRIPT-BODY-b2-marker")
	f["type"], f["execution_context"], f["user_session"] = TypeShell, ContextCurrentUser, sel
	f["params"] = map[string]any{"api_token": "PARAM-VALUE-b2-marker"}
	e.Submit([]api.Job{k.signJob(t, f)})
	waitIdle(t, e)
	rr := lastReportFor(t, rep, "cu-red-refused")
	if rr.State != StateRefused || rr.Reason != RefuseSessionUnavailable || rr.Output != refusalOutput(RefuseSessionUnavailable, session.CauseNotFound) {
		t.Errorf("refusal report %+v", rr)
	}
	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	for _, leak := range []string{"SCRIPT-BODY-b2-marker", "PARAM-VALUE-b2-marker", "devtok_b2_redact_me", "hunter2-b2"} {
		if strings.Contains(rr.Output, leak) || strings.Contains(logged, leak) {
			t.Errorf("%s leaked into the report or the agent log:\n%s", leak, logged)
		}
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// testCurrentUser is a current_user runner with one console session: as root, a real throw-away account; otherwise the test's own account
// (ownIdentity).
func testCurrentUser(t *testing.T) *CurrentUser {
	if os.Geteuid() == 0 {
		name, uid, _ := mkUser(t)
		return &CurrentUser{Sessions: newFakeSessions(consoleSession("2", name, uid)), SourcePresent: func() bool { return true }}
	}
	return &CurrentUser{Sessions: newFakeSessions(consoleSession("2", "self", os.Getuid())), SourcePresent: func() bool { return true }, identity: ownIdentity(t)}
}
