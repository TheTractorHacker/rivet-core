package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/restricted"
	"rivetit-agent/internal/session"
)

// fakeRestricted stands in for the restricted runner: its availability is set by the test and it never establishes anything.
type fakeRestricted struct {
	mu    sync.Mutex
	avail error
	begun int
	opts  restricted.Options
}

func (f *fakeRestricted) Available() error { f.mu.Lock(); defer f.mu.Unlock(); return f.avail }
func (f *fakeRestricted) Begin(context.Context, api.Job) (*jobs.ContextLaunch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.begun++
	return nil, &jobs.ContextError{Reason: jobs.RefuseIdentityFailed, Cause: "restricted_account_unsafe"}
}

func withFakeRestricted(t *testing.T, f *fakeRestricted) {
	t.Helper()
	prevNew, prevTTL := newRestrictedRunner, contextCapsTTL
	newRestrictedRunner = func(o restricted.Options) contextRunner {
		if f == nil {
			return nil
		}
		f.mu.Lock()
		f.opts = o
		f.mu.Unlock()
		return f
	}
	contextCapsTTL = 0
	t.Cleanup(func() { newRestrictedRunner, contextCapsTTL = prevNew, prevTTL })
}

// EXEC-B1-3: exec:restricted is announced (in the check-in) only while the restricted context can be used on this device, the Verifier accepts
// a restricted job exactly when this build registered the context, and the executor gets the runner. Before: nothing announced it and the
// Verifier refused every restricted job (context_unsupported), whatever the device could do.
func TestTheRestrictedContextIsAnnouncedOnlyWhileItCanRun(t *testing.T) {
	f := &fakeRestricted{}
	withFakeRestricted(t, f)
	r := newRig(t)
	r.a = r.newAgent()
	r.enroll()
	caps := r.a.capabilities()
	if !slices.Contains(caps, restricted.Capability) || !slices.IsSorted(caps) {
		t.Fatalf("available: %v", caps)
	}
	r.a.checkIn(context.Background(), 0)
	bodies := r.s.checkinBodies()
	got := decodeCheckin(t, bodies[len(bodies)-1])["capabilities"].([]any)
	if !slices.Contains(got, any(restricted.Capability)) {
		t.Fatalf("the check-in does not announce it: %v", got)
	}
	if f.opts.Store == nil || f.opts.Store.Dir != r.st.Dir {
		t.Fatalf("the runner did not get the agent's store: %+v", f.opts)
	}

	// the Verifier accepts the agent's own server's signed restricted job
	now := time.Now().UTC()
	job := func(id, typ string) api.Job {
		raw := r.s.signJob(map[string]any{"job_id": id, "device_id": r.a.verifier.Device(), "attempt": 1, "type": typ, "script": "id -u",
			"params": map[string]any{}, "timeout_s": 30, "max_output_bytes": 4096, "issued_at": now.Format(time.RFC3339),
			"expires_at": now.Add(time.Hour).Format(time.RFC3339), "execution_context": jobs.ContextRestricted})
		list, err := api.UnmarshalJobs([]byte(`{"jobs":[` + string(raw) + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return list[0]
	}
	if err := r.a.verifier.Verify(job("j1", jobs.ScriptType())); err != nil {
		t.Fatalf("a restricted script job is refused: %v", err)
	}
	if err := r.a.verifier.Verify(job("j2", jobs.TypeCollect)); !errors.Is(err, jobs.ErrContextJobType) {
		t.Fatalf("a restricted collect job: %v", err)
	}
	if !slices.Contains(r.a.verifier.Contexts, jobs.ContextRestricted) || slices.Contains(r.a.verifier.Contexts, jobs.ContextSystem) {
		t.Fatalf("verifier contexts: %v", r.a.verifier.Contexts)
	}

	// the executor gets the runner: a restricted job reaches it (and is refused with its reason)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.a.newExecutor(ctx)
	e := r.a.executor()
	if e.Contexts[jobs.ContextRestricted] == nil {
		t.Fatal("the executor has no restricted runner")
	}

	// not available (not root, an unsafe account, ...): not announced, even though the build implements it; a failed Begin makes the next
	// check-in re-check at once, whatever the cache
	contextCapsTTL = time.Hour
	r.a.capabilities() // cached as available
	f.mu.Lock()
	f.avail = errors.New("restricted_account_unsafe (identity_failed)")
	f.mu.Unlock()
	if _, err := e.Contexts[jobs.ContextRestricted].Begin(context.Background(), api.Job{ExecutionContext: jobs.ContextRestricted}); err == nil {
		t.Fatal("the fake runner established a context")
	}
	if caps := r.a.capabilities(); slices.Contains(caps, restricted.Capability) {
		t.Fatalf("announced while unavailable: %v", caps)
	}
}

// A build or OS without the context (or Windows with windows_exec_contexts off: restricted.New returns nil) announces nothing and keeps
// refusing restricted jobs (context_unsupported).
func TestNoRestrictedRunnerMeansNothingAnnouncedAndRefused(t *testing.T) {
	withFakeRestricted(t, nil)
	r := newRig(t)
	r.a = r.newAgent()
	if caps := r.a.capabilities(); slices.Contains(caps, restricted.Capability) {
		t.Fatalf("%v", caps)
	}
	if slices.Contains(r.a.verifier.Contexts, jobs.ContextRestricted) || r.a.contextRunners()[jobs.ContextRestricted] != nil {
		t.Fatalf("contexts: %v %v", r.a.verifier.Contexts, r.a.contextRunners())
	}
}

// The configuration flag reaches the runner (Windows decides with it; Linux ignores it).
func TestTheWindowsFlagReachesTheRunner(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(strconv.FormatBool(on), func(t *testing.T) {
			f := &fakeRestricted{}
			withFakeRestricted(t, f)
			r := newRig(t)
			cfg, _ := r.st.LoadConfig()
			cfg.WindowsExecContexts = on
			if err := r.st.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			r.a = r.newAgent()
			if f.opts.WindowsEnabled != on {
				t.Fatalf("flag %v reached the runner as %v", on, f.opts.WindowsEnabled)
			}
		})
	}
}

// ---- current_user (lane B2) ----

func setContextsAvailable(t *testing.T, ctxs ...string) {
	old := contextsAvailable
	contextsAvailable = func(*Agent) []string { return ctxs }
	t.Cleanup(func() { contextsAvailable = old })
}

// EXEC-B2-3: exec:current_user is announced, and the job verifier accepts the context, only while it is available, and the two always agree
// (the same call decides both at every check-in). The list stays sorted and within the server's 64-entry limit.
func TestExecCapabilityAndVerifierFollowAvailability(t *testing.T) {
	r := newRig(t)
	setContextsAvailable(t, jobs.ContextCurrentUser)
	caps := r.a.capabilities()
	if !slices.Contains(caps, "exec:current_user") || !slices.IsSorted(caps) || len(caps) > 64 {
		t.Fatalf("capabilities %v (%d)", caps, len(caps))
	}
	if slices.Contains(caps, "exec:restricted") {
		t.Fatal("exec:restricted announced by this lane")
	}
	if got := r.a.verifier.Contexts; !slices.Equal(got, []string{jobs.ContextCurrentUser}) {
		t.Fatalf("verifier contexts %v", got)
	}
	setContextsAvailable(t)
	if caps := r.a.capabilities(); slices.Contains(caps, "exec:current_user") {
		t.Fatalf("announced while unavailable: %v", caps)
	}
	if got := r.a.verifier.Contexts; len(got) != 0 {
		t.Fatalf("verifier still accepts %v", got)
	}
}

// EXEC-B2-3: the real availability. On Linux the context is available only where systemd-logind keeps session state; windows_exec_contexts
// does not matter there. (In the Go container there is no logind: it is not announced.) The agent's one list agrees with the runner.
func TestCurrentUserAvailableOnlyWithLogind(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux")
	}
	want := session.LogindPresent()
	for _, flag := range []bool{false, true} {
		cu := newCurrentUserRunner(flag)
		if cu == nil || !jobs.CurrentUserOffered(flag) {
			t.Fatal("the Linux agent does not offer current_user")
		}
		if got := cu.Available() == nil; got != want {
			t.Errorf("windows_exec_contexts=%v: available %v, logind present %v", flag, got, want)
		}
	}
	r := newRig(t)
	if got := slices.Contains(contextsAvailable(r.a), jobs.ContextCurrentUser); got != want {
		t.Errorf("the agent's list has current_user %v, logind present %v", got, want)
	}
}

// EXEC-B2-3 end to end through the agent and a contract-shaped server: the check-in announces exec:current_user only while available; a
// signed current_user job is then accepted and run by the executor's runner, whose reports name the context and the account (as root in the
// Go container: a real throw-away account and a stand-in session list); without the capability the same job is refused context_unsupported.
func TestCurrentUserJobEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the Windows context is off by default (windows_exec_contexts); Linux only here")
	}
	r := newRig(t)
	r.enroll()
	now := time.Now().UTC()
	mk := func(id string) json.RawMessage {
		return r.s.signJob(map[string]any{"job_id": id, "device_id": 7, "attempt": 1, "type": jobs.ScriptType(), "script": "id -un",
			"params": map[string]any{}, "timeout_s": 20, "max_output_bytes": 4096, "execution_context": jobs.ContextCurrentUser,
			"issued_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Hour).Format(time.RFC3339)})
	}
	r.s.checkinFn = func(int, []byte) (int, any, http.Header) {
		return 200, map[string]any{"ok": true, "next_check_in_s": 60, "jobs_pending": 1}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. unavailable: not announced, refused by the verifier
	setContextsAvailable(t)
	r.a.newExecutor(ctx)
	stopExecutorAfterTest(t, r, cancel)
	r.s.mu.Lock()
	r.s.jobsOut = []json.RawMessage{mk("e2e-unavailable")}
	r.s.mu.Unlock()
	r.a.checkIn(ctx, 0)
	rep := waitServerReport(t, r, "e2e-unavailable", jobs.StateRefused)
	if rep.Reason != jobs.RefuseContextUnsupported || rep.ExecutionContext != "" {
		t.Fatalf("unavailable: %+v", rep)
	}
	if strings.Contains(string(lastCheckin(r)), "exec:current_user") {
		t.Fatal("announced while unavailable")
	}

	// 2. available: announced, accepted, run by the runner
	setContextsAvailable(t, jobs.ContextCurrentUser)
	name, uid := "", 0
	if os.Geteuid() == 0 && runtime.GOOS == "linux" {
		name = "b2e" + strconv.FormatInt(time.Now().UnixNano()%1e6, 10)
		if out, err := exec.Command("/usr/sbin/useradd", "-m", "-s", "/bin/sh", name).CombinedOutput(); err != nil {
			t.Fatalf("useradd: %v %s", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("/usr/sbin/userdel", "-r", "-f", name).Run() })
		u, _ := user.Lookup(name)
		uid, _ = strconv.Atoi(u.Uid)
	}
	if r.a.executor().Contexts[jobs.ContextCurrentUser] == nil {
		t.Fatal("the Linux agent's executor has no current_user runner")
	}
	cu, _ := r.a.contexts.runners[jobs.ContextCurrentUser].(*jobs.CurrentUser)
	if cu == nil {
		t.Fatal("the current_user runner is not a *jobs.CurrentUser")
	}
	cu.SourcePresent = func() bool { return true }
	var ss []session.Session
	if name != "" {
		ss = append(ss, session.Session{ID: "3", User: name, UID: uid, State: "active", Active: true, Console: true, Class: session.ClassUser, Type: "x11", Seat: "seat0"})
	}
	cu.Sessions = staticSessions{session.List{Source: session.SourceLogind, Sessions: ss}}
	r.s.mu.Lock()
	r.s.jobsOut = []json.RawMessage{mk("e2e-available")}
	r.s.mu.Unlock()
	r.a.checkIn(ctx, 0)
	if !strings.Contains(string(lastCheckin(r)), `"exec:current_user"`) {
		t.Fatalf("not announced while available: %s", lastCheckin(r))
	}
	if name == "" {
		// unprivileged: no account to switch to; no session at all, so the runner refuses with session_unavailable (not context_unsupported:
		// the verifier accepted the job)
		rep = waitServerReport(t, r, "e2e-available", jobs.StateRefused)
		if rep.Reason != jobs.RefuseSessionUnavailable || !strings.Contains(rep.Output, session.CauseNoSession) {
			t.Fatalf("available, no session: %+v", rep)
		}
		return
	}
	rep = waitServerReport(t, r, "e2e-available", jobs.StateSucceeded)
	if strings.TrimSpace(rep.Output) != name || rep.ExecutionContext != jobs.ContextCurrentUser || rep.ContextUser != name ||
		rep.ContextUserID != strconv.Itoa(uid) || rep.ContextSession != "3" {
		t.Fatalf("available: %+v", rep)
	}
}

type staticSessions struct{ l session.List }

func (s staticSessions) Discover() (session.List, error) { return s.l, nil }

func lastCheckin(r *rig) []byte {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if len(r.s.checkins) == 0 {
		return nil
	}
	return r.s.checkins[len(r.s.checkins)-1]
}

func waitServerReport(t *testing.T, r *rig, id, state string) api.JobReport {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		r.s.mu.Lock()
		for _, rep := range r.s.reports {
			if rep.JobID == id && rep.State == state {
				r.s.mu.Unlock()
				return rep
			}
		}
		all := append([]api.JobReport(nil), r.s.reports...)
		r.s.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("no %s report for %s: %+v", state, id, all)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
