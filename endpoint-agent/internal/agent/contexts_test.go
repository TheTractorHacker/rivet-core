package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/session"
	"rivetit-agent/internal/store"
)

func setContextsAvailable(t *testing.T, ctxs ...string) {
	old := contextsAvailable
	contextsAvailable = func(store.Config) []string { return ctxs }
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
// does not matter there. (In the Go container there is no logind: nothing is announced.)
func TestCurrentUserAvailableOnlyWithLogind(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux")
	}
	for _, flag := range []bool{false, true} {
		got := contextsAvailable(store.Config{WindowsExecContexts: flag})
		want := session.LogindPresent()
		if (len(got) == 1 && got[0] == jobs.ContextCurrentUser) != want || len(got) > 1 {
			t.Errorf("windows_exec_contexts=%v: available %v, logind present %v", flag, got, want)
		}
		if !jobs.CurrentUserOffered(flag) {
			t.Error("the Linux agent does not offer current_user")
		}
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
	cu := r.a.executor().CurrentUser
	if cu == nil {
		t.Fatal("the Linux agent's executor has no current_user runner")
	}
	cu.Available = func() bool { return true }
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
