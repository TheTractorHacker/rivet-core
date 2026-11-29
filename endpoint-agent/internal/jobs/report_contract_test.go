//go:build !windows

package jobs

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/api"
)

// The members of a report as the server receives them (api.Client.ReportJob sends the struct through encoding/json).
func wire(t *testing.T, r api.JobReport) map[string]any {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// The members the lanes had invented before the server's contract was settled: none of them may reach the wire.
var laneMembers = []string{"execution_context_actual", "execution_context", "context_user", "context_user_id", "context_session"}

// Wave B integration: the agent speaks the SERVER's result contract (PROTOCOL.md 3.3, lane B3's JobService::report()): every report of a job
// that ran in a non-system context except a refusal (the running one and EVERY final one) carries actual_context, actual_user, actual_user_id
// and, for current_user, actual_session; a System job's report and every refusal keep exactly the members of before (byte-identical).
// Before: lane B1 sent execution_context_actual and lane B2 execution_context / context_user / context_user_id / context_session, which this
// server ignores, so every restricted and current_user result was stored failed / context_mismatch (actual_context_missing).
func TestReportsCarryTheServersActualContextMembers(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(""), rep)
	e.Verifier.Contexts = []string{ContextCurrentUser, ContextRestricted}
	restricted := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin"}, user: "rivet-restricted", userID: "999"}
	user := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin"}, ctxName: ContextCurrentUser, user: "alice", userID: "1001", session: "3"}
	e.Contexts = map[string]ContextRunner{ContextRestricted: restricted, ContextCurrentUser: user}
	start(t, e)
	cu := baseJob("c1", "echo hi")
	cu["execution_context"] = ContextCurrentUser
	e.Submit([]api.Job{k.signJob(t, restrictedJob("r1", "echo hi")), k.signJob(t, cu), k.signJob(t, baseJob("s1", "echo hi"))})
	waitIdle(t, e)

	want := map[string]map[string]any{
		"r1": {"actual_context": ContextRestricted, "actual_user": "rivet-restricted", "actual_user_id": "999"},
		"c1": {"actual_context": ContextCurrentUser, "actual_user": "alice", "actual_user_id": "1001", "actual_session": "3"},
	}
	legacy := []string{"attempt", "exit_code", "finished_at", "job_id", "output", "started_at", "state"}
	seen := map[string]int{}
	for _, r := range rep.snapshot() {
		m := wire(t, r)
		for _, old := range laneMembers {
			if _, ok := m[old]; ok {
				t.Errorf("%s %s: the lane member %q is on the wire: %v", r.JobID, r.State, old, m)
			}
		}
		if r.JobID == "s1" {
			if got := keysOf(m); !slices.Equal(got, legacy) {
				t.Errorf("a System job's %s report changed on the wire: %v", r.State, got)
			}
			continue
		}
		seen[r.JobID]++
		for name, v := range want[r.JobID] {
			if m[name] != v {
				t.Errorf("%s %s: %s = %v, want %v (%v)", r.JobID, r.State, name, m[name], v, m)
			}
		}
		if _, ok := m["actual_session"]; ok && r.JobID == "r1" {
			t.Errorf("a restricted job names no session: %v", m)
		}
	}
	if seen["r1"] < 2 || seen["c1"] < 2 {
		t.Fatalf("expected a running and a final report of each: %v", seen)
	}

	// a refusal (before running, and after a launch failure) never names a context or an account: exactly the members of before plus reason
	refusedMembers := append(slices.Clone(legacy), "reason")
	slices.Sort(refusedMembers)
	restricted.mu.Lock()
	restricted.err = &ContextError{Reason: RefuseIdentityFailed, Cause: "restricted_account_unsafe"}
	restricted.mu.Unlock()
	user.mu.Lock()
	user.finish = &ContextError{Reason: RefuseContextUnavailable, Cause: "launch_failed"}
	user.mu.Unlock()
	cu2 := baseJob("c2", "echo hi")
	cu2["execution_context"] = ContextCurrentUser
	e.Submit([]api.Job{k.signJob(t, restrictedJob("r2", "echo hi")), k.signJob(t, cu2)})
	waitIdle(t, e)
	for _, id := range []string{"r2", "c2"} {
		if got := keysOf(wire(t, reportOf(t, rep, id, StateRefused))); !slices.Equal(got, refusedMembers) {
			t.Errorf("%s refused: members %v, want %v", id, got, refusedMembers)
		}
	}
}

// Wave B integration: a non-system job of a type this platform cannot run (a PowerShell script on Linux) is REFUSED (context_unsupported,
// cause unsupported_platform) before any context is established. Before, it was failed / unsupported_platform: a final non-refused report of a
// non-system job without actual_context, which the server must record as context_mismatch (actual_context_missing) although nothing ran.
func TestANonSystemJobOfAnotherPlatformsTypeIsRefused(t *testing.T) {
	foreign := TypePowerShell
	if runtime.GOOS == "windows" {
		foreign = TypeShell
	}
	k := newKeys(t)
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(""), rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	fc := &fakeContext{dir: t.TempDir(), env: []string{"PATH=/usr/bin:/bin"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	start(t, e)
	j := restrictedJob("p1", "Write-Output hi")
	j["type"] = foreign
	e.Submit([]api.Job{k.signJob(t, j)})
	waitIdle(t, e)
	r := reportOf(t, rep, "p1", StateRefused)
	if r.Reason != RefuseContextUnsupported || !strings.Contains(r.Output, ReasonUnsupportedPlatform) || r.ExitCode != nil || r.StartedAt != nil {
		t.Fatalf("%+v", r)
	}
	for _, x := range rep.snapshot() {
		if x.JobID == "p1" && x.State != StateRefused {
			t.Fatalf("reported %s: %+v", x.State, x)
		}
	}
	if begun, _, _, _ := fc.counts(); begun != 0 {
		t.Fatalf("a context was established for a job that cannot run here (%d)", begun)
	}
}

// Wave B integration: the actual context survives a restart. A non-system job found running after a crash is failed (agent_restarted) by
// Recover and its re-sent final report still says which context and account it ran as, so the server does not flag it as missing.
func TestARecoveredNonSystemJobStillReportsItsActualContext(t *testing.T) {
	k := newKeys(t)
	st := OpenStore(filepath.Join(t.TempDir(), "jobs.json"))
	if err := st.Put(Record{JobID: "x1", Attempt: 1, Type: ScriptType(), State: StateRunning, StartedAt: ts(time.Now()),
		Context: ContextRestricted, ContextUser: "rivet-restricted", ContextUserID: "999"}); err != nil {
		t.Fatal(err)
	}
	rep := &fakeReporter{}
	e := newExec(t, k, st, rep)
	e.Recover()
	e.Flush(context.Background())
	m := wire(t, reportOf(t, rep, "x1", StateFailed))
	if m["actual_context"] != ContextRestricted || m["actual_user"] != "rivet-restricted" || m["actual_user_id"] != "999" {
		t.Fatalf("%v", m)
	}
}
