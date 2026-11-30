//go:build !windows

package jobs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rivetit-agent/internal/api"
)

// EXEC-A1-1: a job the agent will not run is reported as refused with a contract reason code; before, it was logged locally and dropped, and
// the server only ever saw never_started or an expiry.
func TestRefusalsAreReportedWithAReasonAndNoJobData(t *testing.T) {
	k, other := newKeys(t), newKeys(t)
	dir := t.TempDir()
	st := OpenStore(filepath.Join(dir, "jobs.json"))
	rep := &fakeReporter{}
	e := newExec(t, k, st, rep)
	start(t, e)
	secret := "echo sk-live-DO-NOT-ECHO-0123456789"
	ctxJob := baseJob("c1", secret)
	ctxJob["execution_context"] = ContextCurrentUser
	ctxJob["user_session"] = "alice"
	unknown := baseJob("u1", secret)
	unknown["run_as"] = "nobody"
	e.Submit([]api.Job{
		k.signJob(t, ctxJob),
		k.signJob(t, unknown),
		other.signJob(t, baseJob("f1", secret)), // forged: another key
	})
	waitReports(t, rep, 3)
	got := map[string]api.JobReport{}
	for _, r := range rep.snapshot() {
		got[r.JobID] = r
	}
	for id, want := range map[string][2]string{
		"c1": {RefuseContextUnsupported, "execution_context_unsupported"},
		"u1": {RefusePolicy, "malformed"},
		"f1": {RefusePolicy, "signature_invalid"},
	} {
		r, ok := got[id]
		if !ok {
			t.Fatalf("%s: no report", id)
		}
		if r.State != StateRefused || r.Reason != want[0] || !strings.Contains(r.Output, want[1]) || !strings.Contains(r.Output, "nothing was executed") {
			t.Errorf("%s: %+v", id, r)
		}
		if r.ExitCode != nil || r.StartedAt != nil || r.FinishedAt == nil || r.Attempt != 1 {
			t.Errorf("%s: a refusal has no exit code and no start: %+v", id, r)
		}
		if strings.Contains(r.Output, "sk-live") || strings.Contains(r.Output, "alice") || strings.Contains(r.Output, "nobody") {
			t.Errorf("%s: job data in the refusal text: %q", id, r.Output)
		}
	}
	// authentic refusals are the jobs' recorded outcome (acknowledged); the forged one is not recorded
	for _, id := range []string{"c1", "u1"} {
		waitFor(t, func() bool { r, ok := st.Get(id); return ok && r.State == StateRefused && r.Reported })
	}
	if _, ok := st.Get("f1"); ok {
		t.Error("a forged job was recorded")
	}
	// the reason travels only with a refusal: an ordinary report carries none
	e.Submit([]api.Job{k.signJob(t, baseJob("ok1", "echo fine"))})
	waitIdle(t, e)
	for _, r := range rep.snapshot() {
		if r.JobID == "ok1" && r.Reason != "" {
			t.Errorf("reason on a normal report: %+v", r)
		}
	}
}

// A refused job is never executed later under the same job_id, even when it would now verify: the refusal is its recorded outcome.
func TestARefusedJobIsNeverRunLater(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	jp := filepath.Join(dir, "jobs.json")
	marker := filepath.Join(dir, "ran")
	job := baseJob("d1", "touch "+marker)
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(jp), rep)
	e.Disabled = true // config.disable_jobs
	start(t, e)
	e.Submit([]api.Job{k.signJob(t, job)})
	waitReports(t, rep, 1)
	if r := rep.snapshot()[0]; r.State != StateRefused || r.Reason != RefusePolicy || !strings.Contains(r.Output, "disabled_locally") {
		t.Fatalf("%+v", r)
	}
	e.Halt()
	e.Wait()
	// jobs switched on again, the server offers the same job (next attempt): it is not run
	rep2 := &fakeReporter{}
	e2 := newExec(t, k, OpenStore(jp), rep2)
	start(t, e2)
	job["attempt"] = 2
	e2.Submit([]api.Job{k.signJob(t, job)})
	waitIdle(t, e2)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a refused job was executed when it was offered again")
	}
	for _, r := range rep2.snapshot() {
		if r.State != StateRefused {
			t.Fatalf("%+v", r)
		}
	}
}

// A forged object cannot pre-empt a real job: its refusal is reported but not recorded, so the authentic job with that id still runs.
func TestAForgedJobDoesNotPreemptTheRealOne(t *testing.T) {
	k, other, dir := newKeys(t), newKeys(t), t.TempDir()
	marker := filepath.Join(dir, "ran")
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	start(t, e)
	e.Submit([]api.Job{other.signJob(t, baseJob("r1", "exit 9"))})
	waitReports(t, rep, 1)
	e.Submit([]api.Job{k.signJob(t, baseJob("r1", "touch "+marker))})
	waitIdle(t, e)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the real job did not run after a forged one with its id: %v", err)
	}
}

// An unacknowledged authentic refusal is re-sent by Flush (at the next check-in or start), like any finished job.
func TestAnUnacknowledgedRefusalIsFlushed(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	jp := filepath.Join(dir, "jobs.json")
	rep := &fakeReporter{failN: 1000}
	e := newExec(t, k, OpenStore(jp), rep)
	e.Attempts = 2
	start(t, e)
	j := baseJob("x1", "echo x")
	j["execution_context"] = ContextRestricted
	e.Submit([]api.Job{k.signJob(t, j)})
	waitFor(t, func() bool { rep.mu.Lock(); defer rep.mu.Unlock(); return rep.calls >= 2 })
	e.Halt()
	e.Wait()
	if r, ok := OpenStore(jp).Get("x1"); !ok || r.Reported || r.State != StateRefused {
		t.Fatalf("refusal not kept for a later flush: %+v %v", r, ok)
	}
	rep2 := &fakeReporter{}
	e2 := newExec(t, k, OpenStore(jp), rep2)
	start(t, e2)
	e2.Flush(t.Context())
	if s := rep2.states("x1"); len(s) != 1 || s[0] != StateRefused || rep2.snapshot()[0].Reason != RefuseContextUnsupported {
		t.Fatalf("flush: %+v", rep2.snapshot())
	}
}

// A server that predates "refused" answers 422: the agent gives up on that report and keeps working (the job then ends as before).
func TestAnOldServerRejectingRefusedIsNotRetriedForever(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	st := OpenStore(filepath.Join(dir, "jobs.json"))
	rep := &oldServer{}
	e := newExec(t, k, st, rep)
	start(t, e)
	j := baseJob("o1", "echo x")
	j["execution_context"] = ContextRestricted
	e.Submit([]api.Job{k.signJob(t, j)})
	waitFor(t, func() bool { r, ok := st.Get("o1"); return ok && r.Reported })
	rep.mu.Lock()
	calls := rep.calls
	rep.mu.Unlock()
	if calls != 1 {
		t.Fatalf("a 422 was retried: %d calls", calls)
	}
}

// oldServer answers a refused report like a server that predates the state (422 invalid) and accepts everything else.
type oldServer struct {
	mu    sync.Mutex
	calls int
}

func (o *oldServer) ReportJob(_ context.Context, r api.JobReport) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls++
	if r.State == StateRefused {
		return &api.APIError{Status: 422, Code: "invalid"}
	}
	return nil
}

func waitFor(t testing.TB, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
