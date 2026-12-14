package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"rivetit-agent/internal/api"
)

type keys struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKeys(t testing.TB) keys {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keys{pub, priv}
}

// signJob builds a signed job object the way the server contract describes.
func (k keys) signJob(t testing.TB, fields map[string]any) api.Job {
	raw, _ := json.Marshal(fields)
	canon, err := Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, canon))
	raw, _ = json.Marshal(fields)
	jobs, err := api.UnmarshalJobs([]byte(`{"jobs":[` + string(raw) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return jobs[0]
}

func baseJob(id, script string) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"job_id": id, "device_id": "dev-1", "attempt": 1, "type": ScriptType(), "script": script,
		"params": map[string]any{}, "timeout_s": 20, "max_output_bytes": 4096,
		"issued_at":  now.Format(time.RFC3339),
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	}
}

type fakeReporter struct {
	mu      sync.Mutex
	reports []api.JobReport
	failN   int // fail the first N calls with a transient error
	// failFinal fails the first N reports that are not `running` (the start is confirmed, the results are lost)
	failFinal int
	// refuseTimes answers the 422 time refusal to every report that carries a start or finish time (the agent's clock is far off)
	refuseTimes bool
	calls       int
	revoked     bool
	hook        func(api.JobReport)
	// refuseStart answers 409 to the `running` report of these job ids (the server fenced or expired the job)
	refuseStart map[string]bool
	// startErr answers this error to the `running` report of these job ids, the first N times (a lost 409, a 503, a network error)
	startErr map[string]*startFailure
}

type startFailure struct {
	err   error
	times int
}

func (f *fakeReporter) ReportJob(_ context.Context, r api.JobReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.revoked {
		return &api.APIError{Status: 401, Code: "revoked"}
	}
	if f.refuseTimes && (r.StartedAt != nil || r.FinishedAt != nil) {
		return &api.APIError{Status: 422, Code: "invalid", Message: "started_at is in the future", SkewS: new(int64)}
	}
	if f.failFinal > 0 && r.State != StateRunning {
		f.failFinal--
		return &api.APIError{Err: errors.New("net down")}
	}
	if f.failN > 0 {
		f.failN--
		return &api.APIError{Err: errors.New("net down")}
	}
	if sf := f.startErr[r.JobID]; r.State == StateRunning && sf != nil && sf.times > 0 {
		sf.times--
		return sf.err
	}
	if r.State == StateRunning && f.refuseStart[r.JobID] {
		return &api.APIError{Status: 409, Code: "conflict", Message: "Job is no longer allowed to start."}
	}
	f.reports = append(f.reports, r)
	if f.hook != nil {
		f.hook(r)
	}
	return nil
}

func (f *fakeReporter) states(id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var s []string
	for _, r := range f.reports {
		if r.JobID == id {
			s = append(s, r.State)
		}
	}
	return s
}

type fakeReboot struct {
	mu     sync.Mutex
	called int
	delay  time.Duration
	onCall func()
}

func (f *fakeReboot) Schedule(d time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.called++
	f.delay = d
	if f.onCall != nil {
		f.onCall()
	}
	return nil
}

func newExec(t testing.TB, k keys, st *Store, rep Reporter) *Executor {
	return &Executor{
		Store:    st,
		Verifier: &Verifier{PublicKey: k.pub, DeviceID: "dev-1"},
		Reporter: rep,
		Rebooter: &fakeReboot{},
		Backoff:  api.Backoff{Base: time.Millisecond, Max: 5 * time.Millisecond},
		Attempts: 5,
	}
}

// waitReports waits until the reporter has received at least n reports (refusals are reported on their own goroutine).
func waitReports(t testing.TB, rep *fakeReporter, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(rep.snapshot()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d reports arrived: %+v", len(rep.snapshot()), n, rep.snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fakeReporter) snapshot() []api.JobReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]api.JobReport(nil), f.reports...)
}

func waitIdle(t testing.TB, e *Executor) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !e.Idle() {
		if time.Now().After(deadline) {
			t.Fatal("executor never went idle")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
