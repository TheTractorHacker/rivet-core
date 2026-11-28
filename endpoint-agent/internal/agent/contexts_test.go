package agent

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/restricted"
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
	if len(r.a.verifier.Contexts) != 0 || len(r.a.contextRunners()) != 0 {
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
