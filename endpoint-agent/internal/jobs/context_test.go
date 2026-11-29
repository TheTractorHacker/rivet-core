//go:build !windows

package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"rivetit-agent/internal/api"
)

// fakeContext is a ContextRunner that establishes nothing real: it records what the executor does with it.
type fakeContext struct {
	mu       sync.Mutex
	err      error         // Begin's refusal
	finish   error         // Finish's verdict
	prepErr  error         // Prepare's error
	dir      string        // work directory handed out
	begun    int           // Begin calls
	ended    int           // End calls
	sealed   int           // Seal calls
	prepared []*exec.Cmd   // commands Prepare saw
	env      []string      // the launch's base environment
	onBegin  func(api.Job) // optional
	// the identity the launch names (default: the restricted context, no account): what the reports must carry as the actual context
	ctxName, user, userID, session string
}

func (f *fakeContext) Begin(_ context.Context, j api.Job) (*ContextLaunch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.begun++
	if f.onBegin != nil {
		f.onBegin(j)
	}
	if f.err != nil {
		return nil, f.err
	}
	name := f.ctxName
	if name == "" {
		name = ContextRestricted
	}
	return &ContextLaunch{
		Context: name,
		User:    f.user,
		UserID:  f.userID,
		Session: f.session,
		Dir:     f.dir,
		Env:     f.env,
		Seal:    func(*ScriptCmd) error { f.mu.Lock(); f.sealed++; f.mu.Unlock(); return nil },
		Prepare: func(c *exec.Cmd) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.prepared = append(f.prepared, c)
			return f.prepErr
		},
		Finish: func() error { f.mu.Lock(); defer f.mu.Unlock(); return f.finish },
		End:    func() { f.mu.Lock(); f.ended++; f.mu.Unlock() },
	}, nil
}

func (f *fakeContext) counts() (begun, sealed, ended, prepared int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.begun, f.sealed, f.ended, len(f.prepared)
}

func restrictedJob(id, script string) map[string]any {
	j := baseJob(id, script)
	j["execution_context"] = ContextRestricted
	return j
}

func reportOf(t *testing.T, rep *fakeReporter, id, state string) api.JobReport {
	t.Helper()
	for _, r := range rep.snapshot() {
		if r.JobID == id && r.State == state {
			return r
		}
	}
	t.Fatalf("no %s report for %s: %+v", state, id, rep.snapshot())
	return api.JobReport{}
}

// EXEC-B1-1, before: lane A1 left Verifier.Contexts as the hook for the restricted context. An agent that lists "restricted" there without a
// way to run it used to run the job like any other: as root, in the agent's own context (a silent downgrade). Now the executor needs a runner
// for the context; without one the job is refused (context_unsupported) and nothing runs.
func TestAContextWithoutARunnerIsRefusedNeverRunAsSystem(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	marker := filepath.Join(dir, "ran")
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	start(t, e)
	e.Submit([]api.Job{k.signJob(t, restrictedJob("r1", "touch '"+marker+"'; id -u"))})
	waitIdle(t, e)
	waitReports(t, rep, 1)
	r := reportOf(t, rep, "r1", StateRefused)
	if r.Reason != RefuseContextUnsupported || !strings.Contains(r.Output, "nothing was executed") || r.ExitCode != nil {
		t.Fatalf("refusal: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the restricted job ran in the system context")
	}
	if got := rep.states("r1"); len(got) != 1 {
		t.Fatalf("a refused job is never marked running: %v", got)
	}
}

// EXEC-B1-1: a context that cannot be established refuses the job with the runner's reason BEFORE it is marked running; it is recorded, so the
// same job offered again is not run (or established) again.
func TestAContextThatCannotBeEstablishedRefusesTheJob(t *testing.T) {
	for _, reason := range []string{RefuseIdentityFailed, RefuseContextUnavailable} {
		t.Run(reason, func(t *testing.T) {
			k, dir := newKeys(t), t.TempDir()
			marker := filepath.Join(dir, "ran")
			rep := &fakeReporter{}
			e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
			e.Verifier.Contexts = []string{ContextRestricted}
			fc := &fakeContext{err: &ContextError{Reason: reason, Cause: "restricted_account_unsafe", Err: errors.New("uid 0 of rivet-restricted /etc/passwd detail")}}
			e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
			start(t, e)
			job := k.signJob(t, restrictedJob("r1", "touch '"+marker+"'"))
			e.Submit([]api.Job{job})
			waitIdle(t, e)
			r := reportOf(t, rep, "r1", StateRefused)
			if r.Reason != reason || r.ExitCode != nil || r.StartedAt != nil {
				t.Fatalf("refusal: %+v", r)
			}
			if !strings.Contains(r.Output, "restricted_account_unsafe") || strings.Contains(r.Output, "/etc/passwd") {
				t.Fatalf("the report names the cause in a fixed word and nothing else: %q", r.Output)
			}
			if got := rep.states("r1"); len(got) != 1 {
				t.Fatalf("never marked running: %v", got)
			}
			e.Submit([]api.Job{job}) // offered again
			waitIdle(t, e)
			if b, _, _, _ := fc.counts(); b != 1 {
				t.Fatalf("a refused job is not established again: %d", b)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the job ran")
			}
		})
	}
}

// EXEC-B1-1: an established context runs the job in its work directory with its own base environment (the agent's is not passed), through the
// runner's Prepare, kills what the job left (KillTreeOnExit) and ends the launch.
func TestALaunchRunsTheJobInItsDirectoryAndEnvironment(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_ONLY_SENTINEL", "must-not-reach-the-job")
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	fc := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin", "HOME=" + work, "LAUNCH_MARK=yes"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	start(t, e)
	e.Submit([]api.Job{k.signJob(t, restrictedJob("r1", `echo "cwd=$(pwd)"; echo "home=$HOME mark=$LAUNCH_MARK sentinel=${AGENT_ONLY_SENTINEL:-none}"; echo "script=$0"`))})
	waitIdle(t, e)
	r := reportOf(t, rep, "r1", StateSucceeded)
	for _, want := range []string{"cwd=" + work, "home=" + work + " mark=yes sentinel=none", "script=" + work + "/rivetit-job-"} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q in %q", want, r.Output)
		}
	}
	begun, sealed, ended, prepared := fc.counts()
	if begun != 1 || sealed != 1 || ended != 1 || prepared != 1 {
		t.Fatalf("begin/seal/end/prepare: %d %d %d %d", begun, sealed, ended, prepared)
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Fatalf("the script directory is removed after the job: %v", ents)
	}
}

// EXEC-B1-1: a launch that fails before the job's own code runs (the helper could not drop to the account, or the process could not be
// started as it) is a refusal with context_unavailable, not a failure of the job.
func TestALaunchFailureIsARefusal(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	fc := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	start(t, e)

	fc.mu.Lock()
	fc.finish = &ContextError{Reason: RefuseContextUnavailable, Cause: "restricted_helper_failed", Err: errors.New("no_new_privs: EINVAL")}
	fc.mu.Unlock()
	e.Submit([]api.Job{k.signJob(t, restrictedJob("h1", "echo ran"))})
	waitIdle(t, e)
	if r := reportOf(t, rep, "h1", StateRefused); r.Reason != RefuseContextUnavailable || r.ExitCode != nil || !strings.Contains(r.Output, "restricted_helper_failed") || strings.Contains(r.Output, "ran") {
		t.Fatalf("helper failure: %+v", r)
	}

	fc.mu.Lock()
	fc.finish, fc.prepErr = nil, errors.New("cannot set the credential")
	fc.mu.Unlock()
	marker := filepath.Join(dir, "p1-ran")
	e.Submit([]api.Job{k.signJob(t, restrictedJob("p1", "touch '"+marker+"'"))})
	waitIdle(t, e)
	if r := reportOf(t, rep, "p1", StateRefused); r.Reason != RefuseContextUnavailable || !strings.Contains(r.Output, "launch_failed") {
		t.Fatalf("prepare failure: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a job whose launch could not be prepared ran")
	}
	if _, _, ended, _ := fc.counts(); ended != 2 {
		t.Fatalf("every launch is ended: %d", ended)
	}
}

// EXEC-B1-1: the system context is unchanged: no runner is asked, the job runs with the agent's minimal environment.
func TestASystemJobNeverUsesAContextRunner(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	fc := &fakeContext{err: errors.New("must not be asked")}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	start(t, e)
	explicit := baseJob("s2", "echo explicit")
	explicit["execution_context"] = ContextSystem
	e.Submit([]api.Job{k.signJob(t, baseJob("s1", "echo legacy")), k.signJob(t, explicit)})
	waitIdle(t, e)
	reportOf(t, rep, "s1", StateSucceeded)
	reportOf(t, rep, "s2", StateSucceeded)
	if b, _, _, _ := fc.counts(); b != 0 {
		t.Fatalf("a system job asked the context runner %d times", b)
	}
}

// EXEC-B1-6: the report says which context the job actually ran in (execution_context_actual), on the running and the final report and on a
// re-sent one, so the server can store it next to the requested one. A System job's report has no such member (byte-identical to before), and
// neither has a refusal (nothing ran).
func TestTheReportCarriesTheActualContext(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	rep := &fakeReporter{}
	st := OpenStore(filepath.Join(dir, "jobs.json"))
	e := newExec(t, k, st, rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	fc := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	start(t, e)
	e.Submit([]api.Job{k.signJob(t, restrictedJob("a1", "echo hi")), k.signJob(t, baseJob("s1", "echo hi"))})
	waitIdle(t, e)
	for _, r := range rep.snapshot() {
		switch r.JobID {
		case "a1":
			if r.ActualContext != ContextRestricted {
				t.Errorf("a1 %s: actual %q", r.State, r.ActualContext)
			}
		case "s1":
			b, _ := json.Marshal(r)
			if r.ActualContext != "" || strings.Contains(string(b), "actual_") {
				t.Errorf("a system job's report changed: %s", b)
			}
		}
	}
	if rec, _ := st.Get("a1"); rec.Context != ContextRestricted {
		t.Fatalf("the actual context is not kept for a re-sent report: %+v", rec)
	}
	// a refusal never claims a context ran
	fc.mu.Lock()
	fc.err = &ContextError{Reason: RefuseIdentityFailed, Cause: "restricted_account_unsafe"}
	fc.mu.Unlock()
	e.Submit([]api.Job{k.signJob(t, restrictedJob("a2", "echo hi"))})
	waitIdle(t, e)
	if r := reportOf(t, rep, "a2", StateRefused); r.ActualContext != "" {
		t.Fatalf("refused: %+v", r)
	}
	// a launch failure after the job was marked running: refused, and the final report does not claim it ran either
	fc.mu.Lock()
	fc.err, fc.finish = nil, &ContextError{Reason: RefuseContextUnavailable, Cause: "restricted_helper_failed"}
	fc.mu.Unlock()
	e.Submit([]api.Job{k.signJob(t, restrictedJob("a3", "echo hi"))})
	waitIdle(t, e)
	if r := reportOf(t, rep, "a3", StateRefused); r.ActualContext != "" {
		t.Fatalf("refused after running: %+v", r)
	}
}

// EXEC-B1-6/B1-1: the launch is ended (its processes killed, its files and work directory removed) BEFORE the final report is sent, so a
// result the server holds means nothing of the job is left; and it is ended exactly once.
func TestALaunchEndsBeforeTheResultIsReported(t *testing.T) {
	k, dir := newKeys(t), t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Verifier.Contexts = []string{ContextRestricted}
	fc := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	endedAtReport := -1
	rep.hook = func(r api.JobReport) {
		if r.JobID == "e1" && r.State == StateSucceeded {
			_, _, endedAtReport, _ = fc.counts()
		}
	}
	start(t, e)
	e.Submit([]api.Job{k.signJob(t, restrictedJob("e1", "echo hi"))})
	waitIdle(t, e)
	if endedAtReport != 1 {
		t.Fatalf("the launch had ended %d times when the final report was sent", endedAtReport)
	}
	if _, _, ended, _ := fc.counts(); ended != 1 {
		t.Fatalf("ended %d times", ended)
	}
}
