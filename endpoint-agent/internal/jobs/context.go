package jobs

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/proctree"
)

// Non-system execution contexts (EXEC-B1 restricted, EXEC-B2 current_user). A script job whose signed execution_context is not "system" runs
// through the ContextRunner the agent registered for that context (Executor.Contexts): the restricted context is internal/restricted, the
// current-user context is CurrentUser (currentuser.go). Both go through this one hook. The runner establishes the context BEFORE the job is
// marked running; when it cannot (the account cannot be created or is unsafe, the agent is not root, the launch helper is unusable, no
// eligible user session, ...) the job is REFUSED with a reason code and nothing runs. A non-system job is never run in the system context
// instead, whatever fails.

// ContextRunner establishes one non-system execution context for script jobs.
type ContextRunner interface {
	// Begin establishes the context for one job. A *ContextError refuses the job with its reason; any other error is context_unavailable.
	// On success the launch's End must be called once the job's processes are gone.
	Begin(ctx context.Context, j api.Job) (*ContextLaunch, error)
}

// ContextError is a ContextRunner's refusal: Reason is one of the Refuse* codes, Cause a fixed word naming what failed (it goes into the
// report's fixed text, so it never carries job data or details of the machine; Err is logged locally only: it may name the account).
type ContextError struct {
	Reason string
	Cause  string
	Err    error
}

func (e *ContextError) Error() string {
	if e.Err == nil {
		return e.Cause + " (" + e.Reason + ")"
	}
	return e.Cause + " (" + e.Reason + "): " + e.Err.Error()
}

func (e *ContextError) Unwrap() error { return e.Err }

// contextErr is a refusal with its reason code and fixed cause word (err: detail for the agent's own log only).
func contextErr(reason, cause string, err error) error {
	return &ContextError{Reason: reason, Cause: cause, Err: err}
}

// ContextLaunch is one job's established context: the identity it runs as, where its script goes, its whole base environment and how its
// process is started.
type ContextLaunch struct {
	// Context is the context the job runs in (it must be the one the job was signed for). It is reported with the job's result as the actual
	// context, together with User (the account name; Windows DOMAIN\name), UserID (Linux uid in decimal, Windows SID) and Session (the user
	// session the job is bound to, current_user only). None of them is ever a secret.
	Context string
	User    string
	UserID  string
	Session string
	// Dir is where the script's private directory is created ("" = the system temporary folder) and, unless WorkDir is set, the process's
	// working directory. The restricted context gives its private job directory, which only the agent can write into until Seal hands it over.
	Dir string
	// WorkDir is the process's working directory when it is not Dir (current_user: the user's home, else the job's private temporary folder).
	WorkDir string
	// Env is the job's complete base environment (it replaces the system context's); the job's parameter variables are added to it.
	Env []string
	// Seal is called once the script was written (sc names its file) and before the process starts: it hands the files to the job's identity
	// (and may set Env / WorkDir from them). An error refuses the job: nothing ran.
	Seal func(sc *ScriptCmd) error
	// Prepare sets the identity on the command; Path, Args, Env and Dir are already set. It may wrap the command. An error refuses the job.
	Prepare func(cmd *exec.Cmd) error
	// Start creates the process inside its container instead of proctree.Start (the current_user context: from a no_new_privs thread, with the
	// user's credentials or token). At least one of Prepare and Start sets the identity.
	Start func(t *proctree.Tree, mk func() *exec.Cmd) (*exec.Cmd, error)
	// Watch, when set, binds the running job to its identity's lifetime (current_user: the user session): the returned context is cancelled
	// when the identity ends, ended reports whether that is what happened (the job is then failed, session_ended), stop ends the watch.
	Watch func(ctx context.Context) (rctx context.Context, ended func() bool, stop func())
	// Finish is called after the process ended. A non-nil error means the context failed before the job's own code ran (the launch helper
	// could not drop to the identity, or could not start the interpreter): the job is refused, not failed.
	Finish func() error
	// End is called last, always (kill what is left of the identity's processes, remove Dir, release the identity).
	End func()
}

// workDir is the process's working directory.
func (l *ContextLaunch) workDir() string {
	if l.WorkDir != "" {
		return l.WorkDir
	}
	return l.Dir
}

// IsScriptType reports whether typ is a script job type: the only types that run as another identity than the agent's (EXEC-B1-4, EXEC-B2-4).
func IsScriptType(typ string) bool {
	return typ == TypePowerShell || typ == TypeShell || typ == TypePython
}

// contextJobType is THE rule shared by the Verifier and the executor (EXEC-B1-4, EXEC-B2-4): only a script job runs in a non-system execution
// context. Every other type (reboot, collect, the remote tools including file_put, MeshCentral, patching, software) is carried out by the agent
// itself, as root / SYSTEM, so signed with another context it is refused (policy, execution_context_job_type) instead.
func contextJobType(j api.Job) error {
	if isSystemContext(j.ExecutionContext) || IsScriptType(j.Type) {
		return nil
	}
	return fmt.Errorf("%w: %s job in the %s context", ErrContextJobType, j.Type, j.ExecutionContext)
}

// isSystemContext reports whether c is the system context (absent, "" or "system": the agent's own identity).
func isSystemContext(c string) bool { return c == "" || c == ContextSystem }

// contextRefusal is the reason and fixed cause word of a context failure: a runner's *ContextError or the shared job-type rule as refusalOf maps
// them; any other error of a runner is context_unavailable.
func contextRefusal(err error) (reason, cause string) {
	var ce *ContextError
	if (errors.As(err, &ce) && ce.Reason != "") || errors.Is(err, ErrContextJobType) || errors.Is(err, ErrContextUnsupported) {
		return refusalOf(err)
	}
	return RefuseContextUnavailable, "execution_context_failed"
}

// beginContext establishes j's non-system context. It never returns a launch together with an error.
func (e *Executor) beginContext(ctx context.Context, j api.Job) (*ContextLaunch, error) {
	if err := contextJobType(j); err != nil {
		// Verify refuses this already; kept here so no other path can run an in-agent (root) job type under a non-system context
		return nil, err
	}
	r := e.Contexts[j.ExecutionContext]
	if r == nil {
		// the Verifier accepted a context no runner was registered for (a wiring error): refuse, never run it as system
		return nil, contextErr(RefuseContextUnsupported, "execution_context_unsupported", errors.New("no runner for this context"))
	}
	l, err := r.Begin(ctx, j)
	if err != nil {
		return nil, err
	}
	if l == nil || l.Context != j.ExecutionContext || isSystemContext(l.Context) || (l.Prepare == nil && l.Start == nil) {
		if l != nil && l.End != nil {
			l.End()
		}
		return nil, contextErr(RefuseContextUnavailable, "execution_context_failed", errors.New("incomplete launch"))
	}
	return l, nil
}

// refuseAtRun refuses a verified job on the worker, before it was marked running (its context could not be established): the refusal is
// recorded first (the job_id is never run later) and reported like a finished job.
func (e *Executor) refuseAtRun(ctx context.Context, j api.Job, err error) {
	reason, cause := contextRefusal(err)
	e.log().Warn("refused job (not executed): its execution context could not be established", "job", j.JobID, "context", j.ExecutionContext, "reason", reason, "cause", cause, "err", err.Error())
	rec := Record{JobID: j.JobID, Attempt: j.Attempt, Type: j.Type, State: StateRefused, Reason: reason, Output: refusalOutput(reason, cause), FinishedAt: ts(e.now())}
	if j.ExpiresAt.OK {
		rec.ExpiresAt = j.ExpiresAt.T.UTC().Format(time.RFC3339)
	}
	if perr := e.Store.Put(rec); perr != nil {
		e.log().Error("cannot persist job refusal", "job", j.JobID, "err", perr)
		return
	}
	e.reportRecord(ctx, rec, j.Attempt)
}

// contextFailed is the outcome of a job whose context failed after the job was marked running but before any of its own code ran: refused
// (the server accepts refused from running), never failed and never retried in the system context.
func (e *Executor) contextFailed(j api.Job, err error) (state, reason, output string, exit *int) {
	reason, cause := contextRefusal(err)
	e.log().Warn("refused job (its code did not run): the execution context failed at launch", "job", j.JobID, "context", j.ExecutionContext, "reason", reason, "cause", cause, "err", err.Error())
	return StateRefused, reason, refusalOutput(reason, cause), nil
}

// launchSpec applies a context launch to a script job's process.
func launchSpec(l *ContextLaunch, s *ExecSpec) {
	s.Dir = l.workDir()
	s.BaseEnv = append([]string{}, l.Env...) // never nil: nil would mean the system context's environment
	s.Prepare = l.Prepare
	s.Start = l.Start
	// a non-system job never leaves anything running behind it: what it started is killed when it ends (EXEC-A1-6 hook), and it never runs
	// outside its container
	s.KillTreeOnExit = true
	s.RequireContainer = true
}
