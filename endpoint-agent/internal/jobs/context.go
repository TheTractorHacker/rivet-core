package jobs

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"rivetit-agent/internal/api"
)

// Non-system execution contexts (EXEC-B1). A script job whose signed execution_context is not "system" runs through the ContextRunner the agent
// registered for that context (Executor.Contexts): the restricted context is internal/restricted, the current-user context is lane B2's. The
// runner establishes the context BEFORE the job is marked running; when it cannot (the account cannot be created or is unsafe, the agent is not
// root, the launch helper is unusable, ...) the job is REFUSED with a reason code and nothing runs. A non-system job is never run in the system
// context instead, whatever fails.

// ContextRunner establishes one non-system execution context for script jobs.
type ContextRunner interface {
	// Begin establishes the context for one job. A *ContextError refuses the job with its reason; any other error is context_unavailable.
	// On success the launch's End must be called once the job's processes are gone.
	Begin(ctx context.Context, j api.Job) (*ContextLaunch, error)
}

// ContextError is a ContextRunner's refusal: Reason is one of the Refuse* codes, Cause a fixed word naming what failed (it goes into the
// report's fixed text, so it never carries job data or details of the machine; Err is logged locally only).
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

// ContextLaunch is one job's established context: where its script goes, its whole base environment and how its process is started.
type ContextLaunch struct {
	// Context is the context the job runs in; it is reported with the job's result as execution_context (the actual context).
	Context string
	// Dir is the job's private work directory: the script file is written into it and it is the process's working directory.
	Dir string
	// Env is the job's complete base environment (it replaces the system context's); the job's parameter variables are added to it.
	Env []string
	// Seal is called once the script file was written into Dir and before the process starts (it hands the files to the job's identity).
	Seal func() error
	// Prepare sets the identity on the command; Path, Args, Env and Dir are already set. It may wrap the command. An error refuses the job.
	Prepare func(cmd *exec.Cmd) error
	// Finish is called after the process ended. A non-nil error means the context failed before the job's own code ran (the launch helper
	// could not drop to the identity, or could not start the interpreter): the job is refused, not failed.
	Finish func() error
	// End is called last, always (kill what is left of the identity's processes, remove Dir, release).
	End func()
}

// IsScriptType reports whether typ is a script job type: the only types that run as another identity than the agent's (EXEC-B1-4).
func IsScriptType(typ string) bool {
	return typ == TypePowerShell || typ == TypeShell || typ == TypePython
}

// isSystemContext reports whether c is the system context (absent, "" or "system": the agent's own identity).
func isSystemContext(c string) bool { return c == "" || c == ContextSystem }

// contextRefusal is the reason and fixed cause word of a context failure.
func contextRefusal(err error) (reason, cause string) {
	var ce *ContextError
	if errors.As(err, &ce) && ce.Reason != "" {
		cause = ce.Cause
		if cause == "" {
			cause = "execution_context_failed"
		}
		return ce.Reason, cause
	}
	return RefuseContextUnavailable, "execution_context_failed"
}

// beginContext establishes j's non-system context. It never returns a launch together with an error.
func (e *Executor) beginContext(ctx context.Context, j api.Job) (*ContextLaunch, error) {
	if !IsScriptType(j.Type) {
		// Verify refuses this already; kept here so no other path can run an in-agent (root) job type under a non-system context
		return nil, &ContextError{Reason: RefusePolicy, Cause: "execution_context_job_type", Err: fmt.Errorf("%s job in the %s context", j.Type, j.ExecutionContext)}
	}
	r := e.Contexts[j.ExecutionContext]
	if r == nil {
		// the Verifier accepted a context no runner was registered for (a wiring error): refuse, never run it as system
		return nil, &ContextError{Reason: RefuseContextUnsupported, Cause: "execution_context_unsupported", Err: errors.New("no runner for this context")}
	}
	l, err := r.Begin(ctx, j)
	if err != nil {
		return nil, err
	}
	if l == nil || l.Context == "" || l.Context == ContextSystem || l.Dir == "" || l.Prepare == nil {
		if l != nil && l.End != nil {
			l.End()
		}
		return nil, &ContextError{Reason: RefuseContextUnavailable, Cause: "execution_context_failed", Err: errors.New("incomplete launch")}
	}
	return l, nil
}

// refuseAtRun refuses a verified job on the worker, before it was marked running (its context could not be established): the refusal is
// recorded first (the job_id is never run later) and reported like a finished job.
func (e *Executor) refuseAtRun(ctx context.Context, j api.Job, err error) {
	reason, cause := contextRefusal(err)
	e.log().Warn("refused job (not executed): its execution context could not be established", "job", j.JobID, "context", j.ExecutionContext, "reason", reason, "err", err.Error())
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
	e.log().Warn("refused job (its code did not run): the execution context failed at launch", "job", j.JobID, "context", j.ExecutionContext, "reason", reason, "err", err.Error())
	return StateRefused, reason, refusalOutput(reason, cause), nil
}

// launchSpec applies a context launch to a script job's process.
func launchSpec(l *ContextLaunch, s *ExecSpec) {
	s.Dir = l.Dir
	s.BaseEnv = append([]string(nil), l.Env...)
	s.Prepare = l.Prepare
	// a non-system job never leaves anything running behind it: what it started is killed when it ends (EXEC-A1-6 hook), and it never runs
	// outside its container
	s.KillTreeOnExit = true
	s.RequireContainer = true
}
