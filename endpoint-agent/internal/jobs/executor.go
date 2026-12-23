package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/remote"
	"rivetit-agent/internal/strictjson"
)

// Reporter sends job state transitions to the server.
type Reporter interface {
	ReportJob(ctx context.Context, r api.JobReport) error
}

// Rebooter schedules a reboot. Injected so tests never reboot anything.
type Rebooter interface {
	Schedule(delay time.Duration) error
}

// Executor serialises job execution (Concurrency workers, default 1).
type Executor struct {
	Store       *Store
	Verifier    *Verifier
	Reporter    Reporter
	Rebooter    Rebooter
	Collect     func(ctx context.Context) (string, error) // "collect" job body
	Secrets     func() []string                           // literals to redact
	OnRevoked   func(err error)                           // called on a 401 revoked from the report endpoint
	OnDone      func()                                    // called after a job has left the executor (ended or refused); must not block
	Concurrency int
	Now         func() time.Time
	Backoff     api.Backoff
	Attempts    int // report attempts per transition (default 5)
	// RetryAfterCap bounds the wait a server Retry-After can impose between report attempts (default 60s); FlushBudget bounds one Flush (default 30s).
	// Both exist because Flush runs on the check-in goroutine (CORE-DS-4).
	RetryAfterCap time.Duration
	FlushBudget   time.Duration
	Log           *slog.Logger
	Disabled      bool // config.disable_jobs: never execute (a job that arrives anyway is refused and reported)

	// Remote holds the handlers of the remote-tool job types (RMM Phase 6) by type; DisableRemote
	// (config.disable_remote) makes every one of them fail with disabled_locally without running.
	Remote        map[string]remote.Handler
	DisableRemote bool
	// DisablePatching (config.disable_patching) makes patch_scan and patch_install fail with disabled_locally without running (their handlers are in Remote).
	DisablePatching bool
	// DisableSoftware (config.disable_software) does the same for software_detect and software_install.
	DisableSoftware bool
	// Contexts are the runners of the non-system execution contexts by name (EXEC-B1: "restricted"). A job whose context has no runner is
	// refused; it is never run in the system context instead.
	Contexts map[string]ContextRunner

	// StartBudget bounds how long a job's `running` report is retried before the job is given up (0: 90 seconds, never past the job's expiry).
	StartBudget time.Duration

	mu        sync.Mutex
	active    map[string]bool
	rejected  map[string]bool
	refusing  chan struct{}   // refusal reports in flight (maxRefusalReports)
	reporting map[string]bool // job_ids whose refusal report is in flight (Flush skips them; they do not make the executor busy)
	queue     chan api.Job
	wg        sync.WaitGroup
	runCtx    context.Context
	halt      context.CancelFunc
	started   bool
}

func (e *Executor) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

func (e *Executor) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Start launches the workers. Cancelling ctx (or calling Halt) kills running
// jobs and drops the queue.
func (e *Executor) Start(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started {
		return
	}
	e.started = true
	n := e.Concurrency
	if n <= 0 {
		n = 1
	}
	e.active = map[string]bool{}
	e.rejected = map[string]bool{}
	e.refusing = make(chan struct{}, maxRefusalReports)
	e.reporting = map[string]bool{}
	e.queue = make(chan api.Job, 256)
	e.runCtx, e.halt = context.WithCancel(ctx)
	for i := 0; i < n; i++ {
		e.wg.Add(1)
		go e.worker()
	}
}

// Halt stops all job execution immediately (credential revoked / shutdown).
func (e *Executor) Halt() {
	if e.halt != nil {
		e.halt()
	}
}

// Wait blocks until the workers exit (after Halt/ctx cancel).
func (e *Executor) Wait() { e.wg.Wait() }

// Idle reports whether no job is queued or running.
func (e *Executor) Idle() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.active) == 0
}

// Recover is called once at startup, before any new job is accepted: every
// job left `running` by a crash is marked failed (agent_restarted) and is
// NEVER executed again. Unreported terminal states are re-sent by Flush.
func (e *Executor) Recover() {
	for _, r := range e.Store.Running() {
		r.State, r.Reason = StateFailed, "agent_restarted"
		r.Output = "agent_restarted: the agent stopped while this job was running; it was not re-run"
		r.FinishedAt = ts(e.now())
		r.Reported = false
		if err := e.Store.Put(r); err != nil {
			e.log().Error("persist recovery", "job", r.JobID, "err", err)
		}
		e.log().Warn("job found running after restart; marked failed", "job", r.JobID)
	}
}

// Submit verifies each job and queues the authentic, new ones. A job that is not run (it fails verification, asks for an execution context
// this agent cannot run, or jobs are disabled locally) is never executed: it is logged once and reported as refused (see refuse).
func (e *Executor) Submit(jobs []api.Job) {
	for _, j := range jobs {
		e.submitOne(j)
	}
}

func (e *Executor) submitOne(j api.Job) {
	err := e.Verifier.Verify(j)
	if err == nil && e.Disabled {
		err = ErrDisabledLocally
	}
	if err != nil {
		e.refuse(j, err)
		return
	}
	e.mu.Lock()
	if e.active[j.JobID] || e.reporting[j.JobID] {
		e.mu.Unlock()
		return
	}
	e.active[j.JobID] = true
	e.mu.Unlock()
	select {
	case e.queue <- j:
	default:
		e.mu.Lock()
		delete(e.active, j.JobID) // queue full: it will be fetched again
		e.mu.Unlock()
	}
}

func (e *Executor) worker() {
	defer e.wg.Done()
	for {
		select {
		case <-e.runCtx.Done():
			return
		case j := <-e.queue:
			if e.runCtx.Err() != nil { // halted (revoked/shutdown): never start another job
				return
			}
			e.process(j)
			e.mu.Lock()
			delete(e.active, j.JobID)
			e.mu.Unlock()
			if e.OnDone != nil {
				e.OnDone()
			}
		}
	}
}

func (e *Executor) secrets() []string {
	if e.Secrets == nil {
		return nil
	}
	return e.Secrets()
}

func (e *Executor) process(j api.Job) {
	ctx := e.runCtx
	if prev, seen := e.Store.Get(j.JobID); seen {
		// Never re-execute a known job_id, whatever its attempt number.
		if isTerminal(prev.State) && !prev.Reported {
			e.reportRecord(ctx, prev, j.Attempt)
		}
		return
	}
	// A job that expired while it waited behind another one is not started: Submit checked its expiry once, but the server sweeps an expired job (and
	// refuses its reports), so running it now would execute work whose trail says it never ran (red team round 2).
	if j.ExpiresAt.OK && !e.now().Before(j.ExpiresAt.T) {
		e.refuseAtRun(ctx, j, contextErr(RefusePolicy, "expired", ErrExpired)) // recorded and reported (refuse() would drop it as already active)
		return
	}
	// A non-system execution context (restricted, current_user) is established BEFORE the job is marked running, through the context's
	// ContextRunner: when it cannot be, the job is refused with its reason and nothing runs; it is never run in the agent's own account (root /
	// SYSTEM) instead (EXEC-B1, EXEC-B2). A non-system job of a type this platform cannot run is refused (context_unsupported) the same way.
	var launch *ContextLaunch
	endLaunch := func() {}
	if !isSystemContext(j.ExecutionContext) {
		if !SupportsType(j.Type) {
			// nothing of it can run here (a PowerShell script on Linux): refused before any context is established, so no report of it ever
			// claims, or fails to claim, a context it ran in (the server requires actual_context on a started non-system job's result)
			e.refuseAtRun(ctx, j, contextErr(RefuseContextUnsupported, ReasonUnsupportedPlatform, fmt.Errorf("%s job on this platform", j.Type)))
			return
		}
		l, err := e.beginContext(ctx, j)
		if err != nil {
			e.refuseAtRun(ctx, j, err)
			return
		}
		launch = l
		var once sync.Once
		endLaunch = func() {
			once.Do(func() {
				if l.End != nil {
					l.End()
				}
			})
		}
		defer endLaunch()
	}
	// The context can take long to establish (it may wait behind the previous restricted job): re-check the expiry NOW, before the job is marked running. The
	// deferred endLaunch closes the launch.
	if j.ExpiresAt.OK && !e.now().Before(j.ExpiresAt.T) {
		e.refuseAtRun(ctx, j, contextErr(RefusePolicy, "expired", ErrExpired))
		return
	}
	started := e.now()
	rec := Record{JobID: j.JobID, Attempt: j.Attempt, Type: j.Type, State: StateRunning, StartedAt: ts(started)}
	if launch != nil {
		// the context the job runs in and as whom (never a secret): kept with the record so every report of it, also a re-sent one, says so
		rec.Context, rec.ContextUser, rec.ContextUserID, rec.ContextSession = launch.Context, launch.User, launch.UserID, launch.Session
	}
	if j.ExpiresAt.OK {
		rec.ExpiresAt = j.ExpiresAt.T.UTC().Format(time.RFC3339)
	}
	// Durable BEFORE launch: a crash after this point can only lead to
	// "failed/agent_restarted", never to a second execution.
	if err := e.Store.Put(rec); err != nil {
		e.log().Error("cannot persist job state; refusing to run", "job", j.JobID, "err", err)
		return
	}
	if err := e.confirmStart(ctx, &rec, j); err != nil {
		// The server did not confirm the start with a 2xx (409: cancelled, fenced by a suspension, expired, finished; or the module is off, the job unknown, the
		// credential revoked, or the server stayed unreachable until the job expired): the job is NOT launched. The record is closed and a final `cancelled` report
		// is sent best effort, so the server learns the job did not run (a 409 to it is harmless).
		// Reported as REFUSED (nothing ran) with a fixed reason: no start time, no actual context or account (a cancelled job that "started" would be stored as
		// started-then-cancelled and would hide the suspension reason the server holds).
		rec.State, rec.Reason = StateRefused, ReasonStartNotConfirmed
		rec.Output = "the server did not confirm the start of this job; it was not launched"
		rec.StartedAt, rec.Context, rec.ContextUser, rec.ContextUserID, rec.ContextSession = "", "", "", "", ""
		rec.FinishedAt = ts(e.now())
		if perr := e.Store.Put(rec); perr != nil {
			e.log().Error("persist refused start", "job", j.JobID, "err", perr)
			return
		}
		e.log().Warn("the start of a job was not confirmed by the server; not launched", "job", j.JobID, "reason", rec.Reason, "err", err)
		if ctx.Err() == nil {
			e.reportRecord(ctx, rec, j.Attempt)
		}
		return
	}

	timeout, maxOut := Limits(j)
	var state, reason, output string
	var exit *int
	if !SupportsType(j.Type) {
		// Authentic but not runnable here (a PowerShell job on Linux, a shell job on
		// Windows): report a clean failure, execute nothing.
		state, reason, output = StateFailed, ReasonUnsupportedPlatform, unsupportedMessage(j.Type)
		e.log().Warn("job type not supported on this platform", "job", j.JobID, "type", j.Type)
		e.finish(ctx, j, rec, state, reason, output, exit)
		return
	}
	switch {
	case j.Type == TypePowerShell || j.Type == TypeShell || j.Type == TypePython:
		state, reason, output, exit = e.runScript(ctx, j, timeout, maxOut, launch)
	case IsHandlerType(j.Type):
		state, reason, output, exit = e.runRemote(ctx, j, timeout, maxOut)
	case j.Type == TypeCollect:
		state, reason, output = StateSucceeded, "", ""
		if e.Collect == nil {
			state, reason, output = StateFailed, "unsupported", "collect not available"
		} else if out, err := e.Collect(ctx); err != nil {
			state, reason, output = StateFailed, "collect_error", err.Error()
		} else {
			output = capText(Redact(out, e.secrets()...), maxOut)
		}
	case j.Type == TypeReboot:
		e.processReboot(ctx, j, rec)
		return
	}
	if ctx.Err() != nil && state != StateTimedOut {
		state, reason = StateCancelled, "agent_stopping"
	}
	endLaunch() // a non-system context's leftovers (processes, files, the work directory) are gone before the result is reported
	e.finish(ctx, j, rec, state, reason, output, exit)
}

// finish persists the terminal record and reports it.
func (e *Executor) finish(ctx context.Context, j api.Job, rec Record, state, reason, output string, exit *int) {
	rec.State, rec.Reason, rec.Output, rec.ExitCode = state, reason, output, exit
	rec.FinishedAt = ts(e.now())
	if err := e.Store.Put(rec); err != nil {
		e.log().Error("persist terminal state", "job", j.JobID, "err", err)
	}
	e.reportRecord(ctx, rec, j.Attempt)
}

func capText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n[output truncated]"
}

// runScript runs a script job, in the agent's own account (launch == nil, the system context) or as the identity of an established non-system
// context. A non-system job never leaves anything running (KillTreeOnExit, launchSpec); one bound to a user session is also stopped when that
// session ends (the launch's Watch).
func (e *Executor) runScript(ctx context.Context, j api.Job, timeout time.Duration, maxOut int, launch *ContextLaunch) (state, reason, output string, exit *int) {
	dir := ""
	if launch != nil {
		dir = launch.Dir
	}
	sc, err := BuildJobCommandIn(dir, j.Type, j.Script, j.Params)
	if err != nil {
		if launch != nil {
			return e.contextFailed(j, &ContextError{Reason: RefuseContextUnavailable, Cause: "workdir_failed", Err: err})
		}
		return StateFailed, "cannot_launch", err.Error(), nil
	}
	spec := ExecSpec{Name: sc.Name, Args: sc.Args, Env: sc.Env, Cleanup: sc.Cleanup, Timeout: timeout, MaxOutput: maxOut, Secrets: e.secrets()}
	rctx, ended := ctx, func() bool { return false }
	if launch != nil {
		if launch.Seal != nil {
			if err := launch.Seal(&sc); err != nil {
				if sc.Cleanup != nil {
					sc.Cleanup()
				}
				return e.contextFailed(j, &ContextError{Reason: RefuseContextUnavailable, Cause: "workdir_failed", Err: err})
			}
		}
		launchSpec(launch, &spec)
		if launch.Watch != nil {
			var stop func()
			rctx, ended, stop = launch.Watch(ctx)
			defer stop()
		}
	}
	res := RunBounded(rctx, spec)
	if launch != nil {
		// the context failed before the job's own code ran (the launch helper could not drop to the identity, or the process could not be
		// started as it): refused, nothing of the job ran, and never retried as system
		var ferr error
		if launch.Finish != nil {
			ferr = launch.Finish()
		}
		if ferr == nil && res.StartErr != nil && !res.HaveExit {
			ferr = &ContextError{Reason: RefuseContextUnavailable, Cause: "launch_failed", Err: res.StartErr}
		}
		if ferr != nil {
			return e.contextFailed(j, ferr)
		}
	}
	if res.HaveExit {
		c := res.ExitCode
		exit = &c
	}
	if ended() && ctx.Err() == nil {
		return StateFailed, "session_ended", res.Output + sessionEndedNote, exit
	}
	switch {
	case res.StartErr != nil && !res.HaveExit:
		return StateFailed, "cannot_launch", Redact(res.StartErr.Error()), nil
	case res.TimedOut:
		return StateTimedOut, "timeout", res.Output, exit
	case res.Cancelled:
		return StateCancelled, "agent_stopping", res.Output, exit
	case res.HaveExit && res.ExitCode == 0:
		return StateSucceeded, "", res.Output, exit
	default:
		return StateFailed, "nonzero_exit", res.Output, exit
	}
}

// runRemote runs one remote-tool job through its handler. The handler returns a compact JSON document that
// already fits the output cap; it is redacted string by string (so it stays valid JSON) and never cut. A job
// that never started (bad parameters, disabled locally) is a failure without an exit code, one that ran and
// failed has exit code 1.
func (e *Executor) runRemote(ctx context.Context, j api.Job, timeout time.Duration, maxOut int) (state, reason, output string, exit *int) {
	if (IsPatchType(j.Type) && e.DisablePatching) || (IsSoftwareType(j.Type) && e.DisableSoftware) || (!IsPatchType(j.Type) && !IsSoftwareType(j.Type) && e.DisableRemote) {
		return StateFailed, "disabled_locally", `{"v":1,"ok":false,"detail":"disabled_locally"}`, nil
	}
	h := e.Remote[j.Type]
	if h == nil {
		return StateFailed, "unsupported", `{"v":1,"ok":false,"detail":"unsupported"}`, nil
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := h(rctx, j.Params, maxOut)
	out := RedactJSONStringsExcept(res.Output, unredactedMembers(j.Type), e.secrets()...)
	if len(out) > maxOut {
		out = `{"v":1,"ok":false,"detail":"output_too_large"}`
	}
	switch {
	case rctx.Err() != nil && ctx.Err() == nil:
		return StateTimedOut, "timeout", out, nil
	case res.OK:
		zero := 0
		return StateSucceeded, "", out, &zero
	case res.Cannot:
		return StateFailed, reasonCode(res.Detail), out, nil
	}
	one := 1
	return StateFailed, reasonCode(res.Detail), out, &one
}

// reasonCode reduces a handler's detail to the short code kept as the job's local reason.
func reasonCode(detail string) string {
	if i := strings.IndexAny(detail, ": "); i > 0 {
		detail = detail[:i]
	}
	if detail == "" || len(detail) > 40 {
		return "failed"
	}
	return detail
}

// RebootParams are the reboot job params.
type RebootParams struct {
	DelayS int `json:"delay_s"`
}

// processReboot: persist + REPORT succeeded first, then schedule. A reboot is
// destructive and is never retried automatically.
func (e *Executor) processReboot(ctx context.Context, j api.Job, rec Record) {
	var p RebootParams
	if len(j.Params) > 0 {
		_ = strictjson.Unmarshal(j.Params, &p) // exact "delay_s" only (EXEC-A1-2); anything else keeps the default delay
	}
	if p.DelayS == 0 {
		p.DelayS = 30
	}
	if p.DelayS < 5 {
		p.DelayS = 5
	}
	if p.DelayS > 3600 {
		p.DelayS = 3600
	}
	rec.State, rec.Output = StateSucceeded, fmt.Sprintf("reboot scheduled in %d seconds", p.DelayS)
	zero := 0
	rec.ExitCode = &zero
	rec.FinishedAt = ts(e.now())
	if err := e.Store.Put(rec); err != nil {
		e.log().Error("persist terminal state; not rebooting", "job", j.JobID, "err", err)
		return
	}
	e.reportRecord(ctx, rec, j.Attempt) // report BEFORE acting (best effort, bounded retries)
	if e.Rebooter == nil {
		e.log().Error("no rebooter configured", "job", j.JobID)
		return
	}
	if err := e.Rebooter.Schedule(time.Duration(p.DelayS) * time.Second); err != nil {
		e.log().Error("reboot scheduling failed after success was reported", "job", j.JobID, "err", err)
	}
}

func (e *Executor) toReport(r Record, attempt int) api.JobReport {
	rep := api.JobReport{JobID: r.JobID, Attempt: attempt, State: r.State, ExitCode: r.ExitCode, Output: r.Output}
	if r.State == StateRefused {
		rep.Reason, rep.ExitCode = r.Reason, nil // the reason travels only with a refusal; other reports are unchanged on the wire
	} else if !isSystemContext(r.Context) {
		// only a job that ran in a non-system context says which, and as whom (PROTOCOL.md 3.3); a System job's report is unchanged on the wire
		rep.ActualContext, rep.ActualUser, rep.ActualUserID, rep.ActualSession = r.Context, r.ContextUser, r.ContextUserID, r.ContextSession
	}
	if r.StartedAt != "" {
		s := r.StartedAt
		rep.StartedAt = &s
	}
	if r.FinishedAt != "" {
		f := r.FinishedAt
		rep.FinishedAt = &f
	}
	return fitReport(rep)
}

// reportMargin leaves room under api.MaxRequestBytes for transport framing and fields added later.
const reportMargin = 4 << 10

// fitReport shortens Output until the JSON-encoded report is under the request cap. The output is capped in raw bytes, but encoding/json writes each
// control byte, invalid UTF-8 byte and < > & as a 6-byte escape, so 200000 raw bytes can encode to over 1 MiB, which the client refuses and a retry
// can never fix (CORE-DS-23).
func fitReport(rep api.JobReport) api.JobReport {
	limit := api.MaxRequestBytes - reportMargin
	size := func(r api.JobReport) int { b, _ := json.Marshal(r); return len(b) }
	if size(rep) <= limit {
		return rep
	}
	full := rep.Output
	const marker = "\n[output truncated to fit the report size limit]"
	lo, hi := 0, len(full) // largest prefix length that fits (binary search; encoded size is monotonic in the prefix)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		rep.Output = capUTF8(full, mid) + marker
		if size(rep) <= limit {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	rep.Output = capUTF8(full, lo) + marker
	return rep
}

// reportOnce sends the non-terminal `running` transition, best effort.
func (e *Executor) reportOnce(ctx context.Context, r Record, attempt int) error {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := e.Reporter.ReportJob(rctx, e.toReport(r, attempt))
	if err != nil {
		e.noteReportErr(err)
	}
	return err
}

// startBudget is how long confirmStart keeps trying to get a 2xx for the `running` report (never longer than the job's own expiry).
const startBudget = 90 * time.Second

// confirmStart sends the `running` report and returns nil only when the server answered 2xx: that answer is the start gate. A transient failure (network, 429, 5xx
// other than a disabled module) is retried with the executor's backoff, honouring Retry-After (at most 60 s a try), within a wall-clock budget of min(the job's
// expiry, StartBudget). A 422 time refusal is retried at once without the start time (the server then uses its own clock). A 409, a disabled module, a missing
// job, a revoked credential or the end of the budget return the error and the job is not launched.
func (e *Executor) confirmStart(ctx context.Context, rec *Record, j api.Job) error {
	budget := e.StartBudget
	if budget <= 0 {
		budget = startBudget
	}
	deadline := e.now().Add(budget)
	if j.ExpiresAt.OK && j.ExpiresAt.T.Before(deadline) {
		deadline = j.ExpiresAt.T
	}
	bo := e.Backoff
	if bo.Base == 0 {
		bo = api.Backoff{Base: time.Second, Max: 30 * time.Second}
	}
	var err error
	timeFixed := false
	for i := 0; ; i++ {
		if err = e.reportOnce(ctx, *rec, j.Attempt); err == nil {
			return nil
		}
		wait := bo.Delay(i)
		var ae *api.APIError
		if errors.As(err, &ae) {
			if ae.TimeRefusal() && !timeFixed {
				// re-measure: the server stamps the start itself; the clearing is kept in the record, so the final report does not carry the bad time either
				timeFixed, rec.StartedAt = true, ""
				_ = e.Store.Put(*rec)
				continue
			}
			if (!ae.Transient() && !ae.AuthRejected()) || ae.ModuleDisabled() || ae.Revoked() {
				return err
			}
			if ae.RetryAfter > wait {
				wait = min(ae.RetryAfter, time.Minute)
			}
		} else if errors.Is(err, context.Canceled) {
			return err
		}
		if !e.now().Add(wait).Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

// isConflict reports whether err is the server's definitive 409.
func isConflict(err error) bool {
	var ae *api.APIError
	return errors.As(err, &ae) && ae.Status == 409
}

func (e *Executor) noteReportErr(err error) bool {
	var ae *api.APIError
	if errors.As(err, &ae) && ae.Revoked() {
		if e.OnRevoked != nil {
			e.OnRevoked(err)
		}
		return true
	}
	return false
}

// reportRecord reports a terminal transition with retries on transient
// failure and marks the record acknowledged.
func (e *Executor) reportRecord(ctx context.Context, r Record, attempt int) {
	attempts := e.Attempts
	if attempts <= 0 {
		attempts = 5
	}
	bo := e.Backoff
	if bo.Base == 0 {
		bo = api.Backoff{Base: time.Second, Max: 30 * time.Second}
	}
	timeFixed := false
	for i := 0; i < attempts; i++ {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		err := e.Reporter.ReportJob(rctx, e.toReport(r, attempt))
		cancel()
		if err == nil {
			r.Reported, r.Output = true, ""
			_ = e.Store.Put(r)
			return
		}
		if e.noteReportErr(err) {
			return
		}
		if errors.Is(err, api.ErrRequestTooLarge) {
			e.log().Warn("job report is over the request size cap and can never be sent; giving up", "job", r.JobID, "err", err)
			r.Reported, r.Output = true, ""
			_ = e.Store.Put(r)
			return
		}
		var ae *api.APIError
		if errors.As(err, &ae) && ae.TimeRefusal() && !timeFixed {
			// the agent's clock is far off: send the result without its start and finish times (the server stamps them) once, instead of losing the result
			timeFixed, r.StartedAt, r.FinishedAt = true, "", ""
			_ = e.Store.Put(r)
			continue
		}
		if errors.As(err, &ae) && !ae.Transient() && !ae.AuthRejected() {
			e.log().Warn("server rejected job report; giving up", "job", r.JobID, "err", err)
			r.Reported, r.Output = true, ""
			_ = e.Store.Put(r)
			return
		}
		if ae != nil && ae.ModuleDisabled() {
			// the jobs feature (or module) is switched off: nothing will be accepted until it is on again, so leave the record unreported
			// and return at once instead of sleeping the server's Retry-After (CORE-DS-4)
			e.log().Warn("jobs are disabled on the server; job report kept for later", "job", r.JobID)
			return
		}
		if i == attempts-1 {
			break
		}
		d := bo.Delay(i)
		if ae != nil && ae.RetryAfter > d {
			d = ae.RetryAfter
		}
		capD := e.RetryAfterCap
		if capD <= 0 {
			capD = 60 * time.Second
		}
		if d > capD {
			d = capD
		}
		select {
		case <-time.After(d):
		case <-ctx.Done():
			// shutting down: leave unreported; Flush resends next start
			return
		}
	}
	e.log().Warn("job report not acknowledged; will retry later", "job", r.JobID)
}

// Flush re-sends terminal states whose acknowledgement was lost.
func (e *Executor) Flush(ctx context.Context) {
	budget := e.FlushBudget
	if budget <= 0 {
		budget = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for _, r := range e.Store.Unreported() {
		if ctx.Err() != nil {
			return
		}
		e.mu.Lock()
		busy := e.active[r.JobID] || e.reporting[r.JobID]
		e.mu.Unlock()
		if busy {
			continue
		}
		e.reportRecord(ctx, r, r.Attempt)
	}
}

// unredactedMembers are the result members that hold a file path or a hash and are therefore kept as they are (see RedactJSONStringsExcept): the
// ClamAV results name files, and a quarantine job has to be able to name the same file again.
func unredactedMembers(jobType string) map[string]bool {
	if strings.HasPrefix(jobType, "clamav_") {
		return map[string]bool{"path": true, "original_path": true, "sha256": true}
	}
	return nil
}
