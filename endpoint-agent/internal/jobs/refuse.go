package jobs

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"rivetit-agent/internal/api"
)

// ErrDisabledLocally: jobs are switched off in the local configuration (config.disable_jobs). A job that reaches the executor anyway is refused.
var ErrDisabledLocally = errors.New("jobs are disabled locally")

// maxRefusalReports bounds the refusal reports in flight at once (each runs on its own goroutine so a slow server never holds up polling).
const maxRefusalReports = 4

// maxRejectedMemo bounds the memory of refusals already logged and reported; past it the memory starts again (a re-offer is then reported again).
const maxRejectedMemo = 1024

// refusalOf maps a refusal to the contract's reason code and a fixed word naming the cause. Neither ever carries job data (no script, no
// parameter, no member name), so a report can never echo a secret.
func refusalOf(err error) (reason, cause string) {
	var ce *ContextError
	if errors.As(err, &ce) && ce.Reason != "" { // a context runner's refusal (EXEC-B1, EXEC-B2): its own code and fixed cause word
		if ce.Cause == "" {
			return ce.Reason, "execution_context_failed"
		}
		return ce.Reason, ce.Cause
	}
	switch {
	case errors.Is(err, ErrContextUnsupported):
		return RefuseContextUnsupported, "execution_context_unsupported"
	case errors.Is(err, ErrContextJobType):
		return RefusePolicy, "execution_context_job_type"
	case errors.Is(err, ErrDisabledLocally):
		return RefusePolicy, "disabled_locally"
	case errors.Is(err, ErrBadSignature):
		return RefusePolicy, "signature_invalid"
	case errors.Is(err, ErrExpired):
		return RefusePolicy, "expired"
	case errors.Is(err, ErrWrongDevice):
		return RefusePolicy, "wrong_device"
	case errors.Is(err, ErrInvalidJob):
		return RefusePolicy, "malformed"
	}
	return RefusePolicy, "refused"
}

// refusalOutput is the fixed text a refused job's report carries.
func refusalOutput(reason, cause string) string {
	return fmt.Sprintf("refused by the agent: %s (%s); nothing was executed", cause, reason)
}

// authentic reports whether a Verify error was found AFTER the signature verified, i.e. the job really comes from the server.
func authentic(err error) bool {
	return !errors.Is(err, ErrBadSignature) && !errors.Is(err, errUnauthenticated)
}

// refuse handles a job the agent will not run. It is logged once and reported to the server as state "refused" with a reason code instead of
// being dropped silently (the server used to see only never_started or an expiry).
//
//   - An authentic job (its signature verified; refused for policy: expiry, device binding, an undecodable member set, an execution context
//     this agent cannot run, jobs disabled locally) is recorded in the job table as refused BEFORE it is reported, exactly like a finished job:
//     the record is the at-most-once entry (a later offer of the same job_id is never executed) and Flush re-sends an unacknowledged report.
//   - A job whose signature did not verify is not known to come from the server: it is reported best effort, once per offer (job_id and
//     attempt), and nothing is recorded, so a forged object can never pre-empt a real job's outcome.
//
// A job without a readable job_id cannot be reported and is only logged. A job_id the table already knows is left to the existing record.
func (e *Executor) refuse(j api.Job, err error) {
	reason, cause := refusalOf(err)
	key := j.JobID + "|" + strconv.Itoa(j.Attempt) + "|" + cause
	e.mu.Lock()
	if len(e.rejected) >= maxRejectedMemo {
		e.rejected = map[string]bool{}
	}
	first := !e.rejected[key]
	e.rejected[key] = true
	e.mu.Unlock()
	if first {
		e.log().Warn("refused job (not executed)", "job", j.JobID, "reason", reason, "err", err.Error())
	}
	if j.JobID == "" || len(j.JobID) > 64 || j.Attempt < 1 || !first {
		return
	}
	if _, known := e.Store.Get(j.JobID); known {
		return
	}
	now := ts(e.now())
	rec := Record{JobID: j.JobID, Attempt: j.Attempt, Type: j.Type, State: StateRefused, Reason: reason, Output: refusalOutput(reason, cause), FinishedAt: now}
	if len(rec.Type) > 40 {
		rec.Type = rec.Type[:40]
	}
	durable := authentic(err)
	if durable {
		if j.ExpiresAt.OK {
			rec.ExpiresAt = j.ExpiresAt.T.UTC().Format(time.RFC3339)
		}
		e.mu.Lock()
		busy := e.active[j.JobID] || e.reporting[j.JobID]
		e.mu.Unlock()
		if busy {
			return // the same job_id is being run or its refusal reported right now
		}
		if perr := e.Store.Put(rec); perr != nil {
			e.log().Error("cannot persist job refusal", "job", j.JobID, "err", perr)
			return
		}
	}
	ctx := e.runCtx
	if ctx == nil || ctx.Err() != nil {
		return // halted: an authentic refusal is re-sent by Flush at the next start
	}
	select {
	case e.refusing <- struct{}{}:
	default:
		e.mu.Lock()
		delete(e.rejected, key) // too many reports in flight: report it when it is offered again (an authentic one also through Flush)
		e.mu.Unlock()
		return
	}
	if durable {
		// marked while its report is in flight: Flush (on the check-in goroutine) skips it instead of sending it twice
		e.mu.Lock()
		e.reporting[j.JobID] = true
		e.mu.Unlock()
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() { <-e.refusing }()
		if durable {
			defer func() { e.mu.Lock(); delete(e.reporting, j.JobID); e.mu.Unlock() }()
			e.reportRecord(ctx, rec, j.Attempt)
			return
		}
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if rerr := e.Reporter.ReportJob(rctx, e.toReport(rec, j.Attempt)); rerr != nil && !e.noteReportErr(rerr) {
			var ae *api.APIError
			if !errors.As(rerr, &ae) || ae.Transient() || ae.AuthRejected() {
				e.mu.Lock()
				delete(e.rejected, key) // not delivered: try again when the server offers the job again
				e.mu.Unlock()
			}
		}
	}()
}

// ReasonStartNotConfirmed is the refusal reason of a job the server did not confirm the start of (a 409 to its `running` report, a disabled module, an unreachable
// server): nothing ran. A closed code the server accepts in JOB_REFUSAL_REASONS.
const ReasonStartNotConfirmed = "start_not_confirmed"
