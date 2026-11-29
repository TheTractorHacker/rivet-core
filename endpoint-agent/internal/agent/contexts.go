package agent

// Non-system execution contexts (EXEC-B1-3 restricted, EXEC-B2-3 current_user). The agent registers, at start, a runner for every context this
// build implements on this OS: restricted on Linux (internal/restricted), current_user on Linux (jobs.CurrentUser), and on Windows each only
// while config.json sets windows_exec_contexts (the Windows contexts are Windows-unverified). Both runners are jobs.ContextRunner and report
// whether they can be used NOW (Available).
//
// ONE list decides everything: contextsAvailable, refreshed at every check-in. The check-in announces the strict capability "exec:<context>"
// for each context in it, and the job Verifier accepts exactly those contexts (SetContexts), so the verifier accepts what the server was last
// told and nothing else: a job for a context that is not in the list is refused context_unsupported (EXEC-A1-2). A job for a context that was
// in the list but cannot be established when it runs is refused by the executor (identity_failed / context_unavailable / session_unavailable /
// policy), never run as root/SYSTEM; such a failure also makes the next check-in re-check at once (it is not announced again until it can run).

import (
	"context"
	"sort"
	"sync"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/restricted"
	"rivetit-agent/internal/store"
)

// contextRunner is a non-system context's runner as the agent uses it.
type contextRunner interface {
	jobs.ContextRunner
	// Available reports whether the context can be used on this device now (nil = yes).
	Available() error
}

// newRestrictedRunner builds the restricted runner of this build (nil: not implemented here, or switched off). A test seam.
var newRestrictedRunner = func(o restricted.Options) contextRunner {
	if r := restricted.New(o); r != nil {
		return r
	}
	return nil
}

// newCurrentUserRunner builds the current_user runner of this build (nil: not offered here, or switched off). A test seam.
var newCurrentUserRunner = func(windowsExecContexts bool) contextRunner {
	if cu := jobs.NewCurrentUser(windowsExecContexts); cu != nil {
		return cu
	}
	return nil
}

// contextCapsTTL bounds how often the availability of the restricted context is re-checked (it reads the account files); the current_user
// context is re-checked at every check-in (it only looks for the session source, which may start after the agent).
var contextCapsTTL = 2 * time.Minute

// contextSet is the agent's registered non-system contexts and their last availability verdicts.
type contextSet struct {
	runners map[string]contextRunner

	mu  sync.Mutex
	ttl map[string]time.Duration // how long a verdict is reused, per context
	at  map[string]time.Time     // when it was taken (zero: re-check at the next check-in)
	ok  map[string]bool          // the verdict
	why map[string]string        // the last verdict per context, logged when it changes
}

// setupContexts registers the runners and gives the Verifier its first list of accepted contexts. Called once from New.
func (a *Agent) setupContexts(cfg store.Config) {
	cs := &contextSet{runners: map[string]contextRunner{}, ttl: map[string]time.Duration{}, at: map[string]time.Time{}, ok: map[string]bool{},
		why: map[string]string{}}
	if r := newRestrictedRunner(restricted.Options{Log: a.log, WindowsEnabled: cfg.WindowsExecContexts, Store: a.o.Store}); r != nil {
		cs.runners[jobs.ContextRestricted] = r
		cs.ttl[jobs.ContextRestricted] = -1 // contextCapsTTL, read when used (tests change it)
	}
	if r := newCurrentUserRunner(cfg.WindowsExecContexts); r != nil {
		cs.runners[jobs.ContextCurrentUser] = r
	}
	a.contexts = cs
	a.execCapabilities()
}

// contextsAvailable is THE list of the contexts other than system this agent can run now: the check-in announces them and the Verifier
// accepts exactly them. A variable so tests can stand in for the device.
var contextsAvailable = func(a *Agent) []string { return a.contexts.available(a) }

// available evaluates every registered context (reusing a verdict younger than its TTL) and returns the usable ones, sorted.
func (cs *contextSet) available(a *Agent) []string {
	if cs == nil {
		return nil
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var out []string
	for name, r := range cs.runners {
		ttl := cs.ttl[name]
		if ttl < 0 {
			ttl = contextCapsTTL
		}
		if at := cs.at[name]; ttl <= 0 || at.IsZero() || time.Since(at) >= ttl {
			err := r.Available()
			why := "available"
			if err != nil {
				why = err.Error()
			}
			if cs.why[name] != why {
				cs.why[name] = why
				if err != nil {
					a.log.Warn("execution context not announced: it cannot be used on this device now", "context", name, "why", why)
				} else {
					a.log.Info("execution context available and announced", "context", name)
				}
			}
			cs.ok[name], cs.at[name] = err == nil, time.Now()
		}
		if cs.ok[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// recheck makes the next check-in evaluate the context again, whatever its TTL.
func (cs *contextSet) recheck(name string) {
	cs.mu.Lock()
	cs.at[name] = time.Time{}
	cs.mu.Unlock()
}

// execCapabilities refreshes the Verifier's accepted contexts from contextsAvailable and returns the strict capabilities that announce the
// same contexts ("exec:<context>": a server queues a non-system job only for an agent that announced its context).
func (a *Agent) execCapabilities() []string {
	ctxs := contextsAvailable(a)
	a.verifier.SetContexts(ctxs)
	caps := make([]string, 0, len(ctxs))
	for _, c := range ctxs {
		caps = append(caps, "exec:"+c)
	}
	return caps
}

// contextRunners is the executor's map of runners (every registered context; the Verifier decides which are accepted). A context that could
// not be established is re-checked at the next check-in (not only when its availability verdict expires), so the server stops queueing jobs
// that would only be refused.
func (a *Agent) contextRunners() map[string]jobs.ContextRunner {
	out := map[string]jobs.ContextRunner{}
	if a.contexts == nil {
		return out
	}
	for n, r := range a.contexts.runners {
		out[n] = recheckOnFailure{r, a.contexts, n}
	}
	return out
}

type recheckOnFailure struct {
	contextRunner
	cs   *contextSet
	name string
}

func (r recheckOnFailure) Begin(ctx context.Context, j api.Job) (*jobs.ContextLaunch, error) {
	l, err := r.contextRunner.Begin(ctx, j)
	if err != nil {
		r.cs.recheck(r.name)
	}
	return l, err
}
