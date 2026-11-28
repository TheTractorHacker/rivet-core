package agent

// Non-system execution contexts (EXEC-B1-3). The agent registers a runner for every context this build implements on this OS: restricted on
// Linux, and on Windows only while config.json sets windows_exec_contexts (the Windows contexts are Windows-unverified). The Verifier accepts
// exactly those contexts (fixed at start: it is shared with the executor), and the check-in announces "exec:<context>" only while the runner
// says the context can be used NOW (the agent is root/SYSTEM, the account is sound or can be created, the launch helper is usable, no recent
// failure). A job for a context that is accepted but cannot be established is refused (identity_failed / context_unavailable), never run as
// root/SYSTEM; one for a context this build does not implement stays refused context_unsupported (EXEC-A1-2).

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
	Available() error
}

// newRestrictedRunner builds the restricted runner of this build (nil: not implemented here, or switched off). A test seam.
var newRestrictedRunner = func(o restricted.Options) contextRunner {
	if r := restricted.New(o); r != nil {
		return r
	}
	return nil
}

// contextCapsTTL bounds how often the availability of the contexts is re-checked for the check-in (it reads the account files).
var contextCapsTTL = 2 * time.Minute

// contextSet is the agent's registered non-system contexts.
type contextSet struct {
	runners map[string]contextRunner

	mu       sync.Mutex
	cachedAt time.Time
	cached   []string
	why      map[string]string // the last availability verdict per context, logged when it changes
}

// setupContexts registers the runners and makes the Verifier accept their contexts. Called once from New, before the Verifier is shared.
func (a *Agent) setupContexts(cfg store.Config) {
	cs := &contextSet{runners: map[string]contextRunner{}, why: map[string]string{}}
	if r := newRestrictedRunner(restricted.Options{Log: a.log, WindowsEnabled: cfg.WindowsExecContexts, Store: a.o.Store}); r != nil {
		cs.runners[jobs.ContextRestricted] = r
	}
	names := make([]string, 0, len(cs.runners))
	for n := range cs.runners {
		names = append(names, n)
	}
	sort.Strings(names)
	a.verifier.Contexts = names
	a.contexts = cs
}

// contextRunners is the executor's map of runners. A context that could not be established is re-checked at the next check-in (not only
// when the availability cache expires), so the server stops queueing jobs that would only be refused.
func (a *Agent) contextRunners() map[string]jobs.ContextRunner {
	out := map[string]jobs.ContextRunner{}
	if a.contexts == nil {
		return out
	}
	for n, r := range a.contexts.runners {
		out[n] = recheckOnFailure{r, a.contexts}
	}
	return out
}

type recheckOnFailure struct {
	contextRunner
	cs *contextSet
}

func (r recheckOnFailure) Begin(ctx context.Context, j api.Job) (*jobs.ContextLaunch, error) {
	l, err := r.contextRunner.Begin(ctx, j)
	if err != nil {
		r.cs.mu.Lock()
		r.cs.cachedAt = time.Time{}
		r.cs.mu.Unlock()
	}
	return l, err
}

// contextCapabilities lists "exec:<context>" for every registered context that can be used now (the strict capabilities of the execution
// context contract: a server queues a non-system job only for an agent that announced its context).
func (a *Agent) contextCapabilities() []string {
	cs := a.contexts
	if cs == nil || len(cs.runners) == 0 {
		return nil
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if !cs.cachedAt.IsZero() && time.Since(cs.cachedAt) < contextCapsTTL {
		return append([]string(nil), cs.cached...)
	}
	var caps []string
	for name, r := range cs.runners {
		err := r.Available()
		why := "available"
		if err != nil {
			why = err.Error()
		} else {
			caps = append(caps, "exec:"+name)
		}
		if cs.why[name] != why {
			cs.why[name] = why
			if err != nil {
				a.log.Warn("execution context not announced: it cannot be used on this device now", "context", name, "why", why)
			} else {
				a.log.Info("execution context available and announced", "context", name)
			}
		}
	}
	sort.Strings(caps)
	cs.cached, cs.cachedAt = caps, time.Now()
	return append([]string(nil), caps...)
}

// withContextCaps adds the execution-context capabilities to a capability list, keeping it sorted.
func (a *Agent) withContextCaps(caps []string) []string {
	extra := a.contextCapabilities()
	if len(extra) == 0 {
		return caps
	}
	out := append(append([]string(nil), caps...), extra...)
	sort.Strings(out)
	return out
}
