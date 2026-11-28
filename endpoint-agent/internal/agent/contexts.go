package agent

import (
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/store"
)

// Execution contexts other than system (lane B2: current_user; lane B1 adds restricted here).
//
// A context is announced to the server as the STRICT capability "exec:<context>" (never assumed by the server for an agent that did not
// announce it) and accepted by the job verifier only while this agent can run it right now: current_user needs systemd-logind on Linux, and
// on Windows also the local configuration's windows_exec_contexts (off by default: the Windows contexts are UNVERIFIED on real machines). The
// two are decided by the same function at every check-in, so the verifier accepts exactly what the server was last told. A job for a context
// that disappears between a check-in and the job is refused by the executor (context_unavailable), never run as root / SYSTEM.

// contextsAvailable lists the contexts other than system this agent can run now (a variable so tests can stand in for logind).
var contextsAvailable = func(cfg store.Config) []string {
	var out []string
	if jobs.CurrentUserAvailable(cfg.WindowsExecContexts) {
		out = append(out, jobs.ContextCurrentUser)
	}
	return out
}

// execCapabilities refreshes the verifier's contexts and returns the strict capabilities that announce them.
func (a *Agent) execCapabilities(cfg store.Config) []string {
	ctxs := contextsAvailable(cfg)
	a.verifier.SetContexts(ctxs)
	caps := make([]string, 0, len(ctxs))
	for _, c := range ctxs {
		caps = append(caps, "exec:"+c)
	}
	return caps
}
