package jobs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/session"
)

// The current_user execution context (lane B2, docs/rmm/EXECUTION_CONTEXTS.md): a script job runs as the user of one interactive session,
// chosen by the job's signed user_session selector (internal/session.Select), never as root / Local SYSTEM. The agent itself keeps running
// as root / SYSTEM; only the job's process tree changes identity:
//
//   - Linux: setgroups / setgid / setuid to the session user (supplementary groups from NSS), no_new_privs, that user's session environment
//     (XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS, DISPLAY / WAYLAND_DISPLAY when the session has them) on a fixed PATH, the user's home as
//     working directory (else a private temporary folder), inside the job's cgroup (EXEC-A1-6), killed with everything it started when it ends.
//   - Windows (UNVERIFIED on a real Windows machine): WTSQueryUserToken for the session, DuplicateTokenEx to a primary token, the user's
//     environment from CreateEnvironmentBlock, CreateProcessAsUser (os/exec with SysProcAttr.Token) inside the job's Job Object. The token is
//     the session's own (the filtered token of an administrator under UAC): an elevated token, a SYSTEM or service token, or session 0 is
//     refused.
//
// If the context cannot be established (no logind / WTS, no eligible session, several and none named, the named one gone, locked or inactive,
// the account cannot be resolved, a root target) the job is REFUSED before it is recorded as running and the refusal is reported with its
// reason (session_unavailable, context_unavailable, identity_failed, policy): it never runs in the agent's own account instead.

// ContextRefusal is a job whose execution context could not be established: nothing was executed. Reason is a refusal code of the frozen
// contract; Cause is a fixed word for the report. Err is detail for the agent's own log only (it may name the account); it is never reported.
type ContextRefusal struct {
	Reason string
	Cause  string
	Err    error
}

func (r *ContextRefusal) Error() string {
	if r.Err != nil {
		return fmt.Sprintf("execution context not established: %s (%s): %v", r.Cause, r.Reason, r.Err)
	}
	return fmt.Sprintf("execution context not established: %s (%s)", r.Cause, r.Reason)
}

func (r *ContextRefusal) Unwrap() error { return r.Err }

func contextRefusal(reason, cause string, err error) error {
	return &ContextRefusal{Reason: reason, Cause: cause, Err: err}
}

// CurrentUserOffered reports whether this build, with this configuration, implements the current_user context: Linux always, Windows only
// when the local configuration sets windows_exec_contexts (off by default: UNVERIFIED on real Windows machines), other systems never.
func CurrentUserOffered(windowsExecContexts bool) bool { return currentUserBuilt(windowsExecContexts) }

// CurrentUserAvailable reports whether the context is offered AND this OS's session source is present right now (systemd-logind / elogind
// on Linux, the Terminal Services API on Windows). The agent announces the strict capability exec:current_user, and its verifier accepts the
// context, only while this is true.
func CurrentUserAvailable(windowsExecContexts bool) bool {
	return CurrentUserOffered(windowsExecContexts) && session.Available()
}

// NewCurrentUser is the runner an agent gives its executor: nil when the context is not offered (such a job is then refused,
// context_unsupported). It checks the session source itself when a job arrives (context_unavailable when it is gone).
func NewCurrentUser(windowsExecContexts bool) *CurrentUser {
	if !CurrentUserOffered(windowsExecContexts) {
		return nil
	}
	return &CurrentUser{}
}

// isScriptType reports whether typ is a script job type (the only types that take an execution context other than system).
func isScriptType(typ string) bool {
	return typ == TypePowerShell || typ == TypeShell || typ == TypePython
}

// SessionSource lists the device's sessions.
type SessionSource interface {
	Discover() (session.List, error)
}

// CurrentUser establishes and runs current_user jobs. Executor.CurrentUser nil = the context is not offered by this agent (a current_user job
// is refused with context_unsupported).
type CurrentUser struct {
	// Sessions lists the sessions (nil = session.System(): logind on Linux, the Terminal Services API on Windows).
	Sessions SessionSource
	// Available reports whether this OS offers a session source right now (nil = session.Available: logind / WTS). False refuses the job
	// with context_unavailable.
	Available func() bool
	// Watch is how often a running job's session is checked (default 2 s): a job whose session ended is stopped (state failed, reason
	// session_ended); it never keeps running as a user who logged off.
	Watch time.Duration

	// identity resolves the selected session into the account to run as (nil = the OS's own resolution); tests replace it.
	identity func(session.Session) (*Identity, error)
}

func (c *CurrentUser) sessions() SessionSource {
	if c.Sessions != nil {
		return c.Sessions
	}
	return session.System()
}

func (c *CurrentUser) available() bool {
	if c.Available != nil {
		return c.Available()
	}
	return session.Available()
}

// Identity is the account a job runs as in the current_user context. Its environment and working directory replace the system job's; its
// credentials (Linux) or token (Windows) are applied when the process is created. Close releases it (the Windows token).
type Identity struct {
	Context string // ContextCurrentUser
	User    string // account name (Windows DOMAIN\name)
	UserID  string // Linux uid (decimal), Windows SID
	Session string // the id of the session the job is bound to
	Env     []string
	Dir     string

	session session.Session
	plat    platformIdentity
	once    sync.Once
}

// Close releases what the identity holds.
func (id *Identity) Close() {
	if id != nil {
		id.once.Do(id.plat.close)
	}
}

// establish binds a current_user job to a session and an account. Every failure is a *ContextRefusal: nothing has run yet.
func (c *CurrentUser) establish(j api.Job) (*Identity, error) {
	// Only a script runs as the user. reboot, collect, the remote tools, MeshCentral, patch and software jobs act on the machine or the agent
	// as root / SYSTEM by design: signed with current_user they are refused, never carried out in the agent's account (EXEC-B2-4).
	if !isScriptType(j.Type) {
		return nil, contextRefusal(RefusePolicy, "context_job_type", nil)
	}
	if !c.available() {
		return nil, contextRefusal(RefuseContextUnavailable, session.CauseNoSessionSource, nil)
	}
	l, err := c.sessions().Discover()
	if err != nil {
		return nil, contextRefusal(RefuseContextUnavailable, "session_discovery_failed", err)
	}
	sel := ""
	if j.UserSession != nil {
		sel = *j.UserSession
	}
	s, err := session.Select(l, sel)
	if err != nil {
		cause := session.CauseOf(err)
		switch cause {
		case session.CauseRoot:
			return nil, contextRefusal(RefusePolicy, cause, err)
		case session.CauseNoSessionSource:
			return nil, contextRefusal(RefuseContextUnavailable, cause, err)
		}
		return nil, contextRefusal(RefuseSessionUnavailable, cause, err)
	}
	resolve := c.identity
	if resolve == nil {
		resolve = platformIdentityFor
	}
	id, err := resolve(s)
	if err != nil {
		var cr *ContextRefusal
		if errors.As(err, &cr) {
			return nil, err
		}
		return nil, contextRefusal(RefuseIdentityFailed, "account_unresolved", err)
	}
	id.Context, id.Session, id.session = ContextCurrentUser, s.ID, s
	return id, nil
}

// watch returns a context that is cancelled when the job's session ends (it is no longer listed as the same login, or it is closing), and a
// function telling whether that is what happened. stop ends the watch.
func (c *CurrentUser) watch(parent context.Context, id *Identity) (ctx context.Context, ended func() bool, stop func()) {
	ctx, cancel := context.WithCancel(parent)
	every := c.Watch
	if every <= 0 {
		every = 2 * time.Second
	}
	var mu sync.Mutex
	gone := false
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-t.C:
			}
			l, err := c.sessions().Discover()
			if err != nil {
				continue // a transient read error is not a logoff
			}
			if s, ok := session.Find(l, id.session); ok && s.State != "closing" {
				continue
			}
			mu.Lock()
			gone = true
			mu.Unlock()
			cancel()
			return
		}
	}()
	var once sync.Once
	return ctx, func() bool { mu.Lock(); defer mu.Unlock(); return gone }, func() { once.Do(func() { close(done); cancel() }) }
}

// currentUser establishes the context of a current_user job (refusing it when this agent does not offer the context).
func (e *Executor) currentUser(j api.Job) (*Identity, error) {
	if e.CurrentUser == nil {
		return nil, contextRefusal(RefuseContextUnsupported, "execution_context_unsupported", nil)
	}
	return e.CurrentUser.establish(j)
}

// refuseRun ends a verified job whose execution context could not be established: recorded as refused (so the job_id is never run later)
// and reported with the reason; nothing was executed. The report carries only the fixed cause word.
func (e *Executor) refuseRun(ctx context.Context, j api.Job, err error) {
	reason, cause := refusalOf(err)
	e.log().Warn("refused job (not executed)", "job", j.JobID, "reason", reason, "cause", cause, "err", err.Error())
	rec := Record{JobID: j.JobID, Attempt: j.Attempt, Type: j.Type}
	if j.ExpiresAt.OK {
		rec.ExpiresAt = j.ExpiresAt.T.UTC().Format(time.RFC3339)
	}
	e.finish(ctx, j, rec, StateRefused, reason, refusalOutput(reason, cause), nil)
}

// sessionEndedNote is appended to the output of a job stopped because its user session ended.
const sessionEndedNote = "\n[stopped: the user session the job was bound to ended]"
