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

// The current_user execution context (lane B2, docs/rmm/EXECUTION_CONTEXTS.md; *CurrentUser is the context's ContextRunner, context.go): a
// script job runs as the user of one interactive session, chosen by the job's signed user_session selector (internal/session.Select), never as
// root / Local SYSTEM. The agent itself keeps running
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

// CurrentUserOffered reports whether this build, with this configuration, implements the current_user context: Linux always, Windows only
// when the local configuration sets windows_exec_contexts (off by default: UNVERIFIED on real Windows machines), other systems never.
func CurrentUserOffered(windowsExecContexts bool) bool { return currentUserBuilt(windowsExecContexts) }

// CurrentUserAvailable reports whether the context is offered AND this OS's session source is present right now (systemd-logind / elogind
// on Linux, the Terminal Services API on Windows). The agent announces the strict capability exec:current_user, and its verifier accepts the
// context, only while this is true.
func CurrentUserAvailable(windowsExecContexts bool) bool {
	return CurrentUserOffered(windowsExecContexts) && session.Available()
}

// NewCurrentUser is the runner an agent registers for the context: nil when the context is not offered (such a job is then refused,
// context_unsupported). It checks the session source itself when a job arrives (context_unavailable when it is gone).
func NewCurrentUser(windowsExecContexts bool) *CurrentUser {
	if !CurrentUserOffered(windowsExecContexts) {
		return nil
	}
	return &CurrentUser{}
}

// SessionSource lists the device's sessions.
type SessionSource interface {
	Discover() (session.List, error)
}

// CurrentUser establishes and runs current_user jobs: the ContextRunner of the context (Executor.Contexts["current_user"]; absent = the context
// is not offered by this agent and a current_user job is refused with context_unsupported).
type CurrentUser struct {
	// Sessions lists the sessions (nil = session.System(): logind on Linux, the Terminal Services API on Windows).
	Sessions SessionSource
	// SourcePresent reports whether this OS offers a session source right now (nil = session.Available: logind / WTS). False refuses the
	// job with context_unavailable and withdraws exec:current_user (Available).
	SourcePresent func() bool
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

// Available reports whether current_user jobs can run here now (nil = yes): the session source (systemd-logind / elogind, the Terminal
// Services API) is present. The agent announces exec:current_user, and its verifier accepts the context, only while it is nil.
func (c *CurrentUser) Available() error {
	present := session.Available
	if c.SourcePresent != nil {
		present = c.SourcePresent
	}
	if !present() {
		return contextErr(RefuseContextUnavailable, session.CauseNoSessionSource, nil)
	}
	return nil
}

// Begin establishes the current_user context for one job (ContextRunner): the job is bound to the selected session's account, runs with that
// account's credentials (Linux) or token (Windows) and session environment, and is stopped when the session ends.
func (c *CurrentUser) Begin(_ context.Context, j api.Job) (*ContextLaunch, error) {
	if j.ExecutionContext != ContextCurrentUser {
		return nil, contextErr(RefuseContextUnsupported, "execution_context_unsupported", fmt.Errorf("not a current_user job: %q", j.ExecutionContext))
	}
	id, err := c.establish(j)
	if err != nil {
		return nil, err
	}
	l := &ContextLaunch{
		Context: id.Context, User: id.User, UserID: id.UserID, Session: id.Session,
		Env: id.Env, WorkDir: id.Dir, Start: id.start, End: id.Close,
		Watch: func(ctx context.Context) (context.Context, func() bool, func()) { return c.watch(ctx, id) },
	}
	l.Seal = func(sc *ScriptCmd) error {
		if err := id.stage(sc); err != nil {
			return err
		}
		l.Env, l.WorkDir = id.Env, id.Dir // staging adds TMPDIR and, without a usable home, the private temporary folder as working directory
		return nil
	}
	return l, nil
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

// establish binds a current_user job to a session and an account. Every failure is a *ContextError: nothing has run yet.
func (c *CurrentUser) establish(j api.Job) (*Identity, error) {
	// Only a script runs as the user (contextJobType, checked by the Verifier and by the executor before any runner is asked, EXEC-B2-4).
	if err := c.Available(); err != nil {
		return nil, err
	}
	l, err := c.sessions().Discover()
	if err != nil {
		return nil, contextErr(RefuseContextUnavailable, "session_discovery_failed", err)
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
			return nil, contextErr(RefusePolicy, cause, err)
		case session.CauseNoSessionSource:
			return nil, contextErr(RefuseContextUnavailable, cause, err)
		}
		return nil, contextErr(RefuseSessionUnavailable, cause, err)
	}
	resolve := c.identity
	if resolve == nil {
		resolve = platformIdentityFor
	}
	id, err := resolve(s)
	if err != nil {
		var ce *ContextError
		if errors.As(err, &ce) {
			return nil, err
		}
		return nil, contextErr(RefuseIdentityFailed, "account_unresolved", err)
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

// sessionEndedNote is appended to the output of a job stopped because its user session ended.
const sessionEndedNote = "\n[stopped: the user session the job was bound to ended]"
