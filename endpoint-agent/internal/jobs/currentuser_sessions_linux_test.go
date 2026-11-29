//go:build linux

package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/session"
)

// sessionUser is the account the session tables run as: a real throw-away account as root (resolved by the OS's own path), the test's own
// account otherwise (ownIdentity).
func sessionUser(t *testing.T) (name string, uid int, identity func(session.Session) (*Identity, error)) {
	if os.Geteuid() == 0 {
		name, uid, _ = mkUser(t)
		return name, uid, nil
	}
	return "self", os.Getuid(), ownIdentity(t)
}

// EXEC-B2-5: the session table, end to end through the executor with a stand-in session provider. A refusal is reported (state refused,
// the contract reason, the fixed cause word, no exit code, no start time, never a `running` report) and nothing runs; a run happens in the
// one session the rule selects and its reports name it. Nothing ever falls back to another session or to the agent's own account.
func TestCurrentUserSessionTable(t *testing.T) {
	name, uid, ident := sessionUser(t)
	console := func(id string) session.Session { s := consoleSession(id, name, uid); return s }
	other := func(id, user string, u int) session.Session {
		s := consoleSession(id, user, u)
		s.Seat = "seat" + id
		return s
	}
	remote := func(id string) session.Session {
		return session.Session{ID: id, User: name, UID: uid, State: "active", Active: true, Remote: true, Class: session.ClassUser, Type: "tty", TTY: "pts/3", Leader: 77}
	}
	locked := console("2")
	locked.Locked = true
	inactive := console("2")
	inactive.Active, inactive.State = false, "online"
	greeter := other("1", "gdm", 120)
	greeter.Class = "greeter"
	str := func(s string) *string { return &s }

	cases := []struct {
		name      string
		sessions  []session.Session
		source    string
		discErr   error
		available bool
		selector  *string
		reason    string // "" = runs
		cause     string
		session   string // the session it runs in
	}{
		{name: "zero sessions", available: true, reason: RefuseSessionUnavailable, cause: session.CauseNoSession},
		{name: "one console session", sessions: []session.Session{console("2")}, available: true, session: "2"},
		{name: "two console sessions, none named", sessions: []session.Session{console("2"), other("5", "bob", 4242)}, available: true, reason: RefuseSessionUnavailable, cause: session.CauseAmbiguous},
		{name: "two console sessions, one named by account", sessions: []session.Session{other("5", "bob", 4242), console("2")}, available: true, selector: str(name), session: "2"},
		{name: "two console sessions, one named by id", sessions: []session.Session{console("2"), other("5", "bob", 4242)}, available: true, selector: str("2"), session: "2"},
		{name: "locked console", sessions: []session.Session{locked}, available: true, reason: RefuseSessionUnavailable, cause: session.CauseLocked},
		{name: "console not in the foreground", sessions: []session.Session{inactive}, available: true, reason: RefuseSessionUnavailable, cause: session.CauseInactive},
		{name: "only a remote session, not named", sessions: []session.Session{remote("9")}, available: true, reason: RefuseSessionUnavailable, cause: session.CauseRemoteNotNamed},
		{name: "remote session named by id", sessions: []session.Session{remote("9")}, available: true, selector: str("9"), session: "9"},
		{name: "remote session named by account", sessions: []session.Session{remote("9")}, available: true, selector: str(name), session: "9"},
		{name: "root on the console", sessions: []session.Session{other("3", "root", 0)}, available: true, reason: RefusePolicy, cause: session.CauseRoot},
		{name: "root named", sessions: []session.Session{console("2"), other("3", "root", 0)}, available: true, selector: str("root"), reason: RefusePolicy, cause: session.CauseRoot},
		{name: "named account not logged on (gone)", sessions: []session.Session{console("2")}, available: true, selector: str("nobody-here"), reason: RefuseSessionUnavailable, cause: session.CauseNotFound},
		{name: "named session id gone", sessions: []session.Session{console("2")}, available: true, selector: str("42"), reason: RefuseSessionUnavailable, cause: session.CauseNotFound},
		{name: "only the login screen", sessions: []session.Session{greeter}, available: true, reason: RefuseSessionUnavailable, cause: session.CauseNoSession},
		{name: "utmp only (no logind)", sessions: []session.Session{inactive}, source: session.SourceUtmp, available: true, reason: RefuseSessionUnavailable, cause: session.CauseInactive},
		{name: "session source gone", sessions: []session.Session{console("2")}, available: false, reason: RefuseContextUnavailable, cause: session.CauseNoSessionSource},
		{name: "discovery fails", available: true, discErr: errors.New("read /run/systemd/sessions: input/output error"), reason: RefuseContextUnavailable, cause: "session_discovery_failed"},
	}
	k := newKeys(t)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := newFakeSessions(c.sessions...)
			if c.source != "" {
				fs.list.Source = c.source
			}
			fs.err = c.discErr
			avail := c.available
			cu := &CurrentUser{Sessions: fs, SourcePresent: func() bool { return avail }, identity: ident}
			e, rep := cuExec(t, k, cu)
			marker := filepath.Join(sharedDir(t, 0o777), "ran")
			id := "cu-table-" + strconv.Itoa(i)
			e.Submit([]api.Job{currentUserJob(t, k, id, `touch '`+marker+`'; echo ran`, c.selector)})
			waitIdle(t, e)
			r := lastReportFor(t, rep, id)
			_, ranErr := os.Stat(marker)
			if c.reason != "" {
				if r.State != StateRefused || r.Reason != c.reason || r.Output != refusalOutput(c.reason, c.cause) || r.ExitCode != nil || r.StartedAt != nil {
					t.Fatalf("want refused %s/%s, got %+v", c.reason, c.cause, r)
				}
				if ranErr == nil {
					t.Fatal("a refused job ran")
				}
				for _, s := range rep.states(id) {
					if s == StateRunning {
						t.Fatal("a refused job was reported running")
					}
				}
				return
			}
			if r.State != StateSucceeded || ranErr != nil || r.ContextSession != c.session || r.ContextUserID != strconv.Itoa(uid) {
				t.Fatalf("want a run in session %s as uid %d, got %+v (marker: %v)", c.session, uid, r, ranErr)
			}
		})
	}
}

// EXEC-B2-5: a session that ends while its job runs stops the job (the whole tree, state failed, a note in the output); the same id reused
// by another login counts as ended too; a session that is only locked meanwhile does not stop it.
func TestCurrentUserSessionVanishesMidRun(t *testing.T) {
	name, uid, ident := sessionUser(t)
	k := newKeys(t)
	for _, c := range []struct {
		name    string
		change  func(fs *fakeSessions)
		stopped bool
	}{
		{"logged off", func(fs *fakeSessions) { fs.set() }, true},
		{"the id now belongs to another login", func(fs *fakeSessions) {
			s := consoleSession("2", name, uid)
			s.Leader = 999999
			fs.set(s)
		}, true},
		{"closing", func(fs *fakeSessions) {
			s := consoleSession("2", name, uid)
			s.State, s.Active = "closing", false
			fs.set(s)
		}, true},
		{"locked meanwhile (keeps running)", func(fs *fakeSessions) {
			s := consoleSession("2", name, uid)
			s.Locked = true
			fs.set(s)
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := newFakeSessions(consoleSession("2", name, uid))
			cu := &CurrentUser{Sessions: fs, SourcePresent: func() bool { return true }, identity: ident, Watch: 50 * time.Millisecond}
			e, rep := cuExec(t, k, cu)
			dir := sharedDir(t, 0o777)
			started, pidFile := filepath.Join(dir, "started"), filepath.Join(dir, "bg.pid")
			script := `sleep 300 & echo $! > '` + pidFile + `'; touch '` + started + `'; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do sleep 0.1; done; echo finished`
			e.Submit([]api.Job{currentUserJob(t, k, "cu-vanish", script, nil)})
			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, err := os.Stat(started); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("the job never started: %+v", rep.snapshot())
				}
				time.Sleep(10 * time.Millisecond)
			}
			c.change(fs)
			waitIdle(t, e)
			r := lastReportFor(t, rep, "cu-vanish")
			if c.stopped {
				if r.State != StateFailed || !strings.HasSuffix(r.Output, sessionEndedNote) || strings.Contains(r.Output, "finished") {
					t.Fatalf("want the job stopped when its session ended, got %+v", r)
				}
			} else if r.State != StateSucceeded || !strings.Contains(r.Output, "finished") {
				t.Fatalf("a lock must not stop the job: %+v", r)
			}
			b, _ := os.ReadFile(pidFile)
			pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			if pid <= 0 {
				t.Fatalf("no background pid: %q", b)
			}
			dl := time.Now().Add(5 * time.Second)
			for syscall.Kill(pid, 0) == nil {
				if time.Now().After(dl) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					t.Fatal("a process of the job survived")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// EXEC-B2-5, the real system (no stand-ins): where systemd-logind is not running (the Go container; a privileged one as root too) the
// context is not available, and a current_user job that arrives anyway (an older server, or logind stopped after the check-in) is refused
// context_unavailable and never runs, not as the user and not as root.
func TestCurrentUserRefusedWithoutLogind(t *testing.T) {
	if session.LogindPresent() {
		t.Skip("systemd-logind runs here: this test is for a system without it")
	}
	if CurrentUserAvailable(false) || CurrentUserAvailable(true) {
		t.Fatal("current_user available without logind")
	}
	cu := NewCurrentUser(false)
	if cu == nil {
		t.Fatal("the Linux agent does not offer current_user")
	}
	k := newKeys(t)
	e, rep := cuExec(t, k, cu) // the verifier accepts it (as if announced): the runner must still refuse
	marker := filepath.Join(sharedDir(t, 0o777), "ran")
	e.Submit([]api.Job{currentUserJob(t, k, "cu-nologind", `touch '`+marker+`'`, nil)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-nologind")
	if r.State != StateRefused || r.Reason != RefuseContextUnavailable || r.Output != refusalOutput(RefuseContextUnavailable, session.CauseNoSessionSource) {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the job ran")
	}
	// what the agent can still see there: utmp, never selected
	l, err := session.System().Discover()
	if err == nil && l.Source != session.SourceUtmp {
		t.Errorf("source %q without logind", l.Source)
	}
	if _, err := session.Select(l, ""); err == nil {
		t.Error("a session was selected without logind")
	}
}
