//go:build linux

package jobs

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/session"
)

// EXEC-B2-5 against a REAL systemd-logind, no stand-ins: run as root inside a systemd container where a user has a logind session (lane B2:
// jrei/systemd-ubuntu:24.04, `su - <user>` under `script`, which pam_systemd registers as a seatless local tty session). Set
// RIVET_B2_LOGIND_USER to that user; skipped otherwise. It proves the state-file reader on logind's own files, the loginctl LockedHint, the
// selector (a seatless session is not the console, so the unnamed selector refuses it; named, it runs), the real account resolution and
// session environment, and the end of the session stopping the job (loginctl terminate-session).
func TestRealLogindSession(t *testing.T) {
	name := os.Getenv("RIVET_B2_LOGIND_USER")
	if name == "" {
		t.Skip("set RIVET_B2_LOGIND_USER (systemd container with a logind session of that user)")
	}
	needRoot(t)
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	if !session.LogindPresent() || !CurrentUserAvailable(false) {
		t.Fatal("logind not detected")
	}
	l, err := session.System().Discover()
	if err != nil || l.Source != session.SourceLogind {
		t.Fatalf("discover: %+v %v", l, err)
	}
	var mine session.Session
	for _, s := range l.Sessions {
		t.Logf("logind session %s: user=%s uid=%d class=%s type=%s state=%s active=%v remote=%v console=%v locked=%v seat=%q tty=%q leader=%d",
			s.ID, s.User, s.UID, s.Class, s.Type, s.State, s.Active, s.Remote, s.Console, s.Locked, s.Seat, s.TTY, s.Leader)
		if s.User == name {
			mine = s
		}
	}
	if mine.ID == "" || mine.UID != uid || !mine.Active || mine.Remote || mine.Console || mine.Class != session.ClassUser || mine.Leader == 0 {
		t.Fatalf("the user's session as read from logind: %+v", mine)
	}
	if _, err := session.Select(l, ""); session.CauseOf(err) != session.CauseNoSession {
		t.Errorf("a seatless session is not the console: %v", err)
	}
	if s, err := session.Select(l, name); err != nil || s.ID != mine.ID {
		t.Fatalf("named: %+v %v", s, err)
	}

	k := newKeys(t)
	cu := NewCurrentUser(false)
	cu.Watch = 200 * time.Millisecond
	e, rep := cuExec(t, k, cu)
	// unnamed: refused, nothing runs
	marker := filepath.Join(sharedDir(t, 0o777), "ran")
	e.Submit([]api.Job{currentUserJob(t, k, "logind-unnamed", `touch '`+marker+`'`, nil)})
	waitIdle(t, e)
	if r := lastReportFor(t, rep, "logind-unnamed"); r.State != StateRefused || r.Reason != RefuseSessionUnavailable || !strings.Contains(r.Output, session.CauseNoSession) {
		t.Fatalf("unnamed: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the refused job ran")
	}
	// named: runs as the user, in the user's session environment
	sel := name
	e.Submit([]api.Job{currentUserJob(t, k, "logind-named", `echo "WHO=$(id -un)"; echo "NNP=$(awk '/^NoNewPrivs/{print $2}' /proc/self/status)"; env`, &sel)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "logind-named")
	env := envOf(r.Output)
	t.Logf("named run: state=%s context=%s user=%s uid=%s session=%s XDG_RUNTIME_DIR=%s DBUS_SESSION_BUS_ADDRESS=%s",
		r.State, r.ExecutionContext, r.ContextUser, r.ContextUserID, r.ContextSession, env["XDG_RUNTIME_DIR"], env["DBUS_SESSION_BUS_ADDRESS"])
	if r.State != StateSucceeded || env["WHO"] != name || env["NNP"] != "1" || r.ContextSession != mine.ID || r.ContextUserID != strconv.Itoa(uid) ||
		env["XDG_RUNTIME_DIR"] != "/run/user/"+strconv.Itoa(uid) || env["XDG_SESSION_ID"] != mine.ID {
		t.Fatalf("named: %+v", r)
	}
	// the session ends while a job runs in it: the job is stopped
	started := filepath.Join(sharedDir(t, 0o777), "started")
	e.Submit([]api.Job{currentUserJob(t, k, "logind-vanish", `touch '`+started+`'; sleep 60; echo finished`, &sel)})
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the job never started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if out, err := exec.Command("loginctl", "terminate-session", mine.ID).CombinedOutput(); err != nil {
		t.Fatalf("terminate-session: %v %s", err, out)
	}
	waitIdle(t, e)
	if r := lastReportFor(t, rep, "logind-vanish"); r.State != StateFailed || !strings.HasSuffix(r.Output, sessionEndedNote) {
		t.Fatalf("after logoff: %+v", r)
	}
}
