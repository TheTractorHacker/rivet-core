package session

import (
	"testing"
	"unsafe"
)

// Fixtures: a logind-shaped Linux session and a WTS-shaped Windows one.
func console(id, user string, uid int) Session {
	return Session{ID: id, User: user, UID: uid, State: "active", Active: true, Console: true, Class: ClassUser, Type: "wayland", Seat: "seat0", TTY: "tty2"}
}

func ssh(id, user string, uid int) Session {
	return Session{ID: id, User: user, UID: uid, State: "active", Active: true, Remote: true, Class: ClassUser, Type: "tty", TTY: "pts/0"}
}

func with(s Session, f func(*Session)) Session { f(&s); return s }

func linux(ss ...Session) List { return List{Source: SourceLogind, Sessions: ss} }

func win(ss ...Session) List { return List{Source: SourceWTS, Sessions: ss, FoldCase: true} }

func wtsSession(id, domain, user string, f func(*Session)) Session {
	s := Session{ID: id, User: user, Domain: domain, UID: -1, State: "active", Active: true, Console: true, Class: ClassUser, Type: "console", Seat: "Console"}
	if f != nil {
		f(&s)
	}
	return s
}

// TestSelectTable pins the selection contract of the current_user context: zero / one / many sessions, locked, remote, root, named (by
// account and by id), and every way a selector can fail. A refusal never falls back to another session or to the agent's own account.
func TestSelectTable(t *testing.T) {
	alice := console("2", "alice", 1000)
	bob := with(console("5", "bob", 1001), func(s *Session) { s.Seat = "seat1" })
	aliceTTY := with(console("7", "alice", 1000), func(s *Session) { s.Type, s.Active, s.State, s.TTY = "tty", false, "online", "tty3" })
	greeter := with(console("c1", "gdm", 120), func(s *Session) { s.Class = "greeter" })
	cron := Session{ID: "c9", User: "alice", UID: 1000, State: "active", Active: true, Class: ClassUser, Type: "unspecified"} // seatless, no tty
	rootConsole := console("3", "root", 0)
	closing := with(console("4", "carol", 1002), func(s *Session) { s.State = "closing" })

	cases := []struct {
		name     string
		list     List
		selector string
		wantID   string
		cause    string
	}{
		{"zero sessions", linux(), "", "", CauseNoSession},
		{"no session source (no logind, no WTS)", List{}, "", "", CauseNoSessionSource},
		{"one active console session", linux(alice), "", "2", ""},
		{"one console session, greeter and cron ignored", linux(greeter, alice, cron), "", "2", ""},
		{"two active console sessions on two seats: never one picked", linux(alice, bob), "", "", CauseAmbiguous},
		{"locked console", linux(with(alice, func(s *Session) { s.Locked = true })), "", "", CauseLocked},
		{"console on a VT that is not in the foreground", linux(aliceTTY), "", "", CauseInactive},
		{"closing session (user logged out)", linux(closing), "", "", CauseInactive},
		{"only a greeter on the console (nobody logged on)", linux(greeter), "", "", CauseNoSession},
		{"only a remote (ssh) session, not named", linux(ssh("9", "alice", 1000)), "", "", CauseRemoteNotNamed},
		{"console + remote session: the console one", linux(ssh("9", "dave", 1003), alice), "", "2", ""},
		{"root on the console: never", linux(rootConsole), "", "", CauseRoot},
		{"root and alice on two seats: alice is the only eligible one", linux(with(rootConsole, func(s *Session) { s.Seat = "seat1" }), alice), "", "2", ""},
		{"a seatless local session (cron, systemd-run) is not the console", linux(cron), "", "", CauseNoSession},
		{"utmp sessions are never eligible", List{Source: SourceUtmp, Sessions: []Session{with(console("tty1", "alice", 1000), func(s *Session) { s.Active, s.State = false, "unknown" })}}, "", "", CauseInactive},

		{"named account: its console session", linux(alice, bob), "bob", "5", ""},
		{"named account with a console and an ssh session: the local one", linux(ssh("9", "alice", 1000), alice), "alice", "2", ""},
		{"named account with only an ssh session: that one (it was named)", linux(ssh("9", "alice", 1000)), "alice", "9", ""},
		{"named account with two ssh sessions: ambiguous", linux(ssh("9", "alice", 1000), ssh("10", "alice", 1000)), "alice", "", CauseAmbiguous},
		{"named account that is not logged on (gone)", linux(alice), "erin", "", CauseNotFound},
		{"named account whose session is locked", linux(with(alice, func(s *Session) { s.Locked = true }), bob), "alice", "", CauseLocked},
		{"named account: inactive VT and cron only", linux(aliceTTY, cron), "alice", "", CauseInactive},
		{"named root: never", linux(rootConsole), "root", "", CauseRoot},
		{"named account names are case-sensitive on Linux", linux(alice), "Alice", "", CauseNotFound},
		{"named session id: a remote session may be named", linux(alice, ssh("9", "dave", 1003)), "9", "9", ""},
		{"named session id that is gone", linux(alice), "42", "", CauseNotFound},
		{"named session id that is locked", linux(with(alice, func(s *Session) { s.Locked = true })), "2", "", CauseLocked},
		{"named session id of root", linux(rootConsole), "3", "", CauseRoot},
		{"selector that is a session id AND another session's account", linux(alice, with(console("8", "2", 1004), func(s *Session) { s.Seat = "seat1" })), "2", "", CauseAmbiguous},

		{"windows: the console session", win(wtsSession("1", "CORP", "alice", nil)), "", "1", ""},
		{"windows: disconnected console user (fast user switching) and an active one", win(wtsSession("1", "CORP", "alice", func(s *Session) { s.Active, s.State, s.Console = false, "disconnected", false }), wtsSession("2", "CORP", "bob", nil)), "", "2", ""},
		{"windows: only an RDP session, not named", win(wtsSession("3", "CORP", "alice", func(s *Session) { s.Remote, s.Console, s.Type = true, false, "rdp" })), "", "", CauseRemoteNotNamed},
		{"windows: RDP session named by DOMAIN\\user", win(wtsSession("3", "CORP", "alice", func(s *Session) { s.Remote, s.Console, s.Type = true, false, "rdp" })), `corp\ALICE`, "3", ""},
		{"windows: named user@DOMAIN", win(wtsSession("1", "CORP", "alice", nil)), "alice@CORP", "1", ""},
		{"windows: named with the wrong domain", win(wtsSession("1", "CORP", "alice", nil)), `OTHER\alice`, "", CauseNotFound},
		{"windows: named disconnected session", win(wtsSession("4", "CORP", "alice", func(s *Session) { s.Active, s.State, s.Console = false, "disconnected", false })), "alice", "", CauseInactive},
		{"windows: locked console", win(wtsSession("1", "CORP", "alice", func(s *Session) { s.Locked = true })), "", "", CauseLocked},
		{"windows: SYSTEM is never a target", win(wtsSession("1", "NT AUTHORITY", "SYSTEM", nil)), "", "", CauseRoot},
		{"windows: session 0 has no user", win(Session{ID: "0", UID: -1, State: "disconnected", Seat: "Services"}), "", "", CauseNoSession},
		{"windows: session id 0 named", win(Session{ID: "0", UID: -1, State: "disconnected", Seat: "Services"}), "0", "", CauseNotInteractive},
	}
	for _, c := range cases {
		got, err := Select(c.list, c.selector)
		if c.cause != "" {
			if err == nil {
				t.Errorf("%s: selected %q (%s), want refusal %s", c.name, got.ID, got.User, c.cause)
				continue
			}
			if CauseOf(err) != c.cause {
				t.Errorf("%s: cause %q, want %q (%v)", c.name, CauseOf(err), c.cause, err)
			}
			if got != (Session{}) {
				t.Errorf("%s: a refusal still returned a session: %+v", c.name, got)
			}
			continue
		}
		if err != nil || got.ID != c.wantID {
			t.Errorf("%s: got %q err %v, want %q", c.name, got.ID, err, c.wantID)
		}
		if err == nil && root(got) {
			t.Errorf("%s: selected a root session", c.name)
		}
	}
}

// TestSameDetectsALoginThatReplacedTheSession: a running job's session is re-checked with Same; the same id reused by another login (another
// user, or the same user's new login with another leader) is not the same session.
func TestSameDetectsALoginThatReplacedTheSession(t *testing.T) {
	a := console("2", "alice", 1000)
	a.Leader = 4242
	if !Same(a, a) {
		t.Fatal("a session is not the same as itself")
	}
	if Same(a, with(a, func(s *Session) { s.User, s.UID = "bob", 1001 })) {
		t.Error("another user in the same session id is the same session")
	}
	if Same(a, with(a, func(s *Session) { s.Leader = 5000 })) {
		t.Error("a new login with another leader is the same session")
	}
	if !Same(a, with(a, func(s *Session) { s.Locked, s.Active = true, false })) {
		t.Error("locking or switching away from a session ends it")
	}
	if _, ok := Find(linux(console("3", "alice", 1000)), a); ok {
		t.Error("found a session with another id")
	}
	if got, ok := Find(linux(console("3", "x", 1), a), a); !ok || got.ID != "2" {
		t.Errorf("Find: %+v %v", got, ok)
	}
}

func TestRefusalCarriesOnlyAFixedWord(t *testing.T) {
	_, err := Select(linux(console("2", "alice", 1000)), "evil\"name")
	if err == nil || err.Error() != "no session to run in: "+CauseNotFound {
		t.Fatalf("refusal text: %v", err)
	}
	if CauseOf(nil) != "" {
		t.Fatal("CauseOf(nil)")
	}
}

// TestWTSInfoExLayout pins WTSINFOEXW: 4-byte Level, the union 8-byte aligned, SessionFlags at offset 16, 232 bytes in all (Windows SDK
// wtsapi32.h). A wrong layout would read the lock state from the wrong bytes.
func TestWTSInfoExLayout(t *testing.T) {
	var x wtsInfoEx
	if s := unsafe.Sizeof(x); s != 232 {
		t.Errorf("sizeof(WTSINFOEXW) = %d, want 232", s)
	}
	if o := unsafe.Offsetof(x.Data) + unsafe.Offsetof(x.Data.SessionFlags); o != 16 {
		t.Errorf("offset of SessionFlags = %d, want 16", o)
	}
	if o := unsafe.Offsetof(x.Data) + unsafe.Offsetof(x.Data.LogonTime); o != 168 {
		t.Errorf("offset of LogonTime = %d, want 168", o)
	}
}
