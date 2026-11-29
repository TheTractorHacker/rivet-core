//go:build linux

package session

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A logind state tree as systemd 255 writes it (values copied from real /run/systemd/sessions files; quoting as env_file_fputs_assignment
// writes it).
var logindFixture = map[string]string{
	// a GNOME Wayland session on seat0, in the foreground
	"2": `# This is private data. Do not parse.
UID=1000
USER=alice
ACTIVE=1
IS_DISPLAY=1
STATE=active
REMOTE=0
TYPE=wayland
ORIGINAL_TYPE=wayland
CLASS=user
SCOPE=session-2.scope
FIFO=/run/systemd/sessions/2.ref
SEAT=seat0
TTY=tty2
TTY_VALIDITY=from-pam
VTNR=2
SERVICE=gdm-password
DESKTOP=ubuntu
POSITION=0
LEADER=1844
AUDIT=2
`,
	// an ssh login with a terminal
	"7": `UID=1001
USER=bob
ACTIVE=1
IS_DISPLAY=0
STATE=active
REMOTE=1
TYPE=tty
CLASS=user
TTY=/dev/pts/1
REMOTE_HOST="203.0.113.9"
SERVICE=sshd
LEADER=2001
`,
	// the display manager's greeter
	"c1": `UID=120
USER=gdm
ACTIVE=0
STATE=online
REMOTE=0
TYPE=wayland
CLASS=greeter
SEAT=seat0
VTNR=1
LEADER=900
`,
	// an X11 session of a user whose name needed quoting
	"9": `UID=1002
USER="carol \"cc\" x"
ACTIVE=1
STATE=closing
REMOTE=0
TYPE=x11
CLASS=user
SEAT=seat1
DISPLAY=:1
LEADER=3001
`,
	// no USER: skipped
	"10": "UID=1003\nACTIVE=1\n",
	// root on a VT
	"11": "UID=0\nUSER=root\nACTIVE=1\nSTATE=active\nREMOTE=0\nTYPE=tty\nCLASS=user\nSEAT=seat2\nTTY=tty1\nLEADER=1\n",
}

func writeLogindFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, SessionsDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for id, body := range logindFixture {
		if err := os.WriteFile(filepath.Join(dir, id), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "2.ref"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "not-a-session.tmp"), []byte("UID=0\nUSER=root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLogindParsesTheStateFiles(t *testing.T) {
	root := writeLogindFixture(t)
	asked := map[string]bool{}
	p := Logind{Root: root, AnyOwner: true, Locked: func(id string) (bool, bool) {
		asked[id] = true
		return id == "7", true
	}}
	if !p.Present() {
		t.Fatal("fixture not present")
	}
	l, err := p.Discover()
	if err != nil || l.Source != SourceLogind || l.FoldCase {
		t.Fatalf("discover: %+v %v", l, err)
	}
	got := map[string]Session{}
	for _, s := range l.Sessions {
		got[s.ID] = s
	}
	if len(got) != 5 {
		t.Fatalf("want 5 sessions (2, 7, 9, c1, 11), got %d: %+v", len(got), l.Sessions)
	}
	a := got["2"]
	if a.User != "alice" || a.UID != 1000 || !a.Active || !a.Console || a.Remote || a.Type != "wayland" || a.Class != ClassUser || a.Seat != "seat0" || a.Leader != 1844 || a.Locked {
		t.Errorf("alice: %+v", a)
	}
	b := got["7"]
	if !b.Remote || b.Console || !b.Active || !b.Locked || b.Type != "tty" {
		t.Errorf("bob (ssh, LockedHint yes): %+v", b)
	}
	c := got["9"]
	if c.User != `carol "cc" x` || c.Active || c.Display != ":1" || c.State != "closing" {
		t.Errorf("carol (closing, quoted name): %+v", c)
	}
	if g := got["c1"]; g.Class != "greeter" || g.Active {
		t.Errorf("greeter: %+v", g)
	}
	// LockedHint is asked only for active interactive non-root sessions
	if !asked["2"] || !asked["7"] || asked["c1"] || asked["9"] || asked["11"] {
		t.Errorf("LockedHint asked for %v", asked)
	}
	// and the contract on this real-shaped list: alice is the console user; bob only when named; root never
	if s, err := Select(l, ""); err != nil || s.ID != "2" {
		t.Errorf("default selection: %+v %v", s, err)
	}
	if _, err := Select(l, "bob"); CauseOf(err) != CauseLocked {
		t.Errorf("bob's ssh session is locked: %v", err)
	}
	if _, err := Select(l, "root"); CauseOf(err) != CauseRoot {
		t.Errorf("root: %v", err)
	}
}

// The state directory and files must be root's and not writable by group or others: anything else could have been planted by a user.
func TestLogindRefusesAStateTreeNotOwnedByRoot(t *testing.T) {
	root := writeLogindFixture(t)
	p := Logind{Root: root, Locked: func(string) (bool, bool) { return false, false }}
	if os.Geteuid() != 0 {
		if p.Present() {
			t.Fatal("a state directory owned by a non-root user counts as logind's")
		}
		return
	}
	// as root (the Go container with -u 0): the fixture is root's; a group-writable file is skipped, a world-writable directory refused
	if !p.Present() {
		t.Fatal("root-owned fixture not present")
	}
	if err := os.Chmod(filepath.Join(root, SessionsDir, "2"), 0o664); err != nil {
		t.Fatal(err)
	}
	l, _ := p.Discover()
	for _, s := range l.Sessions {
		if s.ID == "2" {
			t.Fatal("a group-writable session file was read")
		}
	}
	if err := os.Chown(filepath.Join(root, SessionsDir, "7"), 1000, 1000); err != nil {
		t.Fatal(err)
	}
	l, _ = p.Discover()
	for _, s := range l.Sessions {
		if s.ID == "7" {
			t.Fatal("a session file owned by a user was read")
		}
	}
	if err := os.Chmod(filepath.Join(root, SessionsDir), 0o777); err != nil {
		t.Fatal(err)
	}
	if p.Present() {
		t.Fatal("a world-writable state directory counts as logind's")
	}
}

func TestLogindAbsent(t *testing.T) {
	p := Logind{Root: t.TempDir(), AnyOwner: true}
	if p.Present() {
		t.Fatal("present without the directory")
	}
	if _, err := p.Discover(); err == nil {
		t.Fatal("discover without the directory")
	}
}

func TestUnquote(t *testing.T) {
	for in, want := range map[string]string{`"a b"`: "a b", `'x\y'`: `x\y`, `"q\"t"`: `q"t`, `plain`: "plain", `"`: `"`, `""`: ""} {
		if got := unquote(in); got != want {
			t.Errorf("unquote(%s) = %q, want %q", in, got, want)
		}
	}
}

func utmpRecord(typ int16, pid int32, line, user, host string) []byte {
	b := make([]byte, utmpRecSize)
	binary.LittleEndian.PutUint16(b[0:2], uint16(typ))
	binary.LittleEndian.PutUint32(b[4:8], uint32(pid))
	copy(b[8:40], line)
	copy(b[44:76], user)
	copy(b[76:332], host)
	return b
}

// utmp is the fallback where logind is absent: it is listed (what the agent can see) but none of its sessions is ever eligible, because utmp
// cannot tell an active, unlocked or local session reliably.
func TestUtmpFallbackListsButNeverSelects(t *testing.T) {
	root := t.TempDir()
	var f []byte
	f = append(f, utmpRecord(2, 0, "~", "reboot", "6.8.0")...)           // BOOT_TIME: ignored
	f = append(f, utmpRecord(7, 100, "tty1", "alice", "")...)            // local VT
	f = append(f, utmpRecord(7, 101, "pts/0", "bob", "198.51.100.7")...) // remote
	f = append(f, utmpRecord(7, 102, "pts/1", "alice", ":0")...)         // a terminal on the local X display
	f = append(f, utmpRecord(7, 999, "tty2", "ghost", "")...)            // its login process is gone
	f = append(f, utmpRecord(8, 103, "tty3", "dead", "")...)             // DEAD_PROCESS
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "run", "utmp"), f, 0o664); err != nil {
		t.Fatal(err)
	}
	u := Utmp{Root: root, Alive: func(pid int) bool { return pid != 999 }}
	l, err := u.Discover()
	if err != nil || l.Source != SourceUtmp {
		t.Fatalf("%+v %v", l, err)
	}
	if len(l.Sessions) != 3 {
		t.Fatalf("want 3 live user sessions, got %+v", l.Sessions)
	}
	vt, rem, x := l.Sessions[0], l.Sessions[1], l.Sessions[2]
	if vt.ID != "tty1" || vt.User != "alice" || !vt.Console || vt.Remote || vt.Active || vt.Leader != 100 {
		t.Errorf("tty1: %+v", vt)
	}
	if !rem.Remote || rem.Console || rem.User != "bob" {
		t.Errorf("pts/0: %+v", rem)
	}
	if x.Display != ":0" || x.Remote || !x.Console || x.Type != "x11" {
		t.Errorf("pts/1: %+v", x)
	}
	for _, sel := range []string{"", "alice", "tty1", "bob", "pts/0"} {
		if s, err := Select(l, sel); err == nil {
			t.Errorf("a utmp session was selected for %q: %+v", sel, s)
		}
	}
}
