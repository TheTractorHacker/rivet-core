//go:build linux

package jobs

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"rivetit-agent/internal/session"
)

// fakeChkpwd installs a stand-in for unix_chkpwd (never the real one). It insists on the arguments "<name> nullok", on a clean environment and on one
// NUL byte on standard input, and answers by name: alice 7 (a password), empty 0 (an empty password, whatever its hash looks like), ldap 10, ghost 9 (what the real helper says for a name it does not find), root 7,
// odd 3, anything else 7.
func fakeChkpwd(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "unix_chkpwd")
	script := "#!/bin/sh\n[ \"$2\" = nullok ] || exit 20\n[ \"$LC_ALL\" = C ] || exit 21\n[ -z \"$HOME\" ] || exit 22\n" +
		"[ \"$(od -An -tx1 | tr -d ' \\n')\" = 00 ] || exit 23\n" +
		"case \"$1\" in empty) exit 0;; ldap) exit 10;; ghost) exit 9;; shadow9) exit 9;; shadow10) exit 10;; odd) exit 3;; slow) sleep 30; exit 7;; *) exit 7;; esac\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	oldP, oldT, oldD := chkpwdPaths, chkpwdTrustAny, chkpwdTimeout
	chkpwdPaths, chkpwdTrustAny, chkpwdTimeout = []string{p}, true, 2*time.Second
	t.Cleanup(func() { chkpwdPaths, chkpwdTrustAny, chkpwdTimeout = oldP, oldT, oldD })
}

// A hash of the empty string looks like any other hash in shadow; only the helper's answer shows it.
func TestAnEmptyPasswordWithARealLookingHashIsRefused(t *testing.T) {
	dir := t.TempDir()
	passwdFile, shadowFile = filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow")
	t.Cleanup(func() { passwdFile, shadowFile = "/nonexistent/passwd", "/nonexistent/shadow" })
	os.WriteFile(passwdFile, []byte("alice:x:1000:1000::/h:/bin/sh\nempty:x:1001:1001::/h:/bin/sh\n"), 0o600)
	os.WriteFile(shadowFile, []byte("alice:$y$j9T$salt$hash:19000::::::\nempty:$y$j9T$salt$otherhash:19000::::::\nodd:$y$j9T$salt$h:19000::::::\nslow:$y$j9T$salt$h:19000::::::\nshadow9:$y$j9T$salt$h:19000::::::\nshadow10:$y$j9T$salt$h:19000::::::\n"), 0o600)
	fakeChkpwd(t)
	cases := []struct {
		name, want string
	}{
		{"alice", ""}, {"DOMAIN\\user", ""}, {"first last", ""}, {"-n", ""}, {"tab\tname", ""}, {"empty", "empty_password"}, {"ldap", ""}, {"ghost", ""}, {"shadow9", "password_unverifiable"}, {"shadow10", "password_unverifiable"}, {"odd", "password_unverifiable"}, {"not a name; rm", ""},
	}
	for _, c := range cases {
		if got, err := emptyPassword(account{name: c.name}); got != c.want {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.want)
		}
	}
	for n, ok := range map[string]bool{"DOMAIN\\user": true, "first last": true, "ünï": true, "a;b": true, "-n": false, "": false, "a\tb": false, "a\nb": false, "a\x00b": false} {
		if validAccountName(n) != ok {
			t.Errorf("validAccountName(%q) = %v", n, !ok)
		}
	}
	if got, _ := emptyPassword(account{name: "slow"}); got != "password_unverifiable" {
		t.Errorf("a helper that does not answer in time: %q", got)
	}
	// a helper that is not owned by root, or can be written by others, is not trusted
	chkpwdTrustAny = false
	os.Chmod(chkpwdPaths[0], 0o777) // writable by others: refused whoever owns it (the test may run as root)
	if got, _ := emptyPassword(account{name: "alice"}); got != "password_unverifiable" {
		t.Errorf("a helper that others can write to: %q", got)
	}
	os.Chmod(chkpwdPaths[0], 0o755)
	chkpwdTrustAny = true
	// no helper anywhere (no pam_unix: Alpine, NixOS): the text check stands, and nobody is refused for that
	chkpwdPaths = []string{"/nonexistent/unix_chkpwd"}
	if got, err := emptyPassword(account{name: "alice"}); got != "" {
		t.Errorf("no helper: %q (%v)", got, err)
	}
}

// With rootpw, runaspw or targetpw sudo asks for another account's password; the check then runs for that account. targetpw alone is not refused.
func TestOtherAccountPasswordSettingsRunTheCheckOnThatAccount(t *testing.T) {
	fakeChkpwd(t)
	dir := t.TempDir()
	passwdFile, shadowFile = filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow")
	t.Cleanup(func() { passwdFile, shadowFile = "/nonexistent/passwd", "/nonexistent/shadow" })
	os.WriteFile(passwdFile, []byte("root:x:0:0::/root:/bin/sh\n"), 0o600)
	os.WriteFile(shadowFile, []byte("root:$y$j$s$h:1::::::\nempty:$y$j$s$h:1::::::\nodd:$y$j$s$h:1::::::\n"), 0o600)
	a := account{name: "alice", uid: 1000, gid: 1000}
	list := func(def string) string {
		return "Matching Defaults entries for alice on host:\n    " + def + "\n\n" + rulesOf("    (ALL : ALL) ALL")
	}
	cases := []struct {
		def  string
		root string // what the helper says about root: the fake answers 7 for root, so a second account is used through runas_default
		want string
	}{
		{"env_reset", "", ""},
		{"targetpw", "", ""},
		{"rootpw", "", ""},
		{"runaspw, runas_default=empty", "", "empty_password"},
		{"runaspw, runas_default=odd", "", "password_unverifiable"},
		{"runaspw, runas_default=ldap", "", ""},
		{"runaspw, runas_default=\"a;b\"", "", ""}, {"runaspw, runas_default=\"-x\"", "", unv},
		{"!rootpw", "", ""},
	}
	for _, c := range cases {
		fakeSudo(t, verSudo, list(c.def), 0)
		if got, err := sudoRoute(a, nil); got != c.want {
			t.Errorf("%s: %q (%v), want %q", c.def, got, err, c.want)
		}
	}
}

// root's own empty password is found when the listing asks for root's password.
func TestRootpwChecksRoot(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "unix_chkpwd")
	os.WriteFile(p, []byte("#!/bin/sh\ncase \"$1\" in root) exit 0;; *) exit 7;; esac\n"), 0o755)
	oldP, oldT := chkpwdPaths, chkpwdTrustAny
	chkpwdPaths, chkpwdTrustAny = []string{p}, true
	passwdFile, shadowFile = filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow")
	os.WriteFile(passwdFile, []byte("root:x:0:0::/root:/bin/sh\n"), 0o600)
	os.WriteFile(shadowFile, []byte("root:$y$j9T$s$h:19000::::::\n"), 0o600)
	t.Cleanup(func() {
		chkpwdPaths, chkpwdTrustAny = oldP, oldT
		passwdFile, shadowFile = "/nonexistent/passwd", "/nonexistent/shadow"
	})
	a := account{name: "alice", uid: 1000, gid: 1000}
	for def, want := range map[string]string{"rootpw": "empty_password", "targetpw": "empty_password", "env_reset": ""} {
		fakeSudo(t, verSudo, "Matching Defaults entries for alice on host:\n    "+def+"\n\n"+rulesOf("    (ALL : ALL) ALL"), 0)
		if got, err := sudoRoute(a, nil); got != want {
			t.Errorf("%s: %q (%v), want %q", def, got, err, want)
		}
	}
}

// listpw is the real name of the setting; "never" is no grant and no unknown setting.
func TestListpwIsAKnownSetting(t *testing.T) {
	for _, d := range []string{"listpw=never", "listpw=any", "listpw=all", "listpw=always"} {
		if got := parse("Matching Defaults entries for alice on host:\n    "+d+"\n\n"+rulesOf("    (ALL) ALL"), "wheel"); got != "" {
			t.Errorf("%s: %q", d, got)
		}
	}
	if got := parse("Matching Defaults entries for alice on host:\n    list_pw=never\n\n"+rulesOf("    (ALL) ALL"), "wheel"); got != unv {
		t.Errorf("a name sudo does not have: %q", got)
	}
}

func TestDoasEscapedCarriageReturnAndNumericIDs(t *testing.T) {
	a := account{name: "alice", uid: 1000}
	g := []string{"wheel", "#10"}
	cases := []struct{ conf, want string }{
		{"# a comment \\\r\npermit nopass alice\n", "doas_without_password"},
		{"permit nopass \\\r\n bob\n", "doas_without_password"},
		{"permit bob \\\r\n", "doas_unverifiable"},
		{"permit nopass bob\r\n", ""},
		{"permit nopass 01000\n", "doas_without_password"},
		{"permit nopass 1001\n", ""},
		{"permit nopass :010\n", "doas_without_password"},
		{"permit nopass :0010\n", "doas_without_password"},
		{"permit nopass :011\n", ""},
		{"permit nopass 4294967296\n", ""},
	}
	for _, c := range cases {
		if got, why := doasJudge(c.conf, a, g); got != c.want {
			t.Errorf("%q: %q (%s)", c.conf, got, why)
		}
	}
}

// A group the user manager holds but the group database no longer lists is found in the manager's /proc status (only its Groups line is read).
func TestSessionExtraGroups(t *testing.T) {
	root := t.TempDir()
	oldP, oldM := procRoot, userManagerPID
	procRoot = root
	t.Cleanup(func() { procRoot, userManagerPID = oldP, oldM })
	status := func(pid, name, uid, groups string) {
		d := filepath.Join(root, pid)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+name+"\nUid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\nGid:\t1000\t1000\t1000\t1000\nGroups:\t"+groups+" \n"), 0o644)
	}
	a := account{name: "alice", uid: 1000, gid: 1000}
	db := []uint32{1000, 27}
	pid := 0
	userManagerPID = func(uid int) int { return pid }
	s := session.Session{UID: 1000}
	pid = 11
	status("11", "systemd", "1000", "1000 27")
	if e, err := sessionExtraGroups(s, a, db); len(e) != 0 || err != nil {
		t.Errorf("same groups: %v", e)
	}
	status("11", "systemd", "1000", "1000 27 0")
	if e, _ := sessionExtraGroups(s, a, db); len(e) != 1 || e[0] != 0 {
		t.Errorf("an extra group 0: %v", e)
	}
	status("11", "systemd", "1000", "27 998")
	if e, _ := sessionExtraGroups(s, a, db); len(e) != 1 || e[0] != 998 {
		t.Errorf("an extra group: %v", e)
	}
	status("11", "systemd", "1000", "27")
	if e, _ := sessionExtraGroups(s, a, []uint32{1000}); len(e) != 1 || e[0] != 27 {
		t.Errorf("a group the database does not list: %v", e)
	}
	// no user manager at all: nothing to compare, no error
	pid = 0
	if e, err := sessionExtraGroups(s, a, db); e != nil || err != nil {
		t.Errorf("no manager: %v %v", e, err)
	}
	// a manager that exists but cannot be looked at or understood is not "nothing": refused with an error
	status("12", "systemd", "1001", "0") // another account's process
	status("13", "bash", "1000", "0")    // not a systemd
	os.MkdirAll(filepath.Join(root, "14"), 0o755)
	os.WriteFile(filepath.Join(root, "14", "status"), []byte("Name:\tsystemd\nUid:\t1000\t1000\t1000\t1000\n"), 0o644) // no Groups line
	os.MkdirAll(filepath.Join(root, "15"), 0o755)
	os.WriteFile(filepath.Join(root, "15", "status"), []byte("Name:\tsystemd\nUid:\t1000\t1000\t1000\t1000\nGroups:\t27 abc\n"), 0o644) // not a number
	for _, p := range []int{12, 13, 14, 15, 99, -1} {
		pid = p
		if e, err := sessionExtraGroups(s, a, db); err == nil || e != nil {
			t.Errorf("pid %d: %v %v", p, e, err)
		}
	}
}

// The manager is found through the cgroup of user@<uid>.service when systemd does not answer (init.scope first, then the unit's own cgroup).
func TestUserManagerFoundThroughTheCgroup(t *testing.T) {
	root, cg := t.TempDir(), t.TempDir()
	oldP, oldC := procRoot, cgroupRoot
	procRoot, cgroupRoot = root, cg
	t.Cleanup(func() { procRoot, cgroupRoot = oldP, oldC })
	for pid, name := range map[string]string{"21": "(sd-pam)", "22": "systemd"} {
		os.MkdirAll(filepath.Join(root, pid), 0o755)
		os.WriteFile(filepath.Join(root, pid, "status"), []byte("Name:\t"+name+"\nUid:\t1000\t1000\t1000\t1000\nGroups:\t1000 \n"), 0o644)
	}
	unit := filepath.Join(cg, "user.slice", "user-1000.slice", "user@1000.service")
	os.MkdirAll(filepath.Join(unit, "init.scope"), 0o755)
	os.WriteFile(filepath.Join(unit, "init.scope", "cgroup.procs"), []byte("21\n22\n"), 0o644)
	if got := realUserManagerPID(1000); got != 22 {
		t.Errorf("init.scope: %d", got)
	}
	os.RemoveAll(filepath.Join(unit, "init.scope"))
	os.WriteFile(filepath.Join(unit, "cgroup.procs"), []byte("22\n"), 0o644)
	if got := realUserManagerPID(1000); got != 22 {
		t.Errorf("the unit's own cgroup: %d", got)
	}
	// processes in the unit's cgroup of which none is the manager: a manager exists but is not identified (-1); an empty or missing cgroup: none (0)
	os.WriteFile(filepath.Join(unit, "cgroup.procs"), []byte("21\n"), 0o644)
	if got := realUserManagerPID(1000); got != -1 {
		t.Errorf("not identified: %d", got)
	}
	os.WriteFile(filepath.Join(unit, "cgroup.procs"), nil, 0o644)
	if got := realUserManagerPID(1000); got != 0 {
		t.Errorf("empty: %d", got)
	}
	if got := realUserManagerPID(1001); got != 0 {
		t.Errorf("no unit: %d", got)
	}
}

// The real pam_unix helper against real accounts, in a throwaway root container only (RIVETIT_CHKPWD_CONTAINER_TEST=1; the accounts are made by the
// caller: emptyhash has the hash of the empty string, plain a normal password, locked "!", starred "*", nopw an empty field).
func TestRealChkpwdInAThrowawayContainer(t *testing.T) {
	if os.Getenv("RIVETIT_CHKPWD_CONTAINER_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("only in a throwaway root container with RIVETIT_CHKPWD_CONTAINER_TEST=1")
	}
	oldP, oldS, oldC := passwdFile, shadowFile, chkpwdPaths
	passwdFile, shadowFile, chkpwdPaths = "/etc/passwd", "/etc/shadow", []string{"/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd", "/usr/bin/unix_chkpwd"}
	t.Cleanup(func() { passwdFile, shadowFile, chkpwdPaths = oldP, oldS, oldC })
	for name, want := range map[string]string{"emptyhash": "empty_password", "plain": "", "locked": "", "starred": "", "nopw": "empty_password", "ghost": "", "root": ""} {
		if got, err := emptyPassword(account{name: name}); got != want {
			t.Errorf("%s: %q (%v), want %q", name, got, err, want)
		}
	}
}

// Against a real systemd user manager, on a throwaway machine only (the CI job "linux-session-groups" of the Endpoint agent workflow, a fresh VM with
// real systemd): RIVET_GROUPS_USER is an account whose user manager runs (lingering), and RIVET_GROUPS_EXTRA is the gid the account was removed from
// while that manager ran ("none" when it was not). The whole identity check runs on the real /proc: with an extra group it must refuse
// (`session_groups_differ`), without one it must not refuse for that. The session's leader is given as a root process (the agent itself), as the leader
// of an ssh, login or gdm session is.
func TestRealUserManagerGroups(t *testing.T) {
	name, want := os.Getenv("RIVET_GROUPS_USER"), os.Getenv("RIVET_GROUPS_EXTRA")
	if name == "" || os.Geteuid() != 0 {
		t.Skip("only on a throwaway machine as root with RIVET_GROUPS_USER and RIVET_GROUPS_EXTRA")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	oldM, oldU := mainPID, userManagerPID // the other tests switch the real lookups off; this one needs them
	mainPID, userManagerPID = realMainPID, realUserManagerPID
	t.Cleanup(func() { mainPID, userManagerPID = oldM, oldU })
	_, err = platformIdentityFor(session.Session{User: name, UID: uid, Leader: os.Getpid()})
	var ce *ContextError
	switch {
	case want == "none" && err != nil:
		t.Errorf("refused although no group differs: %v", err)
	case want != "none" && (!errors.As(err, &ce) || ce.Cause != "session_groups_differ"):
		t.Errorf("the account was removed from group %s while its manager runs, want session_groups_differ: %v", want, err)
	}
}

// A real hash directly in /etc/passwd (no shadow line) is asked about too; an "x", a locked or a starred field is not.
func TestHashInPasswdIsAskedAbout(t *testing.T) {
	fakeChkpwd(t)
	dir := t.TempDir()
	passwdFile, shadowFile = filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow") // no shadow file
	t.Cleanup(func() { passwdFile, shadowFile = "/nonexistent/passwd", "/nonexistent/shadow" })
	os.WriteFile(passwdFile, []byte("empty:$6$salt$hashofnothing:1001:1001::/h:/bin/sh\nalice:$6$salt$x:1000:1000::/h:/bin/sh\nxuser:x:1:1::/h:/bin/sh\nlocked:!$6$s$h:2:2::/h:/bin/sh\nstar:*:3:3::/h:/bin/sh\n"), 0o600)
	for n, want := range map[string]string{"empty": "empty_password", "alice": "", "xuser": "", "locked": "", "star": ""} {
		if got, err := emptyPassword(account{name: n}); got != want {
			t.Errorf("%s: %q (%v), want %q", n, got, err, want)
		}
	}
}
