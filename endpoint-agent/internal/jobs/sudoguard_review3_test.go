//go:build linux

package jobs

import (
	"os"
	"path/filepath"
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
	os.WriteFile(shadowFile, []byte("alice:$y$j9T$salt$hash:19000::::::\nempty:$y$j9T$salt$otherhash:19000::::::\nshadow9:$y$j9T$salt$h:19000::::::\nshadow10:$y$j9T$salt$h:19000::::::\n"), 0o600)
	fakeChkpwd(t)
	cases := []struct {
		name, want string
	}{
		{"alice", ""}, {"empty", "empty_password"}, {"ldap", ""}, {"ghost", ""}, {"shadow9", "password_unverifiable"}, {"shadow10", "password_unverifiable"}, {"odd", "password_unverifiable"}, {"not a name; rm", "password_unverifiable"},
	}
	for _, c := range cases {
		if got, err := emptyPassword(account{name: c.name}); got != c.want {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.want)
		}
	}
	if got, _ := emptyPassword(account{name: "slow"}); got != "password_unverifiable" {
		t.Errorf("a helper that does not answer in time: %q", got)
	}
	// a helper that is not owned by root, or can be written by others, is not trusted
	chkpwdTrustAny = false
	if got, _ := emptyPassword(account{name: "alice"}); got != "password_unverifiable" {
		t.Errorf("a helper owned by the test user: %q", got)
	}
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
		{"runaspw, runas_default=\"a;b\"", "", unv},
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
	t.Cleanup(func() { chkpwdPaths, chkpwdTrustAny = oldP, oldT })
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

// A group the session holds but the group database no longer lists is found in the leader's /proc status.
func TestSessionExtraGroups(t *testing.T) {
	root := t.TempDir()
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	status := func(pid, uid string, gids, groups string) {
		d := filepath.Join(root, pid)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "status"), []byte("Name:\tbash\nUid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\nGid:\t"+gids+"\nGroups:\t"+groups+" \n"), 0o644)
	}
	a := account{name: "alice", uid: 1000, gid: 1000}
	db := []uint32{1000, 27}
	s := session.Session{UID: 1000, Leader: 11}
	status("11", "1000", "1000\t1000\t1000\t1000", "1000 27")
	if e := sessionExtraGroups(s, a, db); len(e) != 0 {
		t.Errorf("same groups: %v", e)
	}
	status("11", "1000", "1000\t1000\t1000\t1000", "1000 27 0")
	if e := sessionExtraGroups(s, a, db); len(e) != 1 || e[0] != 0 {
		t.Errorf("an extra group 0: %v", e)
	}
	status("11", "1000", "1000\t1000\t1000\t1000", "27 998")
	if e := sessionExtraGroups(s, a, db); len(e) != 1 || e[0] != 998 {
		t.Errorf("an extra group: %v", e)
	}
	status("11", "1000", "1000\t1000\t1000\t1000", "27")
	if e := sessionExtraGroups(s, a, []uint32{1000}); len(e) != 1 || e[0] != 27 {
		t.Errorf("a group the database does not list: %v", e)
	}
	// an effective gid that is not in the database counts as well
	status("11", "1000", "1000\t5\t1000\t5", "")
	if e := sessionExtraGroups(s, a, db); len(e) != 1 || e[0] != 5 {
		t.Errorf("effective gid: %v", e)
	}
	// another account's process (a recycled pid), an unknown leader and an unreadable status prove nothing
	status("12", "1001", "1000", "0")
	for _, pid := range []int{12, 0, 99} {
		if e := sessionExtraGroups(session.Session{UID: 1000, Leader: pid}, a, db); e != nil {
			t.Errorf("pid %d: %v", pid, e)
		}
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
