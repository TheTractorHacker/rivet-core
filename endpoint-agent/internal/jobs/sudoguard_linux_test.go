//go:build linux

package jobs

import (
	"math/rand"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// No test in this package may run the real sudo or read the real doas.conf: the real directories and PATH are switched off here and each test
// sets its own fake.
func init() {
	sudoDirs, doasDirs, doasConfs, doasConfDirs, searchPath = nil, nil, nil, nil, false
	passwdFile, shadowFile = "/nonexistent/passwd", "/nonexistent/shadow"
	chkpwdPaths = nil // the real password helper is never run by a test
	mainPID = func(string) int { return 0 }
	userManagerPID = func(int) int { return 0 } // no test reads the real user manager of the machine
}

const listDefaults = "Matching Defaults entries for alice on host:\n    env_reset, mail_badpass, secure_path=/usr/bin\n\n"

func rulesOf(lines ...string) string {
	return "User alice may run the following commands on host:\n" + strings.Join(lines, "\n") + "\n"
}

const (
	sww  = "sudo_without_password"
	unv  = "sudo_unverifiable"
	glob = "sudo_timestamp_global"
)

// parse runs the parser on a listing and returns its cause.
func parse(out string, groups ...string) string { return parseSudoList(out, groups).cause }

func TestParseSudoListIsAnAllowList(t *testing.T) {
	d := func(items string) string {
		return "Matching Defaults entries for alice on host:\n    " + items + "\n\n"
	}
	cases := []struct {
		name string
		out  string
		want string
	}{
		{"all with password", listDefaults + rulesOf("    (ALL : ALL) ALL"), ""},
		{"several rules, all with password", listDefaults + rulesOf("    (root) /bin/ls", "    (postgres) PASSWD: /usr/bin/psql", "    (ALL) NOEXEC: /bin/x"), ""},
		{"nopasswd all", listDefaults + rulesOf("    (ALL : ALL) NOPASSWD: ALL"), sww},
		{"nopasswd one command", listDefaults + rulesOf("    (root) NOPASSWD: /usr/bin/apt-get"), sww},
		{"nopasswd on the second tag", listDefaults + rulesOf("    (root) PASSWD: /bin/ls, NOPASSWD: /bin/true"), sww},
		{"nopasswd then passwd", listDefaults + rulesOf("    (root) NOPASSWD: /bin/true, PASSWD: /bin/ls"), sww},
		{"a option before the tag", listDefaults + rulesOf("    (root) CWD=/tmp NOPASSWD: ALL"), sww},
		{"timeout before the tag", listDefaults + rulesOf("    (ALL) TIMEOUT=300 NOPASSWD: ALL"), sww},
		{"notbefore before the tag", listDefaults + rulesOf("    (ALL) NOTBEFORE=20250101000000Z NOPASSWD: ALL"), sww},
		{"nopasswd to another user", listDefaults + rulesOf("    (otheradmin) NOPASSWD: ALL"), sww},
		{"nopasswd to a user and group", listDefaults + rulesOf("    (env : disk) NOPASSWD: ALL"), sww},
		{"nopasswd to a group only", listDefaults + rulesOf("    ( : root) NOPASSWD: ALL"), sww},
		{"nopasswd to a group only, spelled out", listDefaults + rulesOf("    (gina : root) NOPASSWD: ALL"), sww},
		{"nopasswd uid 0", listDefaults + rulesOf("    (#0) NOPASSWD: /bin/x"), sww},
		{"wrapped command list", listDefaults + rulesOf("    (root) /bin/a, /bin/b,", "        NOPASSWD: /bin/c"), sww},
		{"wrapped, all with password", listDefaults + rulesOf("    (root) /bin/a, /bin/b,", "        /bin/c"), ""},
		{"password and options", listDefaults + rulesOf("    (root) CWD=/tmp TIMEOUT=300 SETENV: /bin/x"), ""},
		{"unknown option", listDefaults + rulesOf("    (root) FROBNICATE=1 /bin/x"), unv},
		{"unknown tag", listDefaults + rulesOf("    (root) FROBNICATE: /bin/x"), unv},
		{"a rule that is not a rule", listDefaults + rulesOf("    something odd"), unv},
		{"a rule without a command", listDefaults + rulesOf("    (root) NOEXEC:"), unv},
		{"unknown heading", "Sudoers entry:\n    RunAsUsers: root\n", unv},
		{"authenticate off", d("env_reset, !authenticate") + rulesOf("    (ALL) ALL"), sww},
		{"authenticate off for a user", d("Defaults:alice !authenticate") + rulesOf("    (ALL) ALL"), sww},
		{"global authenticate off, command authenticate on", d("!authenticate") + "Runas and Command-specific defaults for alice:\n    Defaults!/bin/x authenticate\n\n" + rulesOf("    (ALL) ALL"), sww},
		{"only a command-specific authenticate on", "Runas and Command-specific defaults for alice:\n    Defaults!/bin/x authenticate\n\n" + rulesOf("    (ALL) ALL"), ""},
		{"command-specific !authenticate", "Runas and Command-specific defaults for alice:\n    Defaults!/bin/x !authenticate\n\n" + rulesOf("    (ALL) /bin/x"), sww},
		{"unknown setting", d("env_reset, frobnicate=3") + rulesOf("    (ALL) ALL"), unv},
		{"unknown scoped line", "Runas and Command-specific defaults for alice:\n    Defaults!/bin/x\n\n" + rulesOf("    (ALL) ALL"), unv},
		{"quoted values with commas", d(`env_reset, env_keep+="A,B C", secure_path=/usr/bin\:/bin`) + rulesOf("    (ALL) ALL"), ""},
		{"exempt_group, member", d("exempt_group=staff") + rulesOf("    (ALL) ALL"), sww},
		{"exempt_group by gid", d("exempt_group=#50") + rulesOf("    (ALL) ALL"), sww},
		{"exempt_group, not a member: refused all the same", d("exempt_group=other") + rulesOf("    (ALL) ALL"), sww},
		{"exempt_group, odd value", d("exempt_group=+netgroup") + rulesOf("    (ALL) ALL"), sww},
		// the four findings of the review, with the real sudo's listing of them (a quoted option value; a quote inside an argument; the tag after both)
		{"A: a quoted option value with a space", listDefaults + rulesOf(`    (root) CWD="/tmp/a b" NOPASSWD: ALL`), sww},
		{"A: chroot", listDefaults + rulesOf(`    (root) CHROOT="/srv/a b" NOPASSWD: ALL`), sww},
		{"A: a quoted option value, with a password", listDefaults + rulesOf(`    (root) CWD="/tmp/a b" /bin/ls`), ""},
		{"B: a quote in an argument hides the next tag", listDefaults + rulesOf(`    (root) /usr/bin/echo "a, NOPASSWD: /usr/bin/id`), sww},
		{"B: the same, with a password only", listDefaults + rulesOf(`    (root) /usr/bin/echo "a, /usr/bin/id`), unv},
		{"NOPASSWD in a command argument", listDefaults + rulesOf(`    (root) /bin/echo NOPASSWD:`), sww},
		{"NOPASSWD across a wrap", listDefaults + rulesOf("    (root) /bin/a, NOPA", "        SSWD: /bin/c"), sww},
		{"NOPASSWD in lower case", listDefaults + rulesOf("    (root) nopasswd: /bin/c"), sww},
		{"NOPASSWD with an invisible character", listDefaults + rulesOf("    (root) NOPAS\u200bSWD: /bin/c"), sww},
		{"timestamp_type=global", d("timestamp_type=global") + rulesOf("    (ALL) ALL"), ""}, // judged by askSudo, which knows the sudo
		{"timestamp_type unknown", d("timestamp_type=weird") + rulesOf("    (ALL) ALL"), unv},
		{"nothing at all", "", ""},
	}
	for _, c := range cases {
		if got := parse(c.out, "staff", "#50"); got != c.want {
			t.Errorf("%s: %q, want %q (%s)", c.name, got, c.want, parseSudoList(c.out, []string{"staff", "#50"}).detail)
		}
	}
	if v := parseSudoList("User alice is not allowed to run sudo on host.\n", nil); !v.noRights || v.cause != "" || v.hasRules {
		t.Errorf("%+v", v)
	}
	if v := parseSudoList("User alice is not allowed to run sudo on host.\n"+rulesOf("    (ALL) ALL"), nil); v.cause != unv {
		t.Errorf("both: %+v", v)
	}
}

// fakeSudoIn installs a stand-in for sudo (never the real one) named name in dir: -V prints version, -n -l -U prints the listing (and a warning on
// stderr, which must never matter) and exits with status. The stand-in refuses to answer unless it is run with the C locale.
func fakeSudoIn(t *testing.T, dir, name, version, list string, status int) {
	t.Helper()
	data := filepath.Join(dir, name+".data")
	os.WriteFile(data+".ver", []byte(version), 0o600)
	os.WriteFile(data+".list", []byte(list), 0o600)
	script := "#!/bin/sh\n[ \"$LC_ALL\" = C ] || exit 9\ncase \"$*\" in\n*-V*) cat " + data + ".ver; exit 0;;\n*\"-n -l -U\"*) cat " + data + ".list; echo 'sudo: unable to resolve host x' >&2; exit " + strconv.Itoa(status) + ";;\nesac\nexit 2\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func useSudoDir(t *testing.T, dir string) {
	oldD, oldT := sudoDirs, sudoTrustAny
	sudoDirs, sudoTrustAny = []string{dir}, true
	t.Cleanup(func() { sudoDirs, sudoTrustAny = oldD, oldT })
}

const (
	verSudo  = "Sudo version 1.9.17p2\nSudoers policy plugin version 1.9.17p2\nType of authentication timestamp record: tty\n"
	verSudoG = "Sudo version 1.9.17p2\nType of authentication timestamp record: global\n"
	verRS    = "sudo-rs 0.2.16\n"
)

func fakeSudo(t *testing.T, version, list string, status int) {
	t.Helper()
	d := t.TempDir()
	fakeSudoIn(t, d, "sudo", version, list, status)
	useSudoDir(t, d)
}

// The listings captured from the real programs in throwaway containers (testdata/sudo), for the accounts of the capture script. The sudoers file had,
// among others: alice (ALL:ALL) ALL; bob NOPASSWD for one command and PASSWD for another; carol CWD=/tmp NOPASSWD: ALL; dave (otheradmin) NOPASSWD;
// erin TIMEOUT=5m NOPASSWD: ALL; frank a long command list; gina (gina : root) NOPASSWD; hank "Defaults:hank !authenticate"; ivy a command alias;
// jane (env : disk) NOPASSWD; kim "ALL, !/bin/su"; lena "Defaults:lena exempt_group=staffx"; zed does not exist.
func TestRealListings(t *testing.T) {
	type want = map[string]string
	table := map[string]want{
		"sudo-1.9.17p2": {"alice": "", "bob": sww, "carol": sww, "dave": sww, "erin": sww, "frank": "", "gina": sww, "hank": sww, "ivy": "", "jane": sww, "kim": "", "lena": sww, "zed": unv},
		// sudo-rs refuses the lines it does not know (TIMEOUT, !authenticate, exempt_group) with a warning on stderr: erin has no rule left, hank and lena
		// are plain password rules.
		"sudo-rs-0.2.8":  {"alice": "", "bob": sww, "carol": sww, "dave": sww, "erin": "", "frank": "", "gina": sww, "hank": "", "ivy": "", "jane": sww, "kim": "", "lena": "", "zed": unv},
		"sudo-rs-0.2.16": {"alice": "", "bob": sww, "carol": sww, "dave": sww, "erin": "", "frank": "", "gina": sww, "hank": "", "ivy": "", "jane": sww, "kim": "", "lena": "", "zed": unv},
	}
	for flavor, users := range table {
		version := verSudo
		if strings.HasPrefix(flavor, "sudo-rs") {
			version = "sudo-rs " + strings.TrimPrefix(flavor, "sudo-rs-") + "\n"
		}
		for u, want := range users {
			out, err := os.ReadFile(filepath.Join("testdata", "sudo", flavor+"."+u+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			st, _ := os.ReadFile(filepath.Join("testdata", "sudo", flavor+"."+u+".status"))
			status, _ := strconv.Atoi(strings.TrimSpace(string(st)))
			d := t.TempDir()
			fakeSudoIn(t, d, "sudo", version, string(out), status)
			useSudoDir(t, d)
			groups := []string(nil)
			if u == "lena" {
				groups = []string{"staffx"}
			}
			got, err := askSudo(filepath.Join(d, "sudo"), u, groups)
			if got != want {
				t.Errorf("%s %s: %q (%v), want %q", flavor, u, got, err, want)
			}
		}
	}
}

func TestSudoRouteDecisions(t *testing.T) {
	a := account{name: "alice", uid: 1000, gid: 1000}
	cases := []struct {
		name    string
		version string
		list    string
		status  int
		want    string
	}{
		{"no sudo rights, exit 1", verSudo, "User alice is not allowed to run sudo on host.\n", 1, ""},
		{"no sudo rights, exit 0", verRS, "User alice is not allowed to run sudo on host.\n", 0, ""},
		{"no sudo rights, exit 2", verSudo, "User alice is not allowed to run sudo on host.\n", 2, unv},
		{"in the sudo group, password required", verSudo, listDefaults + rulesOf("    (ALL : ALL) ALL"), 0, ""},
		{"passwordless everything", verSudo, listDefaults + rulesOf("    (ALL : ALL) NOPASSWD: ALL"), 0, sww},
		{"passwordless for one command", verSudo, listDefaults + rulesOf("    (root) NOPASSWD: /usr/bin/systemctl"), 0, sww},
		{"passwordless for another user", verSudo, listDefaults + rulesOf("    (postgres) NOPASSWD: /usr/bin/psql"), 0, sww},
		{"!authenticate", verSudo, "Matching Defaults entries for alice on host:\n    !authenticate\n\n" + rulesOf("    (ALL) ALL"), 0, sww},
		{"global timestamps from the listing", verSudo, "Matching Defaults entries for alice on host:\n    timestamp_type=global\n\n" + rulesOf("    (ALL) ALL"), 0, glob},
		{"!tty_tickets", verSudo, "Matching Defaults entries for alice on host:\n    !tty_tickets\n\n" + rulesOf("    (ALL) ALL"), 0, glob},
		{"global timestamps compiled in", verSudoG, listDefaults + rulesOf("    (ALL) ALL"), 0, glob},
		{"compiled in global, overridden by the listing", verSudoG, "Matching Defaults entries for alice on host:\n    timestamp_type=tty\n\n" + rulesOf("    (ALL) ALL"), 0, ""},
		{"timestamp type cannot be read", "Sudo version 1.9.17p2\n", listDefaults + rulesOf("    (ALL) ALL"), 0, unv},
		{"sudo-rs has no timestamp type to read", verRS, listDefaults + rulesOf("    (ALL) ALL"), 0, ""},
		{"sudo fails", verSudo, "", 1, unv},
		{"garbage", verSudo, "hello\n", 0, unv},
		{"a listing with a failing exit status", verSudo, listDefaults + rulesOf("    (ALL) ALL"), 1, unv},
		{"not a sudo we know", "frob 1.0\n", listDefaults + rulesOf("    (ALL) ALL"), 0, unv},
	}
	for _, c := range cases {
		fakeSudo(t, c.version, c.list, c.status)
		if got, err := sudoRoute(a, nil); got != c.want {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.want)
		}
	}
}

// The administrator finds the rule in the error of the refusal (the agent's own log), and the fixed cause is all that is reported.
func TestRefusalNamesTheRule(t *testing.T) {
	fakeSudo(t, verSudo, listDefaults+rulesOf("    (root) CWD=/tmp NOPASSWD: /usr/bin/systemctl"), 0)
	cause, err := passwordlessRootRoute(account{name: "alice"}, nil)
	if cause != sww || err == nil || !strings.Contains(err.Error(), "CWD=/tmp NOPASSWD: /usr/bin/systemctl") {
		t.Fatalf("%q %v", cause, err)
	}
}

// A second, setuid sudo beside the first (sudo.ws next to a link named sudo) is questioned too, and the account must pass all of them.
func TestEverySudoIsQuestioned(t *testing.T) {
	d := t.TempDir()
	ok := listDefaults + rulesOf("    (ALL) ALL")
	fakeSudoIn(t, d, "sudo", verSudo, ok, 0)
	fakeSudoIn(t, d, "sudo.ws", verSudo, listDefaults+rulesOf("    (ALL) NOPASSWD: ALL"), 0)
	fakeSudoIn(t, d, "sudoedit", verSudo, listDefaults+rulesOf("    (ALL) NOPASSWD: ALL"), 0) // not a sudo: never asked
	fakeSudoIn(t, d, "sudoreplay.ws", verSudo, listDefaults+rulesOf("    (ALL) NOPASSWD: ALL"), 0)
	useSudoDir(t, d)
	if got, err := sudoRoute(account{name: "alice"}, nil); got != sww || !strings.Contains(err.Error(), "sudo.ws") {
		t.Fatalf("%q %v", got, err)
	}
	os.Remove(filepath.Join(d, "sudo.ws"))
	if got, err := sudoRoute(account{name: "alice"}, nil); got != "" {
		t.Fatalf("%q %v", got, err)
	}
	// a link and its target are one sudo
	os.Symlink("sudo", filepath.Join(d, "sudo-link"))
	bins, _ := sudoBinaries()
	if len(bins) != 1 {
		t.Fatalf("%v", bins)
	}
	// sudo-rs beside it, with its own answer
	fakeSudoIn(t, d, "sudo-rs", verRS, listDefaults+rulesOf("    (ALL) NOPASSWD: ALL"), 0)
	if got, _ := sudoRoute(account{name: "alice"}, nil); got != sww {
		t.Fatalf("%q", got)
	}
}

// Without the test switch, a sudo is only a way to root when it is a setuid, root-owned file: the plain files of a test directory are not.
func TestOnlySetuidSudoCounts(t *testing.T) {
	d := t.TempDir()
	fakeSudoIn(t, d, "sudo", verSudo, listDefaults+rulesOf("    (ALL) NOPASSWD: ALL"), 0)
	oldD := sudoDirs
	sudoDirs = []string{d}
	defer func() { sudoDirs = oldD }()
	if got, err := sudoRoute(account{name: "alice"}, nil); got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestUnreadableSudoDirectoryIsNotJudgedSafe(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	d := t.TempDir()
	locked := filepath.Join(d, "locked")
	os.Mkdir(locked, 0o000)
	defer os.Chmod(locked, 0o700)
	useSudoDir(t, locked)
	if got, _ := sudoRoute(account{name: "alice"}, nil); got != unv {
		t.Fatalf("%q", got)
	}
}

func TestNoSudoInstalledCarriesOn(t *testing.T) {
	if got, err := passwordlessRootRoute(account{name: "alice"}, nil); got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestSudoThatCannotBeAskedIsNotJudgedSafe(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "sudo"), []byte("#!/bin/sh\nsleep 30\n"), 0o755)
	useSudoDir(t, d)
	if got, _ := sudoRoute(account{name: "alice"}, nil); got != unv {
		t.Fatalf("%q", got)
	}
}

func TestDoasJudge(t *testing.T) {
	a := account{name: "alice", uid: 1000}
	g := []string{"wheel", "#10"}
	cases := []struct {
		conf string
		want string
	}{
		{"permit nopass alice\n", "doas_without_password"},
		{"permit nopass alice as root\n", "doas_without_password"},
		{"permit nopass alice as postgres\n", "doas_without_password"},
		{"permit nopass keepenv alice as root cmd ls\n", "doas_without_password"},
		{"permit nopass setenv { A=1 B } alice\n", "doas_without_password"},
		{"permit nopass :wheel\n", "doas_without_password"},
		{"permit nopass ALL\n", "doas_without_password"},
		{"permit nopass #1000\n", "doas_without_password"}, // # starts a comment: the identity is cut off, and the line says nopass''
		// the review's findings: numeric ids, a comment that ends in a backslash, a backslash in a word
		{"permit nopass 1000\n", "doas_without_password"},
		{"permit nopass 1001\n", ""},
		{"permit nopass :10\n", "doas_without_password"},
		{"permit nopass :11\n", ""},
		{"# a comment ending in a backslash \\\npermit nopass alice\n", "doas_without_password"},
		{"permit alice # \\\npermit nopass alice\n", "doas_without_password"},
		{"permit nopass al\\ice\n", "doas_without_password"},
		{"permit al\\ice\n", "doas_unverifiable"},
		{"permit nopass bob cmd /bin/nopass\n", ""},
		{"permit alice cmd /bin/nopass\n", "doas_without_password"},
		{"permit alice nopass\n", "doas_without_password"},
		{"PERMIT NOPASS alice\n", "doas_without_password"},
		{"permit persist alice\n", ""},
		{"permit alice as root\n", ""},
		{"permit nopass bob\n", ""},
		{"permit nopass :other\n", ""},
		{"# permit nopass alice\n", ""},
		{"permit nopass alice # trailing\n", "doas_without_password"},
		{"permit nopass \\\n alice\n", "doas_without_password"},
		{"deny alice\n", ""},
		{"", ""},
		{"include /etc/other\n", "doas_unverifiable"},
		{"permit\n", "doas_unverifiable"},
		{"permit nopass alice wibble\n", "doas_without_password"},
		{"permit nopass setenv alice\n", "doas_without_password"},
		{"permit nopass \"alice\"\n", "doas_without_password"},
	}
	for _, c := range cases {
		got, why := doasJudge(c.conf, a, g)
		if got != c.want {
			t.Errorf("%q: %q (%s)", c.conf, got, why)
		}
	}
}

func fakeDoas(t *testing.T, embedded string) (dir, conf string) {
	t.Helper()
	dir = t.TempDir()
	conf = filepath.Join(dir, "doas.conf")
	os.WriteFile(filepath.Join(dir, "doas"), []byte("\x7fELF\x00"+embedded+"\x00more"), 0o755)
	oldD, oldC, oldCD := doasDirs, doasConfs, doasConfDirs
	doasDirs, doasConfs, doasConfDirs = []string{dir}, []string{conf}, []string{filepath.Join(dir, "doas.d")}
	t.Cleanup(func() { doasDirs, doasConfs, doasConfDirs = oldD, oldC, oldCD })
	return dir, conf
}

func TestDoasRouteReadsTheConfiguration(t *testing.T) {
	a := account{name: "alice"}
	dir, conf := fakeDoas(t, "")
	// doas is installed, its configuration is not found and the binary does not say where it looks: not judged safe
	if got, _ := doasRoute(a, nil); got != "doas_unverifiable" {
		t.Fatalf("no configuration, no path in the binary: %q", got)
	}
	// the binary names its path and nothing is there: doas permits nothing
	other := filepath.Join(dir, "nowhere", "doas.conf")
	fakeDoas(t, other)
	if got, err := doasRoute(a, nil); got != "" {
		t.Fatalf("build path without a file: %q %v", got, err)
	}
	_, conf = fakeDoas(t, "")
	os.WriteFile(conf, []byte("permit persist alice\n"), 0o600)
	if got, err := doasRoute(a, nil); got != "" {
		t.Fatalf("%q %v", got, err)
	}
	os.WriteFile(conf, []byte("permit nopass alice as root\n"), 0o600)
	if got, err := doasRoute(a, nil); got != "doas_without_password" || !strings.Contains(err.Error(), "permit nopass alice as root") {
		t.Fatalf("%q %v", got, err)
	}
	os.Remove(conf)
	os.Mkdir(conf, 0o700) // not a readable file: not judged safe
	if got, _ := doasRoute(a, nil); got != "doas_unverifiable" {
		t.Fatalf("%q", got)
	}
}

func TestDoasConfigurationDirectoryAndBuildPath(t *testing.T) {
	a := account{name: "alice"}
	dir, conf := fakeDoas(t, "")
	os.WriteFile(conf, []byte("permit persist alice\n"), 0o600)
	os.Mkdir(filepath.Join(dir, "doas.d"), 0o700)
	os.WriteFile(filepath.Join(dir, "doas.d", "x.conf"), []byte("permit nopass :wheel\n"), 0o600)
	if got, _ := doasRoute(a, []uint32{}); got != "" {
		t.Fatalf("a group the account is not in: %q", got)
	}
	os.WriteFile(filepath.Join(dir, "doas.d", "x.conf"), []byte("permit nopass alice\n"), 0o600)
	if got, _ := doasRoute(a, nil); got != "doas_without_password" {
		t.Fatalf("doas.d: %q", got)
	}
	// the path the binary was built with
	os.Remove(filepath.Join(dir, "doas.d", "x.conf"))
	built := filepath.Join(dir, "etc-elsewhere", "doas.conf")
	os.Mkdir(filepath.Dir(built), 0o700)
	os.WriteFile(built, []byte("permit nopass alice\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "doas"), []byte("\x7fELF\x00"+built+"\x00"), 0o755)
	if got, _ := doasRoute(a, nil); got != "doas_without_password" {
		t.Fatalf("build path: %q", got)
	}
}

func TestNameSearchSkipsAndDeduplicates(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"sudo", "sudo.ws", "sudoedit", "sudoreplay.ws", "other"} {
		os.WriteFile(filepath.Join(d, n), nil, 0o755)
	}
	os.Symlink("sudo.ws", filepath.Join(d, "sudo-rs"))
	got, _ := findByName([]string{d, d}, "sudo", "sudoedit", "sudoreplay")
	if len(got) != 2 || filepath.Base(got[0]) != "sudo" || filepath.Base(got[1]) != "sudo.ws" {
		t.Fatalf("%v", got)
	}
}

// A real run against the real sudo or sudo-rs in a throwaway root container (it writes /etc/sudoers.d and needs the accounts of the capture script,
// so it only runs when asked). The flavour is RIVETIT_SUDO_FLAVOR=sudo or sudo-rs.
//
//	docker run --rm -e RIVETIT_SUDO_CONTAINER_TEST=1 -e RIVETIT_SUDO_FLAVOR=sudo -v "$PWD":/src -w /src golang:1.27 sh -c \
//	  'apt-get update && apt-get install -y sudo && for u in alice bob carol dave grace heidi ivan; do useradd -m $u; done && go test -run RealSudo ./internal/jobs'
func TestRealSudoInAThrowawayContainer(t *testing.T) {
	flavor := os.Getenv("RIVETIT_SUDO_FLAVOR")
	if os.Getenv("RIVETIT_SUDO_CONTAINER_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("only in a throwaway root container with RIVETIT_SUDO_CONTAINER_TEST=1")
	}
	oldD, oldS := sudoDirs, searchPath
	sudoDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/usr/lib/cargo/bin"}
	t.Cleanup(func() { sudoDirs, searchPath = oldD, oldS })
	conf := "alice ALL=(ALL:ALL) ALL\nbob ALL=(root) NOPASSWD: /usr/bin/apt-get, PASSWD: /bin/ls\nDefaults:carol !authenticate\ncarol ALL=(ALL) /bin/true\n" +
		"Defaults:dave timestamp_type=global\ndave ALL=(ALL) ALL\ngrace ALL=(postgres) NOPASSWD: /usr/bin/psql\nheidi ALL=(root) CWD=/tmp NOPASSWD: ALL\nivan ALL=(root) /bin/ls\n"
	if err := os.WriteFile("/etc/sudoers.d/rivetit-test", []byte(conf), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove("/etc/sudoers.d/rivetit-test") })
	want := map[string]string{"alice": "", "bob": sww, "carol": sww, "dave": glob, "grace": sww, "heidi": sww, "ivan": "", "nobody": ""}
	if flavor == "sudo-rs" {
		// sudo-rs drops the settings it does not know (!authenticate, timestamp_type): those rules are plain password rules for it
		want["carol"], want["dave"] = "", ""
	}
	for u, w := range want {
		if got, err := sudoRoute(account{name: u}, nil); got != w {
			t.Errorf("%s %s: %q (%v), want %q", flavor, u, got, err, w)
		}
	}
}

// The guard is part of establishing the identity: with a fake sudo that grants passwordless root, platformIdentityFor refuses with the sudo cause.
func TestPlatformIdentityRefusesPasswordlessSudo(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.Uid == "0" {
		t.Skip("needs an unprivileged account")
	}
	uid, _ := strconv.Atoi(u.Uid)
	s := consoleSession("2", u.Username, uid)
	if _, err := platformIdentityFor(s); err != nil {
		t.Skipf("this account is refused for another reason: %v", err)
	}
	fakeSudo(t, verSudo, listDefaults+rulesOf("    (ALL : ALL) NOPASSWD: ALL"), 0)
	_, err = platformIdentityFor(s)
	if reason, cause := refusalOf(err); reason != RefusePolicy || cause != sww {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(err.Error(), "NOPASSWD: ALL") {
		t.Fatalf("the log text lacks the rule: %v", err)
	}
	fakeSudo(t, verSudo, "User "+u.Username+" is not allowed to run sudo on host.\n", 1)
	if _, err := platformIdentityFor(s); err != nil {
		t.Fatalf("an account with no sudo rights was refused: %v", err)
	}
}

// A run against the real doas (opendoas) in a throwaway root container. It reads the configuration path out of the installed binary.
func TestRealDoasInAThrowawayContainer(t *testing.T) {
	if os.Getenv("RIVETIT_DOAS_CONTAINER_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("only in a throwaway root container with RIVETIT_DOAS_CONTAINER_TEST=1")
	}
	oldD, oldS, oldC := doasDirs, searchPath, doasConfs
	doasDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/usr/local/bin"}
	doasConfs = []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"}
	t.Cleanup(func() { doasDirs, searchPath, doasConfs = oldD, oldS, oldC })
	a := account{name: "alice", uid: 1000}
	os.Remove("/etc/doas.conf")
	if got, err := doasRoute(a, nil); got != "" {
		t.Fatalf("no configuration where the binary looks: %q %v", got, err)
	}
	for conf, want := range map[string]string{
		"permit persist alice as root\n":   "",
		"permit nopass alice as root\n":    "doas_without_password",
		"permit nopass :wheel\n":           "",
		"permit nopass keepenv :alice\n":   "",
		"permit nopass ALL\n":              "doas_without_password",
		"include x\npermit nopass alice\n": "doas_unverifiable",
	} {
		os.WriteFile("/etc/doas.conf", []byte(conf), 0o600)
		if got, err := doasRoute(a, nil); got != want {
			t.Errorf("%q: %q (%v), want %q", conf, got, err, want)
		}
	}
}

// Prints what the guard says about the accounts named in RIVETIT_GUARD_USERS (comma separated), with the real sudo and doas of a throwaway
// container. It asserts nothing: it is how the table of default installs in docs/rmm/EXECUTION_CONTEXTS.md was made.
func TestGuardForTheAccountsInTheEnvironment(t *testing.T) {
	users := os.Getenv("RIVETIT_GUARD_USERS")
	if users == "" || os.Geteuid() != 0 {
		t.Skip("only in a throwaway root container with RIVETIT_GUARD_USERS")
	}
	oldD, oldDo, oldC, oldS := sudoDirs, doasDirs, doasConfs, searchPath
	sudoDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/lib/cargo/bin"}
	doasDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/usr/local/bin"}
	doasConfs = []string{"/etc/doas.conf"}
	t.Cleanup(func() { sudoDirs, doasDirs, doasConfs, searchPath = oldD, oldDo, oldC, oldS })
	passwdFile, shadowFile = "/etc/passwd", "/etc/shadow"
	for _, u := range strings.Split(users, ",") {
		a := account{name: u}
		if au, err := user.Lookup(u); err == nil {
			a.uid, _ = strconv.Atoi(au.Uid)
		}
		cause, err := passwordlessRootRoute(a, nil)
		t.Logf("GUARD user=%s cause=%q err=%v", u, cause, err)
	}
}

// The four listings of the review (real sudo 1.9.17p2 printed them) go through the whole route, with the rule named in the log.
func TestReviewListingsAreRefusedThroughTheRoute(t *testing.T) {
	for _, rule := range []string{
		`    (root) CWD="/tmp/a b" NOPASSWD: ALL`,
		`    (root) CHROOT="/srv/a b" NOPASSWD: ALL`,
		`    (root) /usr/bin/echo "a, NOPASSWD: /usr/bin/id`,
	} {
		fakeSudo(t, verSudo, listDefaults+rulesOf(rule), 0)
		cause, err := passwordlessRootRoute(account{name: "alice"}, nil)
		if cause != sww || err == nil || !strings.Contains(err.Error(), "NOPASSWD") {
			t.Errorf("%s: %q %v", rule, cause, err)
		}
	}
}

// A mutation test: one NOPASSWD rule with random quotes, backslashes, commas, wraps, options, tags and unicode around it. Whatever the parser makes of it,
// the guard must never let it through.
func TestFuzzNopasswdIsNeverAllowed(t *testing.T) {
	junk := []string{`"`, `\`, `,`, ` `, "\n        ", "\n", `CWD="/tmp/a b" `, `CHROOT=/x `, `TIMEOUT=300 `, `PASSWD: `, `SETENV: `, `NOEXEC: `, "é", "\u0301", "\u200b", "\u202e", "'", `\"`, `, PASSWD: /bin/ls, `, `(root) `, `ALL`, `!`, `#`, `:`, `=`}
	tags := []string{"NOPASSWD:", "nopasswd:", "NOPASSWD :", "!authenticate", "exempt_group=staff"}
	rnd := rand.New(rand.NewSource(1))
	pick := func() string {
		var b strings.Builder
		for n := rnd.Intn(4); n > 0; n-- {
			b.WriteString(junk[rnd.Intn(len(junk))])
		}
		return b.String()
	}
	for i := 0; i < 30000; i++ {
		tag := tags[rnd.Intn(len(tags))]
		var out string
		switch {
		case strings.HasPrefix(tag, "NOPASSWD") || strings.HasPrefix(tag, "nopasswd"):
			out = listDefaults + rulesOf("    ("+pick()+"root) "+pick()+tag+pick()+" "+pick()+"/usr/bin/id"+pick())
		case tag == "!authenticate":
			out = "Matching Defaults entries for alice on host:\n    env_reset, " + pick() + tag + pick() + "\n\n" + rulesOf("    (ALL) ALL")
		default:
			out = "Matching Defaults entries for alice on host:\n    " + pick() + tag + pick() + "\n\n" + rulesOf("    (ALL) ALL")
		}
		if v := parseSudoList(out, []string{"staff", "#50"}); v.cause == "" {
			t.Fatalf("allowed: %q", out)
		}
	}
}

func TestDoasFuzzNopassIsNeverAllowed(t *testing.T) {
	junk := []string{`\`, `"`, `'`, " ", "\t", "{", "}", "#", "\\\n", "é", "\u200b", "setenv { A=1 } ", "keepenv ", "persist ", "as root ", "cmd /bin/ls ", "nolog "}
	rnd := rand.New(rand.NewSource(2))
	pick := func() string {
		var b strings.Builder
		for n := rnd.Intn(3); n > 0; n-- {
			b.WriteString(junk[rnd.Intn(len(junk))])
		}
		return b.String()
	}
	a := account{name: "alice", uid: 1000}
	for i := 0; i < 30000; i++ {
		id := []string{"alice", "1000", ":wheel", ":10", "ALL"}[rnd.Intn(5)]
		conf := pick() + " permit " + pick() + " nopass " + pick() + " " + id + " " + pick() + "\n"
		if c, _ := doasJudge(conf, a, []string{"wheel", "#10"}); c == "" {
			// the only way through is a nopass that real doas does not see: inside a comment
			if !strings.Contains(conf[:strings.Index(conf, "nopass")], "#") {
				t.Fatalf("allowed: %q", conf)
			}
		}
	}
}

func TestEmptyPasswordIsRefused(t *testing.T) {
	dir := t.TempDir()
	pw, sh := filepath.Join(dir, "passwd"), filepath.Join(dir, "shadow")
	oldP, oldS := passwdFile, shadowFile
	passwdFile, shadowFile = pw, sh
	t.Cleanup(func() { passwdFile, shadowFile = oldP, oldS })
	a := account{name: "alice", uid: 1000}
	passwdOK := "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"
	cases := []struct {
		name, passwd, shadow string
		noShadow             bool
		want                 string
	}{
		{"a hash", passwdOK, "alice:$6$abc:19000:0:99999:7:::\n", false, ""},
		{"locked", passwdOK, "alice:!:19000::::::\n", false, ""},
		{"no login", passwdOK, "alice:*:19000::::::\n", false, ""},
		{"empty in shadow", passwdOK, "alice::19000:0:99999:7:::\n", false, "empty_password"},
		{"empty in passwd", "alice::1000:1000::/home/alice:/bin/sh\n", "", true, "empty_password"},
		{"not in shadow (LDAP, SSSD): not judged", passwdOK, "root:$6$x:1::::::\n", false, ""},
		{"no shadow file at all", passwdOK, "", true, ""},
		{"another account's empty password does not count", passwdOK, "bob::1::::::\nalice:$6$x:1::::::\n", false, ""},
	}
	for _, c := range cases {
		os.WriteFile(pw, []byte(c.passwd), 0o600)
		os.Remove(sh)
		if !c.noShadow {
			os.WriteFile(sh, []byte(c.shadow), 0o600)
		}
		if got, err := passwordlessRootRoute(a, nil); got != c.want {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.want)
		}
	}
	// a shadow file that cannot be read is not judged safe (a directory stands in for an unreadable file)
	os.Remove(sh)
	os.Mkdir(sh, 0o700)
	if got, _ := passwordlessRootRoute(a, nil); got != "password_unverifiable" {
		t.Errorf("unreadable shadow: %q", got)
	}
}

// Real doas against the guard, in a throwaway container: for every configuration that the real doas reads as "permit nopass" for alice, the guard must
// refuse. `doas -C file` asks the real parser what it decides for the calling user; the lines are the ones of the review (a numeric id, a comment that
// ends in a backslash, a backslash in a word, a comment before a continuation).
func TestRealDoasAgreesWithTheGuard(t *testing.T) {
	if os.Getenv("RIVETIT_DOAS_CONTAINER_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("only in a throwaway root container with RIVETIT_DOAS_CONTAINER_TEST=1")
	}
	au, err := user.Lookup("alice")
	if err != nil {
		t.Skip("no alice")
	}
	uid, _ := strconv.Atoi(au.Uid)
	a := account{name: "alice", uid: uid}
	groups := []string{"alice", "#" + au.Gid}
	for _, conf := range []string{
		"permit nopass alice\n",
		"permit nopass " + au.Uid + "\n",
		"permit nopass :" + au.Gid + "\n",
		"permit nopass :alice\n",
		"# a comment that ends in a backslash \\\npermit nopass alice\n",
		"permit nopass alice # comment\n",
		"permit nopass \\\n alice\n",
		"permit nopass al\\ice\n",
		"permit nopass \"alice\"\n",
		"permit nopass #" + au.Uid + "\n",
		"permit persist alice\n",
		"permit nopass bob\n",
		"permit nopass keepenv setenv { A=1 } alice as root\n",
	} {
		dir, err := os.MkdirTemp("/tmp", "doasconf")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		os.Chmod(dir, 0o755)
		f := filepath.Join(dir, "doas.conf")
		os.WriteFile(f, []byte(conf), 0o644)
		out, _ := exec.Command("su", "-s", "/bin/sh", "alice", "-c", "doas -C "+f+" true").CombinedOutput()
		real := strings.TrimSpace(string(out))
		cause, why := doasJudge(conf, a, groups)
		t.Logf("conf=%q real doas says %q; guard says %q (%s)", conf, real, cause, why)
		if strings.Contains(real, "nopass") && cause == "" {
			t.Errorf("real doas permits %q without a password and the guard allows it", conf)
		}
	}
}
