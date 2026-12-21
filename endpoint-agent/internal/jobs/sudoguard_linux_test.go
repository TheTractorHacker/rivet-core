//go:build linux

package jobs

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// No test in this package may run the real sudo or read the real doas.conf: they are switched off here and each test sets its own fake.
func init() {
	sudoPaths, doasPaths, doasConfs = nil, nil, nil
}

const listDefaults = "Matching Defaults entries for alice on host:\n    env_reset, mail_badpass, secure_path=/usr/bin\n\n"

func rulesOf(lines ...string) string {
	return "User alice may run the following commands on host:\n" + strings.Join(lines, "\n") + "\n"
}

func TestParseSudoList(t *testing.T) {
	cases := []struct {
		name         string
		out          string
		groups       []string
		root, nopass bool
		global       bool
		unparsed     bool
	}{
		{"all with password", listDefaults + rulesOf("    (ALL : ALL) ALL"), nil, true, false, false, false},
		{"all nopasswd", listDefaults + rulesOf("    (ALL : ALL) NOPASSWD: ALL"), nil, true, true, false, false},
		{"single command nopasswd", listDefaults + rulesOf("    (root) NOPASSWD: /usr/bin/apt-get"), nil, true, true, false, false},
		{"mixed tags, nopasswd only on the second", listDefaults + rulesOf("    (root) PASSWD: /bin/ls, NOPASSWD: /bin/true"), nil, true, true, false, false},
		{"passwd resets", listDefaults + rulesOf("    (root) NOPASSWD: /bin/true, PASSWD: /bin/ls"), nil, true, true, false, false},
		{"other target user, no password", listDefaults + rulesOf("    (postgres) NOPASSWD: /usr/bin/psql"), nil, false, false, false, false},
		{"all except root is still counted", listDefaults + rulesOf("    (ALL, !root) NOPASSWD: ALL"), nil, true, true, false, false},
		{"uid 0", listDefaults + rulesOf("    (#0) NOPASSWD: /bin/x"), nil, true, true, false, false},
		{"group only", listDefaults + rulesOf("    ( : staff) NOPASSWD: /bin/x"), nil, false, false, false, false},
		{"wrapped command list", listDefaults + rulesOf("    (root) NOPASSWD: /bin/a, /bin/b,", "        /bin/c"), nil, true, true, false, false},
		{"authenticate off", "Matching Defaults entries for alice on host:\n    env_reset, !authenticate\n\n" + rulesOf("    (ALL) ALL"), nil, true, true, false, false},
		{"authenticate off, then on again", "Matching Defaults entries for alice on host:\n    !authenticate, authenticate\n\n" + rulesOf("    (ALL) ALL"), nil, true, false, false, false},
		{"command-specific !authenticate", "Matching Defaults entries for alice on host:\n    env_reset\n\nRunas and Command-specific defaults for alice:\n    Defaults!/bin/x !authenticate\n\n" + rulesOf("    (ALL) /bin/x"), nil, true, true, false, false},
		{"exempt_group, member", "Matching Defaults entries for alice on host:\n    exempt_group=staff\n\n" + rulesOf("    (ALL) ALL"), []string{"staff"}, true, true, false, false},
		{"exempt_group, not a member", "Matching Defaults entries for alice on host:\n    exempt_group=staff\n\n" + rulesOf("    (ALL) ALL"), []string{"users"}, true, false, false, false},
		{"timestamp_type=global", "Matching Defaults entries for alice on host:\n    timestamp_type=global\n\n" + rulesOf("    (ALL) ALL"), nil, true, false, true, false},
		{"!tty_tickets is global", "Matching Defaults entries for alice on host:\n    !tty_tickets\n\n" + rulesOf("    (ALL) ALL"), nil, true, false, true, false},
		{"timestamp_type=tty", "Matching Defaults entries for alice on host:\n    timestamp_type=tty\n\n" + rulesOf("    (ALL) ALL"), nil, true, false, false, false},
		{"unknown heading", "Sudoers entry:\n    RunAsUsers: root\n", nil, false, false, false, true},
		{"a line that is not a rule", listDefaults + rulesOf("    something odd"), nil, false, false, false, true},
	}
	for _, c := range cases {
		v := parseSudoList(c.out, c.groups)
		if v.rootRules != c.root || v.passwordless != c.nopass || v.globalTimestamp != c.global || v.unparsed != c.unparsed {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	if v := parseSudoList("User alice is not allowed to run sudo on host.\n", nil); !v.noRights {
		t.Errorf("%+v", v)
	}
}

// fakeSudo installs a stand-in for sudo (never the real one) that prints the given listing for -l and the given line for -V.
func fakeSudo(t *testing.T, list string, status int, tsLine string) {
	t.Helper()
	d := t.TempDir()
	lf := filepath.Join(d, "list")
	os.WriteFile(lf, []byte(list), 0o600)
	script := "#!/bin/sh\ncase \"$*\" in\n*-V*) printf '%s\\n' " + shq("Sudo version 1.9.9") + " " + shq(tsLine) + "; exit 0;;\n*-l*-U*) cat " + lf + "; exit " + strconv.Itoa(status) + ";;\nesac\nexit 2\n"
	p := filepath.Join(d, "sudo")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	oldP, oldT := sudoPaths, sudoTrustAny
	sudoPaths, sudoTrustAny = []string{p}, true
	t.Cleanup(func() { sudoPaths, sudoTrustAny = oldP, oldT })
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func TestSudoRouteDecisions(t *testing.T) {
	a := account{name: "alice", uid: 1000, gid: 1000}
	tty := "Type of authentication timestamp record: tty"
	cases := []struct {
		name   string
		list   string
		status int
		ts     string
		want   string
	}{
		{"no sudo rights at all", "User alice is not allowed to run sudo on host.\n", 1, tty, ""},
		{"in the sudo group, password required", listDefaults + rulesOf("    (ALL : ALL) ALL"), 0, tty, ""},
		{"passwordless everything", listDefaults + rulesOf("    (ALL : ALL) NOPASSWD: ALL"), 0, tty, "sudo_without_password"},
		{"passwordless for one command", listDefaults + rulesOf("    (root) NOPASSWD: /usr/bin/systemctl"), 0, tty, "sudo_without_password"},
		{"!authenticate", "Matching Defaults entries for alice on host:\n    !authenticate\n\n" + rulesOf("    (ALL) ALL"), 0, tty, "sudo_without_password"},
		{"global timestamps from the listing", "Matching Defaults entries for alice on host:\n    timestamp_type=global\n\n" + rulesOf("    (ALL) ALL"), 0, tty, "sudo_timestamp_global"},
		{"global timestamps compiled in", listDefaults + rulesOf("    (ALL) ALL"), 0, "Type of authentication timestamp record: global", "sudo_timestamp_global"},
		{"timestamp type cannot be read", listDefaults + rulesOf("    (ALL) ALL"), 0, "nothing useful", "sudo_unverifiable"},
		{"rules for another user only", listDefaults + rulesOf("    (postgres) /usr/bin/psql"), 0, "nothing useful", ""},
		{"sudo fails", "sudo: unable to resolve host\n", 1, tty, "sudo_unverifiable"},
		{"garbage", "hello\n", 0, tty, "sudo_unverifiable"},
	}
	for _, c := range cases {
		fakeSudo(t, c.list, c.status, c.ts)
		if got := sudoRoute(a, nil); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNoSudoInstalledCarriesOn(t *testing.T) {
	if got := passwordlessRootRoute(account{name: "alice"}, nil); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestSudoThatCannotBeAskedIsNotJudgedSafe(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "sudo")
	os.WriteFile(p, []byte("#!/bin/sh\nsleep 30\n"), 0o755)
	oldP, oldT := sudoPaths, sudoTrustAny
	sudoPaths, sudoTrustAny = []string{p}, false // not root-owned: not trusted
	defer func() { sudoPaths, sudoTrustAny = oldP, oldT }()
	if got := sudoRoute(account{name: "alice"}, nil); got != "sudo_unverifiable" {
		t.Fatalf("%q", got)
	}
}

func TestDoasNoPass(t *testing.T) {
	cases := []struct {
		conf string
		want bool
	}{
		{"permit nopass alice\n", true},
		{"permit nopass alice as root\n", true},
		{"permit nopass keepenv alice as root cmd ls\n", true},
		{"permit persist alice\n", false},
		{"permit nopass bob\n", false},
		{"permit nopass :wheel\n", true},
		{"permit nopass :other\n", false},
		{"permit nopass alice as postgres\n", false},
		{"# permit nopass alice\n", false},
		{"permit nopass setenv { A=1 } alice\n", true},
	}
	for _, c := range cases {
		got := doasNoPass(c.conf, "alice", []string{"wheel"})
		if got != c.want {
			t.Errorf("%q: %v", c.conf, got)
		}
	}
}

func TestDoasRouteReadsTheConfiguration(t *testing.T) {
	d := t.TempDir()
	bin := filepath.Join(d, "doas")
	os.WriteFile(bin, []byte("x"), 0o755)
	conf := filepath.Join(d, "doas.conf")
	oldB, oldC := doasPaths, doasConfs
	doasPaths, doasConfs = []string{bin}, []string{conf}
	defer func() { doasPaths, doasConfs = oldB, oldC }()
	a := account{name: "alice"}
	if got := doasRoute(a, nil); got != "" {
		t.Fatalf("no configuration: %q", got)
	}
	os.WriteFile(conf, []byte("permit persist alice\n"), 0o600)
	if got := doasRoute(a, nil); got != "" {
		t.Fatalf("%q", got)
	}
	os.WriteFile(conf, []byte("permit nopass alice as root\n"), 0o600)
	if got := doasRoute(a, nil); got != "doas_without_password" {
		t.Fatalf("%q", got)
	}
	os.Remove(conf)
	os.Mkdir(conf, 0o700) // unreadable as a file: not judged safe
	if got := doasRoute(a, nil); got != "sudo_unverifiable" {
		t.Fatalf("%q", got)
	}
}

// A run against the real sudo in a throwaway root container (it writes /etc/sudoers.d and adds users, so it only runs when asked):
//
//	docker run --rm -e RIVETIT_SUDO_CONTAINER_TEST=1 -v "$PWD":/src -w /src golang:1.27 sh -c 'apt-get update && apt-get install -y sudo && go test -run RealSudo ./internal/jobs'
func TestRealSudoInAThrowawayContainer(t *testing.T) {
	if os.Getenv("RIVETIT_SUDO_CONTAINER_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("only in a throwaway root container with RIVETIT_SUDO_CONTAINER_TEST=1")
	}
	oldP, oldD := sudoPaths, doasPaths
	sudoPaths = []string{"/usr/bin/sudo"}
	t.Cleanup(func() { sudoPaths, doasPaths = oldP, oldD })
	conf := "alice ALL=(ALL:ALL) ALL\nbob ALL=(root) NOPASSWD: /usr/bin/apt-get, PASSWD: /bin/ls\nDefaults:carol !authenticate\ncarol ALL=(ALL) /bin/true\n" +
		"Defaults:dave timestamp_type=global\ndave ALL=(ALL) ALL\ngrace ALL=(postgres) NOPASSWD: /usr/bin/psql\n"
	if err := os.WriteFile("/etc/sudoers.d/rivetit-test", []byte(conf), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove("/etc/sudoers.d/rivetit-test") })
	for u, want := range map[string]string{"alice": "", "bob": "sudo_without_password", "carol": "sudo_without_password", "dave": "sudo_timestamp_global", "grace": "", "nobody": ""} {
		if got := sudoRoute(account{name: u}, nil); got != want {
			t.Errorf("%s: %q, want %q", u, got, want)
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
	fakeSudo(t, listDefaults+rulesOf("    (ALL : ALL) NOPASSWD: ALL"), 0, "Type of authentication timestamp record: tty")
	_, err = platformIdentityFor(s)
	if reason, cause := refusalOf(err); reason != RefusePolicy || cause != "sudo_without_password" {
		t.Fatalf("%v", err)
	}
	fakeSudo(t, "User "+u.Username+" is not allowed to run sudo on host.\n", 1, "")
	if _, err := platformIdentityFor(s); err != nil {
		t.Fatalf("an account with no sudo rights was refused: %v", err)
	}
}
