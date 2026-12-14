//go:build linux

package jobs

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/session"
)

// fakeSessions is a session source whose list a test controls (and may change while a job runs).
type fakeSessions struct {
	mu   chan struct{}
	list session.List
	err  error
	n    int
}

func newFakeSessions(ss ...session.Session) *fakeSessions {
	f := &fakeSessions{mu: make(chan struct{}, 1), list: session.List{Source: session.SourceLogind, Sessions: ss}}
	f.mu <- struct{}{}
	return f
}

func (f *fakeSessions) Discover() (session.List, error) {
	<-f.mu
	defer func() { f.mu <- struct{}{} }()
	f.n++
	l := f.list
	l.Sessions = append([]session.Session(nil), l.Sessions...)
	return l, f.err
}

func (f *fakeSessions) set(ss ...session.Session) {
	<-f.mu
	f.list.Sessions = ss
	f.mu <- struct{}{}
}

func consoleSession(id, name string, uid int) session.Session {
	return session.Session{ID: id, User: name, UID: uid, State: "active", Active: true, Console: true, Class: session.ClassUser, Type: "wayland", Seat: "seat0", TTY: "tty2", Leader: 4242}
}

func rnd(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// mkUser creates a throw-away local account (root runs only) and removes it with its home when the test ends.
func mkUser(t *testing.T, extra ...string) (string, int, int) {
	t.Helper()
	name := "b2u" + rnd(4)
	args := append(append([]string{"-m", "-s", "/bin/sh"}, extra...), name)
	if out, err := exec.Command("/usr/sbin/useradd", args...).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("/usr/sbin/userdel", "-r", "-f", name).Run() })
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return name, uid, gid
}

// sharedDir is a fresh directory directly under the system temporary folder with the given mode. t.TempDir() is not usable for what a job
// running as another account must reach: its parent is 0700 and the account could not even traverse it (so a permission check would pass for
// the wrong reason).
func sharedDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	d, err := os.MkdirTemp("", "b2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	return d
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run the Go container with -u 0)")
	}
}

// currentUserJob is a signed current_user shell job.
func currentUserJob(t *testing.T, k keys, id, script string, sel *string) api.Job {
	f := baseJob(id, script)
	f["type"] = TypeShell
	f["execution_context"] = ContextCurrentUser
	if sel != nil {
		f["user_session"] = *sel
	}
	return k.signJob(t, f)
}

func cuExec(t *testing.T, k keys, cu *CurrentUser) (*Executor, *fakeReporter) {
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(""), rep) // in-memory job table: these tests are not about durability (no fsync stalls under host load)
	e.Verifier.Contexts = []string{ContextCurrentUser}
	e.Contexts = map[string]ContextRunner{ContextCurrentUser: cu}
	start(t, e)
	return e, rep
}

func lastReportFor(t *testing.T, rep *fakeReporter, id string) api.JobReport {
	t.Helper()
	var last *api.JobReport
	for _, r := range rep.snapshot() {
		if r.JobID == id {
			r := r
			last = &r
		}
	}
	if last == nil {
		t.Fatalf("no report for %s: %+v", id, rep.snapshot())
	}
	return *last
}

func envOf(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && k != "" && !strings.ContainsAny(k, " \t") {
			m[k] = v
		}
	}
	return m
}

// EXEC-B2-2 (root): a current_user job runs as the selected session's user, really: uid, gid and supplementary groups from the account,
// no_new_privs, the user's session environment and home directory, nothing of the agent's environment, and the staged script readable by that
// user only.
func TestCurrentUserJobRunsAsTheSessionUser(t *testing.T) {
	needRoot(t)
	grp := "b2g" + rnd(3)
	if out, err := exec.Command("/usr/sbin/groupadd", grp).CombinedOutput(); err != nil {
		t.Fatalf("groupadd: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("/usr/sbin/groupdel", grp).Run() })
	name, uid, gid := mkUser(t, "-G", grp)
	g, _ := user.LookupGroup(grp)
	// the user's XDG runtime directory with a session bus socket, as logind and the user's dbus would leave them
	rtRoot := sharedDir(t, 0o755)
	old := runtimeRoot
	runtimeRoot = rtRoot
	t.Cleanup(func() { runtimeRoot = old })
	rt := filepath.Join(rtRoot, strconv.Itoa(uid))
	if err := os.Mkdir(rt, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(rt, "bus"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, p := range []string{rt, filepath.Join(rt, "bus")} {
		if err := os.Chown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("RIVETIT_AGENT_STATE_DIR", "/var/lib/rivetit-agent")
	t.Setenv("RIVETIT_SENTINEL_B2", "agent-only")

	k := newKeys(t)
	cu := &CurrentUser{Sessions: newFakeSessions(consoleSession("2", name, uid)), SourcePresent: func() bool { return true }}
	e, rep := cuExec(t, k, cu)
	script := `echo "UID=$(id -u)"; echo "GID=$(id -g)"; echo "GROUPS=$(id -G)"; echo "CWD=$(pwd)"; ` +
		`echo "NNP=$(awk '/^NoNewPrivs/{print $2}' /proc/self/status)"; echo "SCRIPT_OWNER=$(stat -c %u:%a "$0")"; ` +
		`echo "JOBDIR_MODE=$(stat -c %u:%a "$(dirname "$0")")"; echo "TMPDIR_MODE=$(stat -c %u:%a "$TMPDIR")"; env`
	e.Submit([]api.Job{currentUserJob(t, k, "cu-run", script, nil)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-run")
	if r.State != StateSucceeded {
		t.Fatalf("job did not succeed: %+v", r)
	}
	env := envOf(r.Output)
	want := map[string]string{
		"UID": strconv.Itoa(uid), "GID": strconv.Itoa(gid), "NNP": "1",
		"HOME": "/home/" + name, "USER": name, "LOGNAME": name, "CWD": "/home/" + name,
		"XDG_RUNTIME_DIR": rt, "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + filepath.Join(rt, "bus"),
		"XDG_SESSION_ID": "2", "XDG_SESSION_TYPE": "wayland", "XDG_SESSION_CLASS": "user",
		"SCRIPT_OWNER": strconv.Itoa(uid) + ":400", "JOBDIR_MODE": "0:711", "TMPDIR_MODE": strconv.Itoa(uid) + ":700",
		"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	if !strings.Contains(" "+env["GROUPS"]+" ", " "+g.Gid+" ") || strings.Contains(" "+env["GROUPS"]+" ", " 0 ") {
		t.Errorf("supplementary groups %q (want %s, never 0)", env["GROUPS"], g.Gid)
	}
	for _, bad := range []string{"RIVETIT_AGENT_STATE_DIR", "RIVETIT_SENTINEL_B2", "WAYLAND_DISPLAY", "DISPLAY"} {
		if _, ok := env[bad]; ok {
			t.Errorf("%s reached the job", bad)
		}
	}
	if !strings.HasPrefix(env["TMPDIR"], os.TempDir()) || !strings.Contains(env["TMPDIR"], "rivetit-job-") {
		t.Errorf("TMPDIR %q", env["TMPDIR"])
	}
	if _, err := os.Stat(filepath.Dir(env["TMPDIR"])); err == nil {
		t.Errorf("the job directory was not removed")
	}
}

// EXEC-B2-2 (root): the accounts a current_user job must never run as are refused before anything runs: uid 0, a primary or supplementary
// group 0, a session whose user name is not the passwd name of its uid, an account that does not exist.
func TestCurrentUserRefusesRootAndMismatchedAccounts(t *testing.T) {
	needRoot(t)
	plain, uid, _ := mkUser(t)
	rootGroup, uidG, _ := mkUser(t, "-g", "0")
	suppRoot, uidS, _ := mkUser(t, "-G", "root")
	cases := []struct {
		name   string
		s      session.Session
		reason string
		cause  string
	}{
		{"uid 0", consoleSession("1", "root", 0), RefusePolicy, session.CauseRoot},
		{"primary group 0", consoleSession("1", rootGroup, uidG), RefusePolicy, "root_group"},
		{"supplementary group 0", consoleSession("1", suppRoot, uidS), RefusePolicy, "root_group"},
		{"session user is not the passwd name", consoleSession("1", "someone", uid), RefuseIdentityFailed, "account_mismatch"},
		{"no such account", consoleSession("1", "ghost", 59999), RefuseIdentityFailed, "account_unresolved"},
		{"unknown uid", consoleSession("1", plain, -1), RefuseIdentityFailed, "account_unresolved"},
	}
	for _, c := range cases {
		id, err := platformIdentityFor(c.s)
		if err == nil {
			t.Errorf("%s: resolved %+v", c.name, id)
			continue
		}
		if reason, cause := refusalOf(err); reason != c.reason || cause != c.cause {
			t.Errorf("%s: %s/%s, want %s/%s (%v)", c.name, reason, cause, c.reason, c.cause, err)
		}
	}
	if id, err := platformIdentityFor(consoleSession("1", plain, uid)); err != nil || id.UserID != strconv.Itoa(uid) || id.User != plain {
		t.Errorf("a plain account: %+v %v", id, err)
	}
}

// Red team 2026-12-06 (core-agent Medium, root): a member of a root-equivalent group (docker, lxd, incus-admin, libvirt, disk, or the owner group of a root
// daemon's socket) holds root through it; no_new_privs does not stop that, so a current_user job for such an account is refused (policy,
// root_equivalent_group) exactly like gid 0.
func TestCurrentUserRefusesRootEquivalentGroups(t *testing.T) {
	needRoot(t)
	for _, g := range []string{"docker", "lxd", "disk"} {
		if _, err := user.LookupGroup(g); err != nil {
			if out, err := exec.Command("/usr/sbin/groupadd", "-r", g).CombinedOutput(); err != nil {
				t.Fatalf("groupadd %s: %v %s", g, err, out)
			}
			g := g
			t.Cleanup(func() { _ = exec.Command("/usr/sbin/groupdel", g).Run() })
		}
		name, uid, _ := mkUser(t, "-G", g)
		_, err := platformIdentityFor(consoleSession("1", name, uid))
		if err == nil {
			t.Errorf("a member of %q was accepted", g)
			continue
		}
		if reason, cause := refusalOf(err); reason != RefusePolicy || cause != "root_equivalent_group" {
			t.Errorf("%s: %s/%s (%v)", g, reason, cause, err)
		}
	}
	// the group that owns a root daemon's socket counts too, whatever its name
	sock := filepath.Join(sharedDir(t, 0o755), "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if out, err := exec.Command("/usr/sbin/groupadd", "-r", "ctrsock").CombinedOutput(); err != nil {
		t.Fatalf("groupadd: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("/usr/sbin/groupdel", "ctrsock").Run() })
	cg, err := user.LookupGroup("ctrsock")
	if err != nil {
		t.Fatal(err)
	}
	cgid, _ := strconv.Atoi(cg.Gid)
	if err := os.Chown(sock, 0, cgid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		t.Fatal(err)
	}
	old := rootDaemonSockets
	rootDaemonSockets = []string{sock}
	t.Cleanup(func() { rootDaemonSockets = old })
	name, uid, _ := mkUser(t, "-G", "ctrsock")
	if _, err := platformIdentityFor(consoleSession("1", name, uid)); err == nil {
		t.Errorf("a member of the socket's group was accepted")
	} else if reason, cause := refusalOf(err); reason != RefusePolicy || cause != "root_equivalent_group" {
		t.Errorf("socket group: %s/%s", reason, cause)
	}
	// an ordinary supplementary group is fine
	if _, err := user.LookupGroup("daemon"); err == nil {
		name, uid, _ := mkUser(t, "-G", "daemon")
		if id, err := platformIdentityFor(consoleSession("1", name, uid)); err != nil || id == nil {
			t.Errorf("an ordinary group was refused: %v", err)
		}
	}
}

// ownIdentity is the test process's own account as a current_user identity (no setgroups: an unprivileged test cannot), so the launch path
// (environment, staging, no_new_privs, tree kill, session watch) is exercised without root.
func ownIdentity(t *testing.T) func(session.Session) (*Identity, error) {
	return func(s session.Session) (*Identity, error) {
		home := t.TempDir()
		u := strconv.Itoa(os.Getuid())
		return &Identity{
			User: "self", UserID: u, Dir: home,
			Env:  []string{"PATH=/usr/bin:/bin", "HOME=" + home, "USER=self"},
			plat: platformIdentity{uid: uint32(os.Getuid()), gid: uint32(os.Getgid()), noSetGroups: true},
		}, nil
	}
}

// EXEC-B2-2 (any account): the launch path of a current_user job without root. Environment replaced (no agent variable), the identity's
// working directory, TMPDIR in the staged job directory, no_new_privs, and what the job left running is killed when it ends.
func TestCurrentUserLaunchPathUnprivileged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("covered by TestCurrentUserJobRunsAsTheSessionUser as root")
	}
	t.Setenv("RIVETIT_SENTINEL_B2", "agent-only")
	k := newKeys(t)
	cu := &CurrentUser{Sessions: newFakeSessions(consoleSession("2", "self", os.Getuid())), SourcePresent: func() bool { return true }, identity: ownIdentity(t)}
	e, rep := cuExec(t, k, cu)
	pidFile := filepath.Join(t.TempDir(), "bg.pid")
	script := `sleep 300 & echo $! > '` + pidFile + `'; echo "CWD=$(pwd)"; echo "NNP=$(awk '/^NoNewPrivs/{print $2}' /proc/self/status)"; env`
	e.Submit([]api.Job{currentUserJob(t, k, "cu-unpriv", script, nil)})
	waitIdle(t, e)
	r := lastReportFor(t, rep, "cu-unpriv")
	if r.State != StateSucceeded {
		t.Fatalf("%+v", r)
	}
	env := envOf(r.Output)
	if env["NNP"] != "1" || env["USER"] != "self" || !strings.Contains(env["TMPDIR"], "rivetit-job-") || env["CWD"] != env["HOME"] {
		t.Errorf("environment: %+v", env)
	}
	if _, ok := env["RIVETIT_SENTINEL_B2"]; ok {
		t.Error("the agent's environment reached the job")
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("a process the current_user job left running survived the job")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Round 2 (code review, Low): microk8s is root-equivalent, and a gid with no resolvable name is refused rather than allowed (no root needed).
func TestRootEquivalentGroupFailsClosedAndKnowsMicrok8s(t *testing.T) {
	if !rootEquivalentGroupNames["microk8s"] {
		t.Errorf("microk8s is not in the deny-list")
	}
	if got := rootEquivalentGroup([]uint32{61999}); got != "group_name_unresolved" {
		t.Errorf("a gid without a name: %q, want its own cause group_name_unresolved (not root_equivalent_group)", got)
	}
	if rootEquivalentGroup(nil) != "" {
		t.Errorf("no groups at all must not be refused")
	}
}
