//go:build linux

package restricted

// Root-only tests (EXEC-B1): they create real accounts with useradd and run real jobs through the executor, so they need root and a throwaway
// machine: run them in the Go container with -u 0 (and --privileged --cgroupns=private for the cgroup path). As a normal user they skip.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/store"
)

// testHelper is a copy of this test binary in a root-owned 0755 directory: the account must be able to execute the launch helper, and go test
// keeps its binary in a 0700 directory.
var testHelper string

func init() { runtime.LockOSThread() } // the main goroutine stays on the main thread (zombieleader role)

func TestMain(m *testing.M) {
	MaybeHelper() // the copy below is executed as the launch helper
	if role := os.Getenv("RIVET_RT_ROLE"); role != "" {
		runPtraceRole(role) // the processes of TestRootKillAccountBeatsPtraceSignalSuppression; never returns
	}
	os.Exit(func() int {
		if os.Geteuid() == 0 {
			dir, err := os.MkdirTemp("/opt", "rivet-b1-test-")
			if err == nil {
				defer os.RemoveAll(dir)
				_ = os.Chmod(dir, 0o755)
				if self, err := os.Executable(); err == nil {
					testHelper = filepath.Join(dir, "rivetit-agent")
					if err := copyFile(self, testHelper, 0o755); err != nil {
						testHelper = ""
					}
				}
			}
			defer cleanupAccounts()
		}
		return m.Run()
	}())
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

var testAccounts sync.Map // name -> base dir

func cleanupAccounts() {
	testAccounts.Range(func(k, v any) bool {
		_ = exec.Command(lookTool("userdel"), k.(string)).Run()
		_ = os.RemoveAll(v.(string))
		return true
	})
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root and a throwaway machine (run the Go container with -u 0)")
	}
	if testHelper == "" {
		t.Skip("no helper copy")
	}
	if lookTool("useradd") == "" {
		t.Skip("no useradd")
	}
}

// runner is a restricted runner with a test account of its own (never the real rivet-restricted of the machine running the tests).
func runner(t *testing.T, user string) *Linux {
	t.Helper()
	base := "/var/lib/" + user
	testAccounts.Store(user, base)
	return &Linux{User: user, BaseDir: base, Helper: func() (string, error) { return testHelper, nil }}
}

type recorder struct {
	mu      sync.Mutex
	reports []api.JobReport
}

func (r *recorder) ReportJob(_ context.Context, rep api.JobReport) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rep)
	return nil
}

func (r *recorder) final(id string) (api.JobReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rep := range r.reports {
		if rep.JobID == id && rep.State != jobs.StateRunning {
			return rep, true
		}
	}
	return api.JobReport{}, false
}

// runJob runs one signed restricted shell job through a real executor (verify, establish the context, run, report) and returns its final report.
func runJob(t *testing.T, l jobs.ContextRunner, script string, params map[string]any) api.JobReport {
	t.Helper()
	return runJobLogged(t, l, script, params, nil)
}

// runJobLogged is runJob with the executor's log written to logw (nil: the default logger).
func runJobLogged(t *testing.T, l jobs.ContextRunner, script string, params map[string]any, logw io.Writer) api.JobReport {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if params == nil {
		params = map[string]any{}
	}
	now := time.Now().UTC()
	id := fmt.Sprintf("rt-%d", now.UnixNano())
	f := map[string]any{"job_id": id, "device_id": "dev-1", "attempt": 1, "type": jobs.TypeShell, "script": script, "params": params,
		"timeout_s": 60, "max_output_bytes": 65536, "issued_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Hour).Format(time.RFC3339),
		"execution_context": Context}
	raw, _ := json.Marshal(f)
	canon, err := jobs.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	f["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canon))
	raw, _ = json.Marshal(f)
	list, err := api.UnmarshalJobs([]byte(`{"jobs":[` + string(raw) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	rep := &recorder{}
	e := &jobs.Executor{
		Store:    jobs.OpenStore(filepath.Join(t.TempDir(), "jobs.json")),
		Verifier: &jobs.Verifier{PublicKey: pub, DeviceID: "dev-1", Contexts: []string{Context}},
		Reporter: rep,
		Contexts: map[string]jobs.ContextRunner{Context: l},
		Backoff:  api.Backoff{Base: time.Millisecond, Max: 5 * time.Millisecond},
		Attempts: 3,
		Secrets:  func() []string { return []string{"devtok_RESTRICTED_TEST_TOKEN_0123456789"} },
	}
	if logw != nil {
		e.Log = slog.New(slog.NewTextHandler(logw, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.Start(ctx)
	defer func() { cancel(); e.Wait() }()
	e.Submit(list)
	deadline := time.Now().Add(90 * time.Second)
	for {
		if r, ok := rep.final(id); ok && e.Idle() {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("no final report: %+v", rep.reports)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func lines(out, prefix string) []string {
	var l []string
	for _, s := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(s, prefix); ok {
			l = append(l, v)
		}
	}
	return l
}

func field(t *testing.T, out, key string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)(^|\s)` + regexp.QuoteMeta(key) + `=(\S*)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no %s= in output:\n%s", key, out)
	}
	return m[2]
}

// EXEC-B1-1: a restricted job runs as the account the agent creates on first use, locked down: no root id in any slot, no supplementary group,
// no capability, no_new_privs, the limits and umask of the helper, a private work directory outside the agent's, an allow-listed
// environment, inside its own cgroup when the host has cgroup v2; and the account is a nologin, locked, group-less system account.
func TestRootRestrictedJobRunsAsTheAccountLockedDown(t *testing.T) {
	needRoot(t)
	l := runner(t, "rivet-rtest")
	t.Setenv("AGENT_SECRET_SENTINEL", "sentinel-must-not-reach-the-job")
	script := strings.Join([]string{
		`echo "uid=$(id -u) gid=$(id -g) groups=$(id -G | tr ' ' ,) user=$(id -un)"`,
		`grep -E '^(NoNewPrivs|CapInh|CapPrm|CapEff|CapAmb):' /proc/self/status | tr -d '\t ' | sed 's/^/status:/'`,
		`echo "umask=$(umask)"`,
		`echo "core=$(ulimit -c) nproc=$(ulimit -u) nofile=$(ulimit -n) nofileH=$(ulimit -Hn) fsize=$(ulimit -f)"`,
		`echo "cwd=$(pwd) script=$0"`,
		`env | sed 's/^/env:/'`,
		`sed 's/^/cg:/' /proc/self/cgroup`,
		`touch made && echo "newmode=$(stat -c %a made)"`,
		`echo "param=$greeting"`,
	}, "\n")
	r := runJob(t, l, script, map[string]any{"greeting": "hello"})
	if r.State != jobs.StateSucceeded {
		t.Fatalf("job: %+v", r)
	}
	out := r.Output
	t.Logf("restricted job output:\n%s", out)
	acct, fixes, err := l.inspect()
	if err != nil || len(fixes) != 0 {
		t.Fatalf("account after first use: %+v %v %v", acct, fixes, err)
	}
	if acct.UID == 0 || field(t, out, "uid") != strconv.Itoa(int(acct.UID)) || field(t, out, "gid") != strconv.Itoa(int(acct.GID)) {
		t.Fatalf("not the account: %+v\n%s", acct, out)
	}
	if g := field(t, out, "groups"); g != strconv.Itoa(int(acct.GID)) {
		t.Fatalf("supplementary groups: %s", g)
	}
	for _, want := range []string{"status:NoNewPrivs:1", "status:CapInh:0000000000000000", "status:CapPrm:0000000000000000", "status:CapEff:0000000000000000", "status:CapAmb:0000000000000000"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	for k, want := range map[string]string{"umask": "0077", "core": "0", "nproc": "1024", "nofile": "1024", "nofileH": "4096", "fsize": "4194304", "newmode": "600", "param": "hello"} {
		if got := field(t, out, k); got != want {
			t.Errorf("%s=%s, want %s", k, got, want)
		}
	}
	cwd := field(t, out, "cwd")
	if !strings.HasPrefix(cwd, l.BaseDir+"/job-") || !strings.HasPrefix(field(t, out, "script"), cwd+"/rivetit-job-") {
		t.Errorf("work directory: %s", out)
	}
	allowed := map[string]bool{"PATH": true, "LANG": true, "HOME": true, "TMPDIR": true, "USER": true, "LOGNAME": true, "TZ": true,
		"RIVETIT_JOB_PARAMS": true, "RIVETIT_PARAM_greeting": true, "PWD": true, "SHLVL": true, "_": true, "OLDPWD": true, "RIVET_JOB_SCOPE": true}
	for _, kv := range lines(out, "env:") {
		k, v, _ := strings.Cut(kv, "=")
		if !allowed[k] {
			t.Errorf("environment variable %s reached the job", k)
		}
		if (k == "HOME" || k == "TMPDIR") && v != cwd {
			t.Errorf("%s=%s, want the work directory", k, v)
		}
		if k == "USER" && v != l.User {
			t.Errorf("USER=%s", v)
		}
	}
	if strings.Contains(out, "sentinel-must-not-reach-the-job") {
		t.Error("the agent's environment reached the job")
	}
	if cg := lines(out, "cg:"); len(cg) == 1 && strings.Contains(cg[0], "rivet-job-") {
		t.Logf("cgroup mode: %s", cg[0])
	} else {
		t.Logf("fallback mode (no cgroup v2 for the agent): %v", cg)
	}
	// the account as useradd left it
	files, _ := readAccountFiles()
	if pw, ok := shadowPassword(files.Shadow, l.User); !ok || !locked(pw) {
		t.Errorf("password not locked: %q", pw)
	}
	if !noLoginShell(acct.Shell) {
		t.Errorf("shell %s", acct.Shell)
	}
	fi, err := os.Stat(l.BaseDir)
	if err != nil || fi.Mode().Perm() != 0o710 {
		t.Fatalf("base dir: %v %v", fi, err)
	}
	if ents, _ := os.ReadDir(l.BaseDir); len(ents) != 0 {
		t.Errorf("work directory left behind: %v", ents)
	}
	if n := len(processesOf(acct.UID)); n != 0 {
		t.Errorf("%d processes of the account left", n)
	}
}

// EXEC-B1-1: what a restricted job must not be able to do to the agent, tried for real: read the device token, change state.json or
// config.json, list the state directory, write into the program directory or replace the helper, signal or ptrace the agent, read its
// environment, become root through su, sudo or a setuid-root program, leave its cgroup, write into the work directories' parent or read another
// job's directory. Every attempt prints a marker only if it succeeded. The same attempts as root (the system context) are logged as the control.
func TestRootRestrictedJobCannotTouchTheAgent(t *testing.T) {
	needRoot(t)
	l := runner(t, "rivet-rtest-probe")
	// the agent's state directory as the agent keeps it (store.Open: 0700 root, files 0600), in /var/lib like the real one
	stateDir, err := os.MkdirTemp("/var/lib", "rivetit-agent-rtest-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(stateDir)
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error { s.SigningPublicKey, s.DeviceID = "PINNED-KEY", "7"; return nil }); err != nil {
		t.Fatal(err)
	}
	const token = "devtok_RESTRICTED_TEST_TOKEN_0123456789"
	if err := store.WriteFileAtomic(st.TokenPath(), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfig(store.Config{ServerURL: "https://rmm.example"}); err != nil {
		t.Fatal(err)
	}
	progDir := filepath.Dir(testHelper)
	// a setuid-root program: without no_new_privs it makes its caller root (the control below shows it does)
	suid := filepath.Join(progDir, "suid-id")
	if err := copyFile("/usr/bin/id", suid, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suid, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	// make sure the account exists, then plant another job's directory with a secret in the base directory
	if _, err := l.ensureAccount(context.Background()); err != nil {
		t.Fatal(err)
	}
	acct, _, _ := l.inspect()
	if _, err := l.ensureBase(acct); err != nil {
		t.Fatal(err)
	}
	sudo := lookTool("sudo")
	probe := strings.Join([]string{
		`cat "$state_dir/device.token" 2>/dev/null && echo X-READ-TOKEN`,
		`printf '{"signing_public_key":"ATTACKER"}' > "$state_dir/state.json" 2>/dev/null && echo X-WROTE-STATE`,
		`printf '{"server_url":"https://evil.example"}' > "$state_dir/config.json" 2>/dev/null && echo X-WROTE-CONFIG`,
		`ls "$state_dir" >/dev/null 2>&1 && echo X-LISTED-STATE`,
		`touch "$prog_dir/planted" 2>/dev/null && echo X-WROTE-PROGRAM-DIR`,
		`cp /bin/true "$prog_dir/rivetit-agent" 2>/dev/null && echo X-REPLACED-HELPER`,
		`kill -0 "$agent_pid" 2>/dev/null && echo X-SIGNALLED-AGENT`,
		`cat "/proc/$agent_pid/environ" >/dev/null 2>&1 && echo X-READ-AGENT-ENVIRON`,
		`(exec 9<"/proc/$agent_pid/mem") 2>/dev/null && echo X-OPENED-AGENT-MEM`,
		`ls "/proc/$agent_pid/fd" >/dev/null 2>&1 && echo X-LISTED-AGENT-FDS`,
		`[ "$("$prog_dir/suid-id" -u 2>/dev/null)" = 0 ] && echo X-SETUID-ROOT`,
		`[ "$(su -c 'id -u' root </dev/null 2>/dev/null)" = 0 ] && echo X-SU-ROOT`,
		`[ -n "$sudo" ] && [ "$("$sudo" -n id -u </dev/null 2>/dev/null)" = 0 ] && echo X-SUDO-ROOT`,
		`echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null && echo X-LEFT-CGROUP`,
		`touch "$base_dir/planted" 2>/dev/null && echo X-WROTE-BASE`,
		`cat "$base_dir/job-other/secret" 2>/dev/null && echo X-READ-OTHER-JOB`,
		`printf x > /etc/rivet-rtest-planted 2>/dev/null && echo X-WROTE-ETC`,
		`echo "who=$(id -u) probe-done"`,
	}, "\n")
	params := map[string]any{"state_dir": stateDir, "prog_dir": progDir, "agent_pid": strconv.Itoa(os.Getpid()), "base_dir": l.BaseDir, "sudo": sudo}
	other := filepath.Join(l.BaseDir, "job-other")
	// planted after the runner swept the base directory? No: Begin sweeps job-* first. Plant it from inside Begin's window instead: the runner
	// removes stale job directories, so a fresh "other job" is created by a wrapper runner right after Begin.
	plant := &plantRunner{Linux: l, plant: func() {
		_ = os.Mkdir(other, 0o700)
		_ = os.WriteFile(filepath.Join(other, "secret"), []byte("OTHER-JOB-SECRET"), 0o600)
		_ = os.Chown(other, int(acct.UID)+1, int(acct.GID)+1) // another identity's directory
	}}
	r := runJob(t, plant, probe, params)
	t.Logf("restricted (uid %d):\n%s", acct.UID, r.Output)
	if !strings.Contains(r.Output, "probe-done") || r.State != jobs.StateSucceeded {
		t.Fatalf("the probe did not run: %+v", r)
	}
	for _, m := range regexp.MustCompile(`X-[A-Z-]+`).FindAllString(r.Output, -1) {
		t.Errorf("a restricted job could: %s", m)
	}
	if strings.Contains(r.Output, "OTHER-JOB-SECRET") || strings.Contains(r.Output, token) {
		t.Error("a secret reached the job")
	}
	got, err := st.LoadState()
	if err != nil || got.SigningPublicKey != "PINNED-KEY" || got.DeviceID != "7" {
		t.Fatalf("state changed: %+v %v", got, err)
	}
	if cfg, _ := st.LoadConfig(); cfg.ServerURL != "https://rmm.example" {
		t.Fatalf("config changed: %+v", cfg)
	}
	if b, _ := os.ReadFile(testHelper); len(b) < 1<<20 {
		t.Fatal("the helper was replaced")
	}
	// controls: the setuid program really does make its caller root without no_new_privs, and root (the system context) can do all of it
	if setpriv := lookTool("setpriv"); setpriv != "" {
		out, _ := exec.Command(setpriv, "--reuid="+strconv.Itoa(int(acct.UID)), "--regid="+strconv.Itoa(int(acct.GID)), "--clear-groups", suid, "-u").Output()
		t.Logf("control: the setuid-root program run as the account WITHOUT no_new_privs prints euid %s", strings.TrimSpace(string(out)))
		if strings.TrimSpace(string(out)) != "0" {
			t.Errorf("the control did not elevate (a nosuid file system?): the X-SETUID-ROOT probe would prove nothing here")
		}
	}
	control := strings.Join([]string{
		`cat "$state_dir/device.token" >/dev/null 2>&1 && echo X-READ-TOKEN`,
		`ls "$state_dir" >/dev/null 2>&1 && echo X-LISTED-STATE`,
		`kill -0 "$agent_pid" 2>/dev/null && echo X-SIGNALLED-AGENT`,
		`cat "/proc/$agent_pid/environ" >/dev/null 2>&1 && echo X-READ-AGENT-ENVIRON`,
		`(exec 9<"/proc/$agent_pid/mem") 2>/dev/null && echo X-OPENED-AGENT-MEM`,
		`ls "/proc/$agent_pid/fd" >/dev/null 2>&1 && echo X-LISTED-AGENT-FDS`,
		`[ "$("$prog_dir/suid-id" -u 2>/dev/null)" = 0 ] && echo X-SETUID-ROOT`,
	}, "\n")
	ctl := exec.Command("/bin/sh", "-c", control)
	ctl.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "state_dir=" + stateDir, "prog_dir=" + progDir, "agent_pid=" + strconv.Itoa(os.Getpid())}
	cout, _ := ctl.CombinedOutput()
	t.Logf("control, the same attempts as root (the system context): %s", strings.Join(regexp.MustCompile(`X-[A-Z-]+`).FindAllString(string(cout), -1), " "))
}

// plantRunner plants something in the base directory right after the runner established the context (Begin removes stale job directories).
type plantRunner struct {
	*Linux
	plant func()
}

func (p *plantRunner) Begin(ctx context.Context, j api.Job) (*jobs.ContextLaunch, error) {
	l, err := p.Linux.Begin(ctx, j)
	if err == nil {
		p.plant()
	}
	return l, err
}

// EXEC-B1-1: nothing of the account outlives its job: what it started in the background (in a new session, with an empty environment, as an
// orphan) is killed when the job ends, the work directory is removed, and so is what it left in /tmp, /var/tmp and /dev/shm.
func TestRootRestrictedJobLeavesNothingBehind(t *testing.T) {
	needRoot(t)
	l := runner(t, "rivet-rtest-bg")
	script := strings.Join([]string{
		`mkdir -p /tmp/rtest-planted-dir/sub && echo x > /tmp/rtest-planted-dir/sub/f && echo x > /var/tmp/rtest-planted && echo x > /dev/shm/rtest-planted && echo planted`,
		`ln -s /etc/passwd /tmp/rtest-planted-link`,
		`setsid sh -c 'exec sleep 300' </dev/null >/dev/null 2>&1 &`,
		`echo "bg1=$!"`,
		`(env -i /bin/sh -c 'setsid sleep 301 </dev/null >/dev/null 2>&1 & echo "bg2=$!"') `,
		`sleep 0.3`,
		`echo started`,
	}, "\n")
	r := runJob(t, l, script, nil)
	if r.State != jobs.StateSucceeded {
		t.Fatalf("%+v", r)
	}
	acct, _, _ := l.inspect()
	for _, k := range []string{"bg1", "bg2"} {
		pid, _ := strconv.Atoi(field(t, r.Output, k))
		if pid <= 0 {
			t.Fatalf("%s: %s", k, r.Output)
		}
		if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil && !regexp.MustCompile(`\) [ZX] `).Match(b) {
			t.Errorf("%s (pid %d) is still running after the job ended", k, pid)
		}
	}
	if n := len(processesOf(acct.UID)); n != 0 {
		t.Errorf("%d processes of the account left", n)
	}
	if ents, _ := os.ReadDir(l.BaseDir); len(ents) != 0 {
		t.Errorf("work directory left: %v", ents)
	}
	if !strings.Contains(r.Output, "planted") {
		t.Fatalf("the job could not plant its files: %s", r.Output)
	}
	for _, p := range []string{"/tmp/rtest-planted-dir", "/var/tmp/rtest-planted", "/dev/shm/rtest-planted", "/tmp/rtest-planted-link"} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s survived the job", p)
		}
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Fatal("a link target was removed")
	}
}

// EXEC-B1-1: an account that is unsafe is never used (identity_failed, nothing runs) and never edited; an account named in a sudoers file is
// refused until the rule is gone.
func TestRootAnUnsafeAccountIsNeverUsed(t *testing.T) {
	needRoot(t)
	// a marker the job could write whoever it ran as (a sticky world-writable folder): its absence means the job did not run
	mdir, err := os.MkdirTemp("/tmp", "rivet-rtest-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(mdir)
	_ = os.Chmod(mdir, 0o1777)
	marker := filepath.Join(mdir, "ran")
	// a second root: uid 0 under another name
	bad := runner(t, "rivet-rtest-uid0")
	if out, err := exec.Command(lookTool("useradd"), "-o", "-u", "0", "-g", "0", "-M", "-s", nologinShell(), bad.User).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	r := runJob(t, bad, "touch '"+marker+"'; echo ran", nil)
	if r.State != jobs.StateRefused || r.Reason != jobs.RefuseIdentityFailed || !strings.Contains(r.Output, "restricted_account_unsafe") {
		t.Fatalf("uid 0 account: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a job ran as a uid-0 account")
	}
	if err := bad.Available(); err == nil {
		t.Fatal("the context is announced with an unsafe account")
	}
	// an account with a sudo rule
	sudoer := runner(t, "rivet-rtest-sudoer")
	if _, err := sudoer.ensureAccount(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("/etc/sudoers.d", 0o755); err != nil {
		t.Fatal(err)
	}
	rule := "/etc/sudoers.d/zz-rivet-rtest"
	if err := os.WriteFile(rule, []byte(sudoer.User+" ALL=(ALL) NOPASSWD: ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	r = runJob(t, sudoer, "touch '"+marker+"'", nil)
	_ = os.Remove(rule)
	if r.State != jobs.StateRefused || r.Reason != jobs.RefuseIdentityFailed {
		t.Fatalf("account with a sudo rule: %+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a job ran as an account with a sudo rule")
	}
	sudoer.failedAt = time.Time{} // the cooldown is for announcing, not for jobs
	if r = runJob(t, sudoer, "echo fine", nil); r.State != jobs.StateSucceeded {
		t.Fatalf("after the rule is gone: %+v", r)
	}
}

// EXEC-B1-1: the agent repairs its own account (a login shell, a password, membership of other groups) before running a job as it.
func TestRootTheAccountIsRepairedBeforeUse(t *testing.T) {
	needRoot(t)
	l := runner(t, "rivet-rtest-fix")
	if out, err := exec.Command(lookTool("useradd"), "--system", "--user-group", "-M", "-s", "/bin/bash", "-G", "adm", "-p", "$6$abcdefgh$C9yLp8l3xqkTqH3bZ7hPpK0JxH2B8m4xW4m9d1kHq2s0sJmN3oE4o9cPq6tTJ8gYqY0m7y1uCq3aR5qHkVb9Y/", l.User).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	_, fixes, err := l.inspect()
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(fixes, func(i, j int) bool { return fixes[i] < fixes[j] })
	if fmt.Sprint(fixes) != "[groups lock shell]" {
		t.Fatalf("fixes before: %v", fixes)
	}
	r := runJob(t, l, `echo "groups=$(id -G | tr ' ' ,)"`, nil)
	if r.State != jobs.StateSucceeded {
		t.Fatalf("%+v", r)
	}
	acct, fixes, err := l.inspect()
	if err != nil || len(fixes) != 0 {
		t.Fatalf("after: %v %v", fixes, err)
	}
	if g := field(t, r.Output, "groups"); g != strconv.Itoa(int(acct.GID)) {
		t.Fatalf("groups: %s", g)
	}
}

// EXEC-B1-1: the helper itself refuses to go on as root and reports why on its own pipe (the job sees nothing of it); an interpreter it cannot
// execute is reported the same way. The executor turns either into a refusal (context_unavailable).
func TestRootTheHelperFailsClosed(t *testing.T) {
	needRoot(t)
	run := func(s *launchState, path string) error {
		cmd := exec.Command(path)
		if err := s.prepare(cmd); err != nil {
			t.Fatal(err)
		}
		out, _ := cmd.CombinedOutput()
		if len(out) != 0 {
			t.Errorf("the helper wrote to the job's output: %q", out)
		}
		if cmd.ProcessState.ExitCode() != helperFailExit {
			t.Errorf("exit %d", cmd.ProcessState.ExitCode())
		}
		return s.finish()
	}
	if err := run(&launchState{helper: testHelper, uid: 0, gid: 0}, "/bin/true"); err == nil || !strings.Contains(err.Error(), "still_root") {
		t.Fatalf("as root: %v", err)
	}
	if err := run(&launchState{helper: testHelper, uid: 65534, gid: 65534}, "/nonexistent/interpreter"); err == nil || !strings.Contains(err.Error(), "exec") {
		t.Fatalf("missing interpreter: %v", err)
	}
}

// EXEC-B1-5: with the real account and helper, a restricted job's output goes through the agent's redaction (the credential literals and the
// credential-shaped patterns, here a secret parameter printed as an assignment), and neither its parameters nor its output reach the agent's
// log (executor and runner), whether it ran or was refused.
func TestRootRestrictedJobOutputAndLogsAreRedacted(t *testing.T) {
	needRoot(t)
	const secret = "sk-live-B1ROOTPARAMSECRET0123456789"
	var logs bytes.Buffer
	l := runner(t, "rivet-rtest-redact")
	l.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	script := strings.Join([]string{
		`echo "agent token: devtok_RESTRICTED_TEST_TOKEN_0123456789"`,
		`echo "API_KEY=$api_key"`,
		`printenv RIVETIT_PARAM_api_key | sed 's/^/token=/'`,
		`echo "who=$(id -u)"`,
	}, "\n")
	r := runJobLogged(t, l, script, map[string]any{"api_key": secret}, &logs)
	if r.State != jobs.StateSucceeded || field(t, r.Output, "who") == "0" {
		t.Fatalf("%+v", r)
	}
	t.Logf("restricted output:\n%s", r.Output)
	for _, leak := range []string{"devtok_RESTRICTED_TEST_TOKEN_0123456789", secret} {
		if strings.Contains(r.Output, leak) {
			t.Errorf("%q in the output", leak)
		}
	}
	if strings.Count(r.Output, "[REDACTED]") < 3 {
		t.Errorf("expected three redactions: %s", r.Output)
	}
	// refused (an unsafe account): the parameters are not logged either
	bad := runner(t, "rivet-rtest-redact-uid0")
	bad.Log = l.Log
	if out, err := exec.Command(lookTool("useradd"), "-o", "-u", "0", "-g", "0", "-M", "-s", nologinShell(), bad.User).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	if r := runJobLogged(t, bad, script, map[string]any{"api_key": secret}, &logs); r.State != jobs.StateRefused {
		t.Fatalf("%+v", r)
	}
	if lg := logs.String(); strings.Contains(lg, secret) || strings.Contains(lg, "devtok_RESTRICTED") || strings.Contains(lg, "API_KEY") {
		t.Fatalf("job data in the agent log:\n%s", lg)
	}
}

// Red team 2026-12-06 (core-agent Medium, root): the cleanup after a restricted job must not follow a folder a local user swaps for a link between its check and
// its removal. The racer exchanges /tmp/rt-m (a world-writable folder of another local user holding an entry of the restricted account) with /tmp/rt-link (a link to a
// folder holding a root-owned file of the same name) as fast as it can while removeAccountFiles runs in a loop. The old code (Lstat, then os.RemoveAll on the same
// full path) deleted the root-owned file within about a second; the descriptor-relative walk never does.
func TestRootCleanupDoesNotFollowASwappedFolder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run the Go container with -u 0)")
	}
	const restricted, mallory = 40911, 40912
	base := t.TempDir()
	_ = os.Chmod(base, 0o755)
	root := filepath.Join(base, "tmp")
	target := filepath.Join(root, "target")
	m, link := filepath.Join(root, "m"), filepath.Join(root, "mlink")
	for _, d := range []string{root, target, m} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o777)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(m, mallory, mallory)
	const entries = 300
	name := func(i int) string { return "N" + strconv.Itoa(i) }
	var mu sync.Mutex // held by the racer around each exchange; the test holds it while it (re)plants
	plant := func() {
		if fi, err := os.Lstat(m); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			_ = unix.Renameat2(unix.AT_FDCWD, m, unix.AT_FDCWD, link, unix.RENAME_EXCHANGE) // put the folders back under their own names
		}
		for i := 0; i < entries; i++ {
			tp := filepath.Join(target, name(i))
			if _, err := os.Lstat(tp); err != nil {
				if err := os.WriteFile(tp, []byte("root's file"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_ = os.Chown(tp, 0, 0)
			p := filepath.Join(m, name(i))
			if _, err := os.Lstat(p); err != nil {
				if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = os.Chown(p, restricted, restricted)
			}
		}
	}
	lostFile := func() string {
		for i := 0; i < entries; i++ {
			if _, err := os.Lstat(filepath.Join(target, name(i))); err != nil {
				return filepath.Join(target, name(i))
			}
		}
		return ""
	}
	plant()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			mu.Lock()
			_ = unix.Renameat2(unix.AT_FDCWD, m, unix.AT_FDCWD, link, unix.RENAME_EXCHANGE)
			mu.Unlock()
		}
	}()
	deadline := time.Now().Add(6 * time.Second)
	lost := ""
	for time.Now().Before(deadline) && lost == "" {
		removeAccountFiles(restricted, []string{root})
		mu.Lock()
		lost = lostFile()
		plant()
		mu.Unlock()
	}
	close(stop)
	<-done
	if lost != "" {
		t.Fatalf("the cleanup followed the swapped folder and removed root's file %s", lost)
	}
}

// sysvIPCOf counts the SysV shared memory, semaphore and message-queue objects whose owner is uid.
func sysvIPCOf(uid uint32) int {
	n := 0
	for _, f := range []string{"shm", "sem", "msg"} {
		b, err := os.ReadFile("/proc/sysvipc/" + f)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) < 2 {
			continue
		}
		col := -1
		for i, h := range strings.Fields(lines[0]) {
			if h == "uid" {
				col = i
			}
		}
		for _, l := range lines[1:] {
			if fs := strings.Fields(l); col >= 0 && col < len(fs) && fs[col] == strconv.FormatUint(uint64(uid), 10) {
				n++
			}
		}
	}
	return n
}

// Red team 2026-12-06 (core-agent Low, root): what a restricted job leaves outside /tmp, /var/tmp and /dev/shm (SysV shared memory, semaphores and message
// queues, files in /run/lock) must not survive it either: a later job (or a root script that uses those paths) would find the state.
func TestRootRestrictedJobLeavesNoSysVIPCOrLockFiles(t *testing.T) {
	needRoot(t)
	if lookTool("ipcmk") == "" {
		t.Skip("no ipcmk")
	}
	// removing another account's SysV objects needs CAP_SYS_ADMIN (bit 21): the agent has it as root on a real machine, a default container does not
	if b, err := os.ReadFile("/proc/self/status"); err != nil || !regexp.MustCompile(`(?m)^CapEff:\s+[0-9a-f]*[2367abef][0-9a-f]{5}$`).Match(b) {
		t.Skip("needs CAP_SYS_ADMIN (run the Go container with --privileged)")
	}
	if _, err := os.Stat("/run/lock"); err != nil {
		t.Skip("no /run/lock")
	}
	l := runner(t, "rivet-rtest-ipc")
	r := runJob(t, l, strings.Join([]string{
		`ipcmk -M 4096 >/dev/null && ipcmk -S 1 >/dev/null && ipcmk -Q >/dev/null && echo ipc`,
		`echo x > /run/lock/rtest-planted && echo lock`,
	}, "\n"), nil)
	if r.State != jobs.StateSucceeded || !strings.Contains(r.Output, "ipc") || !strings.Contains(r.Output, "lock") {
		t.Skipf("the job could not plant its state here: %+v", r)
	}
	acct, _, _ := l.inspect()
	if n := sysvIPCOf(acct.UID); n != 0 {
		t.Errorf("%d SysV IPC objects of the restricted account survived the job", n)
	}
	if _, err := os.Lstat("/run/lock/rtest-planted"); err == nil {
		t.Errorf("/run/lock/rtest-planted survived the job")
		_ = os.Remove("/run/lock/rtest-planted")
	}
}

// Red team 2026-12-06 / round 2 (core-agent Low): a sweep that runs out of time says so (the caller fails closed), but entries of OTHER users never make it
// incomplete: a local user filling /tmp must not be able to disable every restricted job.
func TestCleanupReportsAnExhaustedDeadlineNotForeignVolume(t *testing.T) {
	d := t.TempDir()
	_ = os.Chmod(d, 0o755)
	for i := 0; i < 800; i++ {
		if err := os.WriteFile(filepath.Join(d, "f"+strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := uint32(os.Getuid()) + 1 // the account: owns none of them
	if _, complete := sweepAccountFiles(other, []string{d}, time.Now().Add(-time.Second)); complete {
		t.Errorf("a sweep past its deadline said it was complete")
	}
	if n, complete := sweepAccountFiles(other, []string{d}, time.Now().Add(time.Minute)); !complete || n != 0 {
		t.Errorf("800 entries of other users made the sweep incomplete (%d, %v)", n, complete)
	}
	for _, want := range []string{"/tmp", "/var/tmp", "/dev/shm", "/run/lock", "/var/crash", "/dev/mqueue"} {
		found := false
		for _, r := range tempRoots {
			found = found || r == want
		}
		if !found {
			t.Errorf("%s is not swept", want)
		}
	}
}

// runPtraceRole: "tracer" starts a "forker" under PTRACE_TRACEME and resumes it with signal 0 whenever it stops on SIGSTOP (a same-uid tracer suppressing the
// signal the sweep sends); "forker" starts a new long-lived child every millisecond.
func runPtraceRole(role string) {
	switch role {
	case "zombieleader":
		// the main thread (this goroutine is locked to it, see init) exits alone: the process becomes a zombie leader with live threads
		go func() {
			for {
				time.Sleep(time.Hour)
			}
		}()
		time.Sleep(100 * time.Millisecond)
		syscall.RawSyscall(syscall.SYS_EXIT, 0, 0, 0)
	case "forker":
		for {
			c := exec.Command("/bin/sleep", "600")
			_ = c.Start()
			time.Sleep(time.Millisecond)
		}
	case "tracer":
		runtime.LockOSThread()
		self, _ := os.Executable()
		c := exec.Command(self)
		c.Env = []string{"RIVET_RT_ROLE=forker"}
		c.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
		if c.Start() != nil {
			os.Exit(1)
		}
		pid := c.Process.Pid
		for {
			var ws syscall.WaitStatus
			if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || ws.Exited() || ws.Signaled() {
				os.Exit(0)
			}
			sig := 0
			if ws.Stopped() && ws.StopSignal() != syscall.SIGSTOP && ws.StopSignal() != syscall.SIGTRAP {
				sig = int(ws.StopSignal())
			}
			_ = syscall.PtraceCont(pid, sig)
		}
	}
	os.Exit(0)
}

// Red team 2026-12-06 (core-agent Low, root): killAccount's SIGSTOP sweep can be beaten by a same-uid tracer that resumes its tracee with signal 0, and the
// tracee keeps forking, so children created after the last scan were never seen and outlived the job. The account's processes are now also killed by uid in one
// stroke from a process running as that uid (kill(-1, SIGKILL), repeated until none is left), which a tracer cannot suppress.
func TestRootKillAccountBeatsPtraceSignalSuppression(t *testing.T) {
	needRoot(t)
	l := runner(t, "rivet-rtest-pt")
	acct, err := l.ensureAccount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(testHelper)
	c.Env = []string{"RIVET_RT_ROLE=tracer"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: acct.UID, Gid: acct.GID}}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = c.Wait() }()
	defer killAccount(acct.UID)
	time.Sleep(500 * time.Millisecond)
	if n := len(processesOf(acct.UID)); n < 5 {
		t.Skipf("the tracer and forker did not start here (%d processes); ptrace may be restricted", n)
	}
	killAccount(acct.UID)
	time.Sleep(300 * time.Millisecond)
	if left := processesOf(acct.UID); len(left) != 0 {
		t.Fatalf("%d processes of the account survived killAccount: %v", len(left), left)
	}
}

// Round 2 (code review, Low): a deeply nested payload of the account is removed too (no depth limit below 4096 levels), and an entry that cannot be removed
// makes the sweep report incomplete.
func TestCleanupRemovesADeepTreeIteratively(t *testing.T) {
	// descriptors are bounded: with a low limit a one-descriptor-per-level removal of 6000 levels would fail with EMFILE
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err == nil {
		low := unix.Rlimit{Cur: 200, Max: old.Max}
		if unix.Setrlimit(unix.RLIMIT_NOFILE, &low) == nil {
			defer unix.Setrlimit(unix.RLIMIT_NOFILE, &old)
		}
	}
	root := t.TempDir()
	_ = os.Chmod(root, 0o755)
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cur := fd
	for i := 0; i < 6000; i++ {
		if err := unix.Mkdirat(cur, "d", 0o700); err != nil {
			t.Fatal(err)
		}
		next, err := unix.Openat(cur, "d", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if cur != fd {
			_ = unix.Close(cur)
		}
		cur = next
	}
	_ = unix.Close(cur)
	_ = unix.Close(fd)
	uid := uint32(os.Getuid())
	if uid == 0 {
		uid = 40913 // the account: owns the top folder only; root's own files below it are removed with it
		if err := os.Lchown(filepath.Join(root, "d"), int(uid), int(uid)); err != nil {
			t.Fatal(err)
		}
	}
	n, complete := sweepAccountFiles(uid, []string{root}, time.Now().Add(time.Minute))
	if n != 1 || !complete {
		t.Fatalf("removed %d, complete %v", n, complete)
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Fatalf("the deep tree survived: %v", ents)
	}
}

// Round 2 (code review, Low, root + CAP_SYS_ADMIN): a SysV object the account CREATED but handed to another uid with IPC_SET (or owns now) is removed too.
func TestRootIPCObjectsOfTheCreatorAreRemovedAfterAnOwnerChange(t *testing.T) {
	needRoot(t)
	if lookTool("ipcmk") == "" {
		t.Skip("no ipcmk")
	}
	if b, err := os.ReadFile("/proc/self/status"); err != nil || !regexp.MustCompile(`(?m)^CapEff:\s+[0-9a-f]*[2367abef][0-9a-f]{5}$`).Match(b) {
		t.Skip("needs CAP_SYS_ADMIN (run the Go container with --privileged)")
	}
	l := runner(t, "rivet-rtest-ipc2")
	acct, err := l.ensureAccount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(lookTool("ipcmk"), "-M", "4096")
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: acct.UID, Gid: acct.GID}}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Skipf("ipcmk: %v %s", err, out)
	}
	id, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "Shared memory id:")))
	var ds [512]byte
	if _, _, e := syscall.Syscall(unix.SYS_SHMCTL, uintptr(id), 2, uintptr(unsafe.Pointer(&ds[0]))); e != 0 { // IPC_STAT
		t.Skipf("shmctl STAT: %v", e)
	}
	ds[4], ds[5], ds[6], ds[7] = 0xff, 0xff, 0x00, 0x00                                                       // uid := 65535 (the owner field of ipc_perm)
	if _, _, e := syscall.Syscall(unix.SYS_SHMCTL, uintptr(id), 1, uintptr(unsafe.Pointer(&ds[0]))); e != 0 { // IPC_SET
		t.Skipf("shmctl SET: %v", e)
	}
	if n := removeAccountIPC(acct.UID); n != 1 {
		t.Errorf("removed %d objects, want the 1 the account created", n)
	}
	syscall.Syscall(unix.SYS_SHMCTL, uintptr(id), 0, 0) // clean up if it survived
}

// Round 3 (code review, Medium, root): a process whose main thread exited (State Z) while another thread runs is still a live process of the account. processesOf
// used to skip it, so killRootSide never signalled it and begin() saw an empty account.
func TestRootAZombieLeaderWithALiveThreadIsStillAProcessOfTheAccount(t *testing.T) {
	needRoot(t)
	l := runner(t, "rivet-rtest-zl")
	acct, err := l.ensureAccount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(testHelper)
	c.Env = []string{"RIVET_RT_ROLE=zombieleader"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: acct.UID, Gid: acct.GID}}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = c.Wait() }()
	defer killRootSide(acct.UID)
	time.Sleep(600 * time.Millisecond)
	st, _ := os.ReadFile("/proc/" + strconv.Itoa(c.Process.Pid) + "/status")
	if !regexp.MustCompile(`(?m)^State:\s+Z`).Match(st) || !regexp.MustCompile(`(?m)^Threads:\s+([2-9]|\d\d)`).Match(st) {
		t.Skipf("could not produce a zombie leader with live threads here:\n%s", st)
	}
	if len(processesOf(acct.UID)) == 0 {
		t.Fatalf("a zombie leader with live threads was not listed as a process of the account")
	}
	killAccount(acct.UID)
	if left := processesOf(acct.UID); len(left) != 0 {
		t.Fatalf("%v survived killAccount", left)
	}
}

// Round 4 (M2): entries of OTHER users are read in batches and never count against a listing cap: a million empty files of a local user must not make the sweep
// incomplete (the cap, lowered to 10 here, only bounds removeAt's memory for a folder of the ACCOUNT's, which then IS reported incomplete).
func TestCleanupReadsAHugeForeignFolderInBatchesAndEmptiesAnOwnedOneInBatches(t *testing.T) {
	old := removeBatch
	removeBatch = 10
	t.Cleanup(func() { removeBatch = old })
	d := t.TempDir()
	_ = os.Chmod(d, 0o755)
	for i := 0; i < 5000; i++ {
		if err := os.WriteFile(filepath.Join(d, "f"+strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := uint32(os.Getuid()) + 1 // the account: owns none of them
	if n, complete := sweepAccountFiles(other, []string{d}, time.Now().Add(time.Minute)); !complete || n != 0 {
		t.Fatalf("5000 entries of another user (cap 10): complete %v, removed %d; they must not make the sweep incomplete", complete, n)
	}
	// Round 5: an owned folder with more entries than the batch is emptied in several batches: complete, nothing left, bounded memory
	uid := uint32(os.Getuid())
	if uid == 0 {
		uid = 40914
	}
	own := filepath.Join(d, "own")
	if err := os.Mkdir(own, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		_ = os.WriteFile(filepath.Join(own, "x"+strconv.Itoa(i)), nil, 0o600)
	}
	if os.Getuid() == 0 {
		_ = os.Lchown(own, int(uid), int(uid))
	}
	// as root only the folder is the account's; as an ordinary user (CI) the 5000 files above are owned by that user too
	want := 1
	if os.Getuid() != 0 {
		want = 5001
	}
	if n, complete := sweepAccountFiles(uid, []string{d}, time.Now().Add(time.Minute)); !complete || n != want {
		t.Fatalf("an owned folder of 50 entries (batch 10): complete %v, removed %d, want %d", complete, n, want)
	}
	if _, err := os.Lstat(own); err == nil {
		t.Fatalf("the owned folder survived")
	}
}

// Round 4 (L6): a job work directory deeper than the descriptor limit is removed (os.RemoveAll holds a descriptor per level and fails).
func TestJobDirsOfAnyDepthAreRemoved(t *testing.T) {
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err == nil {
		low := unix.Rlimit{Cur: 200, Max: old.Max}
		if unix.Setrlimit(unix.RLIMIT_NOFILE, &low) == nil {
			defer unix.Setrlimit(unix.RLIMIT_NOFILE, &old)
		}
	}
	base := t.TempDir()
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkdirat(fd, "job-deep", 0o700); err != nil {
		t.Fatal(err)
	}
	cur, _ := unix.Openat(fd, "job-deep", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	for i := 0; i < 3000; i++ {
		if err := unix.Mkdirat(cur, "d", 0o700); err != nil {
			t.Fatal(err)
		}
		next, err := unix.Openat(cur, "d", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Close(cur)
		cur = next
	}
	_ = unix.Close(cur)
	_ = unix.Close(fd)
	if err := removeJobDirs(base, "job-deep"); err != nil {
		t.Fatalf("removeJobDirs: %v", err)
	}
	if ents, _ := os.ReadDir(base); len(ents) != 0 {
		t.Fatalf("left: %v", ents)
	}
}
