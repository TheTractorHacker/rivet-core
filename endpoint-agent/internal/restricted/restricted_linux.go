//go:build linux

package restricted

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/childenv"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/store"
)

// DefaultBaseDir holds the restricted jobs' work directories: root:rivet-restricted 0710, so the account can reach its own job directory and
// nothing else in it, and nobody else can even traverse it. It is outside the agent's state and program directories.
const DefaultBaseDir = "/var/lib/rivet-restricted"

// failureCooldown: after the account could not be established the context is not announced for this long (the server stops queueing jobs
// that would only be refused), then it is tried again.
const failureCooldown = 10 * time.Minute

// Options configure the runner.
type Options struct {
	Log *slog.Logger
	// WindowsEnabled is the agent's config flag windows_exec_contexts; Linux ignores it.
	WindowsEnabled bool
	// Store is the agent's state store (Windows keeps the account's protected password in it; Linux ignores it).
	Store *store.Store
}

// New returns the restricted runner of this build (Linux: always; the account is created on the first job).
func New(o Options) Runner { return &Linux{Log: o.Log} }

// Linux runs restricted jobs as the system user rivet-restricted.
type Linux struct {
	// User is the account name (default rivet-restricted) and BaseDir the parent of the job work directories (default DefaultBaseDir);
	// tests use their own. Helper returns the launch helper executable (default: this program, os.Executable).
	User    string
	BaseDir string
	Helper  func() (string, error)
	Log     *slog.Logger
	Now     func() time.Time

	once     sync.Once
	sem      chan struct{} // restricted jobs run one at a time: the end of a job kills every process of the account
	mu       sync.Mutex
	failedAt time.Time
}

func (l *Linux) init() {
	l.once.Do(func() {
		l.sem = make(chan struct{}, 1)
		if l.User == "" {
			l.User = LinuxUser
		}
		if l.BaseDir == "" {
			l.BaseDir = DefaultBaseDir
		}
		if l.Helper == nil {
			l.Helper = os.Executable
		}
		if l.Now == nil {
			l.Now = time.Now
		}
	})
}

func (l *Linux) log() *slog.Logger {
	if l.Log != nil {
		return l.Log
	}
	return slog.Default()
}

// Available reports whether restricted jobs can run here now: the agent is root, the launch helper is usable by the account, the account exists
// and is sound or can be created, the work directory's parent is root's, and no recent attempt to establish the account failed.
func (l *Linux) Available() error {
	l.init()
	if os.Geteuid() != 0 {
		return unavailable(causeNotRoot, errors.New("the agent does not run as root"))
	}
	if _, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil {
		return unavailable("no_new_privs_unsupported", err)
	}
	if _, err := l.helper(); err != nil {
		return err
	}
	if err := rootOnlyChain(filepath.Dir(l.BaseDir)); err != nil {
		return unavailable(causeWorkdir, err)
	}
	_, _, err := l.inspect()
	switch {
	case errors.Is(err, errNoAccount):
		if lookTool("useradd") == "" {
			return identityFailed(causeAccountMissing, errors.New("the account does not exist and useradd is not installed"))
		}
	case err != nil:
		return identityFailed(causeAccountUnsafe, err)
	}
	l.mu.Lock()
	failed := l.failedAt
	l.mu.Unlock()
	if !failed.IsZero() && l.Now().Sub(failed) < failureCooldown {
		return identityFailed(causeAccountUnsafe, errors.New("the account could not be established recently"))
	}
	return nil
}

func (l *Linux) noteFailure(err error) {
	if isIdentityFailure(err) {
		l.mu.Lock()
		l.failedAt = l.Now()
		l.mu.Unlock()
	}
}

// Begin establishes the restricted context for one job: the account (created or repaired on first use), no process of it left over from an
// earlier job, and a fresh private work directory. Every failure refuses the job; nothing has run.
func (l *Linux) Begin(ctx context.Context, j api.Job) (*jobs.ContextLaunch, error) {
	l.init()
	if j.ExecutionContext != Context {
		return nil, unsupported(causeUnsupported, fmt.Errorf("not a restricted job: %q", j.ExecutionContext))
	}
	select {
	case l.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, unavailable("agent_stopping", ctx.Err())
	}
	launch, err := l.begin(ctx)
	if err != nil {
		<-l.sem
		l.noteFailure(err)
		return nil, err
	}
	return launch, nil
}

func (l *Linux) begin(ctx context.Context) (*jobs.ContextLaunch, error) {
	if os.Geteuid() != 0 {
		return nil, unavailable(causeNotRoot, errors.New("the agent does not run as root: it cannot run a job as another account"))
	}
	helper, err := l.helper()
	if err != nil {
		return nil, err
	}
	acct, err := l.ensureAccount(ctx)
	if err != nil {
		return nil, err
	}
	if n := killAccount(acct.UID); n > 0 {
		l.log().Warn("killed processes of the restricted account left from an earlier job", "count", n)
	}
	if left := len(processesOf(acct.UID)); left > 0 {
		// fail closed: a survivor of an earlier job could read this job's environment and parameters
		return nil, unavailable(causeProcessLeft, fmt.Errorf("%d process(es) of the restricted account could not be killed", left))
	}
	n, complete := sweepAccountFiles(acct.UID, tempRoots, time.Now().Add(sweepTime))
	if n > 0 {
		l.log().Warn("removed files of the restricted account left from an earlier job", "count", n)
	}
	if m := removeAccountIPC(acct.UID); m > 0 {
		l.log().Warn("removed SysV IPC objects of the restricted account left from an earlier job", "count", m)
	}
	if !complete {
		// fail closed: state of an earlier job may still be there, so no new restricted job starts until the shared folders are small enough to be swept
		return nil, unavailable(causeCleanup, errors.New("the shared temporary folders are too large to be swept: what an earlier restricted job left may remain"))
	}
	base, err := l.ensureBase(acct)
	if err != nil {
		return nil, unavailable(causeWorkdir, err)
	}
	dir, err := newJobDir(base)
	if err != nil {
		return nil, unavailable(causeWorkdir, err)
	}
	st := &launchState{helper: helper, uid: acct.UID, gid: acct.GID}
	sem := l.sem
	return &jobs.ContextLaunch{
		Context: Context,
		User:    acct.Name, // reported as the actual account (never a secret)
		UserID:  strconv.FormatUint(uint64(acct.UID), 10),
		Dir:     dir,
		Env:     jobEnv(dir, acct.Name),
		Seal:    func(*jobs.ScriptCmd) error { return chownTree(dir, acct.UID, acct.GID) },
		Prepare: st.prepare,
		Finish:  st.finish,
		End: func() {
			st.close()
			if n := killAccount(acct.UID); n > 0 {
				l.log().Info("killed processes the restricted job left running", "count", n)
			}
			n, complete := sweepAccountFiles(acct.UID, tempRoots, time.Now().Add(sweepTime))
			if n > 0 {
				l.log().Info("removed what the restricted job left in the shared temporary folders", "count", n)
			}
			if m := removeAccountIPC(acct.UID); m > 0 {
				l.log().Info("removed the SysV IPC objects the restricted job left", "count", m)
			}
			if !complete {
				l.log().Warn("the shared temporary folders are too large to be swept completely; the next restricted job is refused until they are")
			}
			if err := removeJobDirs(filepath.Dir(dir), filepath.Base(dir)); err != nil {
				l.log().Warn("cannot remove the restricted job's work directory; the next restricted job is refused until it is gone", "dir", dir, "err", err)
			}
			<-sem
		},
	}, nil
}

// jobEnv is the whole base environment of a restricted job: a fixed PATH, a UTF-8 locale, the time zone, and the account's identity with its
// home and temporary folder in the job's private work directory. Nothing of the agent's environment (EXEC-A1-5 allow-list, narrowed further:
// the agent's HOME, TMPDIR, USER and LOGNAME are root's).
func jobEnv(dir, user string) []string {
	env := []string{"PATH=" + childenv.UnixPath, "LANG=C.UTF-8", "HOME=" + dir, "TMPDIR=" + dir, "USER=" + user, "LOGNAME=" + user}
	if tz := os.Getenv("TZ"); tz != "" && !strings.ContainsAny(tz, "\x00\n") {
		env = append(env, "TZ="+tz)
	}
	return env
}

// ---- the account ----

// inspect reads the account files and checks the account (errNoAccount when it does not exist).
func (l *Linux) inspect() (account, []fix, error) {
	files, err := readAccountFiles()
	if err != nil {
		return account{}, nil, err
	}
	return checkAccount(l.User, files)
}

func readAccountFiles() (accountFiles, error) {
	var f accountFiles
	var err error
	if f.Passwd, err = os.ReadFile("/etc/passwd"); err != nil {
		return f, err
	}
	if f.Group, err = os.ReadFile("/etc/group"); err != nil {
		return f, err
	}
	if f.Shadow, err = os.ReadFile("/etc/shadow"); err == nil {
		f.HaveShadow = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	f.Sudoers = map[string][]byte{}
	if b, err := os.ReadFile("/etc/sudoers"); err == nil {
		f.Sudoers["/etc/sudoers"] = b
	}
	if ents, err := os.ReadDir("/etc/sudoers.d"); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() {
				p := filepath.Join("/etc/sudoers.d", e.Name())
				if b, err := os.ReadFile(p); err == nil {
					f.Sudoers[p] = b
				}
			}
		}
	}
	return f, nil
}

// ensureAccount returns the account, creating it on first use and repairing what the agent may repair (shell, password lock, supplementary
// groups). An account that is root, shares an identity or has sudo rules is never used and never edited: identity_failed.
func (l *Linux) ensureAccount(ctx context.Context) (account, error) {
	acct, fixes, err := l.inspect()
	if errors.Is(err, errNoAccount) {
		if cerr := l.create(ctx); cerr != nil {
			return account{}, identityFailed(causeAccountCreate, cerr)
		}
		l.log().Info("created the restricted job account", "user", l.User)
		acct, fixes, err = l.inspect()
	}
	if err != nil {
		return account{}, identityFailed(causeAccountUnsafe, err)
	}
	if len(fixes) > 0 {
		l.log().Warn("repairing the restricted job account", "user", l.User, "fixes", fmt.Sprint(fixes))
		if ferr := l.repair(ctx, fixes); ferr != nil {
			return account{}, identityFailed(causeAccountUnsafe, ferr)
		}
		if acct, fixes, err = l.inspect(); err != nil || len(fixes) > 0 {
			if err == nil {
				err = fmt.Errorf("still wrong after repair: %v", fixes)
			}
			return account{}, identityFailed(causeAccountUnsafe, err)
		}
	}
	return acct, nil
}

// nologinShell is the first nologin program installed (else /bin/false).
func nologinShell() string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return "/bin/false"
}

// lookTool finds a shadow-utils program in the system directories only (never through PATH).
func lookTool(name string) string {
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func (l *Linux) create(ctx context.Context) error {
	useradd := lookTool("useradd")
	if useradd == "" {
		return errors.New("useradd is not installed")
	}
	// --system: a system uid, no aging, no home created; --user-group: its own primary group; the password stays locked (shadow "!")
	return runTool(ctx, useradd, "--system", "--user-group", "--no-create-home", "--home-dir", l.BaseDir, "--shell", nologinShell(),
		"--comment", "RivetIT restricted jobs", l.User)
}

func (l *Linux) repair(ctx context.Context, fixes []fix) error {
	usermod := lookTool("usermod")
	if usermod == "" {
		return errors.New("usermod is not installed")
	}
	for _, f := range fixes {
		var args []string
		switch f {
		case fixShell:
			args = []string{"--shell", nologinShell()}
		case fixLock:
			args = []string{"--lock"}
		case fixGroups:
			args = []string{"--groups", ""}
		default:
			continue
		}
		if err := runTool(ctx, usermod, append(args, l.User)...); err != nil {
			return err
		}
	}
	return nil
}

func runTool(ctx context.Context, path string, args ...string) error {
	tctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(tctx, path, args...)
	cmd.Env = append(childenv.Base(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%s: %w (%s)", filepath.Base(path), err, msg)
	}
	return nil
}

// ---- the work directory ----

// rootOnlyChain checks that dir and every directory above it is owned by root and writable by nobody else (group write only for the root
// group): nobody but root can rename or replace anything in it.
func rootOnlyChain(dir string) error {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	for p := real; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", p)
		}
		perm := fi.Mode().Perm()
		if st.Uid != 0 || perm&0o002 != 0 || (perm&0o020 != 0 && st.Gid != 0) {
			return fmt.Errorf("%s is not root's alone (owner %d, mode %#o)", p, st.Uid, perm)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// ensureBase creates or normalises the base directory: a real directory (never a link) owned by root, group the account's, mode 0710.
func (l *Linux) ensureBase(acct account) (string, error) {
	base := l.BaseDir
	if err := rootOnlyChain(filepath.Dir(base)); err != nil {
		return "", err
	}
	fi, err := os.Lstat(base)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(base, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		fi, err = os.Lstat(base)
	}
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || st.Uid != 0 {
		return "", fmt.Errorf("%s is not a directory owned by root", base)
	}
	if err := os.Lchown(base, 0, int(acct.GID)); err != nil {
		return "", err
	}
	if err := os.Chmod(base, 0o710); err != nil {
		return "", err
	}
	// what an earlier job left (the agent stopped mid-job): its processes are dead already (killAccount)
	if err := removeJobDirs(base, ""); err != nil {
		return "", fmt.Errorf("a work directory of an earlier job cannot be removed: %w", err)
	}
	return base, nil
}

// removeJobDirs removes the job work directory `only` of base, or (only == "") every `job-*` folder of it, descriptor-relative and flattening, whatever its
// depth (os.RemoveAll holds a descriptor per level and fails on a deep tree). It returns the first error: a leftover job folder holds the previous job's data.
func removeJobDirs(base, only string) error {
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	var first error
	if !forEachName(fd, time.Now().Add(sweepTime), func(names []string) bool {
		for _, n := range names {
			if (only != "" && n != only) || (only == "" && !strings.HasPrefix(n, "job-")) {
				continue
			}
			if err := removeAt(fd, n, uint64(st.Dev), anyOwner, 0, time.Now().Add(sweepTime)); err != nil && first == nil {
				first = err
			}
		}
		return true
	}) && first == nil {
		first = errors.New("the base directory could not be read completely")
	}
	return first
}

func newJobDir(base string) (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	dir := filepath.Join(base, "job-"+hex.EncodeToString(b))
	if err := os.Mkdir(dir, 0o700); err != nil { // root's until Seal hands it over: nothing else can write into it meanwhile
		return "", err
	}
	return dir, nil
}

// chownTree hands the work directory and the script written into it to the account (dir is root's 0700 until now, so nothing in it can have
// been swapped for a link: Lchown never follows one anyway).
func chownTree(dir string, uid, gid uint32) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("unexpected link %s", p)
		}
		return os.Lchown(p, int(uid), int(gid))
	})
}

// ---- the launch ----

// helper returns the launch helper (this program) after checking the account can execute it and nobody but root can change it.
func (l *Linux) helper() (string, error) {
	p, err := l.Helper()
	if err != nil {
		return "", unavailable(causeHelper, err)
	}
	if err := helperUsable(p); err != nil {
		return "", unavailable(causeHelper, err)
	}
	return p, nil
}

// helperUsable: the helper and every directory above it are root's and writable by nobody else, and others may execute (traverse) them.
func helperUsable(p string) error {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", real)
	}
	perm := fi.Mode().Perm()
	if st.Uid != 0 || perm&0o002 != 0 || (perm&0o020 != 0 && st.Gid != 0) || perm&0o001 == 0 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("%s must be root's, not writable by others and executable by others (owner %d, mode %v)", real, st.Uid, fi.Mode())
	}
	if err := rootOnlyChain(filepath.Dir(real)); err != nil {
		return err
	}
	for d := filepath.Dir(real); ; d = filepath.Dir(d) {
		di, err := os.Stat(d)
		if err != nil {
			return err
		}
		if di.Mode().Perm()&0o001 == 0 {
			return fmt.Errorf("%s cannot be traversed by other accounts (mode %#o)", d, di.Mode().Perm())
		}
		if d == filepath.Dir(d) {
			return nil
		}
	}
}

// launchState is one job's launch: the helper, the account, and the pipe on which the helper reports a failure before the job's code runs.
type launchState struct {
	helper   string
	uid, gid uint32
	r, w     *os.File
}

// prepare turns the command into "<helper> __rivet-restricted-exec v1 -- <interpreter> <argv...>", started as the account: the kernel sets the
// credentials in the child before it executes anything (setgroups to none, setgid, setuid), so not one instruction of the helper runs as root.
func (s *launchState) prepare(cmd *exec.Cmd) error {
	s.close() // a second start attempt (proctree's cgroup fallback) gets a fresh pipe
	if !filepath.IsAbs(cmd.Path) {
		return fmt.Errorf("interpreter path %q is not absolute", cmd.Path)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	s.r, s.w = r, w
	argv := append([]string{s.helper, HelperArg, helperProtocol, "--", cmd.Path}, cmd.Args...)
	cmd.Path, cmd.Args = s.helper, argv
	cmd.ExtraFiles = []*os.File{w} // fd 3 in the helper
	attr := cmd.SysProcAttr
	if attr == nil {
		attr = &syscall.SysProcAttr{}
	}
	attr.Credential = &syscall.Credential{Uid: s.uid, Gid: s.gid, Groups: []uint32{}}
	cmd.SysProcAttr = attr
	return nil
}

// finish reads the helper's report: empty = the interpreter was executed (or the job itself ran and ended), otherwise why the helper gave up.
func (s *launchState) finish() error {
	if s.w != nil {
		_ = s.w.Close()
		s.w = nil
	}
	if s.r == nil {
		return nil
	}
	_ = s.r.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, _ := io.ReadAll(io.LimitReader(s.r, 1024))
	_ = s.r.Close()
	s.r = nil
	if len(b) == 0 {
		return nil
	}
	return unavailable(causeHelperFailed, errors.New(strings.TrimSpace(string(b))))
}

func (s *launchState) close() {
	if s.w != nil {
		_ = s.w.Close()
		s.w = nil
	}
	if s.r != nil {
		_ = s.r.Close()
		s.r = nil
	}
}

// ---- processes of the account ----

// killAccount kills every process whose real, effective, saved or file-system uid is uid (stopped first, so none can fork while the set is
// collected) and returns how many it found. Restricted jobs run one at a time and nothing of the account may outlive its job: what it leaves
// behind is killed even when it left the job's cgroup tree (it cannot: the cgroup is root's) or cleared its environment.
func killAccount(uid uint32) int {
	if uid == 0 {
		return 0
	}
	self := os.Getpid()
	seen := map[int]bool{}
	for round := 0; round < 50; round++ {
		grew := false
		for _, pid := range processesOf(uid) {
			if pid <= 1 || pid == self || seen[pid] {
				continue
			}
			seen[pid], grew = true, true
			_ = syscall.Kill(pid, syscall.SIGSTOP)
		}
		if !grew {
			break
		}
	}
	for pid := range seen {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	if len(seen) > 0 {
		// The sweep above only reaches what it has seen, and a same-uid tracer can resume a stopped tracee with signal 0, so the tracee keeps forking and its newest
		// children are never in `seen` (red team 2026-12-06). SIGKILL by uid, repeated from the agent itself, cannot be suppressed and has no window.
		killRootSide(uid)
	}
	if len(seen) > 0 {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && len(processesOf(uid)) > 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	return len(seen)
}

// killRootSide sends SIGKILL, from the agent (root), to every process of the account again and again until none is left or three seconds are over. SIGKILL
// cannot be suppressed by a tracer or caught, a process cannot stop the sender (no helper runs as the account, which a survivor could SIGSTOP), and a process
// that forks meanwhile is listed by the next pass. It returns whether the account has no process left.
func killRootSide(uid uint32) bool {
	self := os.Getpid()
	deadline := time.Now().Add(3 * time.Second)
	for {
		left := 0
		for _, pid := range processesOf(uid) {
			if pid > 1 && pid != self {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				left++
			}
		}
		if left == 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// processesOf lists the live (not zombie) processes with uid among their uids.
func processesOf(uid uint32) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	want := strconv.FormatUint(uint64(uid), 10)
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		var state string
		threads := 1
		mine := false
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "State:"); ok {
				state = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "Threads:"); ok {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					threads = n
				}
			} else if v, ok := strings.CutPrefix(line, "Uid:"); ok {
				for _, f := range strings.Fields(v) {
					if f == want {
						mine = true
					}
				}
			}
		}
		// A thread-group leader that exited (SYS_exit on the main thread) shows State Z while its other threads keep running as the account: it is alive as long
		// as the group has more than one thread. kill(tgid, SIGKILL) reaches every thread.
		dead := strings.HasPrefix(state, "Z") || strings.HasPrefix(state, "X")
		if dead && threads > 1 {
			dead = false
		}
		if mine && !dead {
			out = append(out, pid)
		}
	}
	return out
}

// tempRoots are the world-writable folders a restricted job can leave files in (for a later root script to trip over, or to keep data between
// jobs). What the account owns there is removed when its job ends.
var tempRoots = []string{"/tmp", "/var/tmp", "/dev/shm", "/run/lock", "/var/crash", "/dev/mqueue"}

// sweepTime is how long one sweep may take before it gives up and says so. There is no cap on the NUMBER of entries, but every entry looked at costs time and
// the time counts: a local user who fills the shared folders with tens of millions of entries can still make the sweep run out of time (and so refuse restricted
// jobs). Only failing to remove an entry of the account, or running out of time, makes a sweep incomplete.
const sweepTime = 30 * time.Second

// removeAccountFiles removes every entry owned by uid in roots, descending only into world-writable folders (where the account can create
// entries) and never following a link; it returns how many entries it removed. At most 4 levels deep below the roots.
//
// The walk is descriptor-relative (red team 2026-12-06): every folder is opened with O_NOFOLLOW|O_DIRECTORY from the descriptor of its already verified parent,
// every entry is examined with fstatat(AT_SYMLINK_NOFOLLOW) against that descriptor and removed with unlinkat against it (a folder: emptied through its own
// descriptor, then unlinkat(AT_REMOVEDIR)). No path is resolved twice, so a local user who swaps a folder for a link while root walks (rename-exchange) can
// only change the NAME the descriptor is reached by, never where root removes. A folder that turns out to be another file system or a different inode than the
// one examined is skipped.
func removeAccountFiles(uid uint32, roots []string) int {
	n, _ := sweepAccountFiles(uid, roots, time.Now().Add(sweepTime))
	return n
}

// sweepAccountFiles is removeAccountFiles with its deadline, and says whether everything of the account was removed: false when an entry of the account could
// not be removed (too deep, another file system, an error) or the time ran out, so something may be left behind and the caller fails closed.
func sweepAccountFiles(uid uint32, roots []string, deadline time.Time) (removed int, complete bool) {
	if uid == 0 {
		return 0, true
	}
	complete = true
	stopped := false // out of time: the walk ends; a failed removal does not end it (the rest is still cleaned)
	looked := 0
	timedOut := func() bool {
		looked++
		return (looked == 1 || looked&255 == 0) && time.Now().After(deadline)
	}
	var walk func(dirfd int, dev uint64, depth int)
	walk = func(dirfd int, dev uint64, depth int) {
		// The folder is read in batches and every batch is processed before the next is read: a folder of any size is examined within the deadline, never listed
		// whole. Any error reading it (or the deadline) means entries of the account may remain: incomplete.
		if !forEachName(dirfd, deadline, func(names []string) bool {
			for _, name := range names {
				if stopped {
					return false
				}
				if timedOut() {
					complete, stopped = false, true
					return false
				}
				var st unix.Stat_t
				if unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
					continue
				}
				if st.Uid == uid {
					if err := removeAt(dirfd, name, uint64(st.Dev), uid, st.Ino, deadline); err == nil {
						removed++
					} else {
						complete = false
						if err == unix.ETIMEDOUT {
							stopped = true
							return false
						}
					}
					continue
				}
				if st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0o002 != 0 && depth < 4 && uint64(st.Dev) == dev {
					fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
					if err != nil {
						if err != unix.ENOENT && err != unix.ENOTDIR && err != unix.ELOOP {
							complete = false // could not look inside a world-writable folder: something of the account may be there
						}
						continue
					}
					var in unix.Stat_t
					if unix.Fstat(fd, &in) == nil && in.Ino == st.Ino && in.Dev == st.Dev {
						walk(fd, dev, depth+1)
					}
					_ = unix.Close(fd)
				}
			}
			return true
		}) {
			complete = false
		}
	}
	for _, r := range roots {
		fd, err := unix.Open(r, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil {
			walk(fd, uint64(st.Dev), 0)
		}
		_ = unix.Close(fd)
	}
	return removed, complete
}

// forEachName reads the directory dirfd in batches (a duplicate descriptor, so dirfd's own offset is untouched) and passes each batch to fn before reading the
// next; fn returns false to stop. It returns false when the folder could not be opened or read to its end, or the deadline passed between batches.
func forEachName(dirfd int, deadline time.Time, fn func(names []string) bool) bool {
	fd, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	for {
		batch, err := f.Readdirnames(1024)
		if len(batch) > 0 && !fn(batch) {
			return false
		}
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil {
			return false
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// dirNames lists up to limit names of the directory dirfd. more is true when the folder may have more names than were returned (or could not be read to its end):
// the caller reads again after removing what it got.
func dirNames(dirfd int, limit int) (names []string, more bool) {
	fd, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, true
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	for {
		batch, err := f.Readdirnames(4096)
		names = append(names, batch...)
		if errors.Is(err, io.EOF) {
			return names, false
		}
		if err != nil {
			return names, true
		}
		if len(names) >= limit {
			return names, true
		}
	}
}

// removeBatch is how many names removeAt reads and removes at a time (a variable so a test can lower it): memory stays bounded for a folder of any size.
var removeBatch = 1024

// anyOwner makes removeAt skip the owner check of the top folder (the job's own work directory is root's until it is sealed).
const anyOwner = ^uint32(0)

// maxRemoveDepth bounds the descriptors an iterative removal holds open (one per level). A deeper tree is FLATTENED: the subtree at that depth is renamed
// (renameat, O(1)) into the folder being removed, so any depth is reached with at most this many descriptors.
const maxRemoveDepth = 32

// flatSeq numbers the names flattened subtrees get.
var flatSeq atomic.Uint64

// removeAt removes the entry name of the directory dirfd without resolving any path and without recursion: a file, link or device with unlinkat, a folder by
// emptying it through its own descriptor (an explicit stack, one open descriptor per level, up to maxRemoveDepth levels). The folder must still be the inode and
// owner that were examined (ino, uid) and every folder below must be on the same file system (dev), else nothing there is touched. It returns the first error
// met (the caller counts that as an incomplete cleanup) after removing what it could.
func removeAt(dirfd int, name string, dev uint64, uid uint32, ino uint64, deadline time.Time) error {
	if err := unix.Unlinkat(dirfd, name, 0); err == nil || err == unix.ENOENT {
		return nil
	} else if err != unix.EISDIR && err != unix.EPERM {
		return err
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || uint64(st.Dev) != dev || (uid != anyOwner && st.Uid != uid) || (ino != 0 && st.Ino != ino) {
		_ = unix.Close(fd)
		return unix.EXDEV
	}
	type frame struct {
		fd         int
		names      []string
		i          int
		more       bool // the folder had more names than the batch: read again when this batch is done
		progressed bool // something of this folder was removed since the batch was read
		parent     int
		name       string
	}
	// The folder is emptied in batches of removeBatch names, re-reading it until it is empty, so memory is bounded whatever the folder's size.
	topNames, topMore := dirNames(fd, removeBatch)
	stack := []frame{{fd: fd, names: topNames, more: topMore, parent: dirfd, name: name}}
	var first error
	note := func(err error) {
		if first == nil {
			first = err
		}
	}
	for len(stack) > 0 {
		top := len(stack) - 1
		if time.Now().After(deadline) {
			for _, f := range stack {
				_ = unix.Close(f.fd)
			}
			return unix.ETIMEDOUT
		}
		if f := &stack[top]; f.i < len(f.names) {
			child := f.names[f.i]
			f.i++
			if err := unix.Unlinkat(f.fd, child, 0); err == nil || err == unix.ENOENT {
				f.progressed = true
				continue
			} else if err != unix.EISDIR && err != unix.EPERM {
				note(err)
				continue
			}
			if len(stack) >= maxRemoveDepth {
				// flatten: move this subtree up to the top of the removal (same file system, the folder is the account's own) and visit it from there
				moved := false
				for n := 0; n < 1000 && !moved; n++ {
					flat := "rivet-flat-" + strconv.FormatUint(flatSeq.Add(1), 10)
					if err := unix.Renameat2(f.fd, child, stack[0].fd, flat, unix.RENAME_NOREPLACE); err == nil {
						stack[0].names = append(stack[0].names, flat)
						stack[0].progressed, f.progressed = true, true
						moved = true
					} else if err != unix.EEXIST {
						break
					}
				}
				if !moved {
					note(unix.ELOOP)
				}
				continue
			}
			cfd, err := unix.Openat(f.fd, child, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				note(err)
				continue
			}
			var cst unix.Stat_t
			if unix.Fstat(cfd, &cst) != nil || uint64(cst.Dev) != dev {
				_ = unix.Close(cfd)
				note(unix.EXDEV)
				continue
			}
			cn, cmore := dirNames(cfd, removeBatch)
			stack = append(stack, frame{fd: cfd, names: cn, more: cmore, parent: f.fd, name: child})
			continue
		} else if f.more {
			if !f.progressed {
				// the same names came back and none could be removed: no progress is possible
				note(unix.EFBIG)
				f.more = false
				continue
			}
			f.names, f.more = dirNames(f.fd, removeBatch)
			f.i, f.progressed = 0, false
			continue
		}
		f := stack[top]
		_ = unix.Close(f.fd)
		if err := unix.Unlinkat(f.parent, f.name, unix.AT_REMOVEDIR); err != nil && err != unix.ENOENT {
			note(err)
		} else if top > 0 {
			stack[top-1].progressed = true
		}
		stack = stack[:top]
	}
	return first
}

// removeAccountIPC removes the SysV shared memory segments, semaphore sets and message queues owned by uid (they outlive their processes, and a later job
// could attach to them) and returns how many it removed. IPC_RMID by id; the owner column of /proc/sysvipc/{shm,sem,msg} decides, never the creator's.
func removeAccountIPC(uid uint32) int {
	removed := 0
	for _, k := range []struct {
		file string
		sys  uintptr
		id   int // the column that holds the object's id (shmid, semid, msqid)
	}{{"shm", unix.SYS_SHMCTL, 1}, {"sem", unix.SYS_SEMCTL, 1}, {"msg", unix.SYS_MSGCTL, 1}} {
		b, err := os.ReadFile("/proc/sysvipc/" + k.file)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) < 2 {
			continue
		}
		// the owner column (uid) AND the creator column (cuid): the creator may hand the object to another uid with IPC_SET, and an object the account
		// created or owns is its state either way
		cols := []int{}
		for i, h := range strings.Fields(lines[0]) {
			if h == "uid" || h == "cuid" {
				cols = append(cols, i)
			}
		}
		if len(cols) == 0 {
			continue
		}
		for _, l := range lines[1:] {
			f := strings.Fields(l)
			mine := false
			for _, c := range cols {
				mine = mine || (c < len(f) && f[c] == strconv.FormatUint(uint64(uid), 10))
			}
			if !mine {
				continue
			}
			id, err := strconv.Atoi(f[k.id])
			if err != nil {
				continue
			}
			const ipcRmid = 0
			args := [2]uintptr{ipcRmid, 0} // shmctl(id, IPC_RMID, 0), msgctl(id, IPC_RMID, 0)
			if k.file == "sem" {
				args = [2]uintptr{0, ipcRmid} // semctl(id, 0, IPC_RMID)
			}
			if _, _, e := syscall.Syscall(k.sys, uintptr(id), args[0], args[1]); e == 0 {
				removed++
			}
		}
	}
	return removed
}
