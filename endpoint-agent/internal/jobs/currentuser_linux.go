//go:build linux

package jobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"rivetit-agent/internal/childenv"
	"rivetit-agent/internal/proctree"
	"rivetit-agent/internal/session"
)

// platformIdentity is the Linux account a current_user job runs as.
type platformIdentity struct {
	uid, gid uint32
	groups   []uint32
	// noSetGroups keeps the caller's supplementary groups (tests that run as their own unprivileged account cannot call setgroups).
	noSetGroups bool
}

func (platformIdentity) close() {}

// currentUserBuilt: the Linux agent implements the current_user context (it is AVAILABLE only where logind is, see CurrentUserAvailable).
func currentUserBuilt(bool) bool { return true }

// account is a passwd entry.
type account struct {
	name     string
	uid, gid int
	home     string
}

// runtimeRoot is where logind puts each user's XDG runtime directory (tests point it elsewhere).
var runtimeRoot = "/run/user"

// platformIdentityFor resolves the session's user: its passwd entry (local files, else NSS through getent), its supplementary groups (NSS
// through id -G, else local files) and its session environment. A uid 0 account, or one whose primary or supplementary groups include gid 0, is
// refused (policy): the job would hold root's group rights. A passwd name that differs from the session's user name is refused
// (identity_failed): the session would not be what was selected.
func platformIdentityFor(s session.Session) (*Identity, error) {
	if s.UID == 0 {
		return nil, contextErr(RefusePolicy, session.CauseRoot, nil)
	}
	if s.UID < 0 {
		return nil, contextErr(RefuseIdentityFailed, "account_unresolved", errors.New("the session has no uid"))
	}
	acct, err := lookupAccount(s.UID)
	if err != nil {
		return nil, contextErr(RefuseIdentityFailed, "account_unresolved", err)
	}
	if acct.uid == 0 {
		return nil, contextErr(RefusePolicy, session.CauseRoot, nil)
	}
	if acct.name != s.User {
		return nil, contextErr(RefuseIdentityFailed, "account_mismatch", fmt.Errorf("session user %q, passwd name %q for uid %d", s.User, acct.name, s.UID))
	}
	groups, err := lookupGroups(acct)
	if err != nil {
		return nil, contextErr(RefuseIdentityFailed, "groups_unresolved", err)
	}
	// A group the account's systemd user manager still holds but the group database no longer lists (the account was taken out of it while logged in)
	// is still in the reach of the user's own services. The Groups line of that one process is compared with the database before every job; an extra
	// group is a refusal (see sessionExtraGroups).
	extra, gerr := sessionExtraGroups(s, acct, groups)
	if gerr != nil {
		return nil, contextErr(RefusePolicy, "session_groups_unverifiable", gerr)
	}
	for _, g := range extra {
		if g == 0 {
			return nil, contextErr(RefusePolicy, "root_group", nil)
		}
	}
	if len(extra) > 0 {
		if cause := rootEquivalentGroup(extra); cause == "root_equivalent_group" {
			return nil, contextErr(RefusePolicy, "root_equivalent_group", nil)
		}
		return nil, contextErr(RefusePolicy, "session_groups_differ", fmt.Errorf("the session holds groups %v that the group database does not list for %s", extra, acct.name))
	}
	if acct.gid == 0 {
		return nil, contextErr(RefusePolicy, "root_group", nil)
	}
	for _, g := range groups {
		if g == 0 {
			return nil, contextErr(RefusePolicy, "root_group", nil)
		}
	}
	switch rootEquivalentGroup(groups) {
	case "root_equivalent_group":
		return nil, contextErr(RefusePolicy, "root_equivalent_group", nil)
	case "group_name_unresolved":
		// its own cause: an NSS (AD, SSSD) outage or a gid without a name is not a root-equivalent group, but it cannot be judged either
		return nil, contextErr(RefuseIdentityFailed, "group_name_unresolved", nil)
	}
	if cause, why := passwordlessRootRoute(acct, groups); cause != "" {
		return nil, contextErr(RefusePolicy, cause, why)
	}
	env, dir := userEnv(s, acct)
	return &Identity{
		User: acct.name, UserID: strconv.Itoa(acct.uid), Env: env, Dir: dir,
		plat: platformIdentity{uid: uint32(acct.uid), gid: uint32(acct.gid), groups: groups},
	}, nil
}

// procRoot is where the process tables are (tests point it elsewhere).
var procRoot = "/proc"

// cgroupRoot is the cgroup file system (tests point it elsewhere).
var cgroupRoot = "/sys/fs/cgroup"

// userManagerPID is the pid of the account's systemd user manager (user@<uid>.service): 0 when there is none (nothing to compare), -1 when a manager
// exists but could not be identified (not the same as none); tests replace it.
var userManagerPID = realUserManagerPID

// realUserManagerPID asks systemd for the main pid of user@<uid>.service and, when that does not answer, reads the cgroup of the unit (init.scope on
// current systemd, the unit's own cgroup on older ones). A pid systemd names is returned as it is (the caller reads and checks it); in the cgroup only a
// process named systemd that belongs to the uid counts, and a cgroup that holds processes of which none is it gives -1.
func realUserManagerPID(uid int) int {
	unit := fmt.Sprintf("user@%d.service", uid)
	if n := mainPID(unit); n > 0 {
		return n
	}
	base := filepath.Join(cgroupRoot, "user.slice", fmt.Sprintf("user-%d.slice", uid), unit)
	seen := false
	for _, f := range []string{filepath.Join(base, "init.scope", "cgroup.procs"), filepath.Join(base, "cgroup.procs")} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, w := range strings.Fields(string(b)) {
			if n, err := strconv.Atoi(w); err == nil {
				seen = true
				if isUserManager(n, uid) {
					return n
				}
			}
		}
	}
	if seen {
		return -1
	}
	return 0
}

// mainPID asks systemd for the main pid of a unit (0 when it does not say); tests replace it so that no test asks the real systemd.
var mainPID = realMainPID

func realMainPID(unit string) int {
	out, err := runTool("systemctl", "show", "--property=MainPID", "--value", unit)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

func isUserManager(pid, uid int) bool {
	st, ok := readStatus(pid)
	return ok && st.name == "systemd" && len(st.uids) > 0 && st.uids[0] == strconv.Itoa(uid)
}

type procStatus struct {
	name      string
	uids      []string
	groups    []uint32
	hasGroups bool
}

// readStatus reads the Name, the Uid fields and the Groups of /proc/<pid>/status (ok is false for a process that cannot be read).
func readStatus(pid int) (procStatus, bool) {
	var st procStatus
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return st, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch k {
		case "Name":
			st.name = strings.TrimSpace(v)
		case "Uid":
			st.uids = strings.Fields(v)
		case "Groups":
			st.hasGroups = true
			for _, w := range strings.Fields(v) {
				g, err := strconv.ParseUint(w, 10, 32)
				if err != nil {
					return st, false // a group id that is not a number: not understood
				}
				st.groups = append(st.groups, uint32(g))
			}
		}
	}
	return st, true
}

// sessionExtraGroups returns the supplementary groups of the account's systemd user manager that are not in the account's group list (db). The
// manager is the process every service of the user's own manager inherits its groups from, and it keeps the groups it was started with: an account
// taken out of a group while its manager runs still holds the group there. Only the Groups line of that one process is read (the leader of a logind
// session is no use: for ssh, login and gdm it is a root process).
//
// "Nothing to compare" and "could not look" are different: with no user manager at all (no systemd, no user@.service running) it returns nil and no
// error; with a user manager that exists but cannot be identified or whose status cannot be read or understood it returns an error, and the job is
// refused with a reason of its own.
func sessionExtraGroups(s session.Session, a account, db []uint32) ([]uint32, error) {
	pid := userManagerPID(a.uid)
	if pid == 0 {
		return nil, nil
	}
	if pid < 0 {
		return nil, fmt.Errorf("the user manager of %s exists but could not be identified", a.name)
	}
	st, ok := readStatus(pid)
	if !ok || st.name != "systemd" || len(st.uids) == 0 || st.uids[0] != strconv.Itoa(a.uid) || !st.hasGroups {
		return nil, fmt.Errorf("the status of the user manager (pid %d) of %s could not be read or understood", pid, a.name)
	}
	have := map[uint32]bool{}
	for _, g := range db {
		have[g] = true
	}
	var extra []uint32
	seen := map[uint32]bool{}
	for _, g := range st.groups {
		if !have[g] && !seen[g] {
			seen[g] = true
			extra = append(extra, g)
		}
	}
	return extra, nil
}

// rootEquivalentGroupNames are groups whose members hold root without being root: they drive a root daemon (docker, lxd, incus, libvirt) or read and write the
// raw disks. no_new_privs stops setuid programs, not this, so a current_user job for such an account would give its requester root without the System approval
// chain; the account is refused like one in gid 0 (policy, root_equivalent_group). Resolved by NAME through NSS, so a renumbered group is still caught.
var rootEquivalentGroupNames = map[string]bool{
	"docker": true, "dockerroot": true, "lxd": true, "incus": true, "incus-admin": true, "libvirt": true, "libvirtd": true, "disk": true, "microk8s": true,
}

// rootDaemonSockets are the control sockets of those daemons: whatever group owns one (mode giving that group write access, owner root) is root-equivalent
// too, so a site that renamed its docker group is still covered. Tests replace the list.
var rootDaemonSockets = []string{
	"/var/run/docker.sock", "/run/podman/podman.sock", "/run/libvirt/libvirt-sock", "/var/lib/lxd/unix.socket", "/var/snap/lxd/common/lxd/unix.socket",
	"/var/lib/incus/unix.socket", "/run/incus/unix.socket",
}

// groupName is the name of a gid: /etc/group first, then NSS through getent ("" when unknown).
func groupName(gid uint32) string {
	if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
		return g.Name
	}
	if out, err := runTool("getent", "group", strconv.FormatUint(uint64(gid), 10)); err == nil {
		if name, _, ok := strings.Cut(strings.TrimSpace(string(out)), ":"); ok {
			return name
		}
	}
	return ""
}

// rootEquivalentGroup returns "root_equivalent_group" when any gid is a root-equivalent group (see rootEquivalentGroupNames and rootDaemonSockets),
// "group_name_unresolved" when none is but a gid has no resolvable name (the socket-owner check still applied to it), else "".
func rootEquivalentGroup(groups []uint32) string {
	unresolved := false
	sockGroups := map[uint32]bool{}
	for _, p := range rootDaemonSockets {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm()&0o020 == 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == 0 && st.Gid != 0 {
			sockGroups[st.Gid] = true
		}
	}
	for _, g := range groups {
		name := groupName(g)
		if sockGroups[g] || rootEquivalentGroupNames[name] {
			return "root_equivalent_group"
		}
		if name == "" {
			unresolved = true // cannot be judged by name: refused with its own cause, never allowed
		}
	}
	if unresolved {
		return "group_name_unresolved"
	}
	return ""
}

// lookupAccount finds the passwd entry of uid: /etc/passwd first (os/user without cgo), then NSS through getent (SSSD, LDAP, winbind users).
func lookupAccount(uid int) (account, error) {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		gid, gerr := strconv.Atoi(u.Gid)
		if gerr != nil {
			return account{}, fmt.Errorf("passwd gid %q", u.Gid)
		}
		return account{name: u.Username, uid: uid, gid: gid, home: u.HomeDir}, nil
	}
	out, err := runTool("getent", "passwd", strconv.Itoa(uid))
	if err != nil {
		return account{}, fmt.Errorf("no passwd entry for uid %d: %w", uid, err)
	}
	return parsePasswdLine(strings.TrimSpace(string(out)), uid)
}

func parsePasswdLine(line string, uid int) (account, error) {
	f := strings.Split(line, ":")
	if len(f) < 7 {
		return account{}, errors.New("malformed passwd entry")
	}
	u, err1 := strconv.Atoi(f[2])
	g, err2 := strconv.Atoi(f[3])
	if err1 != nil || err2 != nil || u != uid || f[0] == "" {
		return account{}, errors.New("malformed passwd entry")
	}
	return account{name: f[0], uid: u, gid: g, home: f[5]}, nil
}

// lookupGroups is initgroups(3) as data: the primary group plus every group NSS lists for the account (id -G), else /etc/group.
func lookupGroups(a account) ([]uint32, error) {
	var ids []string
	if out, err := runTool("id", "-G", "--", a.name); err == nil {
		ids = strings.Fields(string(out))
	} else if u, uerr := user.LookupId(strconv.Itoa(a.uid)); uerr == nil {
		if ids, err = u.GroupIds(); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	seen := map[uint32]bool{}
	out := []uint32{uint32(a.gid)}
	seen[uint32(a.gid)] = true
	for _, s := range ids {
		g, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("group id %q", s)
		}
		if !seen[uint32(g)] {
			seen[uint32(g)] = true
			out = append(out, uint32(g))
		}
	}
	if len(out) > 65536 {
		return nil, errors.New("too many groups")
	}
	return out, nil
}

// runTool runs a system tool (by its fixed path in a root-owned system directory, never through the agent's PATH) with the minimal child
// environment and a short timeout, and returns its standard output.
func runTool(name string, args ...string) ([]byte, error) {
	bin := ""
	for _, d := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && rootOwnedNotWritable(fi) {
			bin = p
			break
		}
	}
	if bin == "" {
		return nil, fmt.Errorf("%s not found", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.Env = childenv.Base()
	var out bytes.Buffer
	c.Stdout = &out
	if err := c.Run(); err != nil {
		return nil, err
	}
	if out.Len() > 1<<20 {
		return nil, errors.New("output too large")
	}
	return out.Bytes(), nil
}

func rootOwnedNotWritable(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// ownedDir reports whether p is a real directory (not a symbolic link) owned by uid and not writable by group or others.
func ownedDir(p string, uid int) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid && fi.Mode().Perm()&0o022 == 0
}

// ownedSocket / ownedFile: a socket or regular file (not a link) owned by uid.
func ownedOfType(p string, uid int, mode os.FileMode) bool {
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode().Type() != mode {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

var x11DisplayRE = regexp.MustCompile(`^:[0-9]{1,4}(\.[0-9]{1,3})?$`)

// userEnv is the job's base environment in the user's session: a fixed PATH and locale (as a system job has), the account's HOME, USER and
// LOGNAME, the session's id, class and type, and, only when the session has them and they belong to the user, XDG_RUNTIME_DIR,
// DBUS_SESSION_BUS_ADDRESS, WAYLAND_DISPLAY (a Wayland session) and DISPLAY + XAUTHORITY (an X11 session on a local display). Nothing of the
// agent's own environment. The working directory is the home directory when it is the user's own, else the job's private temporary folder
// (set when the script is staged).
func userEnv(s session.Session, a account) (env []string, dir string) {
	env = []string{
		"PATH=" + childenv.UnixPath, "LANG=C.UTF-8",
		"HOME=" + a.home, "USER=" + a.name, "LOGNAME=" + a.name,
		"XDG_SESSION_ID=" + s.ID, "XDG_SESSION_CLASS=" + session.ClassUser,
	}
	if s.Type != "" && s.Type != "unspecified" {
		env = append(env, "XDG_SESSION_TYPE="+s.Type)
	}
	rt := filepath.Join(runtimeRoot, strconv.Itoa(a.uid))
	if !ownedDir(rt, a.uid) {
		rt = ""
	}
	if rt != "" {
		env = append(env, "XDG_RUNTIME_DIR="+rt)
		if ownedOfType(filepath.Join(rt, "bus"), a.uid, os.ModeSocket) {
			env = append(env, "DBUS_SESSION_BUS_ADDRESS=unix:path="+filepath.Join(rt, "bus"))
		}
		if s.Type == "wayland" && ownedOfType(filepath.Join(rt, "wayland-0"), a.uid, os.ModeSocket) {
			env = append(env, "WAYLAND_DISPLAY=wayland-0")
		}
	}
	if s.Type == "x11" && x11DisplayRE.MatchString(s.Display) {
		env = append(env, "DISPLAY="+s.Display)
		var cands []string
		if rt != "" {
			cands = append(cands, filepath.Join(rt, "gdm", "Xauthority"))
		}
		if filepath.IsAbs(a.home) {
			cands = append(cands, filepath.Join(a.home, ".Xauthority"))
		}
		for _, xa := range cands {
			if ownedOfType(xa, a.uid, 0) {
				env = append(env, "XAUTHORITY="+xa)
				break
			}
		}
	}
	if a.home != "" && ownedDir(a.home, a.uid) {
		dir = a.home
	}
	return env, dir
}

// stage makes the job's staged script readable by the job's account only, and gives the job a private temporary folder: the script file
// (written by BuildJobCommand into a fresh root-owned 0700 directory) becomes the user's, mode 0400; the directory stays root's but becomes
// 0711 (traversable, not listable, not writable: the user can neither add nor remove anything in it); tmp/ inside it is the user's, 0700, and
// is TMPDIR (and the working directory when the home directory is unusable). The whole directory is removed as root after the job's process
// tree was killed.
func (id *Identity) stage(sc *ScriptCmd) error {
	if len(sc.Args) == 0 {
		return errors.New("no script file")
	}
	file := sc.Args[len(sc.Args)-1]
	dir := filepath.Dir(file)
	if !strings.HasPrefix(filepath.Base(dir), "rivetit-job-") {
		return errors.New("unexpected script location")
	}
	uid, gid := int(id.plat.uid), int(id.plat.gid)
	if err := os.Chown(file, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(file, 0o400); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	if err := os.Chown(tmp, uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		return err
	}
	id.Env = append(id.Env, "TMPDIR="+tmp)
	if id.Dir == "" {
		id.Dir = tmp
	}
	return nil
}

// start creates the job's process as the account: proctree prepares the container (process group, the job's cgroup), then the credentials
// are set (setgroups, setgid, setuid in the child before exec) and the child is created from a thread that has no_new_privs, which the child
// inherits: setuid / setgid bits and file capabilities of anything it runs are ignored (sudo, su, pkexec cannot raise it back). The thread
// is locked and never unlocked, so Go discards it when this goroutine ends and no other goroutine ever runs on it.
func (id *Identity) start(t *proctree.Tree, mk func() *exec.Cmd) (*exec.Cmd, error) {
	p := id.plat
	if p.uid == 0 || p.gid == 0 {
		t.Release(false)
		return nil, errors.New("refusing to start a current_user job as uid or gid 0")
	}
	cred := &syscall.Credential{Uid: p.uid, Gid: p.gid, Groups: append([]uint32(nil), p.groups...), NoSetGroups: p.noSetGroups}
	type started struct {
		cmd *exec.Cmd
		err error
	}
	ch := make(chan started, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Release(false)
			ch <- started{nil, fmt.Errorf("no_new_privs: %w", err)}
			return
		}
		cmd, err := proctree.StartAdjusted(t, mk, func(c *exec.Cmd) { c.SysProcAttr.Credential = cred })
		ch <- started{cmd, err}
	}()
	r := <-ch
	return r.cmd, r.err
}
