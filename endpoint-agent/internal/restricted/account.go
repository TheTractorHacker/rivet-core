package restricted

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// The Linux account checks are pure (file contents in, verdict out) so they are tested on every OS.

// account is the restricted account as /etc/passwd describes it.
type account struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

// fix is something wrong with the account that the agent repairs itself (it is the agent's own account) before re-checking.
type fix string

const (
	fixShell  fix = "shell"  // a login shell: set nologin
	fixLock   fix = "lock"   // a usable (or empty) password: lock it
	fixGroups fix = "groups" // listed as a member of other groups: remove every supplementary group
)

// errNoAccount: there is no passwd entry of that name yet.
var errNoAccount = errors.New("the account does not exist")

type passwdEntry struct {
	name, pw    string
	uid, gid    uint32
	home, shell string
}

func parsePasswd(b []byte) []passwdEntry {
	var out []passwdEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.ParseUint(f[2], 10, 32)
		gid, err2 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdEntry{name: f[0], pw: f[1], uid: uint32(uid), gid: uint32(gid), home: f[5], shell: f[6]})
	}
	return out
}

type groupEntry struct {
	name    string
	gid     uint32
	members []string
}

func parseGroup(b []byte) []groupEntry {
	var out []groupEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		gid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		g := groupEntry{name: f[0], gid: uint32(gid)}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.members = append(g.members, m)
			}
		}
		out = append(out, g)
	}
	return out
}

// shadowPassword is the password field of name in /etc/shadow (ok=false: no entry).
func shadowPassword(b []byte, name string) (pw string, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Split(strings.TrimSpace(sc.Text()), ":")
		if len(f) >= 2 && f[0] == name {
			return f[1], true
		}
	}
	return "", false
}

// noLoginShell reports whether shell refuses every login.
func noLoginShell(shell string) bool {
	switch path.Base(shell) {
	case "nologin", "false":
		return true
	}
	return false
}

// locked reports whether a password field allows no password login: "!..." (locked, also "!!" of a new account), "*" (no password). An empty
// field means NO password is needed: that is not locked.
func locked(pw string) bool { return strings.HasPrefix(pw, "!") || strings.HasPrefix(pw, "*") }

// accountFiles are the contents of the files that describe the account.
type accountFiles struct {
	Passwd, Group, Shadow []byte
	HaveShadow            bool
	Sudoers               map[string][]byte // /etc/sudoers and /etc/sudoers.d/*, by path
}

// checkAccount finds name and decides whether jobs may run as it. A hard problem (the account is root or shares root's group, another entry
// has its uid, its primary group is not its own, it is named in a sudoers file) is an error: the agent never runs a job as such an account and
// never edits it. The repairable ones are returned as fixes.
func checkAccount(name string, f accountFiles) (account, []fix, error) {
	var me *passwdEntry
	entries := parsePasswd(f.Passwd)
	for i := range entries {
		if entries[i].name == name {
			if me != nil {
				return account{}, nil, fmt.Errorf("%s has more than one passwd entry", name)
			}
			me = &entries[i]
		}
	}
	if me == nil {
		return account{}, nil, errNoAccount
	}
	a := account{Name: name, UID: me.uid, GID: me.gid, Home: me.home, Shell: me.shell}
	if me.uid == 0 || me.gid == 0 {
		return a, nil, fmt.Errorf("%s has uid %d / gid %d: root's identity is never used for restricted jobs", name, me.uid, me.gid)
	}
	for _, e := range entries {
		if e.name != name && e.uid == me.uid {
			return a, nil, fmt.Errorf("uid %d of %s is also the uid of %s", me.uid, name, e.name)
		}
	}
	var fixes []fix
	primaryOK := false
	for _, g := range parseGroup(f.Group) {
		if g.gid == me.gid {
			if g.name != name {
				return a, nil, fmt.Errorf("the primary group of %s is %s (gid %d), not its own group", name, g.name, g.gid)
			}
			primaryOK = true
		}
		for _, m := range g.members {
			if m == name && g.gid != me.gid {
				fixes = appendFix(fixes, fixGroups)
			}
		}
	}
	if !primaryOK {
		return a, nil, fmt.Errorf("the primary group %d of %s has no group entry", me.gid, name)
	}
	if !noLoginShell(me.shell) {
		fixes = appendFix(fixes, fixShell)
	}
	pw := me.pw
	if f.HaveShadow {
		if spw, ok := shadowPassword(f.Shadow, name); ok {
			pw = spw
		} else if pw == "x" {
			pw = "*" // shadowed, but there is no shadow entry: no password can match
		}
	} else if pw == "x" {
		pw = "*"
	}
	if !locked(pw) {
		fixes = appendFix(fixes, fixLock)
	}
	if where := namedInSudoers(name, me.uid, me.gid, f.Sudoers); where != "" {
		return a, fixes, fmt.Errorf("%s is named in %s: a restricted account must have no sudo rule", name, where)
	}
	return a, fixes, nil
}

func appendFix(l []fix, f fix) []fix {
	for _, x := range l {
		if x == f {
			return l
		}
	}
	return append(l, f)
}

// namedInSudoers returns the first sudoers file that names the account (by name or "#uid") or its group ("%name", "%#gid") as a word ("" =
// none). Best effort: with no_new_privs sudo cannot raise a restricted job's privileges anyway, but an account somebody gave sudo rights is not
// the account the agent created.
func namedInSudoers(name string, uid, gid uint32, files map[string][]byte) string {
	if len(files) == 0 {
		return ""
	}
	const sep = `($|[^A-Za-z0-9_.-])`
	byName := regexp.MustCompile(`(^|[^A-Za-z0-9_.-])%?` + regexp.QuoteMeta(name) + sep)
	byID := regexp.MustCompile(`(^|[^A-Za-z0-9_.-])(#` + strconv.FormatUint(uint64(uid), 10) + `|%#` + strconv.FormatUint(uint64(gid), 10) + `)` + sep)
	for p, b := range files {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			// "#" starts a comment, except "#123" (a user named by uid) and the #include / #includedir directives
			if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#include") && (len(line) < 2 || line[1] < '0' || line[1] > '9') {
				continue
			}
			if byName.MatchString(line) || byID.MatchString(line) {
				return p
			}
		}
	}
	return ""
}
