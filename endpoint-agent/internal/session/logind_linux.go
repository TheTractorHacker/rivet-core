//go:build linux

package session

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"rivetit-agent/internal/childenv"
)

// SessionsDir is where systemd-logind (and elogind) keeps one state file per session. libsystemd's sd-login API reads these same files; the
// agent has no libsystemd (it is built without cgo), so it reads them itself.
const SessionsDir = "/run/systemd/sessions"

const maxSessionFileSize = 64 << 10

// Logind discovers sessions from systemd-logind's state files.
type Logind struct {
	// Root prefixes every path ("" = the real file system); tests point it at a fixture tree.
	Root string
	// Locked tells whether a session's screen is locked (logind LockedHint). nil asks loginctl. known=false when it cannot tell: the session
	// then counts as not locked (the lock is a presence signal, not a security boundary: the job runs as that user either way).
	Locked func(id string) (locked, known bool)
	// AnyOwner skips the check that the state directory is root-owned and not writable by group or others (test fixtures only).
	AnyOwner bool
}

// System is the provider of this OS: logind when it is present, else utmp (whose sessions are never eligible).
func System() Provider { return linuxSystem{} }

type linuxSystem struct{}

func (linuxSystem) Discover() (List, error) {
	if lg := (Logind{}); lg.Present() {
		return lg.Discover()
	}
	return Utmp{}.Discover()
}

// LogindPresent reports whether systemd-logind (or elogind) keeps session state here: the precondition of the current_user context on Linux.
func LogindPresent() bool { return Logind{}.Present() }

// Available reports whether this OS offers a session source a job may run in: logind on Linux (utmp alone is not enough).
func Available() bool { return LogindPresent() }

func (p Logind) dir() string { return filepath.Join(p.Root+"/", SessionsDir) }

// trusted reports whether fi (a directory or a state file) can only have been written by root.
func (p Logind) trusted(fi os.FileInfo) bool {
	if p.AnyOwner {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// Present reports whether logind's session directory exists and is root's. logind creates it when it starts and it stays (on /run) until
// the next boot.
func (p Logind) Present() bool {
	fi, err := os.Stat(p.dir())
	return err == nil && fi.IsDir() && p.trusted(fi)
}

var sessionIDRE = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

// Discover lists logind's sessions, in id order.
func (p Logind) Discover() (List, error) {
	l := List{Source: SourceLogind}
	ents, err := os.ReadDir(p.dir())
	if err != nil {
		return l, err
	}
	for _, e := range ents {
		if len(l.Sessions) >= maxSessions {
			break
		}
		if !sessionIDRE.MatchString(e.Name()) || !e.Type().IsRegular() { // skips the <id>.ref FIFOs and anything unexpected
			continue
		}
		s, ok := p.read(e.Name())
		if ok {
			l.Sessions = append(l.Sessions, s)
		}
	}
	sort.Slice(l.Sessions, func(i, j int) bool { return l.Sessions[i].ID < l.Sessions[j].ID })
	for i := range l.Sessions {
		s := &l.Sessions[i]
		if interactive(*s) && s.Active && !root(*s) {
			locked := p.Locked
			if locked == nil {
				locked = loginctlLocked
			}
			if v, known := locked(s.ID); known {
				s.Locked = v
			}
		}
	}
	return l, nil
}

// read parses one session state file (KEY=VALUE lines, values possibly quoted the way systemd's env files are). A file that is not
// root's, is too large or lacks UID/USER is skipped.
func (p Logind) read(id string) (Session, bool) {
	f, err := os.Open(filepath.Join(p.dir(), id))
	if err != nil {
		return Session{}, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !p.trusted(fi) || fi.Size() > maxSessionFileSize {
		return Session{}, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSessionFileSize))
	if err != nil {
		return Session{}, false
	}
	kv := parseEnvFile(b)
	uid, err := strconv.Atoi(kv["UID"])
	if err != nil || uid < 0 || kv["USER"] == "" {
		return Session{}, false
	}
	s := Session{
		ID: id, User: kv["USER"], UID: uid,
		State: kv["STATE"], Class: kv["CLASS"], Type: kv["TYPE"],
		Seat: kv["SEAT"], TTY: kv["TTY"], Display: kv["DISPLAY"],
		Remote: kv["REMOTE"] == "1",
	}
	// ACTIVE=1 alone is not enough: a session that is closing (its user logged out, processes still lingering) keeps ACTIVE until it is gone
	s.Active = kv["ACTIVE"] == "1" && s.State == "active"
	s.Console = s.Seat != "" && !s.Remote
	s.Leader, _ = strconv.Atoi(kv["LEADER"])
	return s, true
}

// parseEnvFile reads KEY=VALUE lines. A value in double quotes has backslash escapes; one in single quotes is literal; comments and blank
// lines are skipped. (The subset of systemd's env-file syntax that logind writes.)
func parseEnvFile(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), maxSessionFileSize)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			continue
		}
		out[strings.TrimSpace(k)] = unquote(strings.TrimSpace(v))
	}
	return out
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		in := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(in); i++ {
			if in[i] == '\\' && i+1 < len(in) {
				i++
			}
			b.WriteByte(in[i])
		}
		return b.String()
	}
	return v
}

// loginctlLocked asks logind for a session's LockedHint (not kept in the state files). It runs loginctl from a root-owned system path with
// the agent's minimal child environment and a short timeout.
func loginctlLocked(id string) (bool, bool) {
	if !sessionIDRE.MatchString(id) {
		return false, false
	}
	bin := ""
	for _, c := range []string{"/usr/bin/loginctl", "/bin/loginctl"} {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0 {
				bin = c
				break
			}
		}
	}
	if bin == "" {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, "show-session", id, "--property=LockedHint", "--value")
	c.Env = childenv.Base()
	out, err := c.Output()
	if err != nil {
		return false, false
	}
	switch strings.TrimSpace(string(out)) {
	case "yes":
		return true, true
	case "no":
		return false, true
	}
	return false, false
}
