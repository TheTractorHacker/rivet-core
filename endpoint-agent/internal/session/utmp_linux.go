//go:build linux

package session

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Utmp discovers logins from the utmp file: the fallback where logind is absent. utmp cannot say whether a session is the active one of its
// seat or whether its screen is locked, and its host field (what tells a remote login) is written by the login program and, through the
// utmp group, by terminal emulators: so no utmp session is ever Active, and a current_user job is refused on such a system. The list still
// explains the refusal (and is what the agent can see).
type Utmp struct {
	Root string // "" = the real file system
	// Alive reports whether a pid still runs (nil = kill(pid, 0)); a record of a dead login process is stale.
	Alive func(pid int) bool
}

// utmp record layout (glibc struct utmp, 384 bytes on every Linux ABI the agent builds for).
const (
	utmpRecSize     = 384
	utmpUserProcess = 7
	maxUtmpBytes    = 4 << 20
)

// Discover lists the USER_PROCESS records of /run/utmp (or /var/run/utmp) whose process still runs.
func (u Utmp) Discover() (List, error) {
	l := List{Source: SourceUtmp}
	var b []byte
	var err error
	for _, p := range []string{"/run/utmp", "/var/run/utmp"} {
		if b, err = readLimited(filepath.Join(u.Root+"/", p), maxUtmpBytes); err == nil {
			break
		}
	}
	if err != nil {
		return l, err
	}
	alive := u.Alive
	if alive == nil {
		alive = pidAlive
	}
	for _, s := range parseUtmpSessions(b) {
		if s.Leader > 0 && !alive(s.Leader) {
			continue
		}
		if len(l.Sessions) >= maxSessions {
			break
		}
		l.Sessions = append(l.Sessions, s)
	}
	return l, nil
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("file too large")
	}
	return b, nil
}

func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// parseUtmpSessions turns the USER_PROCESS records into sessions: id = the terminal line, the user name, the login process as leader, remote
// when the host field names a host (a local X display is ":N"). State "unknown" and never Active (see Utmp).
func parseUtmpSessions(b []byte) []Session {
	var out []Session
	for off := 0; off+utmpRecSize <= len(b); off += utmpRecSize {
		rec := b[off : off+utmpRecSize]
		if int16(binary.LittleEndian.Uint16(rec[0:2])) != utmpUserProcess {
			continue
		}
		pid := int(int32(binary.LittleEndian.Uint32(rec[4:8])))
		line := cstr(rec[8 : 8+32])
		user := cstr(rec[44 : 44+32])
		host := cstr(rec[76 : 76+256])
		if user == "" || line == "" {
			continue
		}
		s := Session{ID: line, User: user, UID: -1, State: "unknown", Class: ClassUser, TTY: line, Leader: pid}
		switch {
		case strings.HasPrefix(host, ":"):
			s.Display, s.Type = host, "x11"
		case host != "":
			s.Remote, s.Type = true, "tty"
		default:
			s.Type = "tty"
		}
		s.Console = !s.Remote && (s.Display != "" || isVT(line))
		if uid, ok := lookupUID(user); ok {
			s.UID = uid
		}
		out = append(out, s)
	}
	return out
}

func isVT(line string) bool {
	n, ok := strings.CutPrefix(line, "tty")
	if !ok || n == "" {
		return false
	}
	_, err := strconv.Atoi(n)
	return err == nil
}

// lookupUID finds a user's uid in /etc/passwd (utmp records only the name). A name not found there keeps UID -1, which is never root.
var lookupUID = func(name string) (int, bool) {
	b, err := readLimited("/etc/passwd", 16<<20)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] == name {
			if uid, err := strconv.Atoi(f[2]); err == nil {
				return uid, true
			}
		}
	}
	return 0, false
}
