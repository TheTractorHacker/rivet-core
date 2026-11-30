// Package session discovers the interactive user sessions of the device and selects the one a current_user job runs in (execution contexts,
// lane B2).
//
//   - Linux: systemd-logind (or elogind), read from its state files under /run/systemd/sessions, the same files libsystemd's sd-login reads; the
//     screen lock (LockedHint) is asked from loginctl. Without logind the fallback is utmp, which lists logins but cannot tell an active, a
//     locked or a remote session apart reliably (it is group-writable and its host field is set by the login program): a utmp session is never
//     eligible, so a current_user job is refused there.
//   - Windows: the Terminal Services API (WTSEnumerateSessions and WTSQuerySessionInformation): the console session and every RDP session, with
//     their state and lock state. UNVERIFIED on a real Windows machine.
//   - Other systems: no sessions.
//
// The selection (Select) is pure and the same on every OS. Its rules are the frozen contract of the current_user context: an empty selector
// means the single active local console session; a remote session is used only when it is named; no eligible session, more than one eligible
// session with none named, or a named session that is gone, locked or not active is a refusal; a root (uid 0) or Local SYSTEM session is never
// selected. Nothing is ever picked arbitrarily and nothing falls back to the agent's own account.
package session

import (
	"errors"
	"strings"
)

// Where a session list came from.
const (
	SourceLogind = "logind"
	SourceUtmp   = "utmp"
	SourceWTS    = "wts"
)

// maxSessions bounds one discovery (a machine with more sessions than this is not a desktop the context is for).
const maxSessions = 512

// ClassUser is the logind class of a normal user session (the only class a job may run in). Windows sessions with a user are reported with it.
const ClassUser = "user"

// Session is one login session.
type Session struct {
	ID     string // logind session id; Windows session id (decimal); utmp: the terminal line
	User   string // account name (Windows: without the domain)
	Domain string // Windows only: the account's domain (the computer name for a local account)
	UID    int    // Linux uid; -1 where it does not apply (Windows)
	// State is the source's own word: logind active/online/closing, Windows active/connected/disconnected/..., utmp unknown.
	State  string
	Active bool // logind ACTIVE=1 with STATE=active (the foreground session of its seat, or a seatless session); Windows WTSActive
	Locked bool // the screen is locked (logind LockedHint, Windows WTS_SESSIONSTATE_LOCK); false when it cannot be known
	Remote bool // ssh, remote X, RDP
	// Console: the session sits on a physical seat (logind SEAT is set) or is the Windows console session. Only a console session is ever
	// chosen without being named.
	Console bool
	Class   string // logind CLASS (user, greeter, lock-screen, background, manager, ...); ClassUser for a Windows session with a user
	Type    string // logind TYPE (tty, x11, wayland, mir, unspecified); Windows console or rdp
	Seat    string
	TTY     string
	Display string // the X11 display of the session (logind DISPLAY), when it has one
	Leader  int    // the session leader's pid (logind LEADER, utmp ut_pid), 0 when unknown
}

// List is the outcome of one discovery.
type List struct {
	Source   string // SourceLogind, SourceWTS or SourceUtmp; "" when this system offers nothing to discover sessions with
	Sessions []Session
	// FoldCase: account names compare case-insensitively (Windows). On Linux they are case-sensitive.
	FoldCase bool
}

// Provider discovers the sessions of the device.
type Provider interface {
	Discover() (List, error)
}

// Cause words of a refusal. They are fixed words (never data from the device or the job), so a refusal report can carry one.
const (
	CauseNoSession       = "no_session"               // no eligible console session
	CauseAmbiguous       = "ambiguous_session"        // more than one eligible session and none named, or a selector naming several
	CauseNotFound        = "session_not_found"        // the named session or user has no session (logged off, or never was)
	CauseLocked          = "session_locked"           // the session's screen is locked
	CauseInactive        = "session_inactive"         // not active: another session holds the seat, closing, or disconnected
	CauseNotInteractive  = "session_not_interactive"  // a greeter, lock screen, background or service-manager session, or no terminal or display
	CauseRemoteNotNamed  = "remote_session_not_named" // only remote sessions exist and none was named
	CauseRoot            = "root_session"             // uid 0 / Local SYSTEM: never a current_user target
	CauseNoSessionSource = "no_session_source"        // no logind (or WTS) on this device: sessions cannot be established
)

// Refusal is a selection that found no session to run in. Cause is one of the Cause* words.
type Refusal struct{ Cause string }

func (r *Refusal) Error() string { return "no session to run in: " + r.Cause }

// CauseOf returns the cause word of a refusal ("" when err is not one).
func CauseOf(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Cause
	}
	return ""
}

func refuse(c string) error { return &Refusal{Cause: c} }

// interactive reports whether a job may run in the session at all: a user-class session that has a terminal or a display (a seat, or the
// Windows session of a logged-on user). A logind session of type "unspecified" (a cron job, systemd-run, a command over ssh without a
// terminal) is not.
func interactive(s Session) bool {
	if s.Class != ClassUser || s.User == "" {
		return false
	}
	switch s.Type {
	case "tty", "x11", "wayland", "mir", "console", "rdp":
		return true
	}
	return s.Console
}

// root reports whether the session belongs to root (uid 0) or to a Windows service account.
func root(s Session) bool {
	if s.UID == 0 {
		return true
	}
	if s.UID < 0 { // Windows
		switch strings.ToUpper(s.User) {
		case "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "LOCALSERVICE", "NETWORKSERVICE":
			return strings.EqualFold(s.Domain, "NT AUTHORITY") || s.Domain == ""
		}
	}
	return false
}

// Eligible returns nil when a job may run in the session, otherwise the refusal (most fundamental reason first).
func Eligible(s Session) error {
	switch {
	case root(s):
		return refuse(CauseRoot)
	case !interactive(s):
		return refuse(CauseNotInteractive)
	case !s.Active || s.State == "closing":
		return refuse(CauseInactive)
	case s.Locked:
		return refuse(CauseLocked)
	}
	return nil
}

// causeRank orders the causes of ineligible sessions when one of them has to explain a refusal: the session closest to usable wins.
var causeRank = map[string]int{CauseRoot: 0, CauseLocked: 1, CauseInactive: 2, CauseNotInteractive: 3}

func explain(ss []Session) error {
	best := ""
	for _, s := range ss {
		c := CauseOf(Eligible(s))
		if c == "" {
			continue
		}
		if best == "" || causeRank[c] < causeRank[best] {
			best = c
		}
	}
	if best == "" {
		best = CauseNotFound
	}
	return refuse(best)
}

// Select chooses the session a current_user job runs in.
//
//   - selector "": the single eligible LOCAL CONSOLE session (on a seat / the Windows console). None: refused (a remote session, an
//     unattended service session or a session without a seat is never used unnamed); more than one: refused (never one picked arbitrarily).
//   - otherwise the selector names a session id or an account (Linux: the exact user name; Windows: name, DOMAIN\name or name@DOMAIN, case
//     insensitive). A session id is taken as it is (remote or not) when it is eligible. An account: its eligible local session; if it has
//     none, its single eligible remote session (naming the account names that session); more than one at that level is refused. A selector
//     that matches a session id AND a different session's account is refused as ambiguous.
//
// A root / Local SYSTEM session is never selected, whatever the selector says.
func Select(l List, selector string) (Session, error) {
	if l.Source == "" {
		return Session{}, refuse(CauseNoSessionSource)
	}
	// (a utmp list is never Active, so none of its sessions is eligible: it explains a refusal and nothing more)
	if selector == "" {
		return selectConsole(l.Sessions)
	}
	return selectNamed(l, selector)
}

func selectConsole(ss []Session) (Session, error) {
	var local, candidates []Session
	remote := false
	for _, s := range ss {
		if s.Remote {
			if interactive(s) && !root(s) {
				remote = true
			}
			continue
		}
		if !s.Console {
			continue
		}
		local = append(local, s)
		if Eligible(s) == nil {
			candidates = append(candidates, s)
		}
	}
	switch {
	case len(candidates) == 1:
		return candidates[0], nil
	case len(candidates) > 1:
		return Session{}, refuse(CauseAmbiguous)
	}
	var users []Session
	for _, s := range local {
		if s.Class == ClassUser {
			users = append(users, s)
		}
	}
	if len(users) > 0 {
		return Session{}, explain(users)
	}
	if remote {
		return Session{}, refuse(CauseRemoteNotNamed)
	}
	return Session{}, refuse(CauseNoSession)
}

// accountMatches reports whether selector names the session's account.
func accountMatches(s Session, selector string, fold bool) bool {
	if s.User == "" {
		return false
	}
	eq := func(a, b string) bool {
		if fold {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	if eq(selector, s.User) {
		return true
	}
	if s.Domain == "" {
		return false
	}
	if d, u, ok := strings.Cut(selector, `\`); ok {
		return eq(d, s.Domain) && eq(u, s.User)
	}
	if u, d, ok := strings.Cut(selector, "@"); ok {
		return eq(d, s.Domain) && eq(u, s.User)
	}
	return false
}

func selectNamed(l List, selector string) (Session, error) {
	var byID, byUser []Session
	for _, s := range l.Sessions {
		if s.ID == selector {
			byID = append(byID, s)
		}
		if accountMatches(s, selector, l.FoldCase) {
			byUser = append(byUser, s)
		}
	}
	if len(byID) > 1 {
		return Session{}, refuse(CauseAmbiguous)
	}
	if len(byID) == 1 {
		for _, s := range byUser {
			if s.ID != byID[0].ID {
				return Session{}, refuse(CauseAmbiguous) // "2" is a session id and also another session's account name
			}
		}
		if err := Eligible(byID[0]); err != nil {
			return Session{}, err
		}
		return byID[0], nil
	}
	if len(byUser) == 0 {
		return Session{}, refuse(CauseNotFound)
	}
	var local, remote []Session
	for _, s := range byUser {
		if Eligible(s) != nil {
			continue
		}
		if s.Remote {
			remote = append(remote, s)
		} else {
			local = append(local, s)
		}
	}
	switch {
	case len(local) == 1:
		return local[0], nil
	case len(local) > 1:
		return Session{}, refuse(CauseAmbiguous)
	case len(remote) == 1:
		return remote[0], nil
	case len(remote) > 1:
		return Session{}, refuse(CauseAmbiguous)
	}
	return Session{}, explain(byUser)
}

// Same reports whether two sightings are the same login: same id, same account, and (when both know it) the same leader process. The
// current_user context re-checks a running job's session with it: a session id that was reused by another login is not the same session.
func Same(a, b Session) bool {
	if a.ID != b.ID || a.User != b.User || a.UID != b.UID || !strings.EqualFold(a.Domain, b.Domain) {
		return false
	}
	return a.Leader == 0 || b.Leader == 0 || a.Leader == b.Leader
}

// Find returns the session of l that is the same login as s.
func Find(l List, s Session) (Session, bool) {
	for _, c := range l.Sessions {
		if Same(c, s) {
			return c, true
		}
	}
	return Session{}, false
}
