//go:build windows

package jobs

// Windows-unverified (lane B2): compiled with GOOS=windows go test -c, never run here. On the Windows verification machine run
// `go test -run CurrentUserWindows ./internal/jobs/` as SYSTEM (psexec -s) with a user logged on at the console.

import (
	"os"
	"strings"
	"testing"

	"rivetit-agent/internal/proctree"
	"rivetit-agent/internal/session"
)

// The checks that come before any token is asked for: a session id that is not a number, and session 0 (services), are refused.
func TestCurrentUserWindowsRefusesSessionZeroAndBadIDs(t *testing.T) {
	for id, cause := range map[string]string{"0": "services_session", "x": "session_id", "-1": "session_id"} {
		_, err := platformIdentityFor(session.Session{ID: id, User: "alice", Domain: "CORP", UID: -1})
		if _, c := refusalOf(err); c != cause {
			t.Errorf("session %q: cause %q, want %q (%v)", id, c, cause, err)
		}
	}
}

// With a user logged on at the console (run as SYSTEM): the token is the user's own, not elevated, in that session, and its environment is
// the user's (USERPROFILE), not the agent's.
func TestCurrentUserWindowsConsoleUserToken(t *testing.T) {
	l, err := session.System().Discover()
	if err != nil {
		t.Skip("WTS not available: ", err)
	}
	s, err := session.Select(l, "")
	if err != nil {
		t.Skip("no eligible console session: ", err)
	}
	id, err := platformIdentityFor(s)
	if err != nil {
		t.Fatalf("console session %s (%s\\%s): %v", s.ID, s.Domain, s.User, err)
	}
	defer id.Close()
	if !strings.EqualFold(id.User, s.Domain+`\`+s.User) || !strings.HasPrefix(id.UserID, "S-1-5-21-") {
		t.Errorf("identity %+v", id)
	}
	if id.plat.token.IsElevated() {
		t.Error("an elevated token")
	}
	profile := ""
	for _, kv := range id.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, "USERPROFILE") {
			profile = v
		}
	}
	if profile == "" || strings.EqualFold(profile, os.Getenv("USERPROFILE")) {
		t.Errorf("USERPROFILE %q is not the user's (agent: %q)", profile, os.Getenv("USERPROFILE"))
	}
}

func TestCurrentUserWindowsStartWithoutTokenFails(t *testing.T) {
	id := &Identity{}
	if _, err := id.start(proctree.New(proctree.Options{}), nil); err == nil {
		t.Fatal("started without a token")
	}
}
