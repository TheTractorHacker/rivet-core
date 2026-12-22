//go:build linux

package jobs

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"testing"

	"rivetit-agent/internal/session"
)

// Against a real systemd user manager, on a throwaway machine only (the CI job "linux-session-groups" of the Endpoint agent workflow, a fresh VM with
// real systemd): RIVET_GROUPS_USER is an account whose user manager runs (lingering), and RIVET_GROUPS_EXTRA is the gid the account was removed from
// while that manager ran ("none" when it was not). The whole identity check runs on the real /proc: with an extra group it must refuse
// (`session_groups_differ`), without one it must not refuse for that. The session's leader is given as a root process (the agent itself), as the leader
// of an ssh, login or gdm session is.
func TestRealUserManagerGroups(t *testing.T) {
	name, want := os.Getenv("RIVET_GROUPS_USER"), os.Getenv("RIVET_GROUPS_EXTRA")
	if name == "" || os.Geteuid() != 0 {
		t.Skip("only on a throwaway machine as root with RIVET_GROUPS_USER and RIVET_GROUPS_EXTRA")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	_, err = platformIdentityFor(session.Session{User: name, UID: uid, Leader: os.Getpid()})
	var ce *ContextError
	switch {
	case want == "none" && err != nil:
		t.Errorf("refused although no group differs: %v", err)
	case want != "none" && (!errors.As(err, &ce) || ce.Cause != "session_groups_differ"):
		t.Errorf("the account was removed from group %s while its manager runs, want session_groups_differ: %v", want, err)
	}
}
