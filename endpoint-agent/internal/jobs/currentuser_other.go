//go:build !linux && !windows

package jobs

import (
	"errors"
	"os/exec"

	"rivetit-agent/internal/proctree"
	"rivetit-agent/internal/session"
)

// The current_user context is not implemented on this OS: a job asking for it is refused.

type platformIdentity struct{}

func (platformIdentity) close() {}

func currentUserBuilt(bool) bool { return false }

func platformIdentityFor(session.Session) (*Identity, error) {
	return nil, contextRefusal(RefuseContextUnavailable, session.CauseNoSessionSource, nil)
}

func (id *Identity) stage(*ScriptCmd) error { return errors.New("not supported on this OS") }

func (id *Identity) start(t *proctree.Tree, _ func() *exec.Cmd) (*exec.Cmd, error) {
	t.Release(false)
	return nil, errors.New("not supported on this OS")
}
