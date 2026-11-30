//go:build !linux && !windows

package proctree

import (
	"os/exec"
	"syscall"
)

// Tree is one job's container: on this system, its process group (as before EXEC-A1-6).
type Tree struct{ pid int }

// New prepares a container.
func New(Options) *Tree { return &Tree{} }

// Prepare starts the child in its own process group and installs cmd.Cancel.
func (t *Tree) Prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { t.Kill(); return nil }
}

func (t *Tree) retry() bool { return false }

// Started records the child.
func (t *Tree) Started(cmd *exec.Cmd) error { t.pid = cmd.Process.Pid; return nil }

// Kill kills the process group.
func (t *Tree) Kill() {
	if t.pid > 0 {
		_ = syscall.Kill(-t.pid, syscall.SIGKILL)
	}
}

// Release ends the container; killAll also kills what the job left running in its group.
func (t *Tree) Release(killAll bool) {
	if killAll {
		t.Kill()
	}
}
