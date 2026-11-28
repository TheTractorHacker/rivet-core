//go:build !windows

package jobs

import (
	"os"
	"os/exec"
	"syscall"

	"rivetit-agent/internal/childenv"
)

func configureProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		// Kill the whole process group (the child and anything it spawned).
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// minimalEnv is a script job's environment on Linux: the fixed PATH, a UTF-8 locale and HOME, nothing else of the agent's (unchanged by
// EXEC-A1-5; the other children use internal/childenv).
func minimalEnv() []string {
	env := []string{"PATH=" + childenv.UnixPath, "LANG=C.UTF-8"}
	if h := os.Getenv("HOME"); h != "" {
		env = append(env, "HOME="+h)
	}
	return env
}
