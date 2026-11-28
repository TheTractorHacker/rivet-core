//go:build !windows

package jobs

import (
	"os"

	"rivetit-agent/internal/childenv"
)

// The process tree of a job (process group, per-job cgroup on Linux) is handled by internal/proctree (EXEC-A1-6).

// minimalEnv is a script job's environment on Linux: the fixed PATH, a UTF-8 locale and HOME, nothing else of the agent's (unchanged by
// EXEC-A1-5; the other children use internal/childenv).
func minimalEnv() []string {
	env := []string{"PATH=" + childenv.UnixPath, "LANG=C.UTF-8"}
	if h := os.Getenv("HOME"); h != "" {
		env = append(env, "HOME="+h)
	}
	return env
}
