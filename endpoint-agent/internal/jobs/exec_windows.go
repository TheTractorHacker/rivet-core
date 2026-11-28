//go:build windows

package jobs

import "os"

// The child runs without a console window, in its own process group and inside a Job Object with KILL_ON_JOB_CLOSE (internal/proctree,
// EXEC-A1-6; UNVERIFIED on real Windows). If the Job Object cannot be used the tree is killed with taskkill /T /F as before.

func minimalEnv() []string {
	return buildWindowsEnv(os.LookupEnv)
}
