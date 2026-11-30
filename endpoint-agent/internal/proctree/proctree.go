// Package proctree keeps every process a job starts inside one container so a timeout or a cancellation kills all of them, including the ones
// that left the process group (setsid, double fork) or, on Windows, were started detached (EXEC-A1-6).
//
//   - Linux: a per-job cgroup v2 under the agent's own cgroup, entered at clone time (CLONE_INTO_CGROUP, so nothing runs outside it even for an
//     instant) and killed with cgroup.kill (freeze, then SIGKILL every member, before Linux 5.14). When the agent cannot create one (cgroup v1,
//     a read-only cgroup file system, not root), the fallback is the process group plus every descendant and every process that carries the
//     job's scope marker in its environment, stopped with SIGSTOP until the set stops growing, then killed.
//   - Windows (UNVERIFIED on a real Windows machine): a Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; the child is created suspended,
//     assigned and only then resumed; the job is terminated on timeout, and its processes also die if the agent itself dies.
//   - Other systems: the process group, as before.
//
// Use: t := New(o); t.Prepare(cmd) before cmd.Start (it installs cmd.Cancel); t.Started(cmd) right after a successful Start; t.Release(killAll)
// after cmd.Wait returned. Release(false) leaves processes the job deliberately left running alone (the behaviour before EXEC-A1-6: a script may
// start a daemon or schedule something), Release(true) kills them; a timeout or cancellation has already killed everything through cmd.Cancel.
package proctree

import (
	"crypto/rand"
	"encoding/hex"
)

// Options tune the container.
type Options struct {
	// Windows only: start the child without a console window and in its own process group (what script jobs always did).
	HideWindow bool
	// Require refuses to let the child run outside its container (Windows: a child that cannot be assigned to the Job Object is killed while it
	// is still suspended, and Start fails). Set for the non-system execution contexts (EXEC-B1). Linux needs nothing more: the fallback of a
	// host without cgroup v2 still contains the job, and the restricted context also kills every process of its account at the end.
	Require bool
}

// MarkerVar is the environment variable the Linux fallback marks a job's processes with (value: a random token per job). It is added to the
// child's environment only when the job runs without a cgroup.
const MarkerVar = "RIVET_JOB_SCOPE"

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
