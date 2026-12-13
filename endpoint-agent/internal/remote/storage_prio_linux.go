//go:build linux

package remote

import "syscall"

const (
	ioprioWhoProcess = 1
	ioprioClassBE    = 2
	ioprioClassShift = 13
	ioprioLowestBE   = 7
	niceLowest       = 19
)

// lowerThreadPriority lowers the calling OS thread (the caller has locked it) to nice 19 and the lowest best-effort IO priority, so a storage scan never competes with
// the user's work. On Linux setpriority(PRIO_PROCESS, 0) and ioprio_set(IOPRIO_WHO_PROCESS, 0) address the calling thread only, not the whole agent. It reports
// whether the CPU priority was lowered; the IO priority is best effort (the syscall number is known for amd64 and arm64 only, and some kernels or IO schedulers ignore it).
func lowerThreadPriority() bool {
	if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, niceLowest); err != nil {
		return false
	}
	if ioprioSetNR != 0 {
		_, _, _ = syscall.Syscall(ioprioSetNR, ioprioWhoProcess, 0, ioprioClassBE<<ioprioClassShift|ioprioLowestBE)
	}
	return true
}
