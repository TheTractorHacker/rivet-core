//go:build !linux && !windows

package remote

// lowerThreadPriority: no per-thread priority on this platform (setpriority would lower the whole agent process), so the scan relies on the duty cycle alone.
func lowerThreadPriority() bool { return false }
