//go:build linux && !amd64 && !arm64

package remote

// The ioprio_set syscall number is not tabled for this architecture: CPU priority only.
const ioprioSetNR uintptr = 0
