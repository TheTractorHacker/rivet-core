//go:build linux

package restricted

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// HelperArg is the first argument that makes this program the restricted launch helper instead of the agent (see MaybeHelper).
const HelperArg = "__rivet-restricted-exec"

// helperProtocol versions the helper's argument list; the agent and the helper are the same binary, so they always agree.
const helperProtocol = "v1"

// helperFailExit is the helper's exit code when it gives up before executing the job (its reason is on fd 3, never in the job's output).
const helperFailExit = 125

// Resource limits of a restricted job (lowered only: a limit already lower stays). No core dumps (a crashing job must not write its memory, with
// any secret parameter in it, to disk), a bound on the processes of the account (a fork bomb), open files and the size of one file.
var helperLimits = []struct {
	name     string
	resource int
	cur, max uint64
}{
	{"core", unix.RLIMIT_CORE, 0, 0},
	{"nproc", unix.RLIMIT_NPROC, 1024, 1024},
	{"nofile", unix.RLIMIT_NOFILE, 1024, 4096},
	{"fsize", unix.RLIMIT_FSIZE, 4 << 30, 4 << 30},
}

// helperUmask: what a restricted job creates is its own (and the work directory is removed after the job anyway).
const helperUmask = 0o077

// MaybeHelper runs the restricted launch helper and exits when this process was started as one (os.Args[1] == HelperArg); otherwise it
// returns at once. main calls it first. The helper never runs as root: the agent starts it with the account's credentials already set.
func MaybeHelper() {
	if len(os.Args) < 2 || os.Args[1] != HelperArg {
		return
	}
	os.Exit(runHelper(os.Args[2:]))
}

// runHelper verifies the identity it was started with, locks it down and executes the interpreter; it returns only when it gives up, after
// writing why to fd 3 (the agent reads it and refuses the job: nothing of the job ran).
//
// Arguments: v1 -- <interpreter path> <argv0> <argv...>
func runHelper(args []string) int {
	// no_new_privs is a property of the thread that sets it, and execve keeps that thread: everything below runs on one OS thread
	runtime.LockOSThread()
	report := os.NewFile(3, "rivet-restricted-report")
	if report != nil {
		syscall.CloseOnExec(3) // the job never inherits the report pipe
	}
	fail := func(cause string, err error) int {
		msg := cause
		if err != nil {
			msg += ": " + err.Error()
		}
		if report != nil {
			_, _ = report.Write([]byte(msg))
		}
		return helperFailExit
	}
	if len(args) < 4 || args[0] != helperProtocol || args[1] != "--" || !filepath.IsAbs(args[2]) {
		return fail("usage", nil)
	}
	path, argv := args[2], args[3:]

	// 1. the identity the kernel gave this process: no root uid or gid in any slot, no supplementary group
	ruid, euid, suid := unix.Getresuid()
	rgid, egid, sgid := unix.Getresgid()
	if ruid == 0 || euid == 0 || suid == 0 || rgid == 0 || egid == 0 || sgid == 0 {
		return fail("still_root", fmt.Errorf("uids %d/%d/%d gids %d/%d/%d", ruid, euid, suid, rgid, egid, sgid))
	}
	if groups, err := syscall.Getgroups(); err != nil || len(groups) > 0 {
		return fail("supplementary_groups", fmt.Errorf("%v %v", groups, err))
	}
	// 2. no_new_privs: no setuid/setgid program and no file capability can raise the job's privileges (sudo, su, pkexec, ...)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fail("no_new_privs", err)
	}
	if v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || v != 1 {
		return fail("no_new_privs", err)
	}
	// 3. no capability left in any set
	if err := noCapabilities(); err != nil {
		return fail("capabilities", err)
	}
	// 4. root cannot be regained (setuid on this thread only: if it ever succeeded, the helper exits at once)
	if _, _, e := syscall.RawSyscall(syscall.SYS_SETUID, 0, 0, 0); e == 0 {
		return fail("regained_root", nil)
	}
	// 5. resource limits and umask
	for _, l := range helperLimits {
		var cur syscall.Rlimit
		if err := syscall.Getrlimit(l.resource, &cur); err != nil {
			return fail("rlimit_"+l.name, err)
		}
		want := syscall.Rlimit{Cur: l.cur, Max: l.max}
		if cur.Max < want.Max {
			want.Max = cur.Max
		}
		if want.Cur > want.Max {
			want.Cur = want.Max
		}
		// syscall.Setrlimit (not x/sys/unix) so the Go runtime does not put back its saved file limit at exec
		if err := syscall.Setrlimit(l.resource, &want); err != nil {
			return fail("rlimit_"+l.name, err)
		}
	}
	syscall.Umask(helperUmask)
	// 6. the interpreter, with the environment the agent built
	err := syscall.Exec(path, argv, os.Environ())
	return fail("exec", err)
}

// noCapabilities checks /proc/self/status: the inheritable, permitted, effective and ambient sets must be empty.
func noCapabilities() error {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		for _, k := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"} {
			if v, ok := strings.CutPrefix(line, k); ok && strings.Trim(strings.TrimSpace(v), "0") != "" {
				return fmt.Errorf("%s %s", k, strings.TrimSpace(v))
			}
		}
	}
	return nil
}
