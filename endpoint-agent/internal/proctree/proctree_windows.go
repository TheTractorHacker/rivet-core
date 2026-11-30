//go:build windows

package proctree

// UNVERIFIED on a real Windows machine (EXEC-A1-6): cross-compiled and vetted only. The Windows verification plan must cover: a job that
// starts a detached child (Start-Process, cmd /c start) and times out leaves nothing running; the agent killed mid-job takes the job's
// processes with it (KILL_ON_JOB_CLOSE); a job that ends normally keeps what it deliberately started; a child that cannot be assigned to the
// Job Object still runs and is killed with taskkill /T as before.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"rivetit-agent/internal/childenv"
)

const (
	createNoWindow        = 0x08000000
	createNewProcessGroup = 0x00000200
)

// Tree is one job's container: a Job Object with KILL_ON_JOB_CLOSE (0 when it could not be created or the child could not be assigned to it;
// then the process tree is killed with taskkill /T as before).
type Tree struct {
	mu   sync.Mutex
	opts Options
	job  windows.Handle
	cmd  *exec.Cmd
	pid  int
}

// New creates the Job Object.
func New(o Options) *Tree {
	t := &Tree{opts: o}
	if h, err := windows.CreateJobObject(nil, nil); err == nil {
		if setKillOnClose(h, true) == nil {
			t.job = h
		} else {
			_ = windows.CloseHandle(h)
		}
	}
	return t
}

func setKillOnClose(h windows.Handle, on bool) error {
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if on {
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	}
	_, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return err
}

// Prepare creates the child suspended (so it is in the Job Object before its first instruction runs) and installs cmd.Cancel.
func (t *Tree) Prepare(cmd *exec.Cmd) {
	var flags uint32
	if t.opts.HideWindow {
		flags |= createNoWindow | createNewProcessGroup
	}
	if t.job != 0 || t.opts.Require {
		flags |= windows.CREATE_SUSPENDED // Require without a Job Object: created suspended and killed by Start, never run (EXEC-B1)
	}
	// keep what the caller set (the token of a non-system execution context, EXEC-B1)
	attr := cmd.SysProcAttr
	if attr == nil {
		attr = &syscall.SysProcAttr{}
	}
	attr.HideWindow = t.opts.HideWindow
	attr.CreationFlags |= flags
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		t.Kill()
		return nil
	}
	t.cmd = cmd
}

func (t *Tree) retry() bool { return false }

// Started assigns the suspended child to the Job Object and resumes it. A child that cannot be assigned still runs (killed with taskkill /T
// on timeout, as before); one that cannot be resumed is an error (Start then kills it).
func (t *Tree) Started(cmd *exec.Cmd) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pid = cmd.Process.Pid
	if t.job == 0 {
		if t.opts.Require {
			return errors.New("the job's process cannot be contained (no Job Object); it was not run")
		}
		return nil
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(t.pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(t.job, ph)
		_ = windows.CloseHandle(ph)
	}
	if err != nil {
		_ = windows.CloseHandle(t.job)
		t.job = 0
		if t.opts.Require {
			return errors.New("the job's process cannot be assigned to its Job Object; it was not run")
		}
	}
	return resumeProcess(uint32(t.pid))
}

// resumeProcess resumes the threads of a process created suspended (os/exec does not keep the thread handle CreateProcess returned).
func resumeProcess(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	resumed := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		th, oerr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if oerr != nil {
			continue
		}
		if _, rerr := windows.ResumeThread(th); rerr == nil {
			resumed++
		}
		_ = windows.CloseHandle(th)
	}
	if resumed == 0 {
		return errors.New("the job's process could not be resumed")
	}
	return nil
}

// Kill terminates every process of the job: the Job Object, else taskkill /T /F (the behaviour before EXEC-A1-6), and the child itself.
func (t *Tree) Kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job != 0 {
		_ = windows.TerminateJobObject(t.job, 1)
	} else if t.pid > 0 {
		tk := filepath.Join(os.Getenv("SystemRoot"), "System32", "taskkill.exe")
		kill := exec.Command(tk, "/T", "/F", "/PID", strconv.Itoa(t.pid))
		kill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		kill.Env = childenv.Base()
		_ = kill.Run()
	}
	if t.cmd != nil && t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
}

// Release closes the Job Object after cmd.Wait returned. Without killAll, KILL_ON_JOB_CLOSE is cleared first so what the job deliberately left
// running keeps running (as before EXEC-A1-6, and as on Linux); with it, everything is terminated.
func (t *Tree) Release(killAll bool) {
	if killAll {
		t.Kill()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job == 0 {
		return
	}
	if !killAll {
		_ = setKillOnClose(t.job, false)
	}
	_ = windows.CloseHandle(t.job)
	t.job = 0
}
