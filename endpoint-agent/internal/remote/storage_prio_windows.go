//go:build windows

package remote

import (
	"golang.org/x/sys/windows"
)

// THREAD_MODE_BACKGROUND_BEGIN lowers the calling thread's CPU, IO and memory priority (what Task Scheduler "idle" work uses) until the thread ends. The scan walks on
// its own locked OS thread that is retired when the walk ends, so there is no matching THREAD_MODE_BACKGROUND_END.
//
// WINDOWS-UNVERIFIED: cross-compiled and vetted only, never run on a Windows machine.
const threadModeBackgroundBegin = 0x00010000

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGetCurrentThread  = kernel32.NewProc("GetCurrentThread")
	procSetThreadPriority = kernel32.NewProc("SetThreadPriority")
)

func lowerThreadPriority() bool {
	h, _, _ := procGetCurrentThread.Call()
	r, _, _ := procSetThreadPriority.Call(h, threadModeBackgroundBegin)
	return r != 0
}
