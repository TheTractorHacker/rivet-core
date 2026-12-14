//go:build linux

package remote

import (
	"runtime"
	"syscall"
	"testing"
)

func threadNice(t *testing.T) int {
	t.Helper()
	r, _, e := syscall.Syscall(syscall.SYS_GETPRIORITY, syscall.PRIO_PROCESS, 0, 0)
	if e != 0 {
		t.Fatal(e)
	}
	return 20 - int(r)
}

// The real thing: the walking thread ends at nice 19, and the thread that called Scan is untouched.
func TestStorageLowerThreadPriorityIsPerThread(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := threadNice(t)
	if before >= 19 {
		t.Skip("already at the lowest nice")
	}
	res := make(chan int, 1)
	ok := make(chan bool, 1)
	go func() {
		runtime.LockOSThread() // exits locked: the thread is retired
		ok <- lowerThreadPriority()
		res <- threadNice(t)
	}()
	if !<-ok {
		t.Skip("setpriority refused here")
	}
	if got := <-res; got != 19 {
		t.Fatalf("walking thread nice = %d, want 19", got)
	}
	if after := threadNice(t); after != before {
		t.Fatalf("the calling thread changed nice: %d -> %d", before, after)
	}
}
