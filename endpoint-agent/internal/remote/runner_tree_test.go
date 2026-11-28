//go:build linux

package remote

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func procAlive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i > 0 && i+2 < len(s) && s[i+2] != 'Z' && s[i+2] != 'X'
}

// EXEC-A1-6: on timeout ExecRunner killed only its direct child; what that child had started (dpkg under apt, an installer's helpers, here
// a setsid'd sleep) ran on.
func TestExecRunnerTimeoutKillsTheWholeTree(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pid")
	child := filepath.Join(dir, "child.sh")
	if err := os.WriteFile(child, []byte("echo $$ > "+pf+"\nexec sleep 300 >/dev/null 2>&1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := ExecRunner{}.Run(context.Background(), "/bin/sh", []string{"-c", "setsid sh " + child + " & sleep 300"}, 4096, 2*time.Second)
	if err == nil {
		t.Fatal("no timeout")
	}
	b, rerr := os.ReadFile(pf)
	if rerr != nil {
		t.Fatal(rerr)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	deadline := time.Now().Add(5 * time.Second)
	for procAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("the setsid child (pid %d) of a timed-out command survived", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
