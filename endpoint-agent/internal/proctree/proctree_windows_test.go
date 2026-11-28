//go:build windows

package proctree

// Windows-unverified: compiled and vetted on Linux (GOOS=windows go vet / go test -c); run on the real Windows test host
// (docs/rmm/WINDOWS_VERIFICATION.md): `go test ./internal/proctree/`.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func pidAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

// A detached grandchild (start /b) of a timed-out command is terminated with the Job Object; before EXEC-A1-6 only taskkill /T ran, which
// misses a process whose parent already exited.
func TestJobObjectKillsDetachedChildrenOnTimeout(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	pf := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr := New(Options{HideWindow: true})
	if tr.job == 0 {
		t.Fatal("no Job Object")
	}
	script := "$p = Start-Process -PassThru -WindowStyle Hidden ping -ArgumentList '-n','120','127.0.0.1'; Set-Content -Path '" + pf + "' -Value $p.Id; Start-Sleep 120"
	cmd, err := Start(tr, func() *exec.Cmd {
		return exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", script)
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	tr.Release(true)
	b, err := os.ReadFile(pf)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	deadline := time.Now().Add(5 * time.Second)
	for pidAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("detached child %d survived", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A command that ends normally keeps what it started (KILL_ON_JOB_CLOSE is cleared before the handle is closed).
func TestJobObjectNormalExitKeepsChildren(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	pf := filepath.Join(t.TempDir(), "pid")
	tr := New(Options{HideWindow: true})
	script := "$p = Start-Process -PassThru -WindowStyle Hidden ping -ArgumentList '-n','60','127.0.0.1'; Set-Content -Path '" + pf + "' -Value $p.Id"
	cmd, err := Start(tr, func() *exec.Cmd {
		return exec.CommandContext(context.Background(), ps, "-NoProfile", "-NonInteractive", "-Command", script)
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	tr.Release(false)
	b, err := os.ReadFile(pf)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	time.Sleep(500 * time.Millisecond)
	if !pidAlive(pid) {
		t.Fatalf("a deliberately started child %d was killed at a normal exit", pid)
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}
