//go:build linux

package proctree

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func gone(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i < 0 || i+2 >= len(s) || s[i+2] == 'Z' || s[i+2] == 'X'
}

// orphanScript writes a child script that records its own pid in pf and sleeps, and returns a shell command that starts it as an orphan in
// a new session (setsid, then its parent exits at once).
func orphanScript(t *testing.T, dir, pf string) string {
	t.Helper()
	c := filepath.Join(dir, "child.sh")
	if err := os.WriteFile(c, []byte("echo $$ > "+pf+"\nexec sleep 300\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return "setsid sh -c 'sh " + c + " &'"
}

func pidFrom(t *testing.T, path string) int {
	t.Helper()
	for i := 0; i < 500; i++ {
		if b, err := os.ReadFile(path); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s never written", path)
	return 0
}

// run starts `sh -c script` in a fresh tree with a timeout and returns the tree after Wait and Release(timed out).
func run(t *testing.T, script string, timeout time.Duration) *Tree {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tr := New(Options{})
	cmd, err := Start(tr, func() *exec.Cmd {
		c := exec.CommandContext(ctx, "/bin/sh", "-c", script)
		c.WaitDelay = time.Second
		return c
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	tr.Release(ctx.Err() != nil)
	return tr
}

// With a cgroup: the job's processes start inside it, an orphan that left the process group dies with the job, and the cgroup is removed.
func TestCgroupContainsKillsAndIsRemoved(t *testing.T) {
	probe := New(Options{})
	cg := probe.Cgroup()
	probe.Release(false)
	if cg == "" {
		t.Skip("no writable cgroup v2 here")
	}
	if _, err := os.Stat(cg); !os.IsNotExist(err) {
		t.Fatalf("an unused job cgroup was not removed: %v", err)
	}
	dir := t.TempDir()
	pf, inCg := filepath.Join(dir, "pid"), filepath.Join(dir, "cg")
	tr := run(t, "cat /proc/self/cgroup > "+inCg+"; "+orphanScript(t, dir, pf)+"; sleep 300", 2*time.Second)
	pid := pidFrom(t, pf)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	b, _ := os.ReadFile(inCg)
	if !strings.Contains(string(b), filepath.Base(tr.Cgroup())) {
		t.Fatalf("the child did not start inside the job cgroup %s: %s", tr.Cgroup(), b)
	}
	for i := 0; i < 250 && !gone(pid); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if !gone(pid) {
		t.Fatalf("orphan %d survived", pid)
	}
	if _, err := os.Stat(tr.Cgroup()); !os.IsNotExist(err) {
		t.Fatalf("the job cgroup %s was not removed: %v", tr.Cgroup(), err)
	}
}

// Without a cgroup: members finds the process group, the descendants and an orphan that only the scope marker ties to the job.
func TestFallbackFindsTheOrphanByItsMarker(t *testing.T) {
	DisableCgroup = true
	defer func() { DisableCgroup = false }()
	dir := t.TempDir()
	pf := filepath.Join(dir, "pid")
	tr := New(Options{})
	if tr.Cgroup() != "" || !strings.HasPrefix(tr.marker, MarkerVar+"=") {
		t.Fatalf("not in fallback: %+v", tr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd, err := Start(tr, func() *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", orphanScript(t, dir, pf)+"; exec sleep 300")
	})
	if err != nil {
		t.Fatal(err)
	}
	orphan := pidFrom(t, pf)
	t.Cleanup(func() { _ = syscall.Kill(orphan, syscall.SIGKILL); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	m := members(tr.pid, tr.marker)
	if !m[tr.pid] || !m[orphan] {
		t.Fatalf("members %v: want the job (%d) and the orphan (%d)", m, tr.pid, orphan)
	}
	if m[os.Getpid()] {
		t.Fatal("the agent itself is a member")
	}
	if members(tr.pid, "")[orphan] {
		t.Fatal("the orphan was found without the marker: this test no longer proves the marker is needed")
	}
	tr.Kill()
	_ = cmd.Wait()
	tr.Release(true)
	for i := 0; i < 250 && !gone(orphan); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if !gone(orphan) {
		t.Fatalf("orphan %d survived Kill", orphan)
	}
}
