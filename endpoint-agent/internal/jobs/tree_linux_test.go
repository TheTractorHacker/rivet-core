//go:build linux

package jobs

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"rivetit-agent/internal/proctree"
)

// alive: the process exists and is not a zombie (an orphan that was killed stays a zombie until its new parent reaps it, which PID 1 of a
// test container may never do).
func alive(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i > 0 && i+2 < len(s) && s[i+2] != 'Z' && s[i+2] != 'X'
}

func waitPidFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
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

// escapeScript starts two processes that leave the job's process group: one with setsid, and one orphan (setsid, then its parent exits, so it is
// re-parented away from the job's tree). Then it blocks until the timeout.
func escapeScript(t *testing.T, dir string) (script, p1, p2 string) {
	t.Helper()
	p1, p2 = filepath.Join(dir, "p1"), filepath.Join(dir, "p2")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c1 := write("child1.sh", "echo $$ > "+p1+"\nexec sleep 300\n")
	c2 := write("child2.sh", "echo $$ > "+p2+"\nexec sleep 301\n")
	orphan := write("orphan.sh", "sh "+c2+" &\nexit 0\n")
	return "setsid sh " + c1 + " &\nsetsid sh " + orphan + " &\nsleep 300\n", p1, p2
}

func runEscape(t *testing.T) (ExecResult, int, int) {
	t.Helper()
	dir := t.TempDir()
	script, p1, p2 := escapeScript(t, dir)
	sc, err := BuildScriptCommand(script, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan ExecResult, 1)
	go func() {
		done <- RunBounded(context.Background(), ExecSpec{Name: sc.Name, Args: sc.Args, Env: sc.Env, Cleanup: sc.Cleanup, Timeout: 3 * time.Second, MaxOutput: 4096})
	}()
	pid1, pid2 := waitPidFile(t, p1), waitPidFile(t, p2)
	t.Cleanup(func() { _ = syscall.Kill(pid1, syscall.SIGKILL); _ = syscall.Kill(pid2, syscall.SIGKILL) })
	return <-done, pid1, pid2
}

func assertGone(t *testing.T, what string, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !alive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("%s (pid %d) survived the timed-out job", what, pid)
}

// modes runs f once with the fallback (process group + descendants + scope marker) and once with a per-job cgroup when the agent can create
// one here (root with a writable cgroup v2; skipped otherwise).
func modes(t *testing.T, f func(t *testing.T)) {
	t.Run("fallback", func(t *testing.T) {
		proctree.DisableCgroup = true
		defer func() { proctree.DisableCgroup = false }()
		f(t)
	})
	t.Run("cgroup", func(t *testing.T) {
		probe := proctree.New(proctree.Options{})
		ok := probe.Cgroup() != ""
		probe.Release(false)
		if !ok {
			t.Skip("no writable cgroup v2 here (needs root and a writable /sys/fs/cgroup)")
		}
		f(t)
	})
}

// EXEC-A1-6: a timed-out job's processes that left its process group (setsid) or were orphaned (setsid, then the parent exits) used to survive
// the timeout: only the process group was killed.
func TestTimeoutKillsProcessesThatLeftTheProcessGroup(t *testing.T) {
	modes(t, func(t *testing.T) {
		res, pid1, pid2 := runEscape(t)
		if !res.TimedOut {
			t.Fatalf("%+v", res)
		}
		assertGone(t, "setsid child", pid1)
		assertGone(t, "orphaned grandchild", pid2)
	})
}

// A job that ends normally keeps what it deliberately left running (the behaviour before EXEC-A1-6: a script may start a daemon); with
// KillTreeOnExit (for the restricted and user contexts) it does not.
func TestNormalExitKeepsDeliberateChildrenUnlessAsked(t *testing.T) {
	modes(t, func(t *testing.T) {
		for _, killAll := range []bool{false, true} {
			dir := t.TempDir()
			p1 := filepath.Join(dir, "p1")
			c1 := filepath.Join(dir, "child.sh")
			if err := os.WriteFile(c1, []byte("echo $$ > "+p1+"\nexec sleep 300 >/dev/null 2>&1 </dev/null\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			sc, err := BuildScriptCommand("setsid sh "+c1+" >/dev/null 2>&1 &\nwhile [ ! -s "+p1+" ]; do sleep 0.05; done\nexit 0\n", nil)
			if err != nil {
				t.Fatal(err)
			}
			res := RunBounded(context.Background(), ExecSpec{Name: sc.Name, Args: sc.Args, Env: sc.Env, Cleanup: sc.Cleanup, Timeout: 20 * time.Second, MaxOutput: 4096, KillTreeOnExit: killAll})
			if res.TimedOut || !res.HaveExit || res.ExitCode != 0 {
				t.Fatalf("%+v", res)
			}
			pid := waitPidFile(t, p1)
			if killAll {
				assertGone(t, "child of a KillTreeOnExit job", pid)
				continue
			}
			if !alive(pid) {
				t.Fatalf("a deliberately started child (pid %d) was killed when the job ended normally", pid)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
}
