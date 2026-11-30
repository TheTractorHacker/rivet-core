//go:build linux

package proctree

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// cgroupRoot is where the unified (v2) hierarchy is mounted.
var cgroupRoot = "/sys/fs/cgroup"

// DisableCgroup forces the fallback (tests; a system where per-job cgroups must not be created).
var DisableCgroup bool

const jobCgroupPrefix = "rivet-job-"

// Tree is one job's container.
type Tree struct {
	mu     sync.Mutex
	cg     string // the job's cgroup directory; "" = fallback
	cgFD   int    // O_DIRECTORY descriptor of cg, open until the child is started
	marker string // MarkerVar=<token>, fallback only
	pid    int
	killed bool
}

// New prepares a container: a fresh cgroup when the agent can create one, otherwise the fallback.
func New(Options) *Tree {
	t := &Tree{cgFD: -1}
	if !DisableCgroup {
		if parent, ok := ownCgroup(); ok {
			sweepStale(parent)
			dir := filepath.Join(parent, jobCgroupPrefix+randHex(8))
			if err := os.Mkdir(dir, 0o755); err == nil {
				if fd, err := syscall.Open(dir, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0); err == nil {
					t.cg, t.cgFD = dir, fd
					return t
				}
				_ = os.Remove(dir)
			}
		}
	}
	t.marker = MarkerVar + "=" + randHex(16)
	return t
}

// Cgroup is the job's cgroup directory ("" when the fallback is in use).
func (t *Tree) Cgroup() string { return t.cg }

// ownCgroup is the agent's own cgroup v2 directory.
func ownCgroup() (string, bool) {
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err != nil {
		return "", false // no unified hierarchy (cgroup v1 or hybrid without v2 at the root)
	}
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			p := filepath.Join(cgroupRoot, filepath.Clean("/"+rest))
			if !strings.HasPrefix(p, cgroupRoot) {
				return "", false
			}
			return p, true
		}
	}
	return "", false
}

// sweepStale removes the empty job cgroups earlier jobs could not remove because a process they left running was still in them.
func sweepStale(parent string) {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), jobCgroupPrefix) {
			_ = os.Remove(filepath.Join(parent, e.Name())) // fails (EBUSY) while it still holds a live process
		}
	}
}

// Prepare sets the child up to start inside the container and installs cmd.Cancel. Call it before cmd.Start.
func (t *Tree) Prepare(cmd *exec.Cmd) {
	// keep what the caller set (the credential of a non-system execution context, EXEC-B1); the process group and the cgroup are ours
	attr := cmd.SysProcAttr
	if attr == nil {
		attr = &syscall.SysProcAttr{}
	}
	attr.Setpgid, attr.Pgid = true, 0
	attr.UseCgroupFD, attr.CgroupFD = false, 0
	if t.cg != "" {
		attr.UseCgroupFD, attr.CgroupFD = true, t.cgFD
	} else {
		cmd.Env = append(cmd.Env, t.marker)
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		t.Kill()
		return nil
	}
}

// retry is called when cmd.Start failed: with a cgroup in use (a kernel without CLONE_INTO_CGROUP, before 5.7) the container falls back and
// the caller may start a fresh command once more.
func (t *Tree) retry() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cg == "" {
		return false
	}
	t.closeFD()
	_ = os.Remove(t.cg)
	t.cg = ""
	t.marker = MarkerVar + "=" + randHex(16)
	return true
}

func (t *Tree) closeFD() {
	if t.cgFD >= 0 {
		_ = syscall.Close(t.cgFD)
		t.cgFD = -1
	}
}

// Started records the child once cmd.Start succeeded.
func (t *Tree) Started(cmd *exec.Cmd) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pid = cmd.Process.Pid
	t.closeFD()
	return nil
}

// Kill kills every process of the job. It is cmd.Cancel and safe to call more than once.
func (t *Tree) Kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.killed = true
	if t.pid <= 0 {
		return
	}
	if t.cg != "" {
		killCgroup(t.cg)
		_ = syscall.Kill(-t.pid, syscall.SIGKILL)
		return
	}
	t.killFallback()
}

// Release ends the container after cmd.Wait returned; killAll also kills what the job left running.
func (t *Tree) Release(killAll bool) {
	if killAll {
		t.Kill()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeFD()
	if t.cg == "" {
		return
	}
	// A killed job's cgroup empties as the kernel reaps its members; a job that left processes running keeps it until they end (swept later).
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := os.Remove(t.cg); err == nil || errors.Is(err, os.ErrNotExist) || !t.killed || time.Now().After(deadline) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// killCgroup kills every member of a cgroup: cgroup.kill (Linux 5.14+), else freeze it, SIGKILL every listed process until none is left, thaw.
func killCgroup(dir string) {
	if os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0) == nil {
		return
	}
	frozen := os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("1"), 0) == nil
	for i := 0; i < 50; i++ {
		b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
		if err != nil || len(bytes.TrimSpace(b)) == 0 {
			break
		}
		for _, f := range strings.Fields(string(b)) {
			if pid, err := strconv.Atoi(f); err == nil && pid > 1 && pid != os.Getpid() {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if frozen {
		_ = os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("0"), 0)
	}
}

// killFallback stops (SIGSTOP) the process group, every descendant of the job's first process and every process marked with the job's scope,
// repeating until no new process appears (a stopped process cannot fork), then kills them all. Best effort: a process that cleared its
// environment AND was re-parented away from the job's tree is out of reach without a cgroup.
func (t *Tree) killFallback() {
	self := os.Getpid()
	caught := map[int]bool{}
	for round := 0; round < 50; round++ {
		grew := false
		for pid := range members(t.pid, t.marker) {
			if pid == self || pid <= 1 || caught[pid] {
				continue
			}
			caught[pid] = true
			grew = true
			_ = syscall.Kill(pid, syscall.SIGSTOP)
		}
		if !grew {
			break
		}
	}
	_ = syscall.Kill(-t.pid, syscall.SIGKILL)
	for pid := range caught {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

type procInfo struct{ ppid, pgid int }

// members lists the live processes of the job: the process group of root, every descendant of root, and every process whose environment
// holds marker.
func members(root int, marker string) map[int]bool {
	procs := map[int]procInfo{}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 || i+2 >= len(s) {
			continue
		}
		f := strings.Fields(s[i+2:]) // state ppid pgrp ...
		if len(f) < 3 || f[0] == "Z" || f[0] == "X" {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		pgid, _ := strconv.Atoi(f[2])
		procs[pid] = procInfo{ppid, pgid}
	}
	out := map[int]bool{}
	for pid, p := range procs {
		if pid == root || p.pgid == root {
			out[pid] = true
		}
	}
	for grew := true; grew; {
		grew = false
		for pid, p := range procs {
			if !out[pid] && out[p.ppid] {
				out[pid], grew = true, true
			}
		}
	}
	if marker != "" {
		want := []byte(marker)
		for pid := range procs {
			if !out[pid] && hasEnv(pid, want) {
				out[pid] = true
			}
		}
	}
	return out
}

// hasEnv reports whether the environment of pid holds the exact entry kv.
func hasEnv(pid int, kv []byte) bool {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 256<<10))
	for _, e := range bytes.Split(b, []byte{0}) {
		if bytes.Equal(e, kv) {
			return true
		}
	}
	return false
}
