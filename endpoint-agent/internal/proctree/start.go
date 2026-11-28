package proctree

import "os/exec"

// Start builds the child with mk, starts it inside t and registers it. When the container's cgroup cannot be used at clone time (a Linux
// kernel without CLONE_INTO_CGROUP) it falls back and starts a fresh command once more. On error the container is released and the returned
// command must not be waited for.
func Start(t *Tree, mk func() *exec.Cmd) (*exec.Cmd, error) {
	cmd := mk()
	t.Prepare(cmd)
	err := cmd.Start()
	if err != nil && t.retry() {
		cmd = mk()
		t.Prepare(cmd)
		err = cmd.Start()
	}
	if err != nil {
		t.Release(false)
		return cmd, err
	}
	if err := t.Started(cmd); err != nil {
		// the child could not be placed in the container and was never let run (Windows: it is still suspended): end it
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Release(true)
		return cmd, err
	}
	return cmd, nil
}
