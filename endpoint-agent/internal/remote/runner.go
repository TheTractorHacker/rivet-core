package remote

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"

	"rivetit-agent/internal/childenv"
	"rivetit-agent/internal/proctree"
)

// RunResult is what a Runner reports about one finished command.
type RunResult struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool // output exceeded the byte cap and was cut
}

// Runner executes a program from an argv LIST (never a shell string). It is the
// seam that keeps systemctl, journalctl and wevtutil out of the unit tests.
type Runner interface {
	Run(ctx context.Context, name string, args []string, maxOut int, timeout time.Duration) (RunResult, error)
}

// ExecRunner is the production Runner: LC_ALL=C, a bounded runtime, bounded output, and an allow-listed environment (internal/childenv), never
// the agent's own (EXEC-A1-5). Network adds the proxy variables, for the package managers and installers that download (deploy, patch).
type ExecRunner struct {
	Network bool
}

type capBuf struct {
	b   bytes.Buffer
	max int
	cut bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
			c.cut = true
		} else {
			c.b.Write(p)
		}
	} else if len(p) > 0 {
		c.cut = true
	}
	return len(p), nil // never fail the child: it keeps draining
}

// Run implements Runner. A non-zero exit is NOT an error (ExitCode is set); an
// error means the program could not be started or the context ended.
func (r ExecRunner) Run(ctx context.Context, name string, args []string, maxOut int, timeout time.Duration) (RunResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if maxOut <= 0 {
		maxOut = 1 << 20
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	env := childenv.Base()
	if r.Network {
		env = childenv.Network()
	}
	out, errb := &capBuf{max: maxOut}, &capBuf{max: 16 << 10}
	// EXEC-A1-6: the whole process tree is contained (a per-job cgroup on Linux, a Job Object on Windows) and killed on timeout; before, only
	// the direct child was killed and what it had started (dpkg under apt, an installer's children) ran on unsupervised.
	tree := proctree.New(proctree.Options{})
	cmd, err := proctree.Start(tree, func() *exec.Cmd {
		c := exec.CommandContext(cctx, name, args...)
		c.Env = append(env, "LC_ALL=C", "LANG=C")
		c.Stdin = nil
		c.Stdout, c.Stderr = out, errb
		c.WaitDelay = 2 * time.Second
		return c
	})
	if err == nil {
		err = cmd.Wait()
		tree.Release(cctx.Err() != nil)
	}
	res := RunResult{Stdout: out.b.Bytes(), Stderr: errb.b.Bytes(), Truncated: out.cut}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && cctx.Err() == nil {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		if cctx.Err() != nil {
			return res, cctx.Err()
		}
		return res, err
	}
	return res, nil
}
