package jobs

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sync"
	"time"
	"unicode/utf8"

	"rivetit-agent/internal/proctree"
)

// ExecSpec describes one bounded child process. Name/Args are passed to the
// OS directly (argv, never through a shell string built from server fields).
type ExecSpec struct {
	Name      string
	Args      []string
	Env       []string // appended to a minimal inherited environment
	Timeout   time.Duration
	MaxOutput int
	Secrets   []string // literal values to redact
	Cleanup   func()   // optional; called once the process has ended (temp script files)
	// KillTreeOnExit also kills what the job left running when it ends normally (a timeout or cancellation always kills the whole tree,
	// EXEC-A1-6). Off for the system context: a script may deliberately start a daemon or schedule a delayed action.
	KillTreeOnExit bool
	// As runs the process as another account (the current_user context, lane B2): its environment and working directory replace the minimal
	// one of a system job (Env is still appended) and its credentials (Linux) or token (Windows) are set when the process is created. nil =
	// the agent's own account.
	As *Identity
}

// ExecResult is the outcome of RunBounded.
type ExecResult struct {
	ExitCode  int
	HaveExit  bool
	Output    string // redacted, truncated to MaxOutput (+marker)
	Truncated bool
	TimedOut  bool
	Cancelled bool
	StartErr  error
}

// redactSlack is extra capture beyond MaxOutput so a secret straddling the cap
// is redacted before it is cut.
const redactSlack = 8 << 10

type capWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
	total int64
}

func (w *capWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total += int64(len(p))
	if room := w.limit - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil // always accept so the child never blocks on a full pipe
}

// RunBounded runs the process with a hard timeout, killing the whole process
// tree on timeout/cancellation, with combined stdout+stderr capped. The tree is
// contained by internal/proctree (EXEC-A1-6): a per-job cgroup on Linux (so a
// child that left the process group with setsid, or was orphaned, is killed
// too), a Job Object on Windows.
func RunBounded(ctx context.Context, s ExecSpec) ExecResult {
	if s.MaxOutput <= 0 {
		s.MaxOutput = DefaultMaxOutputBytes
	}
	if s.Cleanup != nil {
		defer s.Cleanup()
	}
	tctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	w := &capWriter{limit: s.MaxOutput + redactSlack}
	tree := proctree.New(proctree.Options{HideWindow: true})
	var res ExecResult
	start, base := proctree.Start, minimalEnv()
	if s.As != nil {
		start, base = s.As.start, s.As.Env
	}
	cmd, err := start(tree, func() *exec.Cmd {
		c := exec.CommandContext(tctx, s.Name, s.Args...)
		c.Env = append(append([]string(nil), base...), s.Env...)
		if s.As != nil {
			c.Dir = s.As.Dir
		}
		c.Stdout, c.Stderr = w, w
		c.WaitDelay = 3 * time.Second
		return c
	})
	if err != nil {
		res.StartErr = err
		return res
	}
	err = cmd.Wait()
	switch {
	case tctx.Err() == context.DeadlineExceeded:
		res.TimedOut = true
	case ctx.Err() != nil:
		res.Cancelled = true
	}
	tree.Release(res.TimedOut || res.Cancelled || s.KillTreeOnExit)
	if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
		res.ExitCode, res.HaveExit = cmd.ProcessState.ExitCode(), true
	} else if err != nil && !res.TimedOut && !res.Cancelled {
		res.StartErr = err
	}
	w.mu.Lock()
	out := w.buf.String()
	total := w.total
	w.mu.Unlock()
	out = Redact(CleanCLIXML(out), s.Secrets...)
	if len(out) > s.MaxOutput || total > int64(s.MaxOutput) {
		res.Truncated = true
		if len(out) > s.MaxOutput {
			out = capUTF8(out, s.MaxOutput)
		}
		out += fmt.Sprintf("\n[output truncated: limit %d bytes, %d bytes produced]", s.MaxOutput, total)
	}
	res.Output = out
	return res
}

// capUTF8 cuts s to at most max bytes, backing up at most three bytes so a multi-byte rune is not split at the cut. Invalid bytes earlier in the text
// are kept as they are (CORE-DS-22: the old loop trimmed back to the first invalid byte).
func capUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(s[cut]); i++ {
		cut--
	}
	return s[:cut]
}
