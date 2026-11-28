//go:build !windows

package jobs

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"rivetit-agent/internal/api"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// EXEC-B1-5: a restricted job's output goes through exactly the redaction a System job's does (RunBounded: the agent's credential literals and
// the credential-shaped patterns), so the same script reports the same redacted text in both contexts; and neither the job's parameters (a
// secret one included) nor its output reach the agent's log, whether it ran or was refused. The server's exact scrub of secret parameters
// applies to every report whatever the context (PHP RestrictedSecretScrubTest).
func TestARestrictedJobIsRedactedLikeASystemJob(t *testing.T) {
	const devTok = "devtok_B1_REDACTION_LITERAL_0123456789abcdef"
	const paramVal = "sk-live-B1PARAMSECRET0123456789"
	k, dir := newKeys(t), t.TempDir()
	logs := &lockedBuf{}
	rep := &fakeReporter{}
	e := newExec(t, k, OpenStore(filepath.Join(dir, "jobs.json")), rep)
	e.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.Secrets = func() []string { return []string{devTok} }
	e.Verifier.Contexts = []string{ContextRestricted}
	work := filepath.Join(dir, "work")
	fc := &fakeContext{dir: work, env: []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}}
	e.Contexts = map[string]ContextRunner{ContextRestricted: fc}
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	start(t, e)
	script := strings.Join([]string{
		`echo "agent token: ` + devTok + `"`,
		`echo "API_KEY=$api_key"`,
		`echo "password=hunter2-b1"`,
		`echo "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJiMSJ9.c2lnbmF0dXJlYjE"`,
		`echo "url https://user:pw-b1-hidden@example.test/x"`,
		`echo done`,
	}, "\n")
	params := map[string]any{"api_key": paramVal}
	sys := baseJob("sys1", script)
	sys["params"] = params
	res := restrictedJob("res1", script)
	res["params"] = params
	e.Submit([]api.Job{k.signJob(t, sys), k.signJob(t, res)})
	waitIdle(t, e)
	so, ro := reportOf(t, rep, "sys1", StateSucceeded).Output, reportOf(t, rep, "res1", StateSucceeded).Output
	if so != ro {
		t.Fatalf("the restricted job's output is redacted differently:\nsystem:\n%s\nrestricted:\n%s", so, ro)
	}
	for _, leak := range []string{devTok, paramVal, "hunter2-b1", "pw-b1-hidden", "c2lnbmF0dXJlYjE"} {
		if strings.Contains(ro, leak) {
			t.Errorf("%q in the restricted job's output:\n%s", leak, ro)
		}
	}
	if !strings.Contains(ro, "[REDACTED]") || !strings.Contains(ro, "done") {
		t.Fatalf("output: %s", ro)
	}
	// a refused restricted job carrying the same secret parameter
	fc.mu.Lock()
	fc.err = &ContextError{Reason: RefuseIdentityFailed, Cause: "restricted_account_unsafe"}
	fc.mu.Unlock()
	ref := restrictedJob("res2", script)
	ref["params"] = params
	e.Submit([]api.Job{k.signJob(t, ref)})
	waitIdle(t, e)
	reportOf(t, rep, "res2", StateRefused)
	l := logs.String()
	for _, leak := range []string{devTok, paramVal, "hunter2-b1", "API_KEY", "agent token"} {
		if strings.Contains(l, leak) {
			t.Errorf("%q in the agent log:\n%s", leak, l)
		}
	}
}
