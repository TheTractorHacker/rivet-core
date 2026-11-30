//go:build !windows

package jobs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rivetit-agent/internal/api"
)

// EXEC-B2-2: Verifier.Contexts is only the verifier's list. An agent whose verifier accepts current_user but that has no way to establish
// that context (no session runner), or accepts a context nothing in the executor handles ("sandbox": a misconfigured list), must refuse the
// job and report it. Before lane B2 the executor ignored the signed execution_context after verification, so such a job ran in the agent's
// own account (root in production).
func TestACurrentUserJobNeverRunsInTheAgentsOwnAccount(t *testing.T) {
	for _, ctxName := range []string{ContextCurrentUser, "sandbox"} {
		t.Run(ctxName, func(t *testing.T) {
			k, dir := newKeys(t), t.TempDir()
			marker := filepath.Join(dir, "who")
			rep := &fakeReporter{}
			e := newExec(t, k, OpenStore(""), rep)  // in memory: durability is not what this test is about (no fsync stall under host load)
			e.Verifier.Contexts = []string{ctxName} // the verifier accepts the context ...
			f := baseJob("cu-guard", "id -u > '"+marker+"'")
			f["execution_context"] = ctxName
			start(t, e)
			e.Submit([]api.Job{k.signJob(t, f)})
			waitReports(t, rep, 1)
			waitIdle(t, e)
			if b, err := os.ReadFile(marker); err == nil {
				t.Fatalf("a %s job ran in the agent's own account (uid %s)", ctxName, strings.TrimSpace(string(b)))
			}
			got := rep.snapshot()
			last := got[len(got)-1]
			if last.State != StateRefused || last.Reason != RefuseContextUnsupported || last.ExitCode != nil || last.StartedAt != nil {
				t.Fatalf("want a refused/context_unsupported report without exit code or start time, got %+v", last)
			}
			for _, r := range got {
				if r.State == StateRunning {
					t.Fatalf("the job was reported running: %+v", got)
				}
			}
		})
	}
}
