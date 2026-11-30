//go:build linux

package remote

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/childenv"
)

// EXEC-A1-5: the remote tools, package managers and installers (all through ExecRunner) used to inherit the agent's whole environment
// (os.Environ()): an enrollment token, systemd's STATE_DIRECTORY, credentials set for the service. They now get the allow-list only.
func TestExecRunnerDoesNotLeakTheAgentEnvironment(t *testing.T) {
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		t.Skip("no /usr/bin/env")
	}
	t.Setenv("RIVETIT_ENROLL_TOKEN", "rvte1.leak.secret0123")
	t.Setenv("STATE_DIRECTORY", "/var/lib/rivetit-agent")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak-aws-0123")
	t.Setenv("https_proxy", "http://proxy.example:3128")
	t.Setenv("TZ", "Europe/Berlin")
	run := func(r ExecRunner) string {
		res, err := r.Run(context.Background(), "/usr/bin/env", nil, 1<<16, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return string(res.Stdout)
	}
	out := run(ExecRunner{})
	for _, leak := range []string{"rvte1.leak", "STATE_DIRECTORY", "leak-aws", "https_proxy"} {
		if strings.Contains(out, leak) {
			t.Errorf("%s reached the child:\n%s", leak, out)
		}
	}
	for _, need := range []string{"PATH=" + childenv.UnixPath, "LC_ALL=C", "LANG=C", "TZ=Europe/Berlin"} {
		if !strings.Contains(out, need+"\n") {
			t.Errorf("%s missing:\n%s", need, out)
		}
	}
	out = run(ExecRunner{Network: true})
	if !strings.Contains(out, "https_proxy=http://proxy.example:3128") || strings.Contains(out, "leak-aws") || strings.Contains(out, "rvte1.leak") {
		t.Errorf("network child:\n%s", out)
	}
}
