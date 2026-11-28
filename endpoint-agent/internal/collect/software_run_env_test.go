//go:build linux

package collect

import (
	"context"
	"strings"
	"testing"
)

// EXEC-A1-5: the package listers (dpkg-query, rpm, snap, flatpak) used to inherit the agent's whole environment.
func TestSoftwareListerDoesNotLeakTheAgentEnvironment(t *testing.T) {
	t.Setenv("RIVETIT_ENROLL_TOKEN", "rvte1.leak.secret0123")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak-aws-0123")
	out, err := execRunner(context.Background(), "env")
	if err != nil {
		t.Skip("env not runnable:", err)
	}
	if strings.Contains(string(out), "rvte1.leak") || strings.Contains(string(out), "leak-aws") {
		t.Fatalf("the agent's environment reached a package lister:\n%s", out)
	}
	if !strings.Contains(string(out), "LC_ALL=C\n") {
		t.Fatalf("locale missing:\n%s", out)
	}
}
