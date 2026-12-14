//go:build !windows

package mesh

import (
	"context"
	"strings"
	"testing"

	"rivetit-agent/internal/childenv"
)

// CORE-DS-56: the third-party Mesh installer must not inherit the agent's secrets (RIVETIT_ENROLL_TOKEN and friends) from the setup environment.
func TestRunProgramDoesNotPassRivetitEnvironment(t *testing.T) {
	t.Setenv("RIVETIT_ENROLL_TOKEN", "rvte1.secretsecretsecret")
	t.Setenv("RIVETIT_SOMETHING_ELSE", "x")
	t.Setenv("KEEP_ME", "yes")
	_, out, err := RunProgram(context.Background(), t.TempDir(), "/usr/bin/env", nil)
	if err != nil {
		t.Skip("env not runnable:", err)
	}
	if strings.Contains(out, "RIVETIT_") || strings.Contains(out, "secretsecret") {
		t.Fatalf("secrets reached the child: %s", out)
	}
	// EXEC-A1-5: an allow-list now, not a deny-list: nothing else of the agent's environment either, but the fixed PATH and the proxy
	// variables (the installer may download)
	if strings.Contains(out, "KEEP_ME") {
		t.Fatalf("the agent's environment reached the installer: %s", out)
	}
	if !strings.Contains(out, "PATH="+childenv.UnixPath) {
		t.Fatalf("no fixed PATH: %s", out)
	}
}

func TestRunProgramPassesTheProxyOnly(t *testing.T) {
	t.Setenv("https_proxy", "http://proxy.example:3128")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak-aws-0123")
	_, out, err := RunProgram(context.Background(), t.TempDir(), "/usr/bin/env", nil)
	if err != nil {
		t.Skip("env not runnable:", err)
	}
	if !strings.Contains(out, "https_proxy=http://proxy.example:3128") || strings.Contains(out, "leak-aws") {
		t.Fatalf("%s", out)
	}
}

// VULN-WIN-2: the agent's own PATH must never pick the reg.exe a SYSTEM service runs.
func TestResolveSystemToolPinsRegExe(t *testing.T) {
	for _, c := range []struct{ goos, root, in, want string }{
		{"windows", `C:\Windows`, "reg.exe", `C:\Windows\System32\reg.exe`},
		{"windows", `C:\Windows\`, "REG.EXE", `C:\Windows\System32\reg.exe`},
		{"windows", ``, "reg.exe", "reg.exe"},
		{"windows", `System32`, "reg.exe", "reg.exe"},
		{"windows", `C:\Windows`, `C:\x\mesh.exe`, `C:\x\mesh.exe`},
		{"linux", `C:\Windows`, "reg.exe", "reg.exe"},
	} {
		if got := resolveSystemTool(c.goos, c.root, c.in); got != c.want {
			t.Errorf("%+v -> %q", c, got)
		}
	}
}
