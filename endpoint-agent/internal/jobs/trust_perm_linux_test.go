//go:build linux

package jobs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/store"
)

// EXEC-A1-4, file permissions: a job process that does not run as root (what the restricted execution context will be) can neither change nor
// read the agent's trust files, because store.Open keeps the state directory root-only (0700) and every file in it 0600. A system-context job
// runs as root and CAN change them: that is inherent to the context (root bypasses file permissions) and only a non-root job identity solves
// it; the running agent at least never adopts such a change (internal/agent/trust.go).
//
// Needs root (it runs the job as root, which drops to nobody with setpriv, as a restricted job will run); run it in the Go container with -u 0.
//
// Wave B integration: the state directory now sits under a parent every account can traverse (0755), like the real /var/lib parent, and a
// control run with the store's own permissions loosened must succeed. Before, it sat under t.TempDir(), whose 0700 root-owned parent already
// stopped nobody, so the test passed whatever the store's permissions were (it could not fail; lane B2's concern 1).
func TestANonRootJobCannotChangeOrReadTheAgentState(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (run the Go container with -u 0)")
	}
	setpriv := "/usr/bin/setpriv"
	if _, err := os.Stat(setpriv); err != nil {
		t.Skip("no setpriv")
	}
	st, err := store.Open(filepath.Join(sharedDir(t, 0o755), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error { s.SigningPublicKey, s.DeviceID = "PINNED-KEY", "7"; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(st.TokenPath(), []byte("devtok_0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfig(store.Config{ServerURL: "https://rmm.example"}); err != nil {
		t.Fatal(err)
	}
	attempt := strings.Join([]string{
		`printf '{"signing_public_key":"ATTACKER"}' > '` + st.StatePath() + `' 2>/dev/null && echo X-WROTE-STATE`,
		`printf '{"server_url":"https://evil.example"}' > '` + st.ConfigPath() + `' 2>/dev/null && echo X-WROTE-CONFIG`,
		`cat '` + st.TokenPath() + `' 2>/dev/null && echo X-READ-TOKEN`,
		`ls '` + st.Dir + `' >/dev/null 2>&1 && echo X-LISTED-DIR`,
		`rm -f '` + st.StatePath() + `' 2>/dev/null && echo X-REMOVED-STATE`,
		`mv '` + st.Dir + `' '` + st.Dir + `.moved' 2>/dev/null && echo X-MOVED-DIR`,
		`echo done`,
	}, "\n")
	script := setpriv + " --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all --bounding-set=-all sh -c \"$ATTEMPT\"\n"
	asNobody := func() ExecResult {
		t.Helper()
		sc, err := BuildScriptCommand(script, nil)
		if err != nil {
			t.Fatal(err)
		}
		res := RunBounded(context.Background(), ExecSpec{Name: sc.Name, Args: sc.Args, Env: append(sc.Env, "ATTEMPT="+attempt), Cleanup: sc.Cleanup, Timeout: 30 * time.Second, MaxOutput: 8192})
		if !strings.Contains(res.Output, "done") {
			t.Fatalf("the job did not run as expected: %+v", res)
		}
		return res
	}
	res := asNobody()
	for _, bad := range []string{"X-WROTE-STATE", "X-WROTE-CONFIG", "X-READ-TOKEN", "devtok_", "X-LISTED-DIR", "X-REMOVED-STATE", "X-MOVED-DIR"} {
		if strings.Contains(res.Output, bad) {
			t.Errorf("a non-root job could %s:\n%s", bad, res.Output)
		}
	}
	got, err := st.LoadState()
	if err != nil || got.SigningPublicKey != "PINNED-KEY" || got.DeviceID != "7" {
		t.Fatalf("state changed: %+v %v", got, err)
	}
	if cfg, _ := st.LoadConfig(); cfg.ServerURL != "https://rmm.example" {
		t.Fatalf("config changed: %+v", cfg)
	}
	// control: with the store's own protection loosened (directory 0755, token 0644, config 0666) the same attempt, as the same account, reads
	// the token, lists the directory and rewrites the configuration: what stopped it above is the store's permissions, not the test's set-up
	for p, mode := range map[string]os.FileMode{st.Dir: 0o755, st.TokenPath(): 0o644, st.ConfigPath(): 0o666} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	if c := asNobody(); !strings.Contains(c.Output, "X-READ-TOKEN") || !strings.Contains(c.Output, "X-LISTED-DIR") || !strings.Contains(c.Output, "X-WROTE-CONFIG") {
		t.Fatalf("control: with loosened permissions the job still could not read, list or write, so the check proves nothing:\n%s", c.Output)
	}
	// the inherent limit, recorded: the same attempt as root (the system context) succeeds
	sc2, _ := BuildScriptCommand("sh -c \"$ATTEMPT\"\n", nil)
	res2 := RunBounded(context.Background(), ExecSpec{Name: sc2.Name, Args: sc2.Args, Env: append(sc2.Env, "ATTEMPT="+attempt), Cleanup: sc2.Cleanup, Timeout: 30 * time.Second, MaxOutput: 8192})
	t.Logf("system context (root), for the record: %s", strings.ReplaceAll(strings.TrimSpace(res2.Output), "\n", " | "))
}
