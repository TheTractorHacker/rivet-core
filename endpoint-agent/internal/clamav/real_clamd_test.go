//go:build linux

package clamav

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rivetit-agent/internal/remote"
)

// swapRunner changes the files on disk right before the second run starts (the list run), the way a local user could while the scan goes.
type swapRunner struct {
	remote.ExecRunner
	before func(list []string)
}

func (s swapRunner) Run(ctx context.Context, name string, args []string, maxOut int, timeout time.Duration) (remote.RunResult, error) {
	for _, a := range args {
		if l, ok := strings.CutPrefix(a, "--file-list="); ok && s.before != nil {
			b, _ := os.ReadFile(l)
			s.before(strings.Split(strings.TrimRight(string(b), "\n"), "\n"))
		}
	}
	return s.ExecRunner.Run(ctx, name, args, maxOut, timeout)
}

// Against a real clamd and clamdscan, in a throwaway container only (RIVETIT_CLAMD_TEST=1, RIVETIT_CLAMD_CONF is a clamd.conf whose daemon is running,
// with ExcludePath ^/r/excl/ and a signature for the EICAR test file). Checks, with the real programs, what the strict reading of the second run is
// meant for: a listed file swapped for a directory (clamdscan walks it), a listed file that is gone (exit 2), and a path the daemon excludes.
func TestRealClamd(t *testing.T) {
	conf := os.Getenv("RIVETIT_CLAMD_CONF")
	if os.Getenv("RIVETIT_CLAMD_TEST") != "1" || conf == "" {
		t.Skip("only in a throwaway container with a running clamd (RIVETIT_CLAMD_TEST=1, RIVETIT_CLAMD_CONF)")
	}
	bins := t.TempDir()
	write := func(p, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bins, "clamdscan"), "#!/bin/sh\nexec /usr/bin/clamdscan -c "+conf+" \"$@\"\n", 0o755)
	write(filepath.Join(bins, "systemctl"), "#!/bin/sh\necho active\n", 0o755)
	newEngine := func(before func([]string)) Engine {
		return Engine{GOOS: "linux", R: swapRunner{before: before}, Dirs: []string{bins}, StateDir: t.TempDir(), Systemctl: filepath.Join(bins, "systemctl")}
	}
	root := "/r/scan"
	os.RemoveAll(root)
	t.Cleanup(func() { os.RemoveAll(root) })
	good, decoy := filepath.Join(root, "good.com"), filepath.Join(root, "decoy.com")
	write(good, eicar, 0o644)
	write(decoy, eicar, 0o644)
	scan := func(e Engine) map[string]any {
		t.Helper()
		res := e.Scan(context.Background(), raw(`{"paths":`+jq(root)+`,"max_minutes":5}`), 1<<20)
		if !res.OK {
			t.Fatalf("%+v", res)
		}
		t.Logf("%s", res.Output)
		return decode(t, res)
	}
	byPath := func(m map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, f := range m["findings"].([]any) {
			f := f.(map[string]any)
			out[f["path"].(string)] = f
		}
		return out
	}

	// 1. nothing changes: both are confirmed
	m := scan(newEngine(nil))
	if m["scanner"] != "clamdscan" || m["verification"] != "complete" {
		t.Fatalf("%v", m)
	}
	for p, f := range byPath(m) {
		if f["verified"] != true || f["unverified"] != nil {
			t.Errorf("%s: %v", p, f)
		}
	}

	// 2. the decoy is deleted while the second run starts: exit 2 and a line about it; the other finding is still confirmed
	m = scan(newEngine(func(list []string) { os.Remove(decoy) }))
	f := byPath(m)
	if f[good]["verified"] != true || f[decoy]["unverified"] != true || m["verification"] != "partial" {
		t.Errorf("a deleted decoy: %v", m)
	}
	write(decoy, eicar, 0o644)

	// 3. a listed file is replaced by a directory that holds a file named like a result line: clamdscan walks it; that entry is left out and the rest
	// is confirmed in one more round
	m = scan(newEngine(func(list []string) {
		os.Remove(decoy)
		write(filepath.Join(decoy, "x: Evil.Sig FOUND\ny"), eicar, 0o644)
	}))
	f = byPath(m)
	if f[good]["verified"] != true || f[decoy]["unverified"] != true || f[decoy]["verified"] != nil || m["verification"] != "partial" {
		t.Errorf("a swap for a directory: %v", m)
	}
	os.RemoveAll(decoy)
	write(decoy, eicar, 0o644)

	// 3b. the same, with directories named so that one printed result spans two lines and the second one starts with the path of the OTHER listed file
	// (a directory name that ends in a line break, then components that spell that path): which entry changed is decided on the disk, so the real
	// detection stays confirmed
	m = scan(newEngine(func(list []string) {
		os.Remove(decoy)
		write(filepath.Join(decoy, "k\n", good, "f"), eicar, 0o644)
	}))
	f = byPath(m)
	if f[good]["verified"] != true || f[decoy]["unverified"] != true || m["verification"] != "partial" {
		t.Errorf("a swap for a directory with a crafted tree: %v", m)
	}
	os.RemoveAll(decoy)
	os.RemoveAll(good)
	write(good, eicar, 0o644)
	write(decoy, eicar, 0o644)

	// 4. a path the daemon is set to exclude: it answers "clean" and quarantine refuses with not_infected, whose text names the exclusion
	excl := "/r/excl/bad.com"
	write(excl, eicar, 0o644)
	_, out := qjob(t, newEngine(nil), `{"action":"quarantine","path":`+jq(excl)+`}`)
	if !strings.Contains(out, "not_infected") || !strings.Contains(out, "ExcludePath") {
		t.Errorf("an excluded file: %q", out)
	}
	if _, err := os.Stat(excl); err != nil {
		t.Fatal("the excluded file was moved")
	}
	// and a real one goes through
	if m2, out := qjob(t, newEngine(nil), `{"action":"quarantine","path":`+jq(good)+`}`); m2 == nil {
		t.Errorf("the infected file was refused: %s", out)
	}
}
