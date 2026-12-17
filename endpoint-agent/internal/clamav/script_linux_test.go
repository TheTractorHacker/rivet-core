//go:build linux

package clamav

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"rivetit-agent/internal/remote"
)

// A real process: a shell script standing in for clamscan, run through the production runner (argv list, no shell).
func TestScanWithFakeBinaryScript(t *testing.T) {
	d := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'ClamAV 1.0.5/27134/Tue Jan  9 07:25:58 2024'; exit 0; fi\n" +
		"for a in \"$@\"; do last=\"$a\"; done\necho \"$last/eicar: Eicar-Test-Signature FOUND\"\necho 'Scanned files: 1'\necho 'Infected files: 1'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(d, "clamscan"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	e := Engine{GOOS: "linux", R: remote.ExecRunner{}, Dirs: []string{d}, StateDir: t.TempDir(), Systemctl: "/nonexistent"}
	st := decode(t, e.Status(context.Background(), nil, 4096))
	if st["installed"] != true || st["version"] != "1.0.5" {
		t.Fatalf("%v", st)
	}
	m := decode(t, e.Scan(context.Background(), raw(`{"paths":"/srv/data"}`), 1<<16))
	f := m["findings"].([]any)[0].(map[string]any)
	if f["path"] != "/srv/data/eicar" || f["threat"] != "Eicar-Test-Signature" {
		t.Fatalf("%v", m)
	}
}
