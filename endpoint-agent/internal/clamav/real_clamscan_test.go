//go:build linux

package clamav

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rivetit-agent/internal/remote"
)

const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// A run against the real clamscan, with the EICAR test file and file names that hold line breaks. It only runs when asked, in a throwaway container
// that has clamscan, sigtool and a signature file made from the EICAR file (RIVETIT_CLAMAV_DB is the directory of it):
//
//	sigtool --md5 eicar.com > /db/eicar.hdb
//	RIVETIT_CLAMAV_TEST=1 RIVETIT_CLAMAV_DB=/db ./clamav.test -test.run RealClamscan -test.v
func TestRealClamscan(t *testing.T) {
	db := os.Getenv("RIVETIT_CLAMAV_DB")
	if os.Getenv("RIVETIT_CLAMAV_TEST") != "1" || db == "" {
		t.Skip("only in a throwaway container with clamscan (RIVETIT_CLAMAV_TEST=1, RIVETIT_CLAMAV_DB)")
	}
	bins := t.TempDir()
	wrapper := "#!/bin/sh\nexec /usr/bin/clamscan -d " + db + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bins, "clamscan"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	e := Engine{GOOS: "linux", R: remote.ExecRunner{}, Dirs: []string{bins}, StateDir: t.TempDir(), Systemctl: "/nonexistent"}

	root := t.TempDir()
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(root, "a", "eicar.com")
	write(good, eicar)
	// A directory name that ends in " ERROR" and a line break, holding etc/shadow with the test file: the scanner prints
	// "<root>/x ERROR" and then "/etc/shadow: <signature> FOUND".
	forgedDir := filepath.Join(root, "x ERROR\n")
	write(filepath.Join(forgedDir, "etc", "shadow"), eicar)
	// A file name that holds a complete result line of its own.
	write(filepath.Join(root, "fake: Evil.Sig FOUND\nbar.com"), eicar)
	// A clean file that stands in for /etc/shadow.
	clean := filepath.Join(root, "etc-shadow")
	write(clean, "root:*:1:2:3")

	res := e.Scan(context.Background(), raw(`{"paths":`+jq(root)+`,"max_minutes":5}`), 1<<20)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	t.Logf("scan output: %s", res.Output)
	m := decode(t, res)
	fs := m["findings"].([]any)
	if len(fs) == 0 {
		t.Fatal("no finding at all")
	}
	sawGood := false
	for _, f := range fs {
		f := f.(map[string]any)
		p := f["path"].(string)
		if p == good {
			sawGood = true
			if f["unverified"] == true || f["sha256"] != shaHex(eicar) {
				t.Errorf("the real finding is not verified: %v", f)
			}
			continue
		}
		if f["unverified"] != true || f["sha256"] != nil {
			t.Errorf("a line that came from a file name was confirmed: %v", f)
		}
	}
	if !sawGood {
		t.Error("the real detection is missing")
	}

	// The forged path "/etc/shadow" must not be quarantinable: it is scanned alone and is clean.
	if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(clean)+`,"threat":"Forged"}`); !strings.Contains(out, "not_infected") {
		t.Errorf("a clean file was accepted: %q", out)
	}
	if _, err := os.Stat(clean); err != nil {
		t.Fatal("a clean file was moved")
	}
	m2, out := qjob(t, e, `{"action":"quarantine","path":`+jq(good)+`}`)
	if m2 == nil {
		t.Fatalf("the infected file was refused: %s", out)
	}
	id := m2["item"].(map[string]any)["id"].(string)
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(good); string(b) != eicar {
		t.Fatal("not restored")
	}
}
