package clamav

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func qjob(t *testing.T, e Engine, body string) (map[string]any, string) {
	t.Helper()
	res := e.Quarantine(context.Background(), raw(body), 1<<16)
	if !res.OK {
		return nil, res.Output + res.Detail
	}
	return decode(t, res), ""
}

func needSymlinks(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	if err := os.Symlink(d, filepath.Join(d, "probe")); err != nil {
		t.Skip("symlinks are not available here: " + err.Error())
	}
}

// A link in the middle of the path is refused for quarantine, and nothing behind it is touched.
func TestQuarantineRefusesALinkInAnyComponent(t *testing.T) {
	needSymlinks(t)
	e := engine(t, &fakeRunner{}, t.TempDir())
	root := t.TempDir()
	real := filepath.Join(root, "real", "sub")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(real, "shadow")
	os.WriteFile(victim, []byte("secret"), 0o600)
	os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "alias"))
	os.Symlink(real, filepath.Join(root, "alias2"))
	for _, p := range []string{filepath.Join(root, "alias", "sub", "shadow"), filepath.Join(root, "alias2", "shadow")} {
		if _, out := qjob(t, e, `{"action":"quarantine","path":"`+p+`"}`); !strings.Contains(out, "link_in_path") {
			t.Errorf("%s: %q", p, out)
		}
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "secret" {
		t.Fatalf("the file behind the link was moved: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine")); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
}

// A restore into a directory that has become a link is refused and creates nothing behind the link.
func TestRestoreRefusesALinkedParent(t *testing.T) {
	needSymlinks(t)
	e := engine(t, &fakeRunner{}, t.TempDir())
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, 0o755)
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`"}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	elsewhere := filepath.Join(root, "elsewhere")
	os.Mkdir(elsewhere, 0o755)
	os.Rename(dir, filepath.Join(root, "d.moved"))
	os.Symlink(elsewhere, dir)
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); !strings.Contains(out, "link_in_path") {
		t.Fatalf("%q", out)
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("a file was created behind the link: %v", ents)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".bin")); err != nil {
		t.Fatal("the held file was lost")
	}
}

// Delete removes the held names only: a payload replaced by a link never reaches the link's target.
func TestDeleteDoesNotFollowALinkedPayload(t *testing.T) {
	needSymlinks(t)
	e := engine(t, &fakeRunner{}, t.TempDir())
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`"}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	outside := filepath.Join(t.TempDir(), "outside")
	os.WriteFile(outside, []byte("keep"), 0o600)
	pl := filepath.Join(e.StateDir, "quarantine", id+".bin")
	os.Remove(pl)
	os.Symlink(outside, pl)
	qjob(t, e, `{"action":"delete","id":"`+id+`"}`)
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("delete reached through a link: %v", err)
	}
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out == "" {
		t.Fatal("restored from a linked payload")
	}
}

func TestQuarantineRefusesAHardLinkedFile(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("x"), 0o644)
	if err := os.Link(f, filepath.Join(dir, "b")); err != nil {
		t.Skip("hard links are not available here")
	}
	if _, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`"}`); !strings.Contains(out, "hard_linked") {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("the file was moved")
	}
}

func TestQuarantineBindsToTheScannedHash(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("scanned"), 0o644)
	wrong := strings.Repeat("0", 64)
	if _, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`","sha256":"`+wrong+`"}`); !strings.Contains(out, "sha256_mismatch") {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("a file with another hash was moved")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine")); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
	if m, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`","sha256":"`+shaHex("scanned")+`"}`); m == nil {
		t.Fatalf("the matching hash was refused: %q", out)
	}
	// old servers send no hash: still accepted
	f2 := filepath.Join(dir, "b")
	os.WriteFile(f2, []byte("y"), 0o644)
	if m, out := qjob(t, e, `{"action":"quarantine","path":"`+f2+`"}`); m == nil {
		t.Fatalf("a job without a hash was refused: %q", out)
	}
}

func TestQuarantineHashParam(t *testing.T) {
	good := strings.Repeat("ab", 32)
	for _, b := range []string{`{"action":"quarantine","path":"/a","sha256":"` + good + `"}`} {
		if _, err := ParseQuarantineParams(raw(b)); err != nil {
			t.Errorf("refused %s", b)
		}
	}
	for _, b := range []string{`{"action":"quarantine","path":"/a","sha256":"AB"}`, `{"action":"quarantine","path":"/a","sha256":"` + strings.ToUpper(good) + `"}`,
		`{"action":"restore","id":"` + strings.Repeat("a", 32) + `","sha256":"` + good + `"}`, `{"action":"list","sha256":"` + good + `"}`} {
		if _, err := ParseQuarantineParams(raw(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

// Restore never replaces: not an existing file, not one that appears in the last moment, not through a link at the name.
func TestRestoreNeverReplacesAnything(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":"`+f+`"}`)
	id := m["item"].(map[string]any)["id"].(string)
	os.WriteFile(f, []byte("newer"), 0o644)
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); !strings.Contains(out, "destination_exists") {
		t.Fatalf("%q", out)
	}
	os.Remove(f)
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "t")
		os.WriteFile(target, []byte("target"), 0o644)
		os.Symlink(target, f)
		if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); !strings.Contains(out, "destination_exists") {
			t.Fatalf("%q", out)
		}
		if b, _ := os.ReadFile(target); string(b) != "target" {
			t.Fatal("restore wrote through a link at the name")
		}
	}
}

func shaHex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// The parent is swapped for a link after it was opened and before the name is used (the check/use window): the held handle keeps pointing at the
// real directory, so the other directory is never touched.
func TestQuarantineSurvivesAParentSwappedAfterItWasOpened(t *testing.T) {
	needSymlinks(t)
	for _, noOpenat2 := range []bool{false, true} {
		testNoOpenat2 = noOpenat2
		e := engine(t, &fakeRunner{}, t.TempDir())
		root := t.TempDir()
		dir := filepath.Join(root, "d")
		os.Mkdir(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "bad"), []byte("bad"), 0o644)
		victimDir := filepath.Join(root, "victim")
		os.Mkdir(victimDir, 0o755)
		os.WriteFile(filepath.Join(victimDir, "bad"), []byte("precious"), 0o644)
		testAfterParentOpen = func(p string) {
			if p != dir {
				return
			}
			os.Rename(dir, filepath.Join(root, "d.moved"))
			os.Symlink(victimDir, dir)
		}
		m, out := qjob(t, e, `{"action":"quarantine","path":"`+filepath.Join(dir, "bad")+`"}`)
		testAfterParentOpen, testNoOpenat2 = nil, false
		if m == nil {
			t.Fatalf("openat2 off=%v: %s", noOpenat2, out)
		}
		if b, _ := os.ReadFile(filepath.Join(victimDir, "bad")); string(b) != "precious" {
			t.Fatalf("openat2 off=%v: the file in the swapped-in directory was touched", noOpenat2)
		}
		id := m["item"].(map[string]any)["id"].(string)
		if b, _ := os.ReadFile(filepath.Join(e.StateDir, "quarantine", id+".bin")); string(b) != "bad" {
			t.Fatalf("quarantined the wrong file: %q", b)
		}
	}
}

func TestRestoreSurvivesAParentSwappedAfterItWasOpened(t *testing.T) {
	needSymlinks(t)
	e := engine(t, &fakeRunner{}, t.TempDir())
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, 0o755)
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":"`+f+`"}`)
	id := m["item"].(map[string]any)["id"].(string)
	elsewhere := filepath.Join(root, "elsewhere")
	os.Mkdir(elsewhere, 0o755)
	testAfterParentOpen = func(p string) {
		if p == dir {
			os.Rename(dir, filepath.Join(root, "d.moved"))
			os.Symlink(elsewhere, dir)
		}
	}
	_, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testAfterParentOpen = nil
	if out != "" {
		t.Fatal(out)
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("a file was created in the swapped-in directory: %v", ents)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "d.moved", "a")); string(b) != "one" {
		t.Fatal("restored to the wrong place")
	}
}

// With the link already in place, the walk fallback (kernels without openat2) refuses it too.
func TestWalkFallbackRefusesLinks(t *testing.T) {
	needSymlinks(t)
	testNoOpenat2 = true
	defer func() { testNoOpenat2 = false }()
	e := engine(t, &fakeRunner{}, t.TempDir())
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "real"), 0o755)
	os.WriteFile(filepath.Join(root, "real", "f"), []byte("x"), 0o644)
	os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "l"))
	if _, out := qjob(t, e, `{"action":"quarantine","path":"`+filepath.Join(root, "l", "f")+`"}`); !strings.Contains(out, "link_in_path") {
		t.Fatalf("%q", out)
	}
}

// A move across file systems is a checked copy; the round trip still restores the bytes and removes the source.
func TestCrossDeviceMoveCopiesAndRemovesTheSource(t *testing.T) {
	testForceCrossDevice = true
	defer func() { testForceCrossDevice = false }()
	e := engine(t, &fakeRunner{}, t.TempDir())
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("payload"), 0o755)
	m, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`"}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	if _, err := os.Stat(f); err == nil {
		t.Fatal("source kept")
	}
	if b, _ := os.ReadFile(filepath.Join(e.StateDir, "quarantine", id+".bin")); string(b) != "payload" {
		t.Fatal("payload differs")
	}
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(f); string(b) != "payload" {
		t.Fatal("not restored")
	}
	if st, _ := os.Stat(f); runtime.GOOS != "windows" && st.Mode().Perm()&0o111 != 0 {
		t.Fatal("restored file is executable")
	}
}

// A file replaced after it was scanned and hashed by the time the job runs is not moved.
func TestQuarantineRefusesAFileReplacedSinceTheScan(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("scanned"), 0o644)
	scanned := shaHex("scanned")
	os.Remove(f)
	os.WriteFile(f, []byte("something else"), 0o644)
	if _, out := qjob(t, e, `{"action":"quarantine","path":"`+f+`","sha256":"`+scanned+`"}`); !strings.Contains(out, "sha256_mismatch") {
		t.Fatalf("%q", out)
	}
}

func TestFindingCarriesTheHashOfTheFile(t *testing.T) {
	d := binDir(t, "clamscan")
	dir := t.TempDir()
	f := filepath.Join(dir, "eicar.com")
	os.WriteFile(f, []byte("EICAR"), 0o644)
	r := &fakeRunner{fn: func(name string, args []string) (string, string, int, error) {
		return f + ": Eicar FOUND\n\n----------- SCAN SUMMARY -----------\nInfected files: 1\nScanned files: 3\n", "", 1, nil
	}}
	e := engine(t, r, d)
	m := decode(t, e.Scan(context.Background(), raw(`{"paths":"`+dir+`"}`), 1<<16))
	fd := m["findings"].([]any)[0].(map[string]any)
	if fd["sha256"] != shaHex("EICAR") {
		t.Fatalf("%v", fd)
	}
	if _, has := m["findings_ambiguous"]; has {
		t.Fatal("flagged")
	}
}

// A file name with a line break must not be able to add a finding for another path.
func TestParseScanCannotBeForgedByANewlineInAFileName(t *testing.T) {
	summary := "\n----------- SCAN SUMMARY -----------\nInfected files: 1\nScanned files: 5\n"
	cases := map[string]string{
		// name: "x: Evil FOUND\n/etc/shadow"  (dir /home/u)
		"forged first line":  "/home/u/x: Evil FOUND\n/etc/shadow: Real FOUND\n" + summary,
		"orphan then forged": "/home/u/a\n/etc/x: Fake FOUND\n/etc/y: Real FOUND\n" + summary,
	}
	for name, out := range cases {
		p := ParseScan(out, false)
		if len(p.Findings) != 0 || !p.Ambiguous || p.Infected != 1 {
			t.Errorf("%s: %+v", name, p)
		}
	}
	// the real finding before the odd name stays listed, and the count is the scanner's
	p := ParseScan("/home/u/ok: Real FOUND\n/home/u/b\n/etc/x: Fake FOUND\n\n----------- SCAN SUMMARY -----------\nInfected files: 2\nScanned files: 5\n", false)
	if len(p.Findings) != 1 || p.Findings[0].Path != "/home/u/ok" || !p.Ambiguous || p.Infected != 2 {
		t.Fatalf("%+v", p)
	}
	// a forged summary inside a name cannot replace the real one (the last block wins)
	p = ParseScan("/home/u/q: X FOUND\n"+summary, false)
	if len(p.Findings) != 1 || p.Ambiguous {
		t.Fatalf("%+v", p)
	}
	// a name with a control character is counted, not listed
	p = ParseScan("/home/u/a\tb: X FOUND\n"+summary, false)
	if len(p.Findings) != 0 || p.Infected != 1 {
		t.Fatalf("%+v", p)
	}
}
