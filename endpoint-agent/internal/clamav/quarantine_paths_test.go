package clamav

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	e := qengine(t)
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
		if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(p)+`}`); !strings.Contains(out, "link_in_path") {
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
	e := qengine(t)
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, 0o755)
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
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
	e := qengine(t)
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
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

// A hard-linked file is quarantined by the scanned name only: the other names keep their content and permissions, and the record says that copies remain.
func TestQuarantineOfAHardLinkedFileTouchesOnlyTheScannedName(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	other := filepath.Join(dir, "b")
	os.WriteFile(f, []byte("x"), 0o644)
	if err := os.Link(f, other); err != nil {
		t.Skip("hard links are not available here")
	}
	os.Chmod(other, 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatalf("%q", out)
	}
	item := m["item"].(map[string]any)
	if item["hard_linked"] != float64(1) {
		t.Fatalf("%v", item)
	}
	if _, err := os.Stat(f); err == nil {
		t.Fatal("the scanned name is still there")
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "x" {
		t.Fatalf("the other name was touched: %v", err)
	}
	if st, _ := os.Stat(other); runtime.GOOS != "windows" && st.Mode().Perm() != 0o644 {
		t.Fatalf("the other name's permissions changed: %v", st.Mode())
	}
	id := item["id"].(string)
	pl, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".bin"))
	if err != nil || (runtime.GOOS != "windows" && pl.Mode().Perm()&0o177 != 0) {
		t.Fatalf("payload %v %v", pl, err)
	}
	// the restored file is a separate file; the other name is still not touched
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(f); string(b) != "x" {
		t.Fatal("not restored")
	}
}

// A restore keeps the recorded owner and mode; nothing is left under a temporary name, whichever way the file moved.
func TestRestoreGivesBackOwnerAndModeAndLeavesNothingBehind(t *testing.T) {
	for _, cross := range []bool{false, true} {
		testForceCrossDevice = cross
		e := qengine(t)
		dir := t.TempDir()
		f := filepath.Join(dir, "a")
		os.WriteFile(f, []byte("x"), 0o640)
		os.Chmod(f, 0o640)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			t.Fatal(out)
		}
		item := m["item"].(map[string]any)
		id := item["id"].(string)
		if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
			t.Fatal(out)
		}
		testForceCrossDevice = false
		if runtime.GOOS != "windows" {
			st, _ := os.Stat(f)
			if st.Mode().Perm() != 0o640 {
				t.Errorf("cross=%v: mode %v", cross, st.Mode().Perm())
			}
			if o, ok := item["owner"].(map[string]any); !ok || o["uid"] != float64(os.Getuid()) {
				t.Errorf("owner not recorded: %v", item)
			}
		}
		for _, d := range []string{dir, filepath.Join(e.StateDir, "quarantine")} {
			ents, _ := os.ReadDir(d)
			for _, en := range ents {
				if strings.HasPrefix(en.Name(), ".rivet-") {
					t.Errorf("cross=%v: temporary file left in %s: %s", cross, d, en.Name())
				}
			}
		}
	}
}

// Restoring onto an existing file across file systems is the same refusal as on one file system, and the file is untouched and nothing is left behind.
func TestCrossDeviceRestoreOntoAnExistingFile(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	id := m["item"].(map[string]any)["id"].(string)
	os.WriteFile(f, []byte("mine"), 0o644)
	testForceCrossDevice = true
	defer func() { testForceCrossDevice = false }()
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); !strings.Contains(out, "destination_exists") {
		t.Fatalf("%q", out)
	}
	if b, _ := os.ReadFile(f); string(b) != "mine" {
		t.Fatal("overwritten")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("left behind: %v", ents)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".bin")); err != nil {
		t.Fatal("the held file was lost")
	}
}

func TestQuarantineBindsToTheScannedHash(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("scanned"), 0o644)
	wrong := strings.Repeat("0", 64)
	if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`,"sha256":"`+wrong+`"}`); !strings.Contains(out, "sha256_mismatch") {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("a file with another hash was moved")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine")); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
	if m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`,"sha256":"`+shaHex("scanned")+`"}`); m == nil {
		t.Fatalf("the matching hash was refused: %q", out)
	}
	// old servers send no hash: still accepted
	f2 := filepath.Join(dir, "b")
	os.WriteFile(f2, []byte("y"), 0o644)
	if m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f2)+`}`); m == nil {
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
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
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
		e := qengine(t)
		root := t.TempDir()
		dir := filepath.Join(root, "d")
		os.Mkdir(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "bad"), []byte("bad"), 0o644)
		victimDir := filepath.Join(root, "victim")
		os.Mkdir(victimDir, 0o755)
		os.WriteFile(filepath.Join(victimDir, "bad"), []byte("precious"), 0o644)
		opens := 0
		testAfterParentOpen = func(p string) {
			if p != dir {
				return
			}
			if opens++; opens != 2 { // the first open reads and hashes the file for the scan, the second is the one the move uses
				return
			}
			os.Rename(dir, filepath.Join(root, "d.moved"))
			os.Symlink(victimDir, dir)
		}
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(filepath.Join(dir, "bad"))+`}`)
		testAfterParentOpen, testNoOpenat2 = nil, false
		if b, _ := os.ReadFile(filepath.Join(victimDir, "bad")); string(b) != "precious" {
			t.Fatalf("openat2 off=%v: the file in the swapped-in directory was touched", noOpenat2)
		}
		if m == nil {
			// the name no longer leads to the file that was scanned: the job refuses, and the file stays where it was
			if !strings.Contains(out, "changed_during_move") {
				t.Fatalf("openat2 off=%v: %s", noOpenat2, out)
			}
			if b, _ := os.ReadFile(filepath.Join(root, "d.moved", "bad")); string(b) != "bad" {
				t.Fatalf("openat2 off=%v: the file was moved after all", noOpenat2)
			}
			continue
		}
		id := m["item"].(map[string]any)["id"].(string)
		if b, _ := os.ReadFile(filepath.Join(e.StateDir, "quarantine", id+".bin")); string(b) != "bad" {
			t.Fatalf("quarantined the wrong file: %q", b)
		}
	}
}

func TestRestoreSurvivesAParentSwappedAfterItWasOpened(t *testing.T) {
	needSymlinks(t)
	e := qengine(t)
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, 0o755)
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	id := m["item"].(map[string]any)["id"].(string)
	elsewhere := filepath.Join(root, "elsewhere")
	os.Mkdir(elsewhere, 0o755)
	swapped := false
	testAfterParentOpen = func(p string) {
		if p == dir && os.Rename(dir, filepath.Join(root, "d.moved")) == nil { // Windows refuses: the held directory cannot be renamed
			swapped = true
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
	want := filepath.Join(dir, "a")
	if swapped {
		want = filepath.Join(root, "d.moved", "a")
	}
	if b, _ := os.ReadFile(want); string(b) != "one" {
		t.Fatal("restored to the wrong place")
	}
}

// With the link already in place, the walk fallback (kernels without openat2) refuses it too.
func TestWalkFallbackRefusesLinks(t *testing.T) {
	needSymlinks(t)
	testNoOpenat2 = true
	defer func() { testNoOpenat2 = false }()
	e := qengine(t)
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "real"), 0o755)
	os.WriteFile(filepath.Join(root, "real", "f"), []byte("x"), 0o644)
	os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "l"))
	if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(filepath.Join(root, "l", "f"))+`}`); !strings.Contains(out, "link_in_path") {
		t.Fatalf("%q", out)
	}
}

// A move across file systems is a checked copy; the round trip still restores the bytes and removes the source.
func TestCrossDeviceMoveCopiesAndRemovesTheSource(t *testing.T) {
	testForceCrossDevice = true
	defer func() { testForceCrossDevice = false }()
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("payload"), 0o755)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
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
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("scanned"), 0o644)
	scanned := shaHex("scanned")
	os.Remove(f)
	os.WriteFile(f, []byte("something else"), 0o644)
	if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`,"sha256":"`+scanned+`"}`); !strings.Contains(out, "sha256_mismatch") {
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
	m := decode(t, e.Scan(context.Background(), raw(`{"paths":`+jq(dir)+`}`), 1<<16))
	fd := m["findings"].([]any)[0].(map[string]any)
	if fd["sha256"] != shaHex("EICAR") {
		t.Fatalf("%v", fd)
	}
	if _, has := m["findings_ambiguous"]; has {
		t.Fatal("flagged")
	}
}

// A file name with a line break must not hide a detection nor add a believable one: every result line is reported, the doubtful ones are marked.
func TestParseScanKeepsEveryFindingAndMarksTheDoubtfulOnes(t *testing.T) {
	summary := "\n----------- SCAN SUMMARY -----------\nInfected files: 1\nScanned files: 5\n"
	for name, out := range map[string]string{
		"forged first line":  "/home/u/x: Evil FOUND\n/etc/shadow: Real FOUND\n" + summary,
		"orphan then forged": "/home/u/a\n/etc/x: Fake FOUND\n/etc/y: Real FOUND\n" + summary,
	} {
		p := ParseScan(out, false)
		if len(p.Findings) != 2 || !p.Ambiguous || p.Infected != 1 {
			t.Errorf("%s: %+v", name, p)
		}
		for _, f := range p.Findings {
			if !f.Unverified {
				t.Errorf("%s: %+v is not marked", name, f)
			}
		}
	}
	// a clean finding before the odd name stays verified
	p := ParseScan("/home/u/ok: Real FOUND\n/home/u/b\n/etc/x: Fake FOUND\n\n----------- SCAN SUMMARY -----------\nInfected files: 2\nScanned files: 5\n", false)
	if len(p.Findings) != 2 || p.Findings[0].Unverified || !p.Findings[1].Unverified || !p.Ambiguous {
		t.Fatalf("%+v", p)
	}
	// a forged summary inside a name cannot replace the real one (the last block wins)
	if p = ParseScan("/home/u/q: X FOUND\n"+summary, false); len(p.Findings) != 1 || p.Ambiguous || p.Findings[0].Unverified {
		t.Fatalf("%+v", p)
	}
	// a name with a control character is listed (spaces for the control character) and marked
	if p = ParseScan("/home/u/a\tb: X FOUND\n"+summary, false); len(p.Findings) != 1 || !p.Findings[0].Unverified || p.Findings[0].Path != "/home/u/a b" {
		t.Fatalf("%+v", p)
	}
}

// jq is a JSON string literal (Windows paths hold backslashes).
func jq(s string) string { b, _ := json.Marshal(s); return string(b) }

// A restore that fails after the recorded owner and mode were put on the payload leaves the payload private again, and keeps its record.
func TestFailedRestoreLeavesThePayloadPrivateAndRecorded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the ACL variant is covered by the Windows tests")
	}
	for _, cross := range []bool{false, true} {
		e := qengine(t)
		dir := t.TempDir()
		f := filepath.Join(dir, "a")
		os.WriteFile(f, []byte("x"), 0o644)
		os.Chmod(f, 0o644)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			t.Fatal(out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		os.WriteFile(f, []byte("in the way"), 0o644) // the restore finds the name taken
		testForceCrossDevice = cross
		_, out = qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
		testForceCrossDevice = false
		if out == "" {
			t.Fatalf("cross=%v: the restore went through", cross)
		}
		payload := filepath.Join(e.StateDir, "quarantine", id+".bin")
		st, err := os.Stat(payload)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("cross=%v: payload %v %v", cross, st, err)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".json")); err != nil {
			t.Errorf("cross=%v: the record is gone: %v", cross, err)
		}
	}
}

func TestMisplacedFileErrorSaysWhere(t *testing.T) {
	err := error(misplacedAt(`C:\Users\x\f.bin`))
	if !errors.Is(err, errMisplacedFile) || errCode(err) != "misplaced_file" || !strings.Contains(errMessage(err), `C:\Users\x\f.bin`) {
		t.Fatalf("%q %q", errCode(err), errMessage(err))
	}
	if errMessage(errMisplacedFile) == errMessage(err) {
		t.Fatal("the plain error names a place")
	}
}

// A restore whose permissions cannot be given after the rename is refused: the file goes back into the quarantine and its record stays, so nothing
// ends up with wider access than it had. A second try (with the fault gone) restores it.
func TestRestoreThatCannotGivePermissionsIsRefusedAndKeepsTheFile(t *testing.T) {
	e := qengine(t)
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("x"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	testPostRestoreProtectFails = true
	got, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testPostRestoreProtectFails = false
	if got != nil || !strings.Contains(out, "permissions_not_restored") {
		t.Fatalf("%v %q", got, out)
	}
	if !strings.Contains(out, "stays in the quarantine at") || !strings.Contains(out, "restore again") {
		t.Errorf("the text does not say where the file is and what to do: %q", out)
	}
	if _, err := os.Stat(f); err == nil {
		t.Fatal("the file was left at its original place")
	}
	q := filepath.Join(e.StateDir, "quarantine")
	for _, n := range []string{id + ".json", id + ".bin"} {
		if _, err := os.Stat(filepath.Join(q, n)); err != nil {
			t.Errorf("%s is gone: %v", n, err)
		}
	}
	got, out = qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	if got == nil {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(f); string(b) != "x" {
		t.Fatal("the file is not back")
	}
	if _, err := os.Stat(filepath.Join(q, id+".json")); err == nil {
		t.Error("the record of a restored file is still there")
	}
}

// A file the scanner cannot read is "not known", not "clean".
func TestQuarantineOfAnUnreadableFileSaysScanFailed(t *testing.T) {
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("x"), 0o644)
	r := newReportRunner("", nil)
	r.fn = func(name string, args []string) (string, string, int, error) {
		return "WARNING: " + f + ": Can't access file\n" + summaryFor(0), "", 2, nil
	}
	e := engine(t, r, binDir(t, "clamscan"))
	_, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if !strings.Contains(out, "scan_failed") || strings.Contains(out, "not_infected") {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("moved")
	}
}

// A cross-volume restore whose permissions cannot be given is permissions_not_restored (not io_error); the file and its record stay in the quarantine.
func TestCrossDeviceRestoreThatCannotGivePermissionsIsRefused(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("x"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	id := m["item"].(map[string]any)["id"].(string)
	testForceCrossDevice, testCopyApplyFails = true, true
	_, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testForceCrossDevice, testCopyApplyFails = false, false
	if !strings.Contains(out, "permissions_not_restored") || strings.Contains(out, "io_error") {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(f); err == nil {
		t.Error("a file is at the original path")
	}
	for _, n := range []string{id + ".json", id + ".bin"} {
		if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", n)); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("left behind: %v", ents)
	}
}

func strand(t *testing.T) (e Engine, id, f string) { return strandMode(t, 0o644) }

func strandMode(t *testing.T, mode os.FileMode) (e Engine, id, f string) {
	t.Helper()
	e = qengine(t)
	f = filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("x"), 0o644)
	os.Chmod(f, mode)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatal(out)
	}
	id = m["item"].(map[string]any)["id"].(string)
	testPostRestoreProtectFails, testSendBackFails = true, true
	got, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testPostRestoreProtectFails, testSendBackFails = false, false
	if got != nil || !strings.Contains(out, "restore_incomplete") || !strings.Contains(out, "is at") || !strings.Contains(out, "restore again") {
		t.Fatalf("%v %q", got, out)
	}
	return
}

// A restore that could not move the file back leaves it private at its place; the item stays in the list as restore_incomplete, a second restore finishes
// it, and the record is not lost.
func TestStrandedRestoreCanBeFinished(t *testing.T) {
	e, id, f := strand(t)
	if b, _ := os.ReadFile(f); string(b) != "x" {
		t.Fatal("the file is not at its place")
	}
	m, out := qjob(t, e, `{"action":"list"}`)
	if m == nil || m["items"].([]any)[0].(map[string]any)["state"] != "restore_incomplete" {
		t.Fatalf("%v %q", m, out)
	}
	m, out = qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	if m == nil {
		t.Fatal(out)
	}
	for _, n := range []string{id + ".json", id + ".stranded"} {
		if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", n)); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
	if b, _ := os.ReadFile(f); string(b) != "x" {
		t.Fatal("the file is gone")
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm()&0o111 != 0 {
		t.Errorf("mode %v", fi.Mode())
	}
}

// A delete of a stranded item removes the file where it lies and the record; it never removes only the record. A file that is not the quarantined one
// is left alone and the record stays.
func TestStrandedDeleteRemovesTheFileToo(t *testing.T) {
	e, id, f := strand(t)
	os.WriteFile(f, []byte("not the same"), 0o644)
	if _, out := qjob(t, e, `{"action":"delete","id":"`+id+`"}`); !strings.Contains(out, "tampered") {
		t.Fatalf("%q", out)
	}
	if b, _ := os.ReadFile(f); string(b) != "not the same" {
		t.Fatal("a file that is not ours was touched")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".json")); err != nil {
		t.Fatal("the record was removed")
	}
	os.WriteFile(f, []byte("x"), 0o644)
	if m, out := qjob(t, e, `{"action":"delete","id":"`+id+`"}`); m == nil {
		t.Fatal(out)
	}
	if _, err := os.Stat(f); err == nil {
		t.Error("the file lies there")
	}
	for _, n := range []string{id + ".json", id + ".stranded"} {
		if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", n)); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
}

// The message names the path (checked on the message itself: the wire text is cut at 200 bytes, and a Windows path is long).
func TestRestoreMessagesNameThePath(t *testing.T) {
	p := filepath.Join(string(filepath.Separator), "x", "y")
	if m := errMessage(&pathError{errPermsNotRestored, p}); !strings.Contains(m, p) || !strings.Contains(m, "restore again") {
		t.Error(m)
	}
	if m := errMessage(&pathError{errRestoreStranded, p}); !strings.Contains(m, p) || !strings.Contains(m, "restore again") {
		t.Error(m)
	}
}

func qfile(e Engine, id, n string) string { return filepath.Join(e.StateDir, "quarantine", id+n) }

// The folder of a stranded item is gone: a delete removes the record (nothing can lie there), a restore keeps refusing with a clear text.
func TestStrandedItemWhoseFolderIsGone(t *testing.T) {
	e, id, f := strand(t)
	os.RemoveAll(filepath.Dir(f))
	_, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	if !strings.Contains(out, "parent_missing") || !strings.Contains(out, "create it again") {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(qfile(e, id, ".json")); err != nil {
		t.Fatal("the record went")
	}
	m, out := qjob(t, e, `{"action":"delete","id":"`+id+`"}`)
	if m == nil {
		t.Fatal(out)
	}
	if n, _ := m["note"].(string); !strings.Contains(n, "only the record was removed") || !strings.Contains(n, "may still exist elsewhere") {
		t.Errorf("the delete does not say that only the record went: %v", m)
	}
	for _, n := range []string{".json", ".stranded"} {
		if _, err := os.Stat(qfile(e, id, n)); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
}

// When the marker of a stranded restore cannot be written, the job says so and no half marker or temporary file is left; the record stays.
func TestStrandedMarkerThatCannotBeWrittenLeavesNothingHalf(t *testing.T) {
	e := qengine(t)
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("x"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	id := m["item"].(map[string]any)["id"].(string)
	testPostRestoreProtectFails, testSendBackFails, testMarkerWriteFails = true, true, true
	_, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testPostRestoreProtectFails, testSendBackFails, testMarkerWriteFails = false, false, false
	if !strings.Contains(out, "restore_incomplete") || !strings.Contains(out, "not recorded") {
		t.Fatalf("%q", out)
	}
	ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine"))
	for _, en := range ents {
		if strings.Contains(en.Name(), ".stranded") {
			t.Errorf("left behind: %s", en.Name())
		}
	}
	if _, err := os.Stat(qfile(e, id, ".json")); err != nil {
		t.Error("the record went")
	}
}

// The reason comes first and the path last, so that the 200-byte cut takes the end of a long path and not the reason.
func TestMessagesPutTheReasonBeforeThePath(t *testing.T) {
	long := "/" + strings.Repeat("d/", 150) + "file"
	for _, err := range []error{errPermsNotRestored, errRestoreStranded, errRestoreStrandedNoMarker, errTampered, errNoParent} {
		m := clip(errMessage(&pathError{err, long}), maxDetail)
		if len(m) < 60 || strings.HasPrefix(m, "/") || !strings.Contains(m[:len(m)/2], ";") && !strings.Contains(m[:len(m)/2], " ") {
			t.Errorf("%v: %q", err, m)
		}
		if i := strings.Index(errMessage(&pathError{err, long}), long); i < 40 {
			t.Errorf("%v: the path is at %d", err, i)
		}
	}
}

// The file at the original path must be the very file that was left there (device and inode), not only have the same content; a marker with no
// identity is unknown; a finishing restore also needs the file to have no other name.
func TestStrandedItemNeedsTheSameFile(t *testing.T) {
	e, id, f := strand(t)
	// the same content, another file
	os.Rename(f, f+".old")
	os.WriteFile(f, []byte("x"), 0o644)
	for _, a := range []string{"restore", "delete"} {
		if _, out := qjob(t, e, `{"action":"`+a+`","id":"`+id+`"}`); !strings.Contains(out, "tampered") || !strings.Contains(out, "not the quarantined file") {
			t.Errorf("%s of another file with the same content: %q", a, out)
		}
	}
	if _, err := os.Stat(qfile(e, id, ".json")); err != nil {
		t.Fatal("the record went")
	}
	os.Remove(f)
	os.Rename(f+".old", f)
	// a marker with no identity
	os.WriteFile(qfile(e, id, ".stranded"), nil, 0o600)
	for _, a := range []string{"restore", "delete"} {
		if _, out := qjob(t, e, `{"action":"`+a+`","id":"`+id+`"}`); !strings.Contains(out, "tampered") {
			t.Errorf("%s with an unknown identity: %q", a, out)
		}
	}
	if b, _ := os.ReadFile(f); string(b) != "x" {
		t.Fatal("the file was touched")
	}
}

func TestStrandedRestoreRefusesAFileWithAnotherName(t *testing.T) {
	e, id, f := strand(t)
	if err := os.Link(f, f+".l"); err != nil {
		t.Skip("no hard links here")
	}
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); !strings.Contains(out, "tampered") {
		t.Fatalf("%q", out)
	}
	os.Remove(f + ".l")
	if m, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); m == nil {
		t.Fatal(out)
	}
}

// When the move back failed and the file cannot be found at its place again, the message claims no place and no marker is left.
func TestFailedMoveBackWithoutConfirmationClaimsNoPlace(t *testing.T) {
	e := qengine(t)
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("x"), 0o644)
	m, _ := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	id := m["item"].(map[string]any)["id"].(string)
	testPostRestoreProtectFails, testSendBackFails, testUnconfirmed = true, true, true
	_, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testPostRestoreProtectFails, testSendBackFails, testUnconfirmed = false, false, false
	if !strings.Contains(out, "restore_incomplete") || !strings.Contains(out, "could not be confirmed") || strings.Contains(out, f) {
		t.Fatalf("%q", out)
	}
	if _, err := os.Stat(qfile(e, id, ".stranded")); err == nil {
		t.Error("a marker was written for a file whose place is not known")
	}
	if _, err := os.Stat(qfile(e, id, ".json")); err != nil {
		t.Error("the record went")
	}
}
