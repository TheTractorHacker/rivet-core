package clamav

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// listArg returns the path of the --file-list argument ("" when there is none).
func listArg(args []string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--file-list="); ok {
			return v
		}
	}
	return ""
}

// reportRunner answers a scan of a file list like a scanner: every listed path in infected is reported as infected (exit 1), and the other runs get
// first as their output. A nil infected set reports everything in the list. calls counts the list runs.
type reportRunner struct {
	fakeRunner
	first      string
	infected   map[string]bool // nil = every listed path
	failList   bool
	noFirstHit bool // the first run reports nothing and exits 0
	lists      [][]string
}

func newReportRunner(first string, infected map[string]bool) *reportRunner {
	r := &reportRunner{first: first, infected: infected}
	r.fn = func(name string, args []string) (string, string, int, error) {
		lf := listArg(args)
		if lf == "" {
			if r.noFirstHit {
				return r.first, "", 0, nil
			}
			return r.first, "", 1, nil
		}
		b, err := os.ReadFile(lf)
		if err != nil {
			return "", "no list", 2, nil
		}
		paths := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		r.lists = append(r.lists, paths)
		if r.failList {
			return "", "boom", 2, nil
		}
		var out strings.Builder
		n := 0
		for _, p := range paths {
			if r.infected == nil || r.infected[p] {
				out.WriteString(p + ": Test.Sig FOUND\n")
				n++
			}
		}
		code := 0
		if n > 0 {
			code = 1
		}
		return out.String() + summaryFor(n), "", code, nil
	}
	return r
}

// qengine is an engine whose scanner reports every file it is asked about as infected (the quarantine job scans the file it is about to move).
func qengine(t *testing.T) Engine {
	t.Helper()
	return engine(t, newReportRunner("", nil), binDir(t, "clamscan"))
}

func summaryFor(infected int) string {
	return "\n----------- SCAN SUMMARY -----------\nScanned files: 9\nInfected files: " + itoa(infected) + "\n"
}

func itoa(n int) string { return strconv.Itoa(n) }

func scanWith(t *testing.T, r *reportRunner) map[string]any {
	t.Helper()
	e := engine(t, r, binDir(t, "clamscan"))
	res := e.Scan(context.Background(), raw(`{"paths":"/srv/x"}`), 1<<16)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	return decode(t, res)
}

// A directory whose name ends in a line break makes the scanner print a line that looks exactly like a detection of another file. The first run's
// paths are only candidates: the second run, from a list the agent wrote, confirms the real file and not the forged one.
func TestScanVerifiesInASecondRunSoAForgedLineIsNotConfirmed(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "bad.exe")
	os.WriteFile(real, []byte("EICAR"), 0o644)
	victim := filepath.Join(root, "shadow") // stands for /etc/shadow: clean
	os.WriteFile(victim, []byte("root:x"), 0o600)
	first := real + ": Win.Test.EICAR FOUND\n" + root + " ERROR\n" + victim + ": Win.Test.EICAR FOUND\n" + summaryFor(1)
	r := newReportRunner(first, map[string]bool{real: true})
	m := scanWith(t, r)
	fs := m["findings"].([]any)
	if len(fs) != 2 {
		t.Fatalf("a finding was dropped: %v", fs)
	}
	for _, f := range fs {
		f := f.(map[string]any)
		switch f["path"] {
		case real:
			if f["unverified"] != nil || f["verified"] != true || f["sha256"] != shaHex("EICAR") {
				t.Fatalf("the real finding was not verified: %v", f)
			}
		case victim:
			if f["unverified"] != true || f["verified"] != nil || f["sha256"] != nil {
				t.Fatalf("the forged finding was confirmed: %v", f)
			}
		default:
			t.Fatalf("%v", f)
		}
	}
	if m["verification"] != "partial" {
		t.Fatalf("%v", m["verification"])
	}
	if len(r.lists) != 1 || len(r.lists[0]) != 2 {
		t.Fatalf("the second run did not get the candidates: %v", r.lists)
	}
}

func TestScanSecondRunIsPrivateAndOnlyCleanPaths(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "bad.exe")
	os.WriteFile(good, []byte("x"), 0o644)
	other := filepath.Join(root, "other") // a real, clean file that the first run's text names by way of a line break
	os.WriteFile(other, []byte("y"), 0o644)
	odd := good + "\n" + other // a name with a line break: never written to the list
	r := newReportRunner(good+": A FOUND\n"+odd+": A FOUND\n"+summaryFor(2), map[string]bool{good: true})
	m := scanWith(t, r)
	fs := m["findings"].([]any)
	if len(fs) != 2 {
		t.Fatalf("%v", fs)
	}
	for _, l := range r.lists {
		for _, p := range l {
			if strings.ContainsAny(p, "\r\x00\n") {
				t.Fatalf("the list holds %q", p)
			}
		}
	}
	for _, f := range fs {
		f := f.(map[string]any)
		if f["path"] != good && f["unverified"] != true {
			t.Fatalf("%v", f)
		}
	}
}

func TestScanSecondRunFailureKeepsEveryFindingUnverified(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "bad.exe")
	os.WriteFile(good, []byte("x"), 0o644)
	r := newReportRunner(good+": A FOUND\n"+summaryFor(1), nil)
	r.failList = true
	m := scanWith(t, r)
	fs := m["findings"].([]any)
	if len(fs) != 1 || fs[0].(map[string]any)["unverified"] != true || m["verification"] != "failed" {
		t.Fatalf("%v", m)
	}
}

// The file has to be the one that was listed: replaced between the listing and the answer of the second run, it is not confirmed.
func TestScanSecondRunRequiresTheSameFile(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "bad.exe")
	os.WriteFile(good, []byte("x"), 0o644)
	r := newReportRunner(good+": A FOUND\n"+summaryFor(1), nil)
	inner := r.fn
	r.fn = func(name string, args []string) (string, string, int, error) {
		if listArg(args) != "" {
			os.Remove(good)
			os.WriteFile(good, []byte("a different file"), 0o644)
		}
		return inner(name, args)
	}
	m := scanWith(t, r)
	if f := m["findings"].([]any)[0].(map[string]any); f["unverified"] != true {
		t.Fatalf("%v", f)
	}
}

func TestScanWithoutFindingsHasNoVerification(t *testing.T) {
	r := newReportRunner("\n----------- SCAN SUMMARY -----------\nScanned files: 9\nInfected files: 0\n", nil)
	r.fn = func(string, []string) (string, string, int, error) {
		return "\n----------- SCAN SUMMARY -----------\nScanned files: 9\nInfected files: 0\n", "", 0, nil
	}
	m := scanWith(t, r)
	if m["verification"] != nil || len(m["findings"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
}

// A quarantine job moves only a file the scanner calls infected right now.
func TestQuarantineRefusesAFileThatIsNotInfected(t *testing.T) {
	r := newReportRunner("", map[string]bool{})
	e := engine(t, r, binDir(t, "clamscan"))
	f := filepath.Join(t.TempDir(), "clean.txt")
	os.WriteFile(f, []byte("hello"), 0o644)
	_, msg := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`,"threat":"Forged"}`)
	if !strings.Contains(msg, "not_infected") {
		t.Fatalf("%q", msg)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("a clean file was moved")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine")); len(ents) != 0 {
		t.Fatalf("%v", ents)
	}
}

func TestQuarantineWithoutAScannerIsRefused(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
	f := filepath.Join(t.TempDir(), "bad.exe")
	os.WriteFile(f, []byte("x"), 0o644)
	_, msg := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if !strings.Contains(msg, "scan_unavailable") {
		t.Fatalf("%q", msg)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("moved without a scan")
	}
}

func TestQuarantineRefusesAPathWithALineBreak(t *testing.T) {
	e := qengine(t)
	d := t.TempDir()
	f := filepath.Join(d, "a\nb")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Skip("this file system does not take such a name")
	}
	if res := e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(f)+`}`), 1<<16); res.OK {
		t.Fatal("a path with a line break was accepted")
	}
}

// The second run's output is read strictly: one line that is not a detection of a listed path, or the scanner's own note about one, fails the whole run.
// The cases are the outputs of real clamscan 1.4.7 and clamdscan (daemon) for the same lists.
func TestParseConfirmIsStrict(t *testing.T) {
	want := map[string]bool{"/r/bad.com": true, "/r/missing.com": true, "/r/clean.txt": true}
	sum := func(n int) string {
		return "\n" + summaryHeader + "\nInfected files: " + itoa(n) + "\nTime: 0.001 sec\n"
	}
	cases := []struct {
		name string
		out  string
		ok   bool
		n    int
	}{
		{"one found", "/r/bad.com: Sig FOUND\n" + sum(1), true, 1},
		{"clamscan, a gone entry", "/r/bad.com: Sig FOUND\nWARNING: /r/missing.com: Can't access file\n" + sum(1), true, 1},
		{"clamdscan, a gone entry", "/r/bad.com: Sig FOUND\nERROR: Can't access file /r/missing.com\n" + sum(1), true, 1},
		{"nothing found", sum(0), true, 0},
		{"a directory was walked", "/r/bad.com: Sig FOUND\n/r/sub/in.com: Sig FOUND\n" + sum(2), false, 0},
		{"a note about a path that was not listed", "ERROR: Can't access file /etc/shadow\n" + sum(0), false, 0},
		{"a name with a line break forges a line", "/r/sub/x ERROR\n/r/clean.txt: Sig FOUND\n" + sum(1), false, 0},
		{"the count is not what was read", "/r/bad.com: Sig FOUND\n" + sum(2), false, 0},
		{"no summary (cut)", "/r/bad.com: Sig FOUND\n", false, 0},
		{"the same path twice", "/r/bad.com: Sig FOUND\n/r/bad.com: Sig FOUND\n" + sum(2), false, 0},
		{"a second count line", "/r/bad.com: Sig FOUND\n" + sum(1) + "Infected files: 5\n", false, 0},
	}
	for _, c := range cases {
		got, err := parseConfirm(c.out, want)
		if (err == nil) != c.ok || (c.ok && len(got.Found) != c.n) {
			t.Errorf("%s: %v %v", c.name, got, err)
		}
	}
	// text that names a listed path is never a reason to leave that path out: the parser does not name entries at all
	want["/r/sub"] = true
	if _, err := parseConfirm("/r/bad.com: Sig FOUND\n/r/sub/x: Evil FOUND\ny: Sig FOUND\n"+sum(3), want); err == nil {
		t.Error("a name with a line break was believed")
	}
}

// A decoy that is deleted while the second run goes gives exit code 2 and a line about it. The detections that remain are still believed.
func TestScanSecondRunWithAGoneEntryKeepsTheRest(t *testing.T) {
	root := t.TempDir()
	good, gone := filepath.Join(root, "bad.exe"), filepath.Join(root, "decoy")
	os.WriteFile(good, []byte("x"), 0o644)
	os.WriteFile(gone, []byte("y"), 0o644)
	r := newReportRunner(good+": A FOUND\n"+gone+": A FOUND\n"+summaryFor(2), nil)
	r.fn = func(name string, args []string) (string, string, int, error) {
		if listArg(args) == "" {
			return r.first, "", 1, nil
		}
		return good + ": Test.Sig FOUND\nWARNING: " + gone + ": Can't access file\n" + summaryFor(1), "", 2, nil
	}
	m := scanWith(t, r)
	for _, f := range m["findings"].([]any) {
		f := f.(map[string]any)
		if (f["path"] == good) == (f["unverified"] == true) {
			t.Fatalf("%v", f)
		}
	}
	if m["verification"] != "partial" {
		t.Fatalf("%v", m["verification"])
	}
}

// No time left for the second run: nothing is verified and the result says why.
func TestScanWithoutTimeForTheSecondRunSaysSo(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "bad.exe")
	os.WriteFile(good, []byte("x"), 0o644)
	r := newReportRunner(good+": A FOUND\n"+summaryFor(1), nil)
	e := engine(t, r, binDir(t, "clamscan"))
	// the budget of the job is used up by the first run
	if got := e.verifyFindings(context.Background(), []Finding{{Path: good, Threat: "A"}}, time.Now().Add(2*time.Second)); got != VerifyTimeRanOut {
		t.Fatalf("%q", got)
	}
}

// A listed file swapped for a directory with an infected file inside makes the scanner walk it: that entry is left out and the rest is confirmed in
// one more round, so a user cannot keep every finding unproven this way. Never more than one more round.
func TestScanSecondRunLeavesOutASwappedEntryAndAsksOnce(t *testing.T) {
	root := t.TempDir()
	good, decoy := filepath.Join(root, "bad.exe"), filepath.Join(root, "decoy")
	os.WriteFile(good, []byte("x"), 0o644)
	os.WriteFile(decoy, []byte("y"), 0o644)
	r := newReportRunner(good+": A FOUND\n"+decoy+": A FOUND\n"+summaryFor(2), nil)
	rounds := 0
	r.fn = func(name string, args []string) (string, string, int, error) {
		lf := listArg(args)
		if lf == "" {
			return r.first, "", 1, nil
		}
		rounds++
		if rounds == 1 { // the decoy is swapped for a directory while the second run starts
			os.Remove(decoy)
			os.Mkdir(decoy, 0o755)
		}
		b, _ := os.ReadFile(lf)
		if strings.Contains(string(b), decoy) {
			return good + ": T FOUND\n" + decoy + "/in.exe: T FOUND\n" + summaryFor(2), "", 1, nil
		}
		if rounds > 2 {
			return "", "", 2, nil
		}
		return good + ": T FOUND\n" + summaryFor(1), "", 1, nil
	}
	m := scanWith(t, r)
	for _, f := range m["findings"].([]any) {
		f := f.(map[string]any)
		if (f["path"] == good) != (f["verified"] == true) || (f["path"] == decoy) != (f["unverified"] == true) {
			t.Errorf("%v", f)
		}
	}
	if rounds != 2 || m["verification"] != "partial" {
		t.Fatalf("rounds %d %v", rounds, m["verification"])
	}
	// and when the second round fails too, everything stays unverified
	os.Remove(decoy)
	os.WriteFile(decoy, []byte("y"), 0o644)
	r2 := newReportRunner(good+": A FOUND\n"+decoy+": A FOUND\n"+summaryFor(2), nil)
	rounds = 0
	r2.fn = func(name string, args []string) (string, string, int, error) {
		lf := listArg(args)
		if lf == "" {
			return r2.first, "", 1, nil
		}
		rounds++
		if rounds == 1 {
			os.Remove(decoy)
			os.Mkdir(decoy, 0o755)
		}
		return good + ": T FOUND\n" + decoy + "/in.exe: T FOUND\n" + summaryFor(2), "", 1, nil
	}
	m = scanWith(t, r2)
	if rounds != 2 || m["verification"] != "failed" {
		t.Fatalf("rounds %d %v", rounds, m["verification"])
	}
}

// The walked directory holds a file whose name carries a line break, so that a line of the scanner's text starts with the path of ANOTHER listed file.
// The text is not what decides which entry changed: the disk is. The real detection stays verified.
func TestScanSecondRunDoesNotDropARealDetectionBecauseOfAFileName(t *testing.T) {
	root := t.TempDir()
	good, decoy := filepath.Join(root, "bad.exe"), filepath.Join(root, "decoy")
	os.WriteFile(good, []byte("x"), 0o644)
	os.WriteFile(decoy, []byte("y"), 0o644)
	r := newReportRunner(good+": A FOUND\n"+decoy+": A FOUND\n"+summaryFor(2), nil)
	rounds := 0
	r.fn = func(name string, args []string) (string, string, int, error) {
		lf := listArg(args)
		if lf == "" {
			return r.first, "", 1, nil
		}
		rounds++
		if rounds == 1 {
			os.Remove(decoy)
			os.Mkdir(decoy, 0o755)
		}
		b, _ := os.ReadFile(lf)
		if strings.Contains(string(b), decoy) {
			// a file in the directory is named "n<line break><good>/z", so a line of its own starts with the good file's path and a separator
			return good + ": T FOUND\n" + decoy + "/n\n" + good + "/z: T FOUND\n" + summaryFor(2), "", 1, nil
		}
		return good + ": T FOUND\n" + summaryFor(1), "", 1, nil
	}
	m := scanWith(t, r)
	for _, f := range m["findings"].([]any) {
		f := f.(map[string]any)
		if (f["path"] == good) != (f["verified"] == true) {
			t.Errorf("%v", f)
		}
	}
	if rounds != 2 || m["verification"] != "partial" {
		t.Fatalf("rounds %d %v", rounds, m["verification"])
	}
}
