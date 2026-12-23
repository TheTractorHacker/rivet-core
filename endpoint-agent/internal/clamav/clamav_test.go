package clamav

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"rivetit-agent/internal/remote"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	fn    func(name string, args []string) (string, string, int, error)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args []string, maxOut int, timeout time.Duration) (remote.RunResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	out, errs, code, err := f.fn(name, args)
	return remote.RunResult{Stdout: []byte(out), Stderr: []byte(errs), ExitCode: code}, err
}

func (f *fakeRunner) last() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

// binDir makes a directory holding empty stand-ins for the named programs (the runner is faked, so they are never executed).
func binDir(t *testing.T, names ...string) string {
	t.Helper()
	d := t.TempDir()
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(d, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

var fixedNow = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

func engine(t *testing.T, r remote.Runner, dir string) Engine {
	return Engine{GOOS: "linux", R: r, Dirs: []string{dir}, StateDir: t.TempDir(), Now: func() time.Time { return fixedNow }, Systemctl: "/nonexistent/systemctl"}
}

func decode(t *testing.T, r remote.Result) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(r.Output), &m); err != nil {
		t.Fatalf("output is not JSON: %q", r.Output)
	}
	return m
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

func TestWireNames(t *testing.T) {
	if JobStatus != "clamav_status" || JobScan != "clamav_scan" || JobQuarantine != "clamav_quarantine" || CapScan != "clamav:scan" {
		t.Fatal("wire names changed")
	}
	for _, n := range []string{JobStatus, JobScan, JobQuarantine} {
		if len(n) > 20 {
			t.Fatalf("%s is longer than the 20 character job type column", n)
		}
	}
}

func TestParseVersion(t *testing.T) {
	v, sv, at := ParseVersion("ClamAV 1.0.5/27134/Tue Jan  9 07:25:58 2024\n")
	if v != "1.0.5" || sv != 27134 || at == nil || at.Format(time.RFC3339) != "2024-01-09T07:25:58Z" {
		t.Fatalf("%v %v %v", v, sv, at)
	}
	v, sv, at = ParseVersion("ClamAV 0.103.8")
	if v != "0.103.8" || sv != 0 || at != nil {
		t.Fatalf("%v %v %v", v, sv, at)
	}
	if v, _, _ := ParseVersion("not clamav"); v != "" {
		t.Fatal("garbage parsed")
	}
}

func TestStatusNotInstalledIsAnAnswer(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
	res := e.Status(context.Background(), nil, 4096)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	m := decode(t, res)
	if m["installed"] != false || m["service_health"] != "unknown" {
		t.Fatalf("%v", m)
	}
}

func TestStatusInstalled(t *testing.T) {
	d := binDir(t, "clamscan", "freshclam")
	r := &fakeRunner{fn: func(name string, args []string) (string, string, int, error) {
		return "ClamAV 1.0.5/27134/Tue Jan  9 07:25:58 2024\n", "", 0, nil
	}}
	m := decode(t, engine(t, r, d).Status(context.Background(), raw(`{}`), 4096))
	if m["installed"] != true || m["version"] != "1.0.5" || m["signatures_at"] != "2024-01-09T07:25:58Z" || m["service_health"] != "ok" || m["clamdscan"] != false || m["freshclam"] != true {
		t.Fatalf("%v", m)
	}
}

func TestStatusRefusesParams(t *testing.T) {
	if res := engine(t, &fakeRunner{}, t.TempDir()).Status(context.Background(), raw(`{"x":1}`), 4096); !res.Cannot {
		t.Fatal("params accepted")
	}
}

func TestScanParamsStrict(t *testing.T) {
	bad := []string{`{}`, `{"paths":""}`, `{"paths":"relative/x"}`, `{"paths":"/a/../b"}`, `{"paths":"/a//b"}`, `{"paths":"/a/"}`, `{"paths":"/a\n/a"}`,
		`{"paths":"/a","x":1}`, `{"paths":"/a","max_findings":0}`, `{"paths":"/a","max_minutes":481}`, `{"paths":"/a\n"}`, `{"paths":["/a"]}`, `{"paths":["/a"]} {}`, `{"paths":"-r"}`}
	for _, b := range bad {
		if _, err := ParseScanParams(raw(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
	p, err := ParseScanParams(raw(`{"paths":"/home\nC:\\Users","recursive":false}`))
	if err != nil || p.Recursive || len(p.Paths) != 2 || p.MaxFindings != DefaultMaxFindings {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := ParseScanParams(raw(`{"paths":"/"}`)); err != nil {
		t.Fatal("root refused")
	}
}

func TestQuarantineParamsStrict(t *testing.T) {
	id := strings.Repeat("a", 32)
	bad := []string{`{}`, `{"action":"x"}`, `{"action":"quarantine"}`, `{"action":"quarantine","path":"rel"}`, `{"action":"quarantine","path":"/a","id":"` + id + `"}`,
		`{"action":"restore","id":"short"}`, `{"action":"restore","id":"` + strings.ToUpper(id) + `"}`, `{"action":"restore","id":"` + id + `","path":"/etc/passwd"}`,
		`{"action":"delete","id":"../../etc/passwd"}`, `{"action":"list","id":"` + id + `"}`, `{"action":"restore","id":"` + id + `","restore_to":"/tmp"}`}
	for _, b := range bad {
		if _, err := ParseQuarantineParams(raw(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
	for _, g := range []string{`{"action":"list"}`, `{"action":"restore","id":"` + id + `"}`, `{"action":"quarantine","path":"/tmp/x","threat":"Eicar"}`} {
		if _, err := ParseQuarantineParams(raw(g)); err != nil {
			t.Errorf("refused %s: %v", g, err)
		}
	}
}

const infectedOut = `/home/u/eicar.com: Eicar-Test-Signature FOUND
/home/u/odd: name: with colon.Sig FOUND
/home/u/locked: Permission denied ERROR

----------- SCAN SUMMARY -----------
Infected files: 2
Scanned files: 41
`

func TestParseScanOutput(t *testing.T) {
	f, scanned, infected, errs := ParseScanOutput(infectedOut, false)
	if len(f) != 2 || f[0].Path != "/home/u/eicar.com" || f[0].Threat != "Eicar-Test-Signature" || f[1].Path != "/home/u/odd: name" || scanned != 41 || infected != 2 || errs != 1 {
		t.Fatalf("%+v %d %d %d", f, scanned, infected, errs)
	}
	f, _, _, _ = ParseScanOutput("/a: X FOUND\n/b: Y FO", true)
	if len(f) != 1 {
		t.Fatalf("cut output: %+v", f)
	}
	if f, _, _, _ := ParseScanOutput("/a: X FOUNDX\nFOUND\n", false); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestScanReportsAndNeverTouchesFiles(t *testing.T) {
	d := binDir(t, "clamscan")
	victim := filepath.Join(t.TempDir(), "eicar.com")
	os.WriteFile(victim, []byte("x"), 0o644)
	r := &fakeRunner{fn: func(name string, args []string) (string, string, int, error) { return infectedOut, "", 1, nil }}
	e := engine(t, r, d)
	res := e.Scan(context.Background(), raw(`{"paths":"/home/u"}`), 1<<16)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	m := decode(t, res)
	if m["scanner"] != "clamscan" || m["infected_files"].(float64) != 2 || len(m["findings"].([]any)) != 2 || m["scanned_files"].(float64) != 41 {
		t.Fatalf("%v", m)
	}
	args := strings.Join(r.last(), " ")
	for _, bad := range []string{"--remove", "--move", "--copy"} {
		if strings.Contains(args, bad) {
			t.Fatalf("scan must not change files: %s", args)
		}
	}
	if !strings.Contains(args, "--follow-dir-symlinks=0") || !strings.Contains(args, "--recursive") || !strings.HasSuffix(args, "/home/u") {
		t.Fatal(args)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("scan touched a file")
	}
}

func TestScanCleanErrorAndMissing(t *testing.T) {
	d := binDir(t, "clamscan")
	clean := &fakeRunner{fn: func(string, []string) (string, string, int, error) {
		return "Scanned files: 3\nInfected files: 0\n", "", 0, nil
	}}
	m := decode(t, engine(t, clean, d).Scan(context.Background(), raw(`{"paths":"/x"}`), 1<<16))
	if m["infected_files"].(float64) != 0 || len(m["findings"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
	bad := &fakeRunner{fn: func(string, []string) (string, string, int, error) { return "", "ERROR: Can't open database\n", 2, nil }}
	res := engine(t, bad, d).Scan(context.Background(), raw(`{"paths":"/x"}`), 1<<16)
	if res.OK || !strings.Contains(res.Output, "scan_error") || !strings.Contains(res.Output, "database") {
		t.Fatalf("%+v", res)
	}
	if res := engine(t, clean, t.TempDir()).Scan(context.Background(), raw(`{"paths":"/x"}`), 1<<16); !res.Cannot || res.Detail != DetailNotInstalled {
		t.Fatalf("%+v", res)
	}
	if res := engine(t, clean, d).Scan(context.Background(), raw(`{"paths":"x"}`), 1<<16); !res.Cannot {
		t.Fatal("relative path ran")
	}
}

func TestScanCancel(t *testing.T) {
	d := binDir(t, "clamscan")
	ctx, cancel := context.WithCancel(context.Background())
	r := &fakeRunner{fn: func(string, []string) (string, string, int, error) { cancel(); return "", "", 0, context.Canceled }}
	res := engine(t, r, d).Scan(ctx, raw(`{"paths":"/x"}`), 1<<16)
	if res.OK || !strings.Contains(res.Output, "cancelled") {
		t.Fatalf("%+v", res)
	}
}

func TestScanFindingCap(t *testing.T) {
	d := binDir(t, "clamscan")
	var b strings.Builder
	for i := 0; i < 10; i++ {
		b.WriteString("/f" + string(rune('a'+i)) + ": Sig FOUND\n")
	}
	r := &fakeRunner{fn: func(string, []string) (string, string, int, error) { return b.String(), "", 1, nil }}
	m := decode(t, engine(t, r, d).Scan(context.Background(), raw(`{"paths":"/x","max_findings":3}`), 1<<16))
	if len(m["findings"].([]any)) != 3 || m["truncated"] != true || m["infected_files"].(float64) != 10 {
		t.Fatalf("%v", m)
	}
}

func TestQuarantineRoundTrip(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "bad.exe")
	os.WriteFile(f, []byte("EICAR"), 0o755)
	res := e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(f)+`,"threat":"Eicar"}`), 1<<16)
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	item := decode(t, res)["item"].(map[string]any)
	id := item["id"].(string)
	if !ValidID(id) || item["size"].(float64) != 5 || item["threat"] != "Eicar" {
		t.Fatalf("%v", item)
	}
	if _, err := os.Stat(f); err == nil {
		t.Fatal("original still there")
	}
	st, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".bin"))
	if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm()&0o177 != 0) {
		t.Fatalf("payload %v %v", st, err)
	}
	if dst, _ := os.Stat(filepath.Join(e.StateDir, "quarantine")); runtime.GOOS != "windows" && dst.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", dst.Mode())
	}
	list := decode(t, e.Quarantine(context.Background(), raw(`{"action":"list"}`), 1<<16))
	if len(list["items"].([]any)) != 1 {
		t.Fatalf("%v", list)
	}
	if res := e.Quarantine(context.Background(), raw(`{"action":"restore","id":"`+id+`"}`), 1<<16); !res.OK {
		t.Fatalf("%+v", res)
	}
	got, err := os.ReadFile(f)
	if err != nil || string(got) != "EICAR" {
		t.Fatalf("%v %q", err, got)
	}
	if st, _ := os.Stat(f); runtime.GOOS != "windows" && st.Mode().Perm()&0o111 != 0 {
		t.Fatal("restored file is executable")
	}
	if ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine")); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestQuarantineRefusals(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	os.WriteFile(target, []byte("x"), 0o644)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)
	for _, p := range []string{link, dir, filepath.Join(dir, "missing")} {
		if res := e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(p)+`}`), 1<<16); res.OK {
			t.Errorf("quarantined %s", p)
		}
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("target of a link was moved")
	}
	inside := filepath.Join(e.StateDir, "quarantine", "x")
	os.MkdirAll(filepath.Dir(inside), 0o700)
	os.WriteFile(inside, []byte("x"), 0o600)
	if res := e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(inside)+`}`), 1<<16); res.OK {
		t.Error("quarantined from inside the quarantine")
	}
}

func TestRestoreRefusesOverwriteTamperAndMissingParent(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	os.WriteFile(f, []byte("one"), 0o644)
	id := decode(t, e.Quarantine(context.Background(), raw(`{"action":"quarantine","path":`+jq(f)+`}`), 1<<16))["item"].(map[string]any)["id"].(string)
	os.WriteFile(f, []byte("new file"), 0o644)
	if res := e.Quarantine(context.Background(), raw(`{"action":"restore","id":"`+id+`"}`), 1<<16); res.OK || !strings.Contains(res.Output, "destination_exists") {
		t.Fatalf("overwrote: %+v", res)
	}
	if b, _ := os.ReadFile(f); string(b) != "new file" {
		t.Fatal("existing file changed")
	}
	os.Remove(f)
	payload := filepath.Join(e.StateDir, "quarantine", id+".bin")
	os.WriteFile(payload, []byte("tampered"), 0o600)
	if res := e.Quarantine(context.Background(), raw(`{"action":"restore","id":"`+id+`"}`), 1<<16); res.OK || !strings.Contains(res.Output, "quarantine_tampered") {
		t.Fatalf("restored tampered: %+v", res)
	}
	// a sidecar rewritten to point somewhere else is caught by the hash only when the payload differs; the path must still be clean and absolute
	os.WriteFile(payload, []byte("one"), 0o600)
	os.RemoveAll(dir)
	if res := e.Quarantine(context.Background(), raw(`{"action":"restore","id":"`+id+`"}`), 1<<16); res.OK || !strings.Contains(res.Output, "parent_missing") {
		t.Fatalf("created a directory: %+v", res)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("parent was created")
	}
	// delete removes both files
	if res := e.Quarantine(context.Background(), raw(`{"action":"delete","id":"`+id+`"}`), 1<<16); !res.OK {
		t.Fatalf("%+v", res)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.StateDir, "quarantine")); len(ents) != 0 {
		t.Fatalf("%v", ents)
	}
	if res := e.Quarantine(context.Background(), raw(`{"action":"delete","id":"`+id+`"}`), 1<<16); res.OK {
		t.Fatal("deleted twice")
	}
}

func TestUnsupportedOS(t *testing.T) {
	e := Engine{GOOS: "darwin", StateDir: t.TempDir()}
	for _, res := range []remote.Result{e.Status(context.Background(), nil, 100), e.Scan(context.Background(), raw(`{"paths":"/x"}`), 100), e.Quarantine(context.Background(), raw(`{"action":"list"}`), 100)} {
		if !res.Cannot || res.Detail != DetailUnsupported {
			t.Fatalf("%+v", res)
		}
	}
}

func TestWindowsDetection(t *testing.T) {
	d := binDir(t, "clamscan.exe", "freshclam.exe")
	r := &fakeRunner{fn: func(string, []string) (string, string, int, error) {
		return "ClamAV 1.4.0/27500/Mon Dec 14 08:00:00 2026\n", "", 0, nil
	}}
	e := engine(t, r, d)
	e.GOOS = "windows"
	m := decode(t, e.Status(context.Background(), nil, 4096))
	if m["installed"] != true || m["version"] != "1.4.0" || m["os"] != "windows" || m["service_health"] != "ok" {
		t.Fatalf("%v", m)
	}
}

func TestHandlersCoverEveryJob(t *testing.T) {
	h := Engine{}.Handlers()
	for _, n := range []string{JobStatus, JobScan, JobQuarantine} {
		if h[n] == nil {
			t.Errorf("no handler for %s", n)
		}
	}
}

// clamdscan prints a summary without the number of files: the report leaves it out instead of saying 0.
func TestScanWithoutANumberOfFilesSaysNothingAboutIt(t *testing.T) {
	d := binDir(t, "clamscan")
	for name, c := range map[string]struct {
		out  string
		want any
	}{
		"clamdscan":    {summaryHeader + "\nInfected files: 0\nTime: 37.901 sec (0 m 37 s)\n", nil},
		"clamscan":     {summaryHeader + "\nScanned files: 60\nInfected files: 0\n", 60.0},
		"clamscan, 0":  {summaryHeader + "\nScanned files: 0\nInfected files: 0\n", 0.0},
		"not a number": {summaryHeader + "\nScanned files: many\nInfected files: 0\n", nil},
		"no summary":   {"", nil},
	} {
		r := &fakeRunner{fn: func(string, []string) (string, string, int, error) { return c.out, "", 0, nil }}
		if m := decode(t, engine(t, r, d).Scan(context.Background(), raw(`{"paths":"/x"}`), 1<<16)); m["scanned_files"] != c.want || m["ok"] != true {
			t.Errorf("%s: scanned_files %v, want %v", name, m["scanned_files"], c.want)
		}
	}
}

// The daemon is down: clamdscan names the cause on stdout while stderr only says that the walk was aborted.
func TestScanErrorNamesTheCause(t *testing.T) {
	d := binDir(t, "clamscan")
	for name, c := range map[string]struct{ out, err, want string }{
		"daemon away":  {"ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd.ctl: No such file or directory\n", "LibClamAV Error: File tree walk aborted.\n", "Could not connect to clamd"},
		"on stderr":    {"", "LibClamAV Warning: x\nERROR: Can't open database\n", "Can't open database"},
		"no such line": {"", "LibClamAV Error: File tree walk aborted.\n", "walk aborted"},
	} {
		r := &fakeRunner{fn: func(string, []string) (string, string, int, error) { return c.out, c.err, 2, nil }}
		if res := engine(t, r, d).Scan(context.Background(), raw(`{"paths":"/x"}`), 1<<16); res.OK || !strings.Contains(res.Output, c.want) {
			t.Errorf("%s: %+v", name, res)
		}
	}
}
