package secconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/remote"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	fn    func(name string, args []string) (string, int)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args []string, maxOut int, timeout time.Duration) (remote.RunResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	out, code := f.fn(name, args)
	return remote.RunResult{Stdout: []byte(out), ExitCode: code}, nil
}

func (f *fakeRunner) has(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), sub) {
			return true
		}
	}
	return false
}

// healthyRunner: clamav-daemon exists and is active; every restart works.
func healthyRunner() *fakeRunner {
	return &fakeRunner{fn: func(name string, args []string) (string, int) {
		if len(args) > 0 && args[0] == "is-active" {
			if strings.Contains(strings.Join(args, " "), "clamav-daemon.service") || strings.Contains(strings.Join(args, " "), "clamav-freshclam.service") {
				return "active\n", 0
			}
			return "unknown\n", 3
		}
		return "", 0
	}}
}

const rev1 = "1111111111111111111111111111111111111111111111111111111111111111"
const rev2 = "2222222222222222222222222222222222222222222222222222222222222222"

const oldClamd = "# old\nLogTime yes\nMaxThreads 10\n"
const newClamd = "# clamd.conf, managed by Rivet.\nLogTime yes\nMaxThreads 24\nExcludePath ^/proc/\n"

type env struct {
	t    *testing.T
	e    Engine
	conf string
	run  *fakeRunner
}

func newEnv(t *testing.T, run *fakeRunner) env {
	t.Helper()
	d := t.TempDir()
	conf := filepath.Join(d, "etc", "clamav", "clamd.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(oldClamd), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(conf, 0o640); err != nil {
		t.Fatal(err)
	}
	e := Engine{GOOS: "linux", R: run, StateDir: filepath.Join(d, "state"), TrustAnyOwner: true, Systemctl: "/fake/systemctl",
		Targets: map[string][]string{FileClamd: {conf}, FileFreshclam: {filepath.Join(d, "etc", "clamav", "freshclam.conf")}},
		Sleep:   func(time.Duration) {}, Now: func() time.Time { return time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC) }}
	return env{t: t, e: e, conf: conf, run: run}
}

func applyParams(file, osName, rev, body string) json.RawMessage {
	m := map[string]any{"provider": "clamav", "file": file, "os": osName, "revision": rev, "sha256": SumHex([]byte(body)), "size": len(body)}
	for i := 0; i*ChunkBytes < len(body); i++ {
		end := (i + 1) * ChunkBytes
		if end > len(body) {
			end = len(body)
		}
		m[chunkKey(i+1)] = body[i*ChunkBytes : end]
	}
	b, _ := json.Marshal(m)
	return b
}

func hashParams(file string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"provider":"clamav","file":%q,"os":"linux"}`, file))
}

func report(t *testing.T, r remote.Result) Report {
	t.Helper()
	var rep Report
	if err := json.Unmarshal([]byte(r.Output), &rep); err != nil {
		t.Fatalf("output is not a report: %q", r.Output)
	}
	return rep
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWireNamesMatchTheExecutor(t *testing.T) {
	if jobs.TypeSecConfigApply != JobApply || jobs.TypeSecConfigHash != JobHash {
		t.Fatal("job type names differ between internal/jobs and internal/secconfig")
	}
	for _, n := range []string{JobApply, JobHash} {
		if len(n) > 20 {
			t.Errorf("%s is longer than the registry's 20 characters", n)
		}
		if !jobs.IsHandlerType(n) || !jobs.IsSecConfigType(n) || jobs.IsPatchType(n) || jobs.IsClamavType(n) {
			t.Errorf("%s is not dispatched as a handler job", n)
		}
	}
}

func TestApplySucceedsAndReportsEveryState(t *testing.T) {
	v := newEnv(t, healthyRunner())
	r := v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536)
	rep := report(t, r)
	if !r.OK || !rep.OK {
		t.Fatalf("not ok: %s", r.Output)
	}
	want := []string{StDownloading, StValidating, StApplying, StVerifying, StSuccessful}
	if strings.Join(rep.States, ",") != strings.Join(want, ",") {
		t.Fatalf("states %v", rep.States)
	}
	if rep.EffectiveHash != rev1 || !rep.Healthy || !rep.Present {
		t.Fatalf("effective %q healthy %v", rep.EffectiveHash, rep.Healthy)
	}
	if read(t, v.conf) != newClamd {
		t.Fatal("file not written")
	}
	if fi, _ := os.Stat(v.conf); fi.Mode().Perm() != 0o640 {
		if runtime.GOOS != "windows" { // Windows has no permission bits
			t.Fatalf("mode %v not preserved", fi.Mode().Perm())
		}
	}
	if !v.run.has("restart -- clamav-daemon.service") {
		t.Fatalf("no restart: %v", v.run.calls)
	}
	// the backup: root-only dir and file, holding the old bytes
	bd := filepath.Join(v.e.dir(), "backups")
	if fi, _ := os.Stat(bd); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir mode %v", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(bd)
	if len(ents) != 1 {
		t.Fatalf("backups: %v", ents)
	}
	if fi, _ := ents[0].Info(); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v", fi.Mode().Perm())
	}
	if read(t, filepath.Join(bd, ents[0].Name())) != oldClamd {
		t.Fatal("backup is not the old file")
	}
	// no temp file left behind
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(v.conf), ".rivet-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	if strings.Contains(r.Output, "MaxThreads") {
		t.Fatal("the report must not hold the body")
	}
}

func TestHashJobNamesTheRevisionWhileTheFileIsUntouchedThenTheFileHash(t *testing.T) {
	v := newEnv(t, healthyRunner())
	h := report(t, v.e.Hash(context.Background(), hashParams(FileClamd), 4096))
	if !h.OK || !h.Present || h.EffectiveHash != SumHex([]byte(oldClamd)) || h.Revision != "" {
		t.Fatalf("before any apply: %+v", h)
	}
	v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536)
	h = report(t, v.e.Hash(context.Background(), hashParams(FileClamd), 4096))
	if h.EffectiveHash != rev1 || h.Revision != rev1 {
		t.Fatalf("after apply: %+v", h)
	}
	// somebody edits the file by hand: drift, the hash is no longer a revision's
	if err := os.WriteFile(v.conf, []byte(newClamd+"MaxThreads 99\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	h = report(t, v.e.Hash(context.Background(), hashParams(FileClamd), 4096))
	if h.EffectiveHash == rev1 || h.EffectiveHash != h.FileSHA256 || h.Revision != "" {
		t.Fatalf("after a hand edit: %+v", h)
	}
	// an absent file is an answer
	h = report(t, v.e.Hash(context.Background(), hashParams(FileFreshclam), 4096))
	if !h.OK || h.Present {
		t.Fatalf("absent: %+v", h)
	}
}

func TestReloadFailureRollsBackFromTheBackup(t *testing.T) {
	run := healthyRunner()
	base := run.fn
	// restart fails only while the new file is in place; the restart after the restore works
	v := newEnv(t, run)
	run.fn = func(name string, args []string) (string, int) {
		if len(args) > 0 && args[0] == "restart" {
			if read(t, v.conf) == newClamd {
				return "", 1
			}
			return "", 0
		}
		return base(name, args)
	}
	r := v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536)
	rep := report(t, r)
	if r.OK || rep.OK || !rep.RolledBack || rep.Detail != DetailReloadFailed {
		t.Fatalf("%s", r.Output)
	}
	want := []string{StDownloading, StValidating, StApplying, StFailed, StRolledBack}
	if strings.Join(rep.States, ",") != strings.Join(want, ",") {
		t.Fatalf("states %v", rep.States)
	}
	if read(t, v.conf) != oldClamd {
		t.Fatal("the old file was not restored")
	}
	if rep.RestoredHash != SumHex([]byte(oldClamd)) || !rep.Healthy {
		t.Fatalf("restored %q healthy %v", rep.RestoredHash, rep.Healthy)
	}
}

func TestUnhealthyServiceRollsBackAndRestoredHashNamesThePreviousRevision(t *testing.T) {
	run := healthyRunner()
	v := newEnv(t, run)
	v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536)
	base := run.fn
	second := "# second\nLogTime no\nMaxThreads 7\n"
	run.fn = func(name string, args []string) (string, int) {
		if len(args) > 0 && args[0] == "is-active" && read(t, v.conf) == second {
			return "failed\n", 3 // the daemon does not come up with the new file
		}
		return base(name, args)
	}
	rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev2, second), 65536))
	if rep.OK || !rep.RolledBack || rep.Detail != DetailUnhealthy {
		t.Fatalf("%+v", rep)
	}
	if read(t, v.conf) != newClamd {
		t.Fatal("the previous file was not restored")
	}
	if rep.RestoredHash != rev1 {
		t.Fatalf("restored hash %q, want the previous revision", rep.RestoredHash)
	}
}

func TestHashMismatchChangesNothing(t *testing.T) {
	v := newEnv(t, healthyRunner())
	m := map[string]any{}
	_ = json.Unmarshal(applyParams(FileClamd, "linux", rev1, newClamd), &m)
	m["sha256"] = rev2
	b, _ := json.Marshal(m)
	rep := report(t, v.e.Apply(context.Background(), b, 65536))
	if rep.OK || rep.Detail != DetailHashMismatch || rep.RolledBack {
		t.Fatalf("%+v", rep)
	}
	if read(t, v.conf) != oldClamd || v.run.has("restart") {
		t.Fatal("something was changed")
	}
}

func TestRefusedBodies(t *testing.T) {
	for name, body := range map[string]string{
		"virus event":  "VirusEvent /bin/sh -c x\n",
		"include":      "Include /etc/other.conf\n",
		"user":         "User root\n",
		"password":     "HTTPProxyPassword ********\n",
		"non ascii":    "LogFile /var/log/é\n",
		"nul":          "LogTime yes\x00\n",
		"no setting":   "# only a comment\n",
		"key only":     "LogTime\n",
		"long line":    "ExcludePath " + strings.Repeat("a", MaxLineBytes) + "\n",
		"wrong file's": "DatabaseMirror db.example.com\n", // a freshclam setting in clamd.conf
	} {
		v := newEnv(t, healthyRunner())
		rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, body), 65536))
		if rep.OK || rep.Detail != DetailInvalidConfig {
			t.Errorf("%s: %+v", name, rep)
		}
		if read(t, v.conf) != oldClamd {
			t.Errorf("%s: file changed", name)
		}
	}
}

func TestSymlinkedTargetAndParentAreRefused(t *testing.T) {
	v := newEnv(t, healthyRunner())
	other := filepath.Join(t.TempDir(), "victim.conf")
	if err := os.WriteFile(other, []byte("LogTime yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(v.conf); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, v.conf); err != nil {
		t.Skip("no symlinks here")
	}
	rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536))
	if rep.OK || rep.Detail != DetailUnsafePath {
		t.Fatalf("file symlink: %+v", rep)
	}
	if read(t, other) != "LogTime yes\n" {
		t.Fatal("the symlink target was written")
	}
	// a symlinked directory on the way
	v2 := newEnv(t, healthyRunner())
	real := filepath.Join(filepath.Dir(filepath.Dir(v2.conf)), "clamav")
	link := filepath.Join(filepath.Dir(filepath.Dir(v2.conf)), "clamlink")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks here")
	}
	v2.e.Targets = map[string][]string{FileClamd: {filepath.Join(link, "clamd.conf")}}
	rep = report(t, v2.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536))
	if rep.OK || rep.Detail != DetailUnsafePath {
		t.Fatalf("dir symlink: %+v", rep)
	}
	if read(t, v2.conf) != oldClamd {
		t.Fatal("written through a symlinked directory")
	}
}

func TestWorldWritableFileIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits do not exist on Windows (the ACL decides)")
	}
	v := newEnv(t, healthyRunner())
	if err := os.Chmod(v.conf, 0o666); err != nil {
		t.Fatal(err)
	}
	rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536))
	if rep.OK || rep.Detail != DetailUnsafePath {
		t.Fatalf("%+v", rep)
	}
}

func TestRelativeAndForeignTargetsCannotBeNamed(t *testing.T) {
	v := newEnv(t, healthyRunner())
	for _, bad := range []string{`{"provider":"clamav","file":"../etc/passwd","os":"linux"}`, `{"provider":"clamav","file":"/etc/shadow","os":"linux"}`, `{"provider":"clamav","file":"ossec.conf","os":"linux"}`, `{"provider":"wazuh","file":"clamd.conf","os":"linux"}`, `{"provider":"clamav","file":"clamd.conf","os":"linux","path":"/etc/passwd"}`} {
		if r := v.e.Hash(context.Background(), json.RawMessage(bad), 4096); r.OK || !r.Cannot {
			t.Errorf("accepted %s", bad)
		}
	}
	// a path key in an apply job
	m := map[string]any{}
	_ = json.Unmarshal(applyParams(FileClamd, "linux", rev1, newClamd), &m)
	m["path"] = "/etc/passwd"
	b, _ := json.Marshal(m)
	if r := v.e.Apply(context.Background(), b, 65536); r.OK || !r.Cannot {
		t.Fatal("a path parameter was accepted")
	}
}

func TestOSAndProviderMustMatch(t *testing.T) {
	v := newEnv(t, healthyRunner())
	if r := v.e.Apply(context.Background(), applyParams(FileClamd, "windows", rev1, newClamd), 65536); r.OK || !r.Cannot || r.Detail != DetailOSMismatch {
		t.Fatalf("%+v", r)
	}
	if r := v.e.Hash(context.Background(), json.RawMessage(`{"provider":"clamav","file":"clamd.conf","os":"windows"}`), 4096); !r.Cannot || r.Detail != DetailOSMismatch {
		t.Fatalf("%+v", r)
	}
	if v.run.has("restart") || read(t, v.conf) != oldClamd {
		t.Fatal("something ran")
	}
}

func TestNotInstalledAndNoServiceChangeNothing(t *testing.T) {
	v := newEnv(t, healthyRunner())
	v.e.Targets = map[string][]string{FileClamd: {filepath.Join(filepath.Dir(v.conf), "absent.conf")}}
	if rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536)); rep.OK || rep.Detail != DetailNotInstalled {
		t.Fatalf("%+v", rep)
	}
	// no service known to the service manager
	v = newEnv(t, &fakeRunner{fn: func(string, []string) (string, int) { return "unknown\n", 3 }})
	rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536))
	if rep.OK || rep.Detail != DetailReloadFailed || rep.RolledBack || read(t, v.conf) != oldClamd {
		t.Fatalf("%+v", rep)
	}
}

func TestParamsAreStrict(t *testing.T) {
	good := applyParams(FileClamd, "linux", rev1, newClamd)
	if _, err := ParseApplyParams(good); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(m map[string]any)) json.RawMessage {
		m := map[string]any{}
		_ = json.Unmarshal(good, &m)
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, raw := range map[string]json.RawMessage{
		"short size":    mut(func(m map[string]any) { m["size"] = 3 }),
		"zero size":     mut(func(m map[string]any) { m["size"] = 0 }),
		"bad revision":  mut(func(m map[string]any) { m["revision"] = "XYZ" }),
		"uppercase sha": mut(func(m map[string]any) { m["sha256"] = strings.Repeat("A", 64) }),
		"gap in chunks": mut(func(m map[string]any) { m["body_03"] = "x" }),
		"extra":         mut(func(m map[string]any) { m["extra"] = true }),
		"os":            mut(func(m map[string]any) { m["os"] = "darwin" }),
		"body not str":  mut(func(m map[string]any) { m["body_01"] = 5 }),
		"empty":         json.RawMessage(`{}`),
		"null":          json.RawMessage(`null`),
		"array":         json.RawMessage(`[]`),
		"trailing":      json.RawMessage(string(good) + ` {}`),
	} {
		if _, err := ParseApplyParams(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// a body of several chunks round trips
	big := "# c\n" + strings.Repeat("ExcludePath ^/a/b/c/d/e/f/g\n", 100)
	p, err := ParseApplyParams(applyParams(FileClamd, "linux", rev1, big))
	if err != nil || p.Body != big {
		t.Fatalf("chunks: %v", err)
	}
	if err := ValidateBody(FileClamd, big); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRestartUsesOnlyScWithTheAllowedNames(t *testing.T) {
	run := &fakeRunner{fn: func(name string, args []string) (string, int) {
		if len(args) > 0 && args[0] == "query" {
			return "STATE : 4 RUNNING STOPPED\n", 0
		}
		return "", 0
	}}
	v := newEnv(t, run)
	v.e.GOOS, v.e.ScExe = "windows", `C:\Windows\System32\sc.exe`
	rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "windows", rev1, strings.ReplaceAll(newClamd, "\n", "\r\n")), 65536))
	if !rep.OK {
		t.Fatalf("%+v", rep)
	}
	for _, c := range run.calls {
		if c[0] != `C:\Windows\System32\sc.exe` || (c[2] != "clamd" && c[2] != "ClamD") {
			t.Errorf("unexpected command %v", c)
		}
	}
	if !run.has("stop clamd") || !run.has("start clamd") {
		t.Fatalf("calls %v", run.calls)
	}
}

func TestOnlyAClosedSetOfCommandsEverRuns(t *testing.T) {
	v := newEnv(t, healthyRunner())
	v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 65536)
	for _, c := range v.run.calls {
		if c[0] != "/fake/systemctl" || (c[1] != "is-active" && c[1] != "restart") || c[2] != "--" || !strings.HasSuffix(c[3], ".service") || len(c) != 4 {
			t.Errorf("unexpected command %v", c)
		}
	}
}

func TestBackupsArePruned(t *testing.T) {
	v := newEnv(t, healthyRunner())
	n := 0
	v.e.Now = func() time.Time { n++; return time.Date(2026, 12, 17, 3, 0, n, 0, time.UTC) }
	for i := 0; i < backupsPerFile+3; i++ {
		body := fmt.Sprintf("# %d\nMaxThreads %d\n", i, i+1)
		if rep := report(t, v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, body), 65536)); !rep.OK {
			t.Fatalf("%+v", rep)
		}
	}
	ents, _ := os.ReadDir(filepath.Join(v.e.dir(), "backups"))
	if len(ents) != backupsPerFile {
		t.Fatalf("%d backups kept", len(ents))
	}
}

func TestAReplacedClamdConfKeepsItsPrivilegeDrop(t *testing.T) {
	run := healthyRunner()
	v := newEnv(t, run)
	os.WriteFile(v.conf, []byte("# old\nUser clamav\nLogTime yes\n"), 0o640)
	r := v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 1<<16)
	rep := report(t, r)
	if !r.OK || !rep.OK || len(rep.Preserved) != 1 || rep.Preserved[0] != "User" {
		t.Fatalf("%+v %q", rep, r.Output)
	}
	got, _ := os.ReadFile(v.conf)
	if !strings.Contains(string(got), "\nUser clamav\n") || !strings.HasPrefix(string(got), newClamd) {
		t.Fatalf("%q", got)
	}
	// the drift check names the revision while the file is what was applied
	h := report(t, v.e.Hash(context.Background(), hashParams(FileClamd), 1<<16))
	if h.EffectiveHash != rev1 {
		t.Fatalf("effective hash %s", h.EffectiveHash)
	}
	// applying the same body again does not stack a second copy
	r = v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev2, newClamd), 1<<16)
	got2, _ := os.ReadFile(v.conf)
	if !r.OK || strings.Count(string(got2), "User clamav") != 1 {
		t.Fatalf("%q", got2)
	}
}

func TestACommentedOutOrAbsentUserIsNotInvented(t *testing.T) {
	v := newEnv(t, healthyRunner())
	os.WriteFile(v.conf, []byte("# User clamav\nLogTime yes\n"), 0o640)
	r := v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 1<<16)
	got, _ := os.ReadFile(v.conf)
	if !r.OK || string(got) != newClamd {
		t.Fatalf("%q", got)
	}
}

func TestAPrivilegeDropThatCannotBeKeptRefusesBeforeWriting(t *testing.T) {
	run := healthyRunner()
	v := newEnv(t, run)
	orig := "User clam\xc3\xa9\nLogTime yes\n"
	os.WriteFile(v.conf, []byte(orig), 0o640)
	r := v.e.Apply(context.Background(), applyParams(FileClamd, "linux", rev1, newClamd), 1<<16)
	rep := report(t, r)
	if r.OK || rep.Detail != DetailPrivilegeDrop {
		t.Fatalf("%+v", rep)
	}
	if got, _ := os.ReadFile(v.conf); string(got) != orig {
		t.Fatal("the file changed")
	}
	if run.has("restart") {
		t.Fatal("a service was restarted")
	}
	if _, err := os.Stat(filepath.Join(v.e.StateDir, "secconfig", "backups")); err == nil {
		t.Fatal("a backup was made for a refused change")
	}
}

// A header-only body (a profile with no setting for this file) is refused before anything is written, backed up or restarted.
func TestAHeaderOnlyBodyChangesNothing(t *testing.T) {
	run := healthyRunner()
	v := newEnv(t, run)
	fresh := filepath.Join(filepath.Dir(v.conf), "freshclam.conf")
	os.WriteFile(fresh, []byte("DatabaseOwner clamav\nChecks 24\n"), 0o640)
	body := "# freshclam.conf, managed by Rivet.\n"
	r := v.e.Apply(context.Background(), applyParams(FileFreshclam, "linux", rev1, body), 1<<16)
	if r.OK || report(t, r).Detail != DetailInvalidConfig {
		t.Fatalf("%q", r.Output)
	}
	if got, _ := os.ReadFile(fresh); string(got) != "DatabaseOwner clamav\nChecks 24\n" {
		t.Fatal("the file changed")
	}
	if run.has("restart") {
		t.Fatal("restarted")
	}
	if _, err := os.Stat(filepath.Join(v.e.StateDir, "secconfig", "backups")); err == nil {
		t.Fatal("a backup was made")
	}
}

func TestFreshclamKeepsDatabaseOwner(t *testing.T) {
	v := newEnv(t, healthyRunner())
	fresh := filepath.Join(filepath.Dir(v.conf), "freshclam.conf")
	os.WriteFile(fresh, []byte("DatabaseOwner clamav\nChecks 24\n"), 0o640)
	r := v.e.Apply(context.Background(), applyParams(FileFreshclam, "linux", rev1, "# m\nChecks 12\n"), 1<<16)
	got, _ := os.ReadFile(fresh)
	if !r.OK || !strings.Contains(string(got), "DatabaseOwner clamav") || !strings.Contains(string(got), "Checks 12") {
		t.Fatalf("%q %s", got, r.Output)
	}
}

// ---- Core's `preserve` parameter (Core ConfigAgentJobs; fixture generated from its applyParams)

type coreCase struct {
	Name   string                     `json:"name"`
	Params map[string]json.RawMessage `json:"params"`
	Body   string                     `json:"body"`
}

func coreFixture(t *testing.T) (cases []coreCase, hash json.RawMessage) {
	t.Helper()
	b, err := os.ReadFile("../../testdata/vectors/sec_config_apply_params.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []coreCase      `json:"cases"`
		Hash  json.RawMessage `json:"hash"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Cases, f.Hash
}

// Every job Core builds is accepted by the parser, with the parameters exactly as Core sends them.
func TestEveryJobCoreBuildsIsAccepted(t *testing.T) {
	cases, hash := coreFixture(t)
	if len(cases) < 5 {
		t.Fatal("fixture is incomplete")
	}
	for _, c := range cases {
		raw, _ := json.Marshal(c.Params)
		p, err := ParseApplyParams(raw)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if p.Body != c.Body || SumHex([]byte(p.Body)) != p.SHA256 {
			t.Errorf("%s: body or hash differ", c.Name)
		}
		if _, has := c.Params["preserve"]; has != (p.Preserve != "") {
			t.Errorf("%s: preserve %q", c.Name, p.Preserve)
		}
	}
	if _, err := ParseHashParams(hash); err != nil {
		t.Errorf("hash params: %v", err)
	}
}

// ...and applied end to end: the kept line is appended, the effective hash is the revision's, now and for a later hash job.
func TestCorePreserveJobKeepsTheLineAndTheHashRule(t *testing.T) {
	cases, _ := coreFixture(t)
	var job coreCase
	for _, c := range cases {
		if c.Name == "clamd with preserve" {
			job = c
		}
	}
	raw, _ := json.Marshal(job.Params)
	var rev string
	json.Unmarshal(job.Params["revision"], &rev)
	v := newEnv(t, healthyRunner())
	os.WriteFile(v.conf, []byte("# old\nUser clamav\nLogTime yes\n"), 0o640)
	r := v.e.Apply(context.Background(), raw, 1<<16)
	rep := report(t, r)
	if !r.OK || rep.EffectiveHash != rev || len(rep.Preserved) != 1 {
		t.Fatalf("%+v %q", rep, r.Output)
	}
	got, _ := os.ReadFile(v.conf)
	if string(got) != job.Body+"User clamav\n" {
		t.Fatalf("%q", got)
	}
	if h := report(t, v.e.Hash(context.Background(), hashParams(FileClamd), 1<<16)); h.EffectiveHash != rev {
		t.Fatalf("hash job: %s", h.EffectiveHash)
	}
	// a local edit: no longer the revision's hash
	os.WriteFile(v.conf, append(got, []byte("MaxThreads 99\n")...), 0o640)
	if h := report(t, v.e.Hash(context.Background(), hashParams(FileClamd), 1<<16)); h.EffectiveHash == rev || h.EffectiveHash == "" {
		t.Fatalf("after a local edit: %s", h.EffectiveHash)
	}
}

func TestPreserveParameterIsStrict(t *testing.T) {
	cases, _ := coreFixture(t)
	base := map[string]json.RawMessage{}
	for _, c := range cases {
		if c.Name == "clamd with preserve" {
			base = c.Params
		}
	}
	with := func(k, v string) json.RawMessage {
		m := map[string]json.RawMessage{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = json.RawMessage(v)
		b, _ := json.Marshal(m)
		return b
	}
	for name, raw := range map[string]json.RawMessage{
		"other directive":  with("preserve", `"Include"`),
		"freshclam's":      with("preserve", `"DatabaseOwner"`),
		"list":             with("preserve", `"User,Include"`),
		"number":           with("preserve", `1`),
		"windows":          with("os", `"windows"`),
		"set is not known": with("set", `"0123456789abcdef0123456789abcdef"`),
		"set_size":         with("set_size", `2`),
	} {
		if _, err := ParseApplyParams(raw); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestPreserveUnreadableFailsAndChangesNothing(t *testing.T) {
	for name, old := range map[string]string{
		"two User lines": "User clamav\nUser root\n",
		"odd value":      "User clam av x\n",
		"upper case":     "User Clamav\n",
	} {
		run := healthyRunner()
		v := newEnv(t, run)
		os.WriteFile(v.conf, []byte(old), 0o640)
		p := map[string]any{}
		json.Unmarshal(applyParams(FileClamd, "linux", rev1, newClamd), &p)
		p["preserve"] = "User"
		raw, _ := json.Marshal(p)
		r := v.e.Apply(context.Background(), raw, 1<<16)
		if r.OK || report(t, r).Detail != DetailPreserveBad {
			t.Errorf("%s: %q", name, r.Output)
		}
		if got, _ := os.ReadFile(v.conf); string(got) != old || run.has("restart") {
			t.Errorf("%s: changed", name)
		}
	}
	// no such line: nothing is appended
	v := newEnv(t, healthyRunner())
	p := map[string]any{}
	json.Unmarshal(applyParams(FileClamd, "linux", rev1, newClamd), &p)
	p["preserve"] = "User"
	raw, _ := json.Marshal(p)
	if r := v.e.Apply(context.Background(), raw, 1<<16); !r.OK {
		t.Fatal(r.Output)
	}
	if got, _ := os.ReadFile(v.conf); string(got) != newClamd {
		t.Fatalf("%q", got)
	}
}
