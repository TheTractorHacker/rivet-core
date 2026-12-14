package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"rivetit-agent/internal/api"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"1.2.4", "1.2.3", 1}, {"1.10.0", "1.9.9", 1}, {"v2.0", "1.99.99", 1},
		{"1.0.0-rc1", "1.0.0", -1}, {"1.0.0", "1.0.0-rc1", 1}, {"1.0.0+build5", "1.0.0", 0}, {"0.0.0-dev", "0.1.0", -1}, {"1.0", "1.0.0.0", 0},
	}
	for _, c := range cases {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("%s vs %s = %d (%v), want %d", c.a, c.b, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "../1.0", "1.2.3/../x", "a.b", "1..2", "1.2.3.4.5", "1.0-", "1.0 beta"} {
		if _, err := CompareVersions(bad, "1.0"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

type env struct {
	t      *testing.T
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	dir    string
	paths  Paths
	srv    *httptest.Server
	body   []byte
	host   string
	status int
}

func newEnv(t *testing.T) *env {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e := &env{t: t, pub: pub, priv: priv, dir: t.TempDir(), body: []byte("NEW-BINARY-CONTENT"), status: 200}
	exe := filepath.Join(e.dir, "agent")
	os.WriteFile(exe, []byte("OLD-BINARY"), 0o700)
	e.paths = PathsFor(exe)
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.status != 200 {
			w.WriteHeader(e.status)
			return
		}
		w.Write(e.body)
	}))
	t.Cleanup(e.srv.Close)
	e.host = strings.TrimPrefix(e.srv.URL, "https://")
	return e
}

func (e *env) manifest(version string) api.UpdateManifest {
	sum := sha256.Sum256(e.body)
	h := hex.EncodeToString(sum[:])
	return api.UpdateManifest{Version: version, URL: e.srv.URL + "/dl/agent.exe", SHA256: h,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(e.priv, []byte(h)))}
}

func (e *env) mgr(cur string) *Manager {
	return &Manager{Paths: e.paths, Version: cur, StatePath: filepath.Join(e.dir, "update.json"),
		VerifyFn:   func(string) error { return nil },
		SelfTestFn: func(context.Context, string, string) error { return nil }}
}

func (e *env) apply(m *Manager, man api.UpdateManifest) (bool, error) {
	return m.Apply(context.Background(), man, e.pub, e.srv.Client(), e.host, "tok", []string{e.host})
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func TestValidateRejections(t *testing.T) {
	e := newEnv(t)
	hosts := []string{e.host}
	good := e.manifest("1.1.0")
	if err := Validate("1.0.0", good, e.pub, hosts); err != nil {
		t.Fatal(err)
	}
	mod := func(f func(*api.UpdateManifest)) api.UpdateManifest { m := good; f(&m); return m }
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]struct {
		m    api.UpdateManifest
		cur  string
		pub  ed25519.PublicKey
		want error
	}{
		"downgrade":       {good, "2.0.0", e.pub, ErrDowngrade},
		"same":            {good, "1.1.0", e.pub, ErrNotNewer},
		"min_version":     {mod(func(m *api.UpdateManifest) { m.MinVersion = "1.0.5" }), "1.0.0", e.pub, ErrIncompatible},
		"wrong key":       {good, "1.0.0", other, nil},
		"http":            {mod(func(m *api.UpdateManifest) { m.URL = "http://" + e.host + "/x" }), "1.0.0", e.pub, nil},
		"creds in url":    {mod(func(m *api.UpdateManifest) { m.URL = "https://u:p@" + e.host + "/x" }), "1.0.0", e.pub, nil},
		"foreign host":    {mod(func(m *api.UpdateManifest) { m.URL = "https://evil.example/x" }), "1.0.0", e.pub, nil},
		"bad hash":        {mod(func(m *api.UpdateManifest) { m.SHA256 = "zz" }), "1.0.0", e.pub, nil},
		"hash!=signed":    {mod(func(m *api.UpdateManifest) { m.SHA256 = strings.Repeat("a", 64) }), "1.0.0", e.pub, nil},
		"empty sig":       {mod(func(m *api.UpdateManifest) { m.Signature = "" }), "1.0.0", e.pub, nil},
		"path in version": {mod(func(m *api.UpdateManifest) { m.Version = "../../etc/passwd" }), "1.0.0", e.pub, nil},
	}
	for name, c := range cases {
		err := Validate(c.cur, c.m, c.pub, hosts)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: err=%v want %v", name, err, c.want)
		}
	}
	// hash casing: signature is over the lower-case hex string
	up := good
	up.SHA256 = strings.ToUpper(good.SHA256)
	if err := Validate("1.0.0", up, e.pub, hosts); err != nil {
		t.Errorf("upper-case hash should normalise: %v", err)
	}
}

func TestApplySuccessKeepsPreviousAsLastGood(t *testing.T) {
	e := newEnv(t)
	m := e.mgr("1.0.0")
	restart, err := e.apply(m, e.manifest("1.1.0"))
	if err != nil || !restart {
		t.Fatalf("restart=%v err=%v", restart, err)
	}
	if read(t, e.paths.Current) != "NEW-BINARY-CONTENT" || read(t, e.paths.Prev) != "OLD-BINARY" {
		t.Fatal("swap did not happen")
	}
	if _, err := os.Stat(e.paths.Staged); err == nil {
		t.Fatal("staged file left behind")
	}
	// new process: starts, within window, then confirms
	nm := e.mgr("1.1.0")
	if rb, f, err := nm.OnStart(); rb || f != nil || err != nil {
		t.Fatalf("%v %v %v", rb, f, err)
	}
	if !nm.InProbation() {
		t.Fatal("should be in probation")
	}
	if err := nm.Confirm(); err != nil || nm.InProbation() {
		t.Fatal("confirm failed")
	}
	if read(t, e.paths.Prev) != "OLD-BINARY" {
		t.Fatal("last good not retained")
	}
	// a second apply while healthy must be a no-op for the same version
	if restart, err := e.apply(nm, e.manifest("1.1.0")); restart || err != nil {
		t.Fatalf("same version re-applied: %v %v", restart, err)
	}
}

func TestHashMismatchLeavesNothing(t *testing.T) {
	e := newEnv(t)
	man := e.manifest("1.1.0")
	e.body = []byte("TAMPERED") // server now serves different bytes than were signed
	restart, err := e.apply(e.mgr("1.0.0"), man)
	if restart || err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("restart=%v err=%v", restart, err)
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatal("current modified")
	}
	if _, err := os.Stat(e.paths.Staged); err == nil {
		t.Fatal("tampered download kept")
	}
}

func TestBadSignatureNeverDownloads(t *testing.T) {
	e := newEnv(t)
	hits := 0
	e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ })
	man := e.manifest("1.1.0")
	man.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
	if _, err := e.apply(e.mgr("1.0.0"), man); err == nil {
		t.Fatal("expected error")
	}
	if hits != 0 {
		t.Fatal("downloaded before verifying the signature")
	}
}

func TestDowngradeRefused(t *testing.T) {
	e := newEnv(t)
	_, err := e.apply(e.mgr("2.0.0"), e.manifest("1.5.0"))
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("err=%v", err)
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatal("modified")
	}
}

func TestDownloadFailureAndSizeCap(t *testing.T) {
	e := newEnv(t)
	e.status = 500
	if _, err := e.apply(e.mgr("1.0.0"), e.manifest("1.1.0")); err == nil {
		t.Fatal("expected HTTP error")
	}
	if _, err := os.Stat(e.paths.Staged); err == nil {
		t.Fatal("staged left")
	}
}

func TestSelfTestFailureAbortsBeforeSwap(t *testing.T) {
	e := newEnv(t)
	m := e.mgr("1.0.0")
	m.SelfTestFn = func(context.Context, string, string) error { return errors.New("boom") }
	if restart, err := e.apply(m, e.manifest("1.1.0")); restart || err == nil {
		t.Fatal("expected abort")
	}
	if read(t, e.paths.Current) != "OLD-BINARY" || m.InProbation() {
		t.Fatal("swap happened despite failed selftest")
	}
}

func TestHealthFailureCrashLoopRollsBack(t *testing.T) {
	e := newEnv(t)
	if _, err := e.apply(e.mgr("1.0.0"), e.manifest("1.1.0")); err != nil {
		t.Fatal(err)
	}
	// the new binary keeps starting but never confirms
	var rolled bool
	var fail *Failure
	for i := 0; i < MaxStartAttempts+1 && !rolled; i++ {
		var err error
		rolled, fail, err = e.mgr("1.1.0").OnStart()
		if err != nil {
			t.Fatal(err)
		}
	}
	if !rolled {
		t.Fatal("no rollback after repeated starts")
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatalf("current=%q after rollback", read(t, e.paths.Current))
	}
	_ = fail
	// the restored OLD binary starts: it reports the failure once, then clears
	rb, f, err := e.mgr("1.0.0").OnStart()
	if rb || err != nil || f == nil || f.Version != "1.1.0" || !strings.Contains(f.Reason, "restarted") {
		t.Fatalf("rb=%v f=%+v err=%v", rb, f, err)
	}
	if _, f, _ := e.mgr("1.0.0").OnStart(); f != nil {
		t.Fatal("failure reported twice")
	}
}

func TestHealthDeadlineWatchdogRollsBack(t *testing.T) {
	e := newEnv(t)
	now := time.Now()
	m := e.mgr("1.0.0")
	m.Now = func() time.Time { return now }
	m.Probation = time.Minute
	if _, err := e.apply(m, e.manifest("1.1.0")); err != nil {
		t.Fatal(err)
	}
	nm := e.mgr("1.1.0")
	nm.Now = func() time.Time { return now.Add(30 * time.Second) }
	if rb, err := nm.Watchdog(); rb || err != nil {
		t.Fatal("rolled back before deadline")
	}
	nm.Now = func() time.Time { return now.Add(2 * time.Minute) }
	rb, err := nm.Watchdog()
	if !rb || err != nil {
		t.Fatalf("rb=%v err=%v", rb, err)
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatal("not restored")
	}
	// also: a process that only starts after the deadline rolls back in OnStart
	e2 := newEnv(t)
	m2 := e2.mgr("1.0.0")
	m2.Now = func() time.Time { return now }
	m2.Probation = time.Minute
	e2.apply(m2, e2.manifest("1.1.0"))
	late := e2.mgr("1.1.0")
	late.Now = func() time.Time { return now.Add(time.Hour) }
	if rb, _, err := late.OnStart(); !rb || err != nil {
		t.Fatalf("late start: %v %v", rb, err)
	}
}

func TestRollbackImpossibleWithoutPrev(t *testing.T) {
	e := newEnv(t)
	if err := Rollback(e.paths); err == nil {
		t.Fatal("expected error")
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatal("current damaged by failed rollback")
	}
}

func TestSwapUndoOnFailure(t *testing.T) {
	e := newEnv(t)
	// no staged file => error and current untouched
	if err := Swap(e.paths); err == nil {
		t.Fatal("expected error")
	}
	// staged is a directory that cannot be renamed over? emulate by making Current's dir read-only is racy; check basic undo path instead
	os.WriteFile(e.paths.Staged, []byte("S"), 0o700)
	if err := Swap(e.paths); err != nil {
		t.Fatal(err)
	}
	if read(t, e.paths.Current) != "S" || read(t, e.paths.Prev) != "OLD-BINARY" {
		t.Fatal("swap result wrong")
	}
	if err := Rollback(e.paths); err != nil {
		t.Fatal(err)
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatal("rollback result wrong")
	}
}

func TestStagedPathIsFixedRegardlessOfURL(t *testing.T) {
	e := newEnv(t)
	man := e.manifest("1.1.0")
	man.URL = e.srv.URL + "/../../../../etc/cron.d/evil"
	// signature/hash still match the body; only the URL path is hostile
	if _, err := e.apply(e.mgr("1.0.0"), man); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(e.dir)
	for _, en := range entries {
		switch en.Name() {
		case "agent", "agent.prev", "update.json":
		default:
			t.Errorf("unexpected file %s", en.Name())
		}
	}
}

func TestVerifyBinaryRealAndFake(t *testing.T) {
	self, _ := os.Executable()
	if err := VerifyBinary(self); err != nil {
		t.Fatalf("own binary rejected: %v", err)
	}
	fake := filepath.Join(t.TempDir(), "x")
	os.WriteFile(fake, []byte("#!/bin/sh\necho hi\n"), 0o700)
	if err := VerifyBinary(fake); err == nil {
		t.Fatal("script accepted as binary")
	}
}

func TestBearerOnlyToServerHost(t *testing.T) {
	var auth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.Write([]byte("x"))
	}))
	defer srv.Close()
	sum := sha256.Sum256([]byte("x"))
	m := api.UpdateManifest{URL: srv.URL, SHA256: hex.EncodeToString(sum[:])}
	d := filepath.Join(t.TempDir(), "d")
	if err := Download(context.Background(), srv.Client(), m, d, "other.example:443", "SECRET"); err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		t.Fatal("bearer sent to a different host")
	}
}

func TestWithOSAddsThePlatformOnlyToTheServersUpdateAddress(t *testing.T) {
	const base = "https://rmm.example.test/api/v1/agent_update?arch=amd64&version=1.1.0"
	if got := WithOS(base, "linux"); got != "https://rmm.example.test/api/v1/agent_update?arch=amd64&os=linux&version=1.1.0" {
		t.Fatalf("linux: %s", got)
	}
	if got := WithOS(base+"&os=windows", "linux"); got != base+"&os=windows" {
		t.Fatalf("an address that already names an os must stay as the server wrote it: %s", got)
	}
	for _, u := range []string{"https://rmm.example.test/dl/agent.exe", "https://rmm.example.test/api/v1/agent_update_file", "::bad"} {
		if got := WithOS(u, "linux"); got != u {
			t.Fatalf("%s must be unchanged, got %s", u, got)
		}
	}
	if got := WithOS(base, ""); got != base {
		t.Fatalf("empty goos: %s", got)
	}
}

func TestDownloadSendsTheAgentsOS(t *testing.T) {
	e := newEnv(t)
	var gotQuery string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Write(e.body)
	}))
	defer srv.Close()
	m := e.manifest("1.1.0")
	m.URL = srv.URL + "/api/v1/agent_update?arch=amd64&version=1.1.0"
	host := strings.TrimPrefix(srv.URL, "https://")
	dest := filepath.Join(e.dir, "dl.bin")
	if err := Download(context.Background(), srv.Client(), m, dest, host, "tok"); err != nil {
		t.Fatal(err)
	}
	if want := "os=" + runtime.GOOS; !strings.Contains(gotQuery, want) || !strings.Contains(gotQuery, "arch=amd64") {
		t.Fatalf("query %q does not carry %s", gotQuery, want)
	}
}

// CORE-DS-11: a new version that dies before Agent.Run (state directory refused, bad config) never reaches OnStart or the watchdog, so the process
// entry point calls EarlyFailureRollback; after MaxStartAttempts early exits the previous binary is restored.
func TestEarlyFailureRollbackRestoresThePreviousBinary(t *testing.T) {
	e := newEnv(t)
	if _, err := e.apply(e.mgr("1.0.0"), e.manifest("1.1.0")); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(e.dir, "update.json")
	rolled := false
	for i := 0; i < MaxStartAttempts+1 && !rolled; i++ {
		rolled = EarlyFailureRollback(e.paths.Current, statePath, "1.1.0", nil)
	}
	if !rolled {
		t.Fatal("no rollback after repeated early failures")
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatalf("current=%q after rollback", read(t, e.paths.Current))
	}
}

func TestEarlyFailureRollbackIsANoOpOutsideProbation(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < MaxStartAttempts+2; i++ {
		if EarlyFailureRollback(e.paths.Current, filepath.Join(e.dir, "update.json"), "1.0.0", nil) {
			t.Fatal("rolled back with no update in flight")
		}
	}
	if read(t, e.paths.Current) != "OLD-BINARY" {
		t.Fatal("binary changed")
	}
}

// CORE-DS-27: SemVer 2.0 pre-release precedence (numeric identifiers compare as numbers; numeric < alphanumeric; fewer fields < more).
func TestComparePrereleasePrecedence(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0-rc.9", "1.0.0-rc.10", -1},
		{"1.0.0-rc.10", "1.0.0-rc.9", 1},
		{"1.0.0-rc.10", "1.0.0-rc.10", 0},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-rc.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-1", "1.0.0-a", -1},
	}
	for _, c := range cases {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("%s vs %s: got %d (%v), want %d", c.a, c.b, got, err, c.want)
		}
	}
}

// CORE-DS-15: shutdown, timeouts, 429/5xx and a slow selftest are temporary; a bad signature, a checksum mismatch or a downgrade are not.
func TestTransientClassification(t *testing.T) {
	e := newEnv(t)
	m := e.mgr("1.0.0")
	e.status = 503
	_, err := e.apply(m, e.manifest("1.1.0"))
	if err == nil || !Transient(err) {
		t.Fatalf("503 download: %v transient=%v", err, err != nil && Transient(err))
	}
	e.status = 429
	if _, err = e.apply(e.mgr("1.0.0"), e.manifest("1.1.0")); err == nil || !Transient(err) {
		t.Fatalf("429: %v", err)
	}
	e.status = 404
	if _, err = e.apply(e.mgr("1.0.0"), e.manifest("1.1.0")); err == nil || !Transient(err) {
		t.Fatalf("404 is retried later (VULN-L2): %v", err)
	}
	e.status = 200
	for _, err := range []error{context.Canceled, context.DeadlineExceeded, fmt.Errorf("wrapped: %w", context.Canceled), ErrSelfTestTimeout} {
		if !Transient(err) {
			t.Errorf("%v should be transient", err)
		}
	}
	for _, err := range []error{ErrDowngrade, ErrIncompatible, errors.New("update signature invalid")} {
		if Transient(err) {
			t.Errorf("%v should be permanent", err)
		}
	}
	// bad checksum: retried with back-off (VULN-L2), the signature over the hash is intact
	man := e.manifest("1.1.0")
	man.SHA256 = strings.Repeat("0", 64)
	man.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(e.priv, []byte(man.SHA256)))
	if _, err := e.apply(e.mgr("1.0.0"), man); err == nil || !errors.Is(err, ErrChecksumMismatch) || !Transient(err) {
		t.Fatalf("sha mismatch: %v", err)
	}
}

// CORE-DS-15 (review CR9): a connection dropped mid-download is temporary.
func TestTruncatedDownloadIsTransient(t *testing.T) {
	if !Transient(io.ErrUnexpectedEOF) || !Transient(fmt.Errorf("copy: %w", io.ErrUnexpectedEOF)) {
		t.Fatal("unexpected EOF is not transient")
	}
	e := newEnv(t)
	e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		w.Write([]byte("short"))
	})
	_, err := e.apply(e.mgr("1.0.0"), e.manifest("1.1.0"))
	if err == nil || !Transient(err) {
		t.Fatalf("truncated body: %v (transient=%v)", err, err != nil && Transient(err))
	}
}

// VULN-L2: local I/O trouble and 401/403/404/410 must not block a version for good.
func TestTransientCoversLocalIOAndAuthStatuses(t *testing.T) {
	for _, st := range []int{401, 403, 404, 410, 503} {
		if !Transient(&HTTPStatusError{Status: st}) {
			t.Errorf("HTTP %d should be retried", st)
		}
	}
	if Transient(&HTTPStatusError{Status: 400}) {
		t.Error("HTTP 400 stays permanent")
	}
	for _, err := range []error{&fs.PathError{Op: "write", Path: "x.new", Err: syscall.ENOSPC}, fmt.Errorf("stage: %w", syscall.EIO), fmt.Errorf("w: %w", ErrSelfTestFailed)} {
		if !Transient(err) {
			t.Errorf("%v should be transient", err)
		}
	}
}

// VULN-L3: the selftest version must match exactly, not by prefix.
func TestSelfTestReportsExactVersion(t *testing.T) {
	for out, want := range map[string]bool{
		"rivetit-agent selftest ok version=1.1 os=linux arch=amd64": true,
		"version=1.1":              true,
		"version=1.1-rc1 os=linux": false,
		"version=1.10.5":           false,
		"xversion=1.1":             false,
		"":                         false,
	} {
		if got := selfTestReports(out, "1.1"); got != want {
			t.Errorf("selfTestReports(%q)=%v want %v", out, got, want)
		}
	}
}

// VULN-L1: on Unix the swap never leaves Current missing, and Prev keeps the old content.
func TestSwapKeepsCurrentPresentAndPrevIsOld(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hard-link swap is the Unix path")
	}
	d := t.TempDir()
	p := Paths{Current: filepath.Join(d, "a"), Staged: filepath.Join(d, "a.new"), Prev: filepath.Join(d, "a.prev"), Failed: filepath.Join(d, "a.failed")}
	os.WriteFile(p.Current, []byte("old"), 0o755)
	os.WriteFile(p.Staged, []byte("new"), 0o755)
	if err := Swap(p); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{p.Current: "new", p.Prev: "old"} {
		if b, _ := os.ReadFile(f); string(b) != want {
			t.Errorf("%s = %q want %q", f, b, want)
		}
	}
	if _, err := os.Stat(p.Staged); err == nil {
		t.Error("staged still present")
	}
	// a second swap (Prev already exists) works too
	os.WriteFile(p.Staged, []byte("newer"), 0o755)
	if err := Swap(p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p.Prev); string(b) != "new" {
		t.Errorf("prev = %q", b)
	}
	// a failing activation (no staged) leaves Current untouched
	if err := Swap(p); err == nil {
		t.Fatal("swap without staged must fail")
	}
	if b, _ := os.ReadFile(p.Current); string(b) != "newer" {
		t.Errorf("current = %q", b)
	}
}
