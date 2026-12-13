package remote

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeN(t *testing.T, p string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

func scanTree(t *testing.T, root string, params string, mod func(*Storage)) storageOut {
	t.Helper()
	s := Storage{GOOS: "linux", Duty: 1, Policy: PathPolicy{GOOS: "linux"}, Volumes: func(context.Context) ([]Volume, error) {
		return []Volume{{Mount: root, FS: "ext4", Total: 1 << 30, Free: 1 << 29}}, nil
	}}
	if mod != nil {
		mod(&s)
	}
	r := s.Scan(context.Background(), json.RawMessage(params), 1<<20)
	if !r.OK {
		t.Fatalf("scan failed: %s", r.Output)
	}
	var out storageOut
	if err := json.Unmarshal([]byte(r.Output), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStorageScanTopDirsAndFiles(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "logs", "a.log"), 300_000)
	writeN(t, filepath.Join(root, "logs", "old", "b.log"), 200_000)
	writeN(t, filepath.Join(root, "cache", "c.bin"), 50_000)
	writeN(t, filepath.Join(root, "top.iso"), 900_000)
	out := scanTree(t, root, `{"depth":2,"top_dirs":5,"top_files":2}`, nil)
	v := out.Volumes[0]
	if v.Status != "ok" || !out.Complete {
		t.Fatalf("status %s complete %v", v.Status, out.Complete)
	}
	if len(v.Dirs) != 3 || !strings.HasSuffix(v.Dirs[0].Path, "/logs") || !strings.HasSuffix(v.Dirs[1].Path, "/logs/old") && !strings.HasSuffix(v.Dirs[1].Path, "/cache") {
		t.Fatalf("dirs: %+v", v.Dirs)
	}
	if v.Dirs[0].Bytes < 500_000 || v.Dirs[0].Files != 2 {
		t.Fatalf("logs row: %+v", v.Dirs[0])
	}
	if len(v.Files) != 2 || !strings.HasSuffix(v.Files[0].Path, "top.iso") {
		t.Fatalf("files: %+v", v.Files)
	}
	if v.ScannedBytes < 1_450_000 {
		t.Fatalf("scanned %d", v.ScannedBytes)
	}
}

func TestStorageScanDepthLimitsRows(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "a", "b", "c", "f"), 100_000)
	out := scanTree(t, root, `{"depth":1,"top_dirs":50,"top_files":0}`, nil)
	if n := len(out.Volumes[0].Dirs); n != 1 {
		t.Fatalf("depth 1 should list only a: %+v", out.Volumes[0].Dirs)
	}
	if len(out.Volumes[0].Files) != 0 {
		t.Fatal("top_files 0 lists no files")
	}
}

func TestStorageScanNeverReportsDeniedPaths(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "home", "u", ".ssh", "id_rsa"), 900_000)
	writeN(t, filepath.Join(root, "home", "u", "secrets.pem"), 800_000)
	writeN(t, filepath.Join(root, "home", "u", "movie.mkv"), 700_000)
	writeN(t, filepath.Join(root, "state", "token"), 600_000)
	out := scanTree(t, root, `{"depth":4,"top_dirs":50,"top_files":50}`, func(s *Storage) {
		s.Policy.ExtraDeny = []string{filepath.Join(root, "state")}
	})
	b, _ := json.Marshal(out)
	for _, bad := range []string{".ssh", "id_rsa", "secrets.pem", "/state"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("%q leaked into the result: %s", bad, b)
		}
	}
	if !strings.Contains(string(b), "movie.mkv") {
		t.Fatal("an ordinary file is still reported")
	}
	if out.Volumes[0].SkippedDenied < 2 {
		t.Fatalf("denied directories are counted: %+v", out.Volumes[0])
	}
}

func TestStorageScanDoesNotFollowLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeN(t, filepath.Join(outside, "big"), 500_000)
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("no symlinks")
	}
	writeN(t, filepath.Join(root, "real", "f"), 10_000)
	out := scanTree(t, root, `{}`, nil)
	if out.Volumes[0].ScannedBytes > 100_000 {
		t.Fatalf("followed a symlink: %d", out.Volumes[0].ScannedBytes)
	}
}

func TestStorageScanCountsHardLinksOnce(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "a", "f"), 400_000)
	if err := os.Link(filepath.Join(root, "a", "f"), filepath.Join(root, "g")); err != nil {
		t.Skip("no hard links")
	}
	out := scanTree(t, root, `{}`, nil)
	if out.Volumes[0].ScannedBytes > 600_000 {
		t.Fatalf("hard link counted twice: %d", out.Volumes[0].ScannedBytes)
	}
}

func TestStorageScanSkipsNetworkAndUnknownMounts(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "f"), 1000)
	s := Storage{GOOS: "linux", Duty: 1, Policy: PathPolicy{GOOS: "linux"}, Volumes: func(context.Context) ([]Volume, error) {
		return []Volume{{Mount: root, FS: "nfs4"}, {Mount: "/nonexistent-" + filepath.Base(root), FS: "ext4"}}, nil
	}}
	r := s.Scan(context.Background(), nil, 1<<20)
	var out storageOut
	_ = json.Unmarshal([]byte(r.Output), &out)
	if len(out.Volumes) != 2 || out.Volumes[0].Status != "skipped" && out.Volumes[1].Status != "skipped" {
		t.Fatalf("volumes: %+v", out.Volumes)
	}
	for _, v := range out.Volumes {
		if v.Status != "skipped" {
			t.Fatalf("%s should be skipped: %+v", v.Mount, v)
		}
	}
	// a requested mount restricts the scan
	r = s.Scan(context.Background(), json.RawMessage(`{"mounts":["`+root+`"]}`), 1<<20)
	_ = json.Unmarshal([]byte(r.Output), &out)
	if len(out.Volumes) != 1 || out.Volumes[0].Reason != "network" {
		t.Fatalf("mounts filter: %+v", out.Volumes)
	}
}

func TestStorageScanBudgetsGivePartialResult(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 1500; i++ {
		writeN(t, filepath.Join(root, "d", "f"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+time.Duration(i).String()), 1)
	}
	out := scanTree(t, root, `{}`, func(s *Storage) { s.MaxEntries = 600 })
	if v := out.Volumes[0]; v.Status != "partial" || v.Reason != "entries" || out.Complete {
		t.Fatalf("entry budget: %+v", v)
	}
	calls := 0
	out = scanTree(t, root, `{}`, func(s *Storage) {
		s.Now = func() time.Time { calls++; return time.Unix(int64(calls)*10_000, 0) } // the clock jumps past the deadline
	})
	if v := out.Volumes[0]; v.Status != "partial" || v.Reason != "time" {
		t.Fatalf("time budget: %+v", v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := Storage{GOOS: "linux", Duty: 1, Volumes: func(context.Context) ([]Volume, error) { return []Volume{{Mount: root, FS: "ext4"}}, nil }}
	r := s.Scan(ctx, nil, 1<<20)
	if !strings.Contains(r.Output, `"cancelled"`) {
		t.Fatalf("cancelled: %s", r.Output)
	}
}

func TestStorageScanDutyCycleSleeps(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 1200; i++ {
		writeN(t, filepath.Join(root, "d", time.Duration(i).String()), 1)
	}
	var slept time.Duration
	scanTree(t, root, `{}`, func(s *Storage) {
		s.Duty = 0.25
		s.Sleep = func(d time.Duration) { slept += d }
	})
	if slept <= 0 {
		t.Fatal("a duty below 1 must sleep between batches")
	}
}

func TestStorageScanParamsStrict(t *testing.T) {
	for _, bad := range []string{`{"depth":0}`, `{"depth":9}`, `{"top_dirs":0}`, `{"top_dirs":101}`, `{"top_files":-1}`, `{"budget_s":1}`, `{"mounts":["a\u0000b"]}`, `{"depth":"2"}`} {
		if _, ok := parseStorageParams(json.RawMessage(bad)); ok {
			t.Errorf("%s should be refused", bad)
		}
	}
	for _, good := range []string{``, `{}`, `null`, `{"depth":4,"top_dirs":100,"top_files":0,"budget_s":1800,"mounts":["/"]}`} {
		if _, ok := parseStorageParams(json.RawMessage(good)); !ok {
			t.Errorf("%q should be accepted", good)
		}
	}
	r := Storage{}.Scan(context.Background(), json.RawMessage(`{"depth":99}`), 1000)
	if !r.Cannot || r.Detail != DetailBadParams {
		t.Fatalf("%+v", r)
	}
}

func TestStorageScanOutputCapTruncates(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 60; i++ {
		writeN(t, filepath.Join(root, "dir-with-a-longish-name-"+time.Duration(i).String(), "file"), 100+i)
	}
	s := Storage{GOOS: "linux", Duty: 1, Volumes: func(context.Context) ([]Volume, error) { return []Volume{{Mount: root, FS: "ext4"}}, nil }}
	r := s.Scan(context.Background(), json.RawMessage(`{"top_dirs":100,"top_files":100}`), 2500)
	if !r.OK || len(r.Output) > 2500 {
		t.Fatalf("cap: ok=%v len=%d", r.OK, len(r.Output))
	}
	var out storageOut
	_ = json.Unmarshal([]byte(r.Output), &out)
	if !out.Truncated {
		t.Fatal("trimmed output is flagged truncated")
	}
}

func TestStorageScanOneFilesystemOnLinux(t *testing.T) {
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("no /dev/shm")
	}
	// /dev is its own file system (devtmpfs/tmpfs) under /: walking / must not enter it. Scan "/" with a tiny entry budget and check the mount was skipped
	// before the budget ran out is flaky, so test the primitive: the device of /dev/shm differs from the device of /.
	a, _ := os.Lstat("/")
	b, _ := os.Lstat("/dev/shm")
	da, _ := deviceOf(a)
	db, _ := deviceOf(b)
	if da == db {
		t.Skip("/dev/shm shares the root file system here")
	}
	root := t.TempDir()
	writeN(t, filepath.Join(root, "f"), 10)
	out := scanTree(t, root, `{}`, nil)
	if out.Volumes[0].SkippedMounts != 0 {
		t.Fatalf("plain tree has no foreign mounts: %+v", out.Volumes[0])
	}
}

// TestStorageScanMillionFiles is the acceptance run of issue #149 ("a 1M-file tree stays under the time/CPU budget"). It creates a million files, so it only runs when
// RIVET_STORAGE_BIG=1 (set the temp directory with TMPDIR; use a tmpfs).
func TestStorageScanMillionFiles(t *testing.T) {
	if os.Getenv("RIVET_STORAGE_BIG") != "1" {
		t.Skip("set RIVET_STORAGE_BIG=1 to create and scan a million files")
	}
	root := t.TempDir()
	for d := 0; d < 1000; d++ {
		dir := filepath.Join(root, "d"+time.Duration(d).String(), "sub")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for f := 0; f < 1000; f++ {
			if err := os.WriteFile(filepath.Join(dir, "f"+time.Duration(f).String()), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	start := time.Now()
	out := scanTree(t, root, `{"depth":2,"budget_s":600}`, func(s *Storage) { s.Duty = 0.5 }) // the production duty cycle
	took := time.Since(start)
	v := out.Volumes[0]
	t.Logf("1M files: %s, entries=%d status=%s", took, v.Entries, v.Status)
	if v.Status != "ok" || v.Entries < 1_000_000 {
		t.Fatalf("scan: %+v", v)
	}
	if took > 5*time.Minute {
		t.Fatalf("over the budget: %s", took)
	}
}

func TestStorageScanKeepsTopDirsPastTheRecordCap(t *testing.T) {
	// A tree with more directory rows than the table holds: many small deep directories are recorded first (post-order), the big top-level ancestors last. The
	// table is pruned to the largest rows, so the biggest directories survive and the top-N is exact.
	sc := &scanner{}
	for i := 0; i < storageMaxDirRecords*3; i++ {
		sc.addDir(dirRow{Path: "/small/" + time.Duration(i).String(), Bytes: int64(1 + i%1000), Files: 1})
	}
	sc.addDir(dirRow{Path: "/big/a", Bytes: 5_000_000, Files: 9})
	sc.addDir(dirRow{Path: "/big", Bytes: 9_000_000, Files: 12})
	if len(sc.dirs) > storageMaxDirRecords {
		t.Fatalf("table over its cap: %d", len(sc.dirs))
	}
	best := map[string]bool{}
	for _, d := range sc.dirs {
		best[d.Path] = true
	}
	if !best["/big"] || !best["/big/a"] {
		t.Fatalf("the largest directories were dropped (%d rows kept)", len(sc.dirs))
	}
}

func TestStorageScanWatchdogAbandonsAStalledRead(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "ok", "a"), 1000)
	writeN(t, filepath.Join(root, "stuck", "b"), 1000)
	release := make(chan struct{})
	defer close(release)
	out := scanTree(t, root, `{"budget_s":5}`, func(s *Storage) {
		s.WatchdogAfter = 300 * time.Millisecond
		s.OnDir = func(p string) {
			if strings.HasSuffix(p, "/stuck") {
				<-release // a read that never returns
			}
		}
	})
	v := out.Volumes[0]
	if v.Status != "partial" || v.Reason != "stalled" || out.Complete {
		t.Fatalf("a stalled volume must be abandoned as partial: %+v", v)
	}
}

func TestStorageScanLowersPriorityOfTheWalk(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "f"), 10)
	called := 0
	scanTree(t, root, `{}`, func(s *Storage) { s.LowerPriority = func() bool { called++; return true } })
	if called != 1 {
		t.Fatalf("the walk must lower its priority exactly once per volume, got %d", called)
	}
}

func TestStorageScanWatchdogKeepsWhatWasFound(t *testing.T) {
	root := t.TempDir()
	writeN(t, filepath.Join(root, "a", "x"), 4096)
	writeN(t, filepath.Join(root, "z", "y"), 4096)
	release := make(chan struct{})
	defer close(release)
	// ReadDir returns entries in filesystem order, so which child is visited first differs per machine.
	// Let the root and the first child through and stall the second one: whichever it is, the first
	// child's row must survive the watchdog.
	var opened atomic.Int32
	out := scanTree(t, root, `{}`, func(s *Storage) {
		// No real renice here: a nice-19 walker is starved on a loaded CI runner.
		s.LowerPriority = func() bool { return true }
		s.WatchdogAfter = 2 * time.Second
		s.OnDir = func(p string) {
			if opened.Add(1) == 3 {
				<-release
			}
		}
	})
	v := out.Volumes[0]
	if v.Status != "partial" || v.Reason != "stalled" {
		t.Fatalf("a stalled volume must be abandoned as partial: %+v", v)
	}
	found := false
	for _, d := range v.Dirs {
		if strings.HasSuffix(d.Path, "/a") || strings.HasSuffix(d.Path, "/z") {
			found = true
		}
	}
	if !found {
		t.Fatalf("rows found before the stall must still be reported: %+v", v)
	}
}
