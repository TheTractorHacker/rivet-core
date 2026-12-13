package remote

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Job type and capability of the storage scan (RMM Storage tab, issue #149).
const (
	JobStorageScan = "storage_scan"
	CapStorage     = "remote:storage"
)

// Storage scan limits. The scan reads directory entries and file sizes only: never file contents, and a file name only when it is one of the largest N.
const (
	storageDefaultDepth   = 2
	storageMaxDepth       = 4
	storageDefaultTop     = 20
	storageMaxTop         = 100
	storageDefaultBudgetS = 600
	storageMinBudgetS     = 5
	storageMaxBudgetS     = 1800
	storageMaxMounts      = 16
	// storageMaxEntries bounds the work of one volume: a tree this big is reported as partial instead of grinding on.
	storageMaxEntries = 20_000_000
	// storageMaxDirRecords bounds the memory of the directory table (depth 4 of a huge tree).
	storageMaxDirRecords = 200_000
	// storageDefaultDuty is the share of wall time the walker may spend working; it sleeps for the rest so a scan never competes with the user's disk.
	storageDefaultDuty = 0.5
)

// Volume is one mounted file system the scan may walk.
type Volume struct {
	Mount       string
	FS          string
	Total, Free uint64
}

// networkFS are file system types the scan never walks: a network share is somebody else's disk and a walk over it can hang.
var networkFS = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb": true, "smb2": true, "smb3": true, "smbfs": true, "9p": true, "afs": true, "ceph": true, "glusterfs": true,
	"davfs": true, "fuse.sshfs": true, "fuse.rclone": true, "fuse.gvfsd-fuse": true, "fuse.glusterfs": true, "lustre": true, "ncpfs": true, "webdav": true,
}

// Storage implements the storage_scan job.
type Storage struct {
	GOOS    string
	Policy  PathPolicy
	Volumes func(ctx context.Context) ([]Volume, error)
	Now     func() time.Time
	// Duty is the busy share (0 < Duty <= 1) of the walk; 0 means the default (0.5), 1 turns the throttle off.
	Duty float64
	// Sleep replaces time.Sleep (tests).
	Sleep func(time.Duration)
	// MaxEntries overrides storageMaxEntries (tests).
	MaxEntries int
}

type storageParams struct {
	Depth    *int     `json:"depth"`
	TopDirs  *int     `json:"top_dirs"`
	TopFiles *int     `json:"top_files"`
	Mounts   []string `json:"mounts"`
	BudgetS  *int     `json:"budget_s"`
}

type storageOpts struct {
	depth, topDirs, topFiles, budgetS int
	mounts                            []string
}

func parseStorageParams(raw json.RawMessage) (storageOpts, bool) {
	var q storageParams
	if err := decodeParams(raw, &q); err != nil {
		return storageOpts{}, false
	}
	o := storageOpts{depth: storageDefaultDepth, topDirs: storageDefaultTop, topFiles: storageDefaultTop, budgetS: storageDefaultBudgetS}
	in := func(v *int, lo, hi int, dst *int) bool {
		if v == nil {
			return true
		}
		if *v < lo || *v > hi {
			return false
		}
		*dst = *v
		return true
	}
	if !in(q.Depth, 1, storageMaxDepth, &o.depth) || !in(q.TopDirs, 1, storageMaxTop, &o.topDirs) || !in(q.TopFiles, 0, storageMaxTop, &o.topFiles) || !in(q.BudgetS, storageMinBudgetS, storageMaxBudgetS, &o.budgetS) {
		return storageOpts{}, false
	}
	if len(q.Mounts) > storageMaxMounts {
		return storageOpts{}, false
	}
	for _, m := range q.Mounts {
		if m == "" || len(m) > MaxPathLen || hasControl(m) {
			return storageOpts{}, false
		}
	}
	o.mounts = q.Mounts
	return o, true
}

type dirRow struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
	Files int64  `json:"files"`
}

type fileRow struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

type volumeOut struct {
	Mount         string    `json:"mount"`
	FS            string    `json:"fs"`
	TotalBytes    uint64    `json:"total_bytes"`
	FreeBytes     uint64    `json:"free_bytes"`
	Status        string    `json:"status"` // ok | partial | skipped
	Reason        string    `json:"reason,omitempty"`
	ScannedBytes  int64     `json:"scanned_bytes"`
	Entries       int64     `json:"entries"`
	SkippedDenied int64     `json:"skipped_denied"`
	SkippedMounts int64     `json:"skipped_mounts"`
	ElapsedMS     int64     `json:"elapsed_ms"`
	Dirs          []dirRow  `json:"dirs"`
	Files         []fileRow `json:"files"`
}

type storageOut struct {
	V         int         `json:"v"`
	OK        bool        `json:"ok"`
	ScannedAt string      `json:"scanned_at"`
	Depth     int         `json:"depth"`
	Complete  bool        `json:"complete"`
	Truncated bool        `json:"truncated"`
	Volumes   []volumeOut `json:"volumes"`
}

func (s Storage) goos() string {
	if s.GOOS == "" {
		return runtime.GOOS
	}
	return s.GOOS
}

func (s Storage) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Scan is the storage_scan handler.
func (s Storage) Scan(ctx context.Context, raw json.RawMessage, maxOut int) Result {
	o, ok := parseStorageParams(raw)
	if !ok {
		return cannotLaunch(DetailBadParams)
	}
	if s.Volumes == nil {
		return failure("volumes_unavailable", nil)
	}
	vols, err := s.Volumes(ctx)
	if err != nil {
		return failure("volumes_failed: "+err.Error(), nil)
	}
	vols = s.pickVolumes(vols, o.mounts)
	started := s.now()
	deadline := started.Add(time.Duration(o.budgetS) * time.Second)
	out := storageOut{V: 1, OK: true, ScannedAt: started.UTC().Format(time.RFC3339), Depth: o.depth, Complete: true, Volumes: []volumeOut{}}
	for _, v := range vols {
		vo := s.scanVolume(ctx, v, o, deadline)
		if vo.Status != "ok" && vo.Status != "skipped" {
			out.Complete = false
		}
		out.Volumes = append(out.Volumes, vo)
	}
	return fitStorage(out, maxOut)
}

// pickVolumes drops duplicates of one mount point and, when mounts is given, everything else. A requested mount that is not a known volume is not scanned.
func (s Storage) pickVolumes(vols []Volume, want []string) []Volume {
	seen := map[string]bool{}
	var out []Volume
	for _, v := range vols {
		if v.Mount == "" || seen[v.Mount] {
			continue
		}
		seen[v.Mount] = true
		if len(want) > 0 {
			hit := false
			for _, w := range want {
				if w == v.Mount {
					hit = true
				}
			}
			if !hit {
				continue
			}
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

// fitStorage trims the lists (largest entries stay) until the JSON fits the output cap.
func fitStorage(out storageOut, maxOut int) Result {
	b, _ := json.Marshal(out)
	for maxOut > 0 && len(b) > maxOut {
		out.Truncated = true
		trimmed := false
		for i := range out.Volumes {
			v := &out.Volumes[i]
			if n := len(v.Files); n > 0 && n >= len(v.Dirs) {
				v.Files = v.Files[:n/2]
				trimmed = true
			} else if n := len(v.Dirs); n > 0 {
				v.Dirs = v.Dirs[:n/2]
				trimmed = true
			}
		}
		if !trimmed {
			return failure(DetailTooLarge, nil)
		}
		b, _ = json.Marshal(out)
	}
	return Result{OK: true, Detail: "ok", Output: string(b)}
}

func (s Storage) scanVolume(ctx context.Context, v Volume, o storageOpts, deadline time.Time) volumeOut {
	vo := volumeOut{Mount: v.Mount, FS: v.FS, TotalBytes: v.Total, FreeBytes: v.Free, Status: "ok", Dirs: []dirRow{}, Files: []fileRow{}}
	if networkFS[strings.ToLower(v.FS)] {
		vo.Status, vo.Reason = "skipped", "network"
		return vo
	}
	if s.Policy.Denied(v.Mount) && !isFSRoot(v.Mount) {
		vo.Status, vo.Reason = "skipped", "denied"
		return vo
	}
	rootInfo, err := os.Lstat(v.Mount)
	if err != nil || !rootInfo.IsDir() {
		vo.Status, vo.Reason = "skipped", "unreadable"
		return vo
	}
	dev, _ := deviceOf(rootInfo)
	max := s.MaxEntries
	if max <= 0 {
		max = storageMaxEntries
	}
	duty := s.Duty
	if duty <= 0 || duty > 1 {
		duty = storageDefaultDuty
	}
	sc := &scanner{
		ctx: ctx, policy: s.Policy, dev: dev, depth: o.depth, wantFiles: o.topFiles, maxEntries: int64(max), duty: duty, deadline: deadline,
		now: s.now, sleep: s.Sleep, last: time.Now(), hard: map[inodeKey]struct{}{},
	}
	start := time.Now()
	total, _ := sc.walk(v.Mount, 0)
	vo.ElapsedMS = time.Since(start).Milliseconds()
	vo.ScannedBytes = total
	vo.Entries = sc.entries
	vo.SkippedDenied = sc.deniedN
	vo.SkippedMounts = sc.mountsN
	if sc.stopped != "" {
		vo.Status, vo.Reason = "partial", sc.stopped
	}
	sort.SliceStable(sc.dirs, func(i, j int) bool {
		if sc.dirs[i].Bytes != sc.dirs[j].Bytes {
			return sc.dirs[i].Bytes > sc.dirs[j].Bytes
		}
		return sc.dirs[i].Path < sc.dirs[j].Path
	})
	for _, d := range sc.dirs {
		if len(vo.Dirs) >= o.topDirs {
			break
		}
		vo.Dirs = append(vo.Dirs, d)
	}
	sort.SliceStable(sc.files, func(i, j int) bool {
		if sc.files[i].Bytes != sc.files[j].Bytes {
			return sc.files[i].Bytes > sc.files[j].Bytes
		}
		return sc.files[i].Path < sc.files[j].Path
	})
	for _, f := range sc.files {
		if len(vo.Files) >= o.topFiles {
			break
		}
		if s.Policy.Denied(f.Path) {
			continue // a protected or unrepresentable name is never reported, even when it is among the largest
		}
		vo.Files = append(vo.Files, f)
	}
	return vo
}

func isFSRoot(p string) bool {
	return p == "/" || (len(p) <= 3 && len(p) >= 2 && p[1] == ':')
}

type inodeKey struct{ dev, ino uint64 }

type scanner struct {
	ctx        context.Context
	policy     PathPolicy
	dev        uint64
	depth      int
	wantFiles  int
	maxEntries int64
	duty       float64
	deadline   time.Time
	now        func() time.Time
	sleep      func(time.Duration)
	last       time.Time

	entries, deniedN, mountsN int64
	dirs                      []dirRow
	files                     []fileRow
	hard                      map[inodeKey]struct{}
	stopped                   string
}

// tick runs every few hundred entries: checks the budgets and sleeps off the duty cycle.
func (s *scanner) tick() {
	if s.stopped != "" {
		return
	}
	if s.ctx.Err() != nil {
		s.stopped = "cancelled"
		return
	}
	if !s.now().Before(s.deadline) {
		s.stopped = "time"
		return
	}
	if s.entries > s.maxEntries {
		s.stopped = "entries"
		return
	}
	if s.duty < 1 {
		work := time.Since(s.last)
		nap := time.Duration(float64(work) * (1 - s.duty) / s.duty)
		if nap > 200*time.Millisecond {
			nap = 200 * time.Millisecond
		}
		if nap > 0 {
			if s.sleep != nil {
				s.sleep(nap)
			} else {
				time.Sleep(nap)
			}
		}
	}
	s.last = time.Now()
}

// walk returns the size and file count of the tree at path. It never leaves the file system of the volume root, never follows a link, never opens a file
// and never descends into a path the policy denies.
func (s *scanner) walk(path string, level int) (int64, int64) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var size, nfiles int64
	for s.stopped == "" {
		ents, err := f.ReadDir(512)
		for _, e := range ents {
			s.entries++
			if s.entries&0x1ff == 0 {
				s.tick()
			}
			if s.stopped != "" {
				break
			}
			info, ierr := e.Info() // lstat: a link is reported as a link
			if ierr != nil {
				continue
			}
			mode := info.Mode()
			child := filepath.Join(path, e.Name())
			switch {
			case mode.IsDir():
				if d, ok := deviceOf(info); ok && d != s.dev {
					s.mountsN++
					continue
				}
				if s.policy.Denied(child) {
					s.deniedN++
					continue
				}
				cs, cf := s.walk(child, level+1)
				size += cs
				nfiles += cf
				if level+1 <= s.depth && len(s.dirs) < storageMaxDirRecords {
					s.dirs = append(s.dirs, dirRow{Path: child, Bytes: cs, Files: cf})
				}
			case mode.IsRegular():
				n := diskUsage(info)
				if links, key, ok := inodeOf(info); ok && links > 1 {
					if _, dup := s.hard[key]; dup {
						continue
					}
					if len(s.hard) < 1_000_000 {
						s.hard[key] = struct{}{}
					}
				}
				size += n
				nfiles++
				s.addFile(child, n)
			}
		}
		if err != nil {
			break
		}
	}
	return size, nfiles
}

// addFile keeps a bounded candidate list of the largest files (pruned to a multiple of N when it grows).
func (s *scanner) addFile(path string, n int64) {
	if s.wantFiles == 0 || n <= 0 {
		return
	}
	s.files = append(s.files, fileRow{Path: path, Bytes: n})
	if limit := s.wantFiles*8 + 64; len(s.files) > limit*2 {
		sort.SliceStable(s.files, func(i, j int) bool { return s.files[i].Bytes > s.files[j].Bytes })
		s.files = s.files[:limit]
	}
}
