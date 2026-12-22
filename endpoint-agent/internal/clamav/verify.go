package clamav

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Why a second run. The output of a scan over a directory tree cannot be told apart from a file name: the scanner prints a name as it is, and a name
// that holds a line break can look like the line of another file. Reading the output harder does not fix that. So every path of the first run is only a
// candidate. Before a finding counts as verified, exactly the candidates are scanned again, from a private list of regular files with clean absolute
// paths that were opened without following links. Every name in that output is one the agent chose, so no line can come from a file name. A finding is
// verified when the second run reports it infected and it is still the same file (device, inode and hash) as when it was listed. A finding that could
// not be verified is kept and marked unverified, never dropped.

const (
	maxVerifyPaths = 1000 // candidates per scan
	maxVerifyList  = 512 << 10
	verifyOutCap   = 1 << 20
	verifyMinTime  = 10 * time.Second
	errScanFailed  = "scan_failed"
	confirmTime    = 5 * time.Minute // the longest the scan of the one file of a quarantine job may take
)

var (
	errNotInfected   = errors.New("not_infected")
	errScanUnavail   = errors.New("scan_unavailable")
	errPathNotClean  = errors.New("path_not_clean")
	errVerifyFailure = errors.New(errScanFailed)
	errVerifyTime    = errors.New("time_ran_out")
)

// candidate is a file as it was when it was listed.
type candidate struct {
	path string
	meta fileMeta
	sum  string
}

// statCandidate opens the file (max > 0 limits the size that is read) without following a link in any component and reads its identity and hash, then lets go of it.
func statCandidate(path string, max int64) (c candidate, err error) {
	if !absClean(path) {
		return c, errPathNotClean
	}
	pd, err := openSecureDirRO(filepath.Dir(path))
	if err != nil {
		return c, err
	}
	defer pd.Close()
	h, err := pd.openRegular(filepath.Base(path))
	if err != nil {
		return c, err
	}
	defer h.Close()
	if max > 0 && h.meta.Size > max {
		return c, errNotRegular
	}
	sum, err := hashHeld(h)
	if err != nil {
		return c, err
	}
	return candidate{path: path, meta: h.meta, sum: sum}, nil
}

// listCandidate is statCandidate for a caller that only needs to know whether it worked.
func listCandidate(path string) (candidate, bool) {
	c, err := statCandidate(path, maxFindingHashBytes)
	return c, err == nil
}

// sameFile reports whether the path still names the file that was listed (same device, inode and content).
func (c candidate) sameFile() bool {
	n, ok := listCandidate(c.path)
	return ok && n.meta.same(c.meta) && n.sum == c.sum
}

// scanTool is the program and arguments for a scan of a list of files: the daemon client when the daemon is up (the signatures are not loaded twice),
// otherwise clamscan.
func (e Engine) scanTool(ctx context.Context, list string) (bin string, args []string, ok bool) {
	t := e.FindTools()
	switch {
	case t.Clamdscan != "" && e.unitState(ctx, "clamav-daemon", "clamd@scan", "clamd") == "active":
		return t.Clamdscan, []string{"--infected", "--stdout", "--fdpass", "--file-list=" + list}, true
	case t.Clamscan != "":
		return t.Clamscan, []string{"--infected", "--stdout", "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--file-list=" + list}, true
	case t.Clamdscan != "":
		return t.Clamdscan, []string{"--infected", "--stdout", "--fdpass", "--file-list=" + list}, true
	}
	return "", nil, false
}

// confirmResult is what the second run said: the signature of each listed path it called infected, and the listed paths it could not read.
type confirmResult struct {
	Found      map[string]string
	Unreadable map[string]bool
}

// confirmInfected scans the given paths (clean absolute paths, one per line of a private list file) in one run and returns what it reported. An error
// means the answer is not known: the tool is missing, the run failed or timed out, or the output was cut or not as expected. When the only thing wrong
// is that listed files turned into directories that the scanner walked (their own lines cannot be believed), those entries are taken out and the rest is
// scanned once more, within the time that is left; never more than one extra round.
func (e Engine) confirmInfected(ctx context.Context, paths []string, until time.Time) (confirmResult, error) {
	r, culprits, err := e.confirmOnce(ctx, paths, until)
	if err == nil || len(culprits) == 0 {
		return r, err
	}
	gone := map[string]bool{}
	for _, c := range culprits {
		gone[c] = true
	}
	var rest []string
	for _, p := range paths {
		if !gone[p] {
			rest = append(rest, p)
		}
	}
	r, _, err = e.confirmOnce(ctx, rest, until)
	return r, err
}

func (e Engine) confirmOnce(ctx context.Context, paths []string, until time.Time) (confirmResult, []string, error) {
	none := confirmResult{Found: map[string]string{}, Unreadable: map[string]bool{}}
	if len(paths) == 0 {
		return none, nil, nil
	}
	if len(paths) > maxVerifyPaths {
		return none, nil, errVerifyFailure
	}
	var list strings.Builder
	want := make(map[string]bool, len(paths))
	for _, p := range paths {
		if !absClean(p) {
			return none, nil, errPathNotClean
		}
		list.WriteString(p)
		list.WriteByte('\n')
		want[p] = true
	}
	timeout := time.Until(until)
	if timeout < verifyMinTime {
		return none, nil, errVerifyTime
	}
	if list.Len() > maxVerifyList {
		return none, nil, errVerifyFailure
	}
	dir, err := os.MkdirTemp("", "rivet-scan-")
	if err != nil {
		return none, nil, errVerifyFailure
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "files")
	if err := os.WriteFile(file, []byte(list.String()), 0o600); err != nil {
		return none, nil, errVerifyFailure
	}
	bin, args, ok := e.scanTool(ctx, file)
	if !ok {
		return none, nil, errScanUnavail
	}
	res, err := e.runner().Run(ctx, bin, args, verifyOutCap, timeout)
	if errors.Is(err, context.DeadlineExceeded) {
		return none, nil, errVerifyTime
	}
	// Exit 2 is what a list entry that is gone gives (clamscan and clamdscan both report it as a line of its own); the lines decide, not the code.
	if err != nil || res.Truncated || res.ExitCode < 0 || res.ExitCode > 2 {
		return none, nil, errVerifyFailure
	}
	return parseConfirm(string(res.Stdout), want)
}

const infectedCount = "Infected files: "

// parseConfirm reads the output of the second run. It is strict on purpose: every line before the summary must be a FOUND line for a listed path or
// the tool's own message about a listed path that could not be read. Any other line (the path of a file the scanner found by itself, such as when a
// listed file was swapped for a directory, or the text of a name with a line break) fails the whole run, so nothing from it is believed. The count in
// the summary must match the lines that were taken. When a bad line starts with a listed path and a separator (a listed file that became a directory),
// that listed path is returned too, so that the caller can leave it out and ask again. Lines that cannot be traced are no reason not to ask again (a
// file name with a line break in the walked directory prints some of its text on a line of its own): nothing of this run is believed either way, and
// the second run is read as strictly as the first.
func parseConfirm(out string, want map[string]bool) (confirmResult, []string, error) {
	r := confirmResult{Found: map[string]string{}, Unreadable: map[string]bool{}}
	var culprits []string
	bad := func(line string) {
		for p := range want {
			if strings.HasPrefix(line, p+"/") {
				culprits = append(culprits, p)
				return
			}
		}
	}
	failed := false
	inSummary, count := false, -1
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if inSummary {
			if rest, ok := strings.CutPrefix(line, infectedCount); ok {
				n, err := strconv.Atoi(strings.TrimSpace(rest))
				if err != nil || count >= 0 {
					failed = true
				}
				count = n
			}
			continue
		}
		switch {
		case line == "":
		case line == summaryHeader:
			inSummary = true
		case strings.HasSuffix(line, " FOUND"):
			body := strings.TrimSuffix(line, " FOUND")
			ok := false
			// every name in the list is clean, so the longest prefix that is one of them, followed by ": ", is the file
			for i := len(body) - 2; i > 0; i-- {
				if body[i] == ':' && body[i+1] == ' ' && want[body[:i]] {
					if _, dup := r.Found[body[:i]]; dup {
						failed = true
					}
					r.Found[body[:i]], ok = clip(body[i+2:], maxThreat), true
					break
				}
			}
			if !ok {
				failed = true
				bad(line)
			}
		default:
			if p, ok := unreadablePath(line, want); ok {
				r.Unreadable[p] = true
			} else {
				failed = true
				bad(line)
			}
		}
	}
	if failed || !inSummary || count != len(r.Found) {
		if failed && len(culprits) > 0 {
			return confirmResult{Found: map[string]string{}, Unreadable: map[string]bool{}}, culprits, errVerifyFailure
		}
		return confirmResult{Found: map[string]string{}, Unreadable: map[string]bool{}}, nil, errVerifyFailure
	}
	return r, nil, nil
}

// unreadablePath reports the listed path the line is the scanner's note about, when it is one (clamscan: "WARNING: P: Can't access file", clamdscan:
// "ERROR: Can't access file P"). The path stays unverified.
func unreadablePath(line string, want map[string]bool) (string, bool) {
	if p, ok := strings.CutPrefix(line, "ERROR: Can't access file "); ok {
		return p, want[p]
	}
	if p, ok := strings.CutPrefix(line, "WARNING: "); ok {
		if p, ok = strings.CutSuffix(p, ": Can't access file"); ok {
			return p, want[p]
		}
	}
	return "", false
}

// VerifyTimeRanOut is the `verification` value when the time budget of the job was used up before the second run could finish: nothing is verified.
const VerifyTimeRanOut = "time_ran_out"

// verifyFindings checks the findings of a scan with a second run limited to what is left of the time budget (until). Findings it cannot confirm stay
// unverified; every finding stays in the list. It returns how the check went: "complete", "partial" (some candidates could not be listed or the
// list was cut), "failed" (the second run did not give an answer) or "time_ran_out" (no time was left for it).
func (e Engine) verifyFindings(ctx context.Context, findings []Finding, until time.Time) string {
	for i := range findings {
		findings[i].Unverified, findings[i].Verified, findings[i].SHA256 = true, false, ""
	}
	cands := map[string]candidate{}
	var paths []string
	partial := false
	for _, f := range findings {
		if time.Until(until) < verifyMinTime+5*time.Second {
			return VerifyTimeRanOut
		}
		if len(paths) >= maxVerifyPaths {
			partial = true
			break
		}
		if _, dup := cands[f.Path]; dup {
			continue
		}
		c, ok := listCandidate(f.Path)
		if !ok {
			partial = true
			continue
		}
		cands[f.Path] = c
		paths = append(paths, f.Path)
	}
	if len(paths) == 0 {
		if len(findings) == 0 {
			return ""
		}
		return "failed"
	}
	cr, err := e.confirmInfected(ctx, paths, until)
	infected := cr.Found
	if errors.Is(err, errVerifyTime) {
		return VerifyTimeRanOut
	}
	if err != nil {
		return "failed"
	}
	for i, f := range findings {
		sig, hit := infected[f.Path]
		c, listed := cands[f.Path]
		if !hit || !listed || !c.sameFile() {
			partial = true
			continue
		}
		findings[i].Unverified, findings[i].Verified, findings[i].SHA256, findings[i].Threat = false, true, c.sum, sig
	}
	if partial {
		return "partial"
	}
	return "complete"
}
