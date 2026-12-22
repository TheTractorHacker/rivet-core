package clamav

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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

// confirmInfected scans the given paths (clean absolute paths, one per line of a private list file) in one run and returns, for each that was reported
// infected, the signature name. An error means the answer is not known: the tool is missing, the run failed or timed out, or the output was cut.
func (e Engine) confirmInfected(ctx context.Context, paths []string, timeout time.Duration) (map[string]string, error) {
	if len(paths) == 0 {
		return map[string]string{}, nil
	}
	if len(paths) > maxVerifyPaths {
		return nil, errVerifyFailure
	}
	var list strings.Builder
	want := make(map[string]bool, len(paths))
	for _, p := range paths {
		if !absClean(p) {
			return nil, errPathNotClean
		}
		list.WriteString(p)
		list.WriteByte('\n')
		want[p] = true
	}
	if list.Len() > maxVerifyList || timeout < verifyMinTime {
		return nil, errVerifyFailure
	}
	dir, err := os.MkdirTemp("", "rivet-scan-")
	if err != nil {
		return nil, errVerifyFailure
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "files")
	if err := os.WriteFile(file, []byte(list.String()), 0o600); err != nil {
		return nil, errVerifyFailure
	}
	bin, args, ok := e.scanTool(ctx, file)
	if !ok {
		return nil, errScanUnavail
	}
	res, err := e.runner().Run(ctx, bin, args, verifyOutCap, timeout)
	if err != nil || res.Truncated || (res.ExitCode != 0 && res.ExitCode != 1) {
		return nil, errVerifyFailure
	}
	found := map[string]string{}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		body, isFound := strings.CutSuffix(strings.TrimRight(line, "\r"), " FOUND")
		if !isFound {
			continue
		}
		// every name in the list is clean, so the longest prefix that is one of them, followed by ": ", is the file
		for i := len(body) - 2; i > 0; i-- {
			if body[i] == ':' && body[i+1] == ' ' && want[body[:i]] {
				found[body[:i]] = clip(body[i+2:], maxThreat)
				break
			}
		}
	}
	return found, nil
}

// verifyFindings checks the findings of a scan with a second run limited to what is left of the time budget (until). Findings it cannot confirm stay
// unverified; every finding stays in the list. It returns how the check went: "complete", "partial" (some candidates could not be listed or the
// list was cut) or "failed" (the second run did not give an answer).
func (e Engine) verifyFindings(ctx context.Context, findings []Finding, until time.Time) string {
	for i := range findings {
		findings[i].Unverified = true
		findings[i].SHA256 = ""
	}
	cands := map[string]candidate{}
	var paths []string
	partial := false
	for _, f := range findings {
		if len(paths) >= maxVerifyPaths || time.Until(until) < verifyMinTime+5*time.Second {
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
	infected, err := e.confirmInfected(ctx, paths, time.Until(until))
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
		findings[i].Unverified, findings[i].SHA256, findings[i].Threat = false, c.sum, sig
	}
	if partial {
		return "partial"
	}
	return "complete"
}
