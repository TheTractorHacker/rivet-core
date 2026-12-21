package clamav

import (
	"bufio"
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"rivetit-agent/internal/remote"
)

// Finding is one infected file reported by a scan.
type Finding struct {
	Path   string `json:"path"`
	Threat string `json:"threat"`
	SHA256 string `json:"sha256,omitempty"` // hash of the file read right after the scan; a quarantine job can state it to bind to this file
}

// ScanOut is the document of clamav_scan.
type ScanOut struct {
	V         int       `json:"v"`
	OK        bool      `json:"ok"`
	Scanner   string    `json:"scanner"`
	Version   string    `json:"version,omitempty"`
	Scanned   int       `json:"scanned_files"`
	Infected  int       `json:"infected_files"`
	Errors    int       `json:"error_files"`
	Truncated bool      `json:"truncated"`
	Ambiguous bool      `json:"findings_ambiguous,omitempty"` // a file name held a line break: only the count is certain
	StartedAt string    `json:"started_at"`
	EndedAt   string    `json:"ended_at"`
	Findings  []Finding `json:"findings"`
}

const scanCap = 4 << 20

const summaryHeader = "----------- SCAN SUMMARY -----------"

// ParsedScan is what ParseScan could trust in the output of a scan.
type ParsedScan struct {
	Findings []Finding
	Scanned  int
	Infected int
	Errors   int
	// Ambiguous is set when the output cannot be read with certainty: a file name holding a line break can make one finding look like several, so
	// the counts of the scanner's own summary are used and the listed findings are cut back to those that cannot have been forged.
	Ambiguous bool
}

// ParseScanOutput reads clamscan/clamdscan output (--infected --stdout): "<path>: <signature> FOUND" lines and the summary counters.
// A line that does not end in " FOUND" is never a finding. When the capture was cut, the last (possibly partial) line is ignored.
func ParseScanOutput(out string, cut bool) (findings []Finding, scanned, infected, errs int) {
	p := ParseScan(out, cut)
	return p.Findings, p.Scanned, p.Infected, p.Errors
}

// ParseScan is ParseScanOutput with the ambiguity flag. The scanner prints a file name as it is, so a name that contains a line break could end in
// something that looks like another finding. The parser therefore (1) takes the counters only from the scanner's own summary block, the last one in
// the output, (2) treats a line that is neither a result nor part of the summary as the start of a split name and trusts nothing after it, (3) trusts
// no finding at all when the number of result lines is not the number the summary states, and (4) accepts only a clean absolute path. Detections that
// cannot be listed are still counted, so the device is reported as infected.
func ParseScan(out string, cut bool) ParsedScan {
	if cut {
		if i := strings.LastIndexByte(out, '\n'); i >= 0 {
			out = out[:i]
		} else {
			out = ""
		}
	}
	var res ParsedScan
	var cands []Finding
	summary := -1 // index of the line after the last summary header
	sawOrphan := -1
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		lines = append(lines, strings.TrimRight(sc.Text(), "\r"))
	}
	for i, line := range lines {
		if line == summaryHeader {
			summary = i + 1
		}
	}
	end := len(lines)
	if summary >= 0 {
		end = summary - 1
	}
	found := 0
	for i, line := range lines[:end] {
		switch {
		case strings.HasSuffix(line, " FOUND"):
			found++
			body := strings.TrimSuffix(line, " FOUND")
			j := strings.LastIndex(body, ": ")
			if j <= 0 || (sawOrphan >= 0) {
				continue
			}
			if path := body[:j]; absClean(path) {
				cands = append(cands, Finding{Path: path, Threat: clip(body[j+2:], maxThreat)})
			}
		case strings.HasSuffix(line, " ERROR"):
			res.Errors++
		case line == "" || strings.HasPrefix(line, "WARNING: "):
		default:
			if sawOrphan < 0 {
				sawOrphan = i
			}
		}
	}
	stated := -1
	if summary >= 0 {
		for _, line := range lines[summary:] {
			switch {
			case strings.HasPrefix(line, "Scanned files:"):
				res.Scanned, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Scanned files:")))
			case strings.HasPrefix(line, "Infected files:"):
				stated, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Infected files:")))
			}
		}
		res.Infected = stated
	}
	switch {
	case stated >= 0 && found != stated:
		res.Ambiguous, cands = true, nil
	case sawOrphan >= 0:
		res.Ambiguous = true
	}
	// a finding whose path was not clean (control characters, a relative or odd name) is not listed, but it was counted
	res.Findings = cands
	if res.Infected < found && !res.Ambiguous {
		res.Infected = found
	}
	if res.Infected < len(res.Findings) {
		res.Infected = len(res.Findings)
	}
	return res
}

// Scan is clamav_scan: scan the listed paths, report, change nothing.
func (e Engine) Scan(ctx context.Context, raw json.RawMessage, maxOut int) remote.Result {
	p, err := ParseScanParams(raw)
	if err != nil {
		return remote.Cannot(DetailInvalidParams)
	}
	if !e.supported() {
		return remote.Cannot(DetailUnsupported)
	}
	t := e.FindTools()
	if t.Clamscan == "" && t.Clamdscan == "" {
		return remote.Cannot(DetailNotInstalled)
	}
	if !scanMu.TryLock() {
		return remote.Fail(DetailBusy, nil)
	}
	defer scanMu.Unlock()

	bin, name := t.Clamscan, "clamscan"
	args := []string{"--infected", "--stdout", "--follow-dir-symlinks=0", "--follow-file-symlinks=0"}
	// The daemon is used when it is up and the scan is recursive (clamdscan has no non-recursive mode).
	if t.Clamdscan != "" && p.Recursive && e.unitState(ctx, "clamav-daemon", "clamd@scan", "clamd") == "active" {
		bin, name = t.Clamdscan, "clamdscan"
		args = []string{"--infected", "--stdout", "--fdpass"}
	} else if bin == "" {
		bin, name = t.Clamdscan, "clamdscan"
		args = []string{"--infected", "--stdout", "--fdpass"}
	} else if p.Recursive {
		args = append(args, "--recursive")
	}
	args = append(args, p.Paths...)

	started := e.now()
	res, rerr := e.runner().Run(ctx, bin, args, scanCap, time.Duration(p.MaxMinutes)*time.Minute)
	if rerr != nil {
		if ctx.Err() != nil {
			return remote.Fail("cancelled", nil)
		}
		if rerr == context.DeadlineExceeded {
			return remote.Fail("timeout", nil)
		}
		return remote.Fail(DetailScanError, map[string]any{"message": clip(rerr.Error(), maxDetail)})
	}
	if res.ExitCode != 0 && res.ExitCode != 1 {
		return remote.Fail(DetailScanError, map[string]any{"message": clip(firstLine(string(res.Stderr), string(res.Stdout)), maxDetail), "exit": res.ExitCode})
	}
	ps := ParseScan(string(res.Stdout), res.Truncated)
	findings, scanned, infected, errs := ps.Findings, ps.Scanned, ps.Infected, ps.Errors
	if res.ExitCode == 1 && infected == 0 {
		infected = 1 // the exit code says something was found even when the output was cut before the line
	}
	out := ScanOut{V: 1, OK: true, Scanner: name, Scanned: scanned, Infected: infected, Errors: errs, Truncated: res.Truncated, Ambiguous: ps.Ambiguous, StartedAt: rfc3339(started), EndedAt: rfc3339(e.now()), Findings: findings}
	if len(out.Findings) > p.MaxFindings {
		out.Findings, out.Truncated = out.Findings[:p.MaxFindings], true
	}
	for i := range out.Findings {
		out.Findings[i].SHA256 = hashForFinding(out.Findings[i].Path)
	}
	if out.Findings == nil {
		out.Findings = []Finding{}
	}
	doc, fits := remote.FitList(len(out.Findings), out.Truncated, maxOut, func(n int, tr bool) string {
		o := out
		o.Findings, o.Truncated = out.Findings[:n], tr
		b, _ := json.Marshal(o)
		return string(b)
	})
	if !fits {
		return remote.Fail("output_cap_too_small", nil)
	}
	return remote.Result{OK: true, Output: doc}
}

func firstLine(parts ...string) string {
	for _, s := range parts {
		for _, l := range strings.Split(s, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				return l
			}
		}
	}
	return ""
}

const maxFindingHashBytes = 256 << 20

// hashForFinding reads the file a finding names, without following a link in its path, and returns its SHA-256 (or "" when that is not possible).
// It never changes anything. A quarantine job that states this hash moves only that content.
func hashForFinding(path string) string {
	pd, err := openSecureDir(filepath.Dir(path))
	if err != nil {
		return ""
	}
	defer pd.Close()
	h, err := pd.openRegular(filepath.Base(path))
	if err != nil {
		return ""
	}
	defer h.Close()
	if h.meta.Size > maxFindingHashBytes {
		return ""
	}
	sum, err := hashHeld(h)
	if err != nil {
		return ""
	}
	return sum
}
