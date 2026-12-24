package clamav

import (
	"bufio"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"rivetit-agent/internal/remote"
)

// Finding is one infected file reported by a scan.
type Finding struct {
	Path       string `json:"path"`
	Threat     string `json:"threat"`
	Unverified bool   `json:"unverified,omitempty"` // the line may have been forged by a file name that holds a line break
	// Verified is true only when the second run reported this file infected and it was still the same file (device, inode, hash). Never set together
	// with Unverified; the server counts a finding as confirmed only on this exact boolean.
	Verified bool   `json:"verified,omitempty"`
	SHA256   string `json:"sha256,omitempty"` // hash of the file read right after the scan; a quarantine job can state it to bind to this file
}

// ScanOut is the document of clamav_scan.
type ScanOut struct {
	V         int    `json:"v"`
	OK        bool   `json:"ok"`
	Scanner   string `json:"scanner"`
	Version   string `json:"version,omitempty"`
	Scanned   *int   `json:"scanned_files,omitempty"` // absent when the scanner does not say (clamdscan never does): not 0
	Infected  int    `json:"infected_files"`
	Errors    int    `json:"error_files"`
	Truncated bool   `json:"truncated"`
	Ambiguous bool   `json:"findings_ambiguous,omitempty"` // a file name held a line break: only the count is certain
	// Verification says how the second run went that confirms the findings: "complete" (every finding was confirmed), "partial" (some were not) or
	// "failed" (no answer; every finding stays unverified). Empty when there was nothing to confirm.
	Verification string    `json:"verification,omitempty"`
	StartedAt    string    `json:"started_at"`
	EndedAt      string    `json:"ended_at"`
	Findings     []Finding `json:"findings"`
}

const scanCap = 4 << 20

const summaryHeader = "----------- SCAN SUMMARY -----------"

// ParsedScan is what ParseScan read from the output of a scan.
type ParsedScan struct {
	Findings []Finding
	Scanned  int
	// Counted: the scanner stated the number of files (clamdscan does not); without it Scanned is 0 and means nothing.
	Counted  bool
	Infected int
	Errors   int
	// Ambiguous is set when the output cannot be read with certainty: a file name holding a line break can make one finding look like several.
	// Nothing is dropped then: every result line is listed, and those that cannot be trusted are marked Unverified.
	Ambiguous bool
}

// ParseScanOutput reads clamscan/clamdscan output (--infected --stdout): "<path>: <signature> FOUND" lines and the summary counters.
// A line that does not end in " FOUND" is never a finding. When the capture was cut, the last (possibly partial) line is ignored.
func ParseScanOutput(out string, cut bool) (findings []Finding, scanned, infected, errs int) {
	p := ParseScan(out, cut)
	return p.Findings, p.Scanned, p.Infected, p.Errors
}

// ParseScan is ParseScanOutput with the ambiguity information. The scanner prints a file name as it is, so a name that contains a line break could end
// in something that looks like another finding. A detection is never hidden because of that: every result line is reported. What cannot be trusted is
// marked, not removed: (1) a finding that follows a line that is neither a result nor part of the summary (the start of a split name), (2) every finding
// when the number of result lines is not the number the scanner's own summary states, (3) a finding whose path is not a clean absolute path (its
// characters are replaced by spaces). Counters come only from the last summary block. The server decides what to do with an unverified finding; the
// agent never quarantines one on its own, and a quarantine job still has to name the path (and may state the hash).
func ParseScan(out string, cut bool) ParsedScan {
	if cut {
		if i := strings.LastIndexByte(out, '\n'); i >= 0 {
			out = out[:i]
		} else {
			out = ""
		}
	}
	var res ParsedScan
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
			if j <= 0 {
				res.Ambiguous = true
				continue
			}
			path := body[:j]
			res.Findings = append(res.Findings, Finding{Path: clip(path, MaxPathBytes), Threat: clip(body[j+2:], maxThreat), Unverified: sawOrphan >= 0 || !absClean(path)})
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
				n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Scanned files:")))
				res.Scanned, res.Counted = n, err == nil
			case strings.HasPrefix(line, "Infected files:"):
				stated, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Infected files:")))
			}
		}
		res.Infected = stated
	}
	if stated >= 0 && found != stated {
		res.Ambiguous = true
		for i := range res.Findings {
			res.Findings[i].Unverified = true
		}
	}
	if sawOrphan >= 0 {
		res.Ambiguous = true
	}
	for _, f := range res.Findings {
		if f.Unverified {
			res.Ambiguous = true
		}
	}
	if res.Infected < len(res.Findings) && !(res.Ambiguous && stated >= 0) {
		res.Infected = len(res.Findings)
	}
	return res
}

// testVerifyDeadline replaces the end of the time budget for the second run (tests only).
var testVerifyDeadline func() time.Time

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
	// The job's time is shared: four fifths for the scan, the rest for the second run that confirms what it found.
	total := time.Duration(p.MaxMinutes) * time.Minute
	until := time.Now().Add(total)
	res, rerr := e.runner().Run(ctx, bin, args, scanCap, total/5*4)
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
		return remote.Fail(DetailScanError, map[string]any{"message": clip(scanErrorText(string(res.Stderr), string(res.Stdout)), maxDetail), "exit": res.ExitCode})
	}
	ps := ParseScan(string(res.Stdout), res.Truncated)
	findings, infected, errs := ps.Findings, ps.Infected, ps.Errors
	if res.ExitCode == 1 && infected == 0 {
		infected = 1 // the exit code says something was found even when the output was cut before the line
	}
	out := ScanOut{V: 1, OK: true, Scanner: name, Infected: infected, Errors: errs, Truncated: res.Truncated, Ambiguous: ps.Ambiguous, StartedAt: rfc3339(started), EndedAt: rfc3339(e.now()), Findings: findings}
	if ps.Counted {
		out.Scanned = &ps.Scanned
	}
	if len(out.Findings) > p.MaxFindings {
		out.Findings, out.Truncated = out.Findings[:p.MaxFindings], true
	}
	if testVerifyDeadline != nil {
		until = testVerifyDeadline()
	}
	out.Verification = e.verifyFindings(ctx, out.Findings, until)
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

// scanErrorText is what a failed scan says about itself. clamdscan states the cause ("ERROR: Could not connect to clamd ...") on stdout, with --stdout, while stderr
// only says that the walk was aborted; so the first line that starts with ERROR wins, from either stream.
func scanErrorText(stderr, stdout string) string {
	for _, s := range []string{stderr, stdout} {
		for _, l := range strings.Split(s, "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "ERROR: ") {
				return l
			}
		}
	}
	return firstLine(stderr, stdout)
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
