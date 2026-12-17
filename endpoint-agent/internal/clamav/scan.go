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
	Path   string `json:"path"`
	Threat string `json:"threat"`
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
	StartedAt string    `json:"started_at"`
	EndedAt   string    `json:"ended_at"`
	Findings  []Finding `json:"findings"`
}

const scanCap = 4 << 20

// ParseScanOutput reads clamscan/clamdscan output (--infected --stdout): "<path>: <signature> FOUND" lines and the summary counters.
// A line that does not end in " FOUND" is never a finding. When the capture was cut, the last (possibly partial) line is ignored.
func ParseScanOutput(out string, cut bool) (findings []Finding, scanned, infected, errs int) {
	if cut {
		if i := strings.LastIndexByte(out, '\n'); i >= 0 {
			out = out[:i]
		} else {
			out = ""
		}
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.HasSuffix(line, " FOUND"):
			body := strings.TrimSuffix(line, " FOUND")
			i := strings.LastIndex(body, ": ")
			if i <= 0 {
				continue
			}
			findings = append(findings, Finding{Path: clip(body[:i], MaxPathBytes), Threat: clip(body[i+2:], maxThreat)})
		case strings.HasSuffix(line, " ERROR"):
			errs++
		case strings.HasPrefix(line, "Scanned files:"):
			scanned, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Scanned files:")))
		case strings.HasPrefix(line, "Infected files:"):
			infected, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Infected files:")))
		}
	}
	if infected < len(findings) {
		infected = len(findings)
	}
	return findings, scanned, infected, errs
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
	findings, scanned, infected, errs := ParseScanOutput(string(res.Stdout), res.Truncated)
	if res.ExitCode == 1 && infected == 0 {
		infected = 1 // the exit code says something was found even when the output was cut before the line
	}
	out := ScanOut{V: 1, OK: true, Scanner: name, Scanned: scanned, Infected: infected, Errors: errs, Truncated: res.Truncated, StartedAt: rfc3339(started), EndedAt: rfc3339(e.now()), Findings: findings}
	if len(out.Findings) > p.MaxFindings {
		out.Findings, out.Truncated = out.Findings[:p.MaxFindings], true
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
