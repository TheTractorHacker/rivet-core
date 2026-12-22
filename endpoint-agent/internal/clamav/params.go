package clamav

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var errParams = errors.New(DetailInvalidParams)

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidID reports whether s is a quarantine id (32 lower-case hex characters).
func ValidID(s string) bool { return idRe.MatchString(s) }

// ScanParams are the validated parameters of clamav_scan.
type ScanParams struct {
	Paths       []string
	Recursive   bool
	MaxFindings int
	MaxMinutes  int
}

// QuarantineParams are the validated parameters of clamav_quarantine.
type QuarantineParams struct {
	Action string
	Path   string // quarantine only
	ID     string // restore and delete
	Threat string // quarantine only, informational
	SHA256 string // quarantine only, optional: the hash recorded at scan time (64 lower-case hex); a file with another hash is not moved
}

func strictDecode(raw json.RawMessage, into any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return errParams
	}
	return nil
}

// absClean reports whether p is an absolute path that is already in clean form: no NUL or control character, no "." or ".." element, no doubled
// separator, no trailing separator (except the root). It accepts POSIX paths and drive-letter paths (C:\x or C:/x). A path that needs cleaning is
// refused rather than cleaned, so what the server signed is exactly what the agent uses.
func absClean(p string) bool {
	if p == "" || len(p) > MaxPathBytes {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if strings.HasPrefix(p, "/") {
		return path.Clean(p) == p && !strings.HasPrefix(p, "//")
	}
	if len(p) >= 3 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && (p[2] == '\\' || p[2] == '/') {
		rest := strings.ReplaceAll(p[2:], "\\", "/")
		return path.Clean(rest) == rest || rest == "/"
	}
	return false
}

// ParseScanParams validates clamav_scan parameters: {"paths":["/home"],"recursive":true,"max_findings":200,"max_minutes":60}.
func ParseScanParams(raw json.RawMessage) (ScanParams, error) {
	var in struct {
		Paths       string `json:"paths"`
		Recursive   *bool  `json:"recursive"`
		MaxFindings *int   `json:"max_findings"`
		MaxMinutes  *int   `json:"max_minutes"`
	}
	if err := strictDecode(raw, &in); err != nil {
		return ScanParams{}, err
	}
	p := ScanParams{Recursive: true, MaxFindings: DefaultMaxFindings, MaxMinutes: DefaultMaxMinutes}
	// The server's job parameters are flat scalars, so the paths travel as one string, one path per line (a path never holds a line break).
	list := strings.Split(in.Paths, "\n")
	if in.Paths == "" || len(in.Paths) > MaxPathsBytes || len(list) > MaxPaths {
		return p, errParams
	}
	seen := map[string]bool{}
	for _, s := range list {
		if !absClean(s) || seen[s] {
			return p, errParams
		}
		seen[s] = true
		p.Paths = append(p.Paths, s)
	}
	if in.Recursive != nil {
		p.Recursive = *in.Recursive
	}
	if in.MaxFindings != nil {
		if *in.MaxFindings < 1 || *in.MaxFindings > MaxMaxFindings {
			return p, errParams
		}
		p.MaxFindings = *in.MaxFindings
	}
	if in.MaxMinutes != nil {
		if *in.MaxMinutes < 1 || *in.MaxMinutes > MaxMaxMinutes {
			return p, errParams
		}
		p.MaxMinutes = *in.MaxMinutes
	}
	return p, nil
}

// ParseQuarantineParams validates clamav_quarantine parameters. There is no destination parameter: a file is restored only to where it came from.
func ParseQuarantineParams(raw json.RawMessage) (QuarantineParams, error) {
	var in struct {
		Action string `json:"action"`
		Path   string `json:"path"`
		ID     string `json:"id"`
		Threat string `json:"threat"`
		SHA256 string `json:"sha256"`
	}
	if err := strictDecode(raw, &in); err != nil {
		return QuarantineParams{}, err
	}
	q := QuarantineParams{Action: in.Action}
	switch in.Action {
	case ActQuarantine:
		if !absClean(in.Path) || in.ID != "" || filepath.Base(in.Path) == "" || len(in.Threat) > maxThreat || (in.SHA256 != "" && !validSum(in.SHA256)) {
			return q, errParams
		}
		q.Path, q.Threat, q.SHA256 = in.Path, clip(in.Threat, maxThreat), in.SHA256
	case ActRestore, ActDelete:
		if !ValidID(in.ID) || in.Path != "" || in.Threat != "" || in.SHA256 != "" {
			return q, errParams
		}
		q.ID = in.ID
	case ActList:
		if in.Path != "" || in.ID != "" || in.Threat != "" || in.SHA256 != "" {
			return q, errParams
		}
	default:
		return q, errParams
	}
	return q, nil
}

// clip cuts s to at most n bytes on a rune boundary and replaces control characters by spaces.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
