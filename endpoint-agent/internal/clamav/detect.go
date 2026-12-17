package clamav

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"rivetit-agent/internal/remote"
)

// Tools is where the ClamAV programs were found ("" = not found).
type Tools struct {
	Clamscan, Clamdscan, Freshclam, Clamd string
}

func (e Engine) searchDirs() []string {
	if len(e.Dirs) > 0 {
		return e.Dirs
	}
	if e.goos() == "windows" {
		var out []string
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if base := os.Getenv(env); base != "" {
				out = append(out, filepath.Join(base, "ClamAV"), filepath.Join(base, "ClamWin", "bin"), filepath.Join(base, "ClamAV-x64"))
			}
		}
		if len(out) == 0 {
			out = []string{`C:\Program Files\ClamAV`, `C:\Program Files\ClamWin\bin`, `C:\Program Files (x86)\ClamWin\bin`}
		}
		return out
	}
	return []string{"/usr/bin", "/usr/local/bin", "/usr/sbin", "/usr/local/sbin", "/opt/clamav/bin", "/opt/homebrew/bin"}
}

// FindTools looks for the programs in the fixed directories only.
func (e Engine) FindTools() Tools {
	ext := ""
	if e.goos() == "windows" {
		ext = ".exe"
	}
	find := func(name string) string {
		for _, d := range e.searchDirs() {
			p := filepath.Join(d, name+ext)
			if exists(p) {
				return p
			}
		}
		return ""
	}
	return Tools{Clamscan: find("clamscan"), Clamdscan: find("clamdscan"), Freshclam: find("freshclam"), Clamd: find("clamd")}
}

var versionRe = regexp.MustCompile(`^ClamAV ([0-9][0-9A-Za-z.+_-]{0,31})(?:/([0-9]{1,9})/(.{1,60}))?$`)

// ParseVersion reads `clamscan --version`: "ClamAV 1.0.5/27134/Tue Jan  9 07:25:58 2024". The date has no zone and is taken as UTC (so the
// signature age can be off by the machine's offset; it is a freshness indicator, not a timestamp).
func ParseVersion(out string) (version string, sigVersion int, sigAt *time.Time) {
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	m := versionRe.FindStringSubmatch(line)
	if m == nil {
		return "", 0, nil
	}
	version = m[1]
	if m[2] != "" {
		sigVersion, _ = strconv.Atoi(m[2])
	}
	if m[3] != "" {
		if t, err := time.Parse("Mon Jan _2 15:04:05 2006", strings.TrimSpace(m[3])); err == nil {
			t = t.UTC()
			sigAt = &t
		}
	}
	return version, sigVersion, sigAt
}

func (e Engine) systemctl() string {
	if e.Systemctl != "" {
		return e.Systemctl
	}
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if exists(p) {
			return p
		}
	}
	return ""
}

// unitState is the state of a systemd unit: active, inactive, failed, or unknown (no such unit, no systemd, any error).
func (e Engine) unitState(ctx context.Context, units ...string) string {
	sc := e.systemctl()
	if sc == "" || e.goos() != "linux" {
		return "unknown"
	}
	best := "unknown"
	for _, u := range units {
		res, err := e.runner().Run(ctx, sc, []string{"is-active", "--", u + ".service"}, 256, 10*time.Second)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(res.Stdout))
		switch s {
		case "active":
			return "active"
		case "inactive", "failed", "activating", "deactivating":
			if best == "unknown" || s == "failed" {
				best = s
			}
		}
	}
	return best
}

// Status is the document of clamav_status.
type Status struct {
	V                int        `json:"v"`
	OK               bool       `json:"ok"`
	Installed        bool       `json:"installed"`
	OS               string     `json:"os"`
	Version          string     `json:"version,omitempty"`
	SignatureVersion int        `json:"signature_version,omitempty"`
	SignaturesAt     string     `json:"signatures_at,omitempty"`
	Clamscan         bool       `json:"clamscan"`
	Clamdscan        bool       `json:"clamdscan"`
	Freshclam        bool       `json:"freshclam"`
	Clamd            bool       `json:"clamd"`
	ClamdService     string     `json:"clamd_service"`
	FreshclamService string     `json:"freshclam_service"`
	ServiceHealth    string     `json:"service_health"`
	CheckedAt        string     `json:"checked_at"`
	sigAt            *time.Time `json:"-"`
}

// Detect gathers the installation state. It never fails for "not installed": that is an answer.
func (e Engine) Detect(ctx context.Context) Status {
	st := Status{V: 1, OK: true, OS: e.goos(), ClamdService: "unknown", FreshclamService: "unknown", ServiceHealth: "unknown", CheckedAt: rfc3339(e.now())}
	t := e.FindTools()
	st.Clamscan, st.Clamdscan, st.Freshclam, st.Clamd = t.Clamscan != "", t.Clamdscan != "", t.Freshclam != "", t.Clamd != ""
	st.Installed = st.Clamscan || st.Clamdscan
	if !st.Installed {
		return st
	}
	bin := t.Clamscan
	if bin == "" {
		bin = t.Clamdscan
	}
	if res, err := e.runner().Run(ctx, bin, []string{"--version"}, 4096, 20*time.Second); err == nil && res.ExitCode == 0 {
		v, sv, at := ParseVersion(string(res.Stdout))
		st.Version, st.SignatureVersion = v, sv
		if at != nil {
			st.sigAt = at
			st.SignaturesAt = rfc3339(*at)
		}
	}
	st.ClamdService = e.unitState(ctx, "clamav-daemon", "clamd@scan", "clamd")
	st.FreshclamService = e.unitState(ctx, "clamav-freshclam", "freshclam")
	st.ServiceHealth = "ok"
	if st.ClamdService == "inactive" || st.ClamdService == "failed" || st.FreshclamService == "failed" {
		st.ServiceHealth = "degraded" // on-demand scans still work, the resident parts do not
	}
	return st
}

// Status is clamav_status (read only).
func (e Engine) Status(ctx context.Context, raw json.RawMessage, maxOut int) remote.Result {
	if _, err := ParseNoParams(raw); err != nil {
		return remote.Cannot(DetailInvalidParams)
	}
	if !e.supported() {
		return remote.Cannot(DetailUnsupported)
	}
	return ok(e.Detect(ctx), maxOut)
}

// ParseNoParams accepts only an absent, null or empty params object.
func ParseNoParams(raw json.RawMessage) (struct{}, error) {
	var in struct{}
	return in, strictDecode(raw, &in)
}
