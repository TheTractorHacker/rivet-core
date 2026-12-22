package secconfig

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"rivetit-agent/internal/remote"
)

// Engine implements the two jobs. The zero value, with StateDir set, is the production engine for the running OS.
type Engine struct {
	GOOS     string           // "" = runtime.GOOS
	R        remote.Runner    // nil = remote.ExecRunner{}
	Now      func() time.Time // nil = time.Now
	StateDir string           // the agent's state directory; backups and the applied record live in StateDir/secconfig (mode 0700)
	// Targets overrides the closed list of paths per logical file (tests only; production leaves it nil).
	Targets map[string][]string
	// TrustAnyOwner skips the root-ownership and ancestor-permission checks (tests only).
	TrustAnyOwner bool
	// Systemctl and ScExe override the service manager programs (tests only).
	Systemctl string
	ScExe     string
	// Sleep replaces the wait between health polls (tests only).
	Sleep func(time.Duration)
}

var applyMu sync.Mutex // one configuration change at a time on a machine

func (e Engine) goos() string {
	if e.GOOS == "" {
		return runtime.GOOS
	}
	return e.GOOS
}

func (e Engine) runner() remote.Runner {
	if e.R == nil {
		return remote.ExecRunner{}
	}
	return e.R
}

func (e Engine) now() time.Time {
	if e.Now == nil {
		return time.Now().UTC()
	}
	return e.Now().UTC()
}

func (e Engine) supported() bool {
	g := e.goos()
	return g == "linux" || g == "windows"
}

// Handlers returns the job handlers by job type for the executor.
func (e Engine) Handlers() map[string]remote.Handler {
	return map[string]remote.Handler{JobApply: e.Apply, JobHash: e.Hash}
}

func (e Engine) dir() string { return filepath.Join(e.StateDir, "secconfig") }

// ---- the applied record: what Rivet last wrote and verified per file, so the effective hash can name the revision

type appliedEntry struct {
	Revision string `json:"revision"`
	SHA256   string `json:"sha256"`
	At       string `json:"at"`
}

func (e Engine) appliedPath() string { return filepath.Join(e.dir(), "applied.json") }

func (e Engine) loadApplied() map[string]appliedEntry {
	m := map[string]appliedEntry{}
	b, err := os.ReadFile(e.appliedPath())
	if err != nil || len(b) > 64<<10 || json.Unmarshal(b, &m) != nil {
		return map[string]appliedEntry{}
	}
	return m
}

func (e Engine) saveApplied(file string, ent appliedEntry) error {
	m := e.loadApplied()
	m[file] = ent
	b, _ := json.Marshal(m)
	if err := privateDir(e.dir()); err != nil {
		return err
	}
	return writeAtomic(e.appliedPath(), b, 0o600, nil)
}

// effective is the hash reported for drift detection: the revision's hash while the file is byte for byte what Rivet last verified, otherwise the file's
// own SHA-256 (which the server sees as different from every revision).
func (e Engine) effective(file, fileSHA string) (hash, revision string) {
	if a, ok := e.loadApplied()[file]; ok && a.SHA256 == fileSHA && hexRe.MatchString(a.Revision) {
		return a.Revision, a.Revision
	}
	return fileSHA, ""
}

// ---- backups

func (e Engine) backup(file string, data []byte) (string, error) {
	d := filepath.Join(e.dir(), "backups")
	if err := privateDir(e.dir()); err != nil {
		return "", err
	}
	if err := privateDir(d); err != nil {
		return "", err
	}
	name := file + "." + e.now().Format("20060102T150405.000000000Z") + ".bak"
	p := filepath.Join(d, name)
	if err := writeAtomic(p, data, 0o600, nil); err != nil {
		return "", err
	}
	// keep the newest few per file
	ents, _ := os.ReadDir(d)
	var mine []string
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), file+".") && strings.HasSuffix(en.Name(), ".bak") {
			mine = append(mine, en.Name())
		}
	}
	sort.Strings(mine)
	for len(mine) > backupsPerFile {
		_ = os.Remove(filepath.Join(d, mine[0]))
		mine = mine[1:]
	}
	return name, nil
}

// ---- report

// Report is the output document of both jobs. It never holds a file body.
type Report struct {
	V             int      `json:"v"`
	OK            bool     `json:"ok"`
	Provider      string   `json:"provider"`
	File          string   `json:"file"`
	OS            string   `json:"os"`
	Revision      string   `json:"revision,omitempty"`
	States        []string `json:"states,omitempty"`
	EffectiveHash string   `json:"effective_hash,omitempty"`
	FileSHA256    string   `json:"file_sha256,omitempty"`
	Present       bool     `json:"present"`
	Healthy       bool     `json:"healthy"`
	RolledBack    bool     `json:"rolled_back"`
	RestoredHash  string   `json:"restored_hash,omitempty"`
	Backup        string   `json:"backup,omitempty"`
	Preserved     []string `json:"preserved,omitempty"` // privilege-dropping directives carried over from the replaced file
	Detail        string   `json:"detail,omitempty"`
	At            string   `json:"at"`
}

func (r *Report) state(s string) { r.States = append(r.States, s) }

func (e Engine) result(r *Report, maxOut int) remote.Result {
	r.V, r.At = 1, e.now().Format(time.RFC3339)
	b, err := json.Marshal(r)
	if err != nil || (maxOut > 0 && len(b) > maxOut) {
		return remote.Fail("output_cap_too_small", nil)
	}
	return remote.Result{OK: r.OK, Detail: r.Detail, Output: string(b)}
}

// ---- sec_config_hash

// Hash is sec_config_hash (read only): the effective hash of one managed file.
func (e Engine) Hash(ctx context.Context, raw json.RawMessage, maxOut int) remote.Result {
	p, err := ParseHashParams(raw)
	if err != nil {
		return remote.Cannot(DetailInvalidParams)
	}
	if !e.supported() {
		return remote.Cannot(DetailUnsupported)
	}
	if p.OS != e.goos() {
		return remote.Cannot(DetailOSMismatch)
	}
	rep := &Report{Provider: p.Provider, File: p.File, OS: p.OS}
	t, why := e.resolve(p.File)
	if why == DetailNotInstalled {
		rep.OK = true // an absent file is an answer, not a failure
		return e.result(rep, maxOut)
	}
	if why != "" {
		rep.Detail = why
		return e.result(rep, maxOut)
	}
	rep.OK, rep.Present, rep.FileSHA256 = true, true, SumHex(t.Data)
	rep.EffectiveHash, rep.Revision = e.effective(p.File, rep.FileSHA256)
	return e.result(rep, maxOut)
}
