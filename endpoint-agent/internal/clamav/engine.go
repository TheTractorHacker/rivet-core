package clamav

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"rivetit-agent/internal/remote"
)

// Engine implements the three jobs. The zero value, with StateDir set, is the production engine for the running OS.
type Engine struct {
	GOOS     string           // "" = runtime.GOOS
	R        remote.Runner    // nil = remote.ExecRunner{}
	Now      func() time.Time // nil = time.Now
	StateDir string           // the agent's state directory; the quarantine lives in StateDir/quarantine
	// Dirs are the directories searched for the ClamAV programs (never the PATH of the environment). Empty = the fixed defaults of the OS.
	Dirs []string
	// Systemctl is the absolute path of systemctl (Linux). Empty = /usr/bin/systemctl or /bin/systemctl, whichever exists.
	Systemctl string
}

var (
	scanMu       sync.Mutex // one scan at a time on a machine
	quarantineMu sync.Mutex
)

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

// Handlers returns the job handlers by job type for the executor.
func (e Engine) Handlers() map[string]remote.Handler {
	return map[string]remote.Handler{JobStatus: e.Status, JobScan: e.Scan, JobQuarantine: e.Quarantine}
}

func (e Engine) supported() bool {
	g := e.goos()
	return g == "linux" || g == "windows"
}

func (e Engine) quarantineDir() string { return filepath.Join(e.StateDir, "quarantine") }

func ok(v any, maxOut int) remote.Result {
	b, err := json.Marshal(v)
	if err != nil || len(b) > maxOut {
		return remote.Fail("output_cap_too_small", nil)
	}
	return remote.Result{OK: true, Output: string(b)}
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func exists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}
