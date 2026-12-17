package secconfig

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The reload hook is a closed allowlist: for each file exactly the service that reads it, restarted with the platform's service manager. clamd and
// freshclam read their configuration only at start (a `clamdscan --reload` re-reads the signature databases, not clamd.conf), so a restart is the
// documented way to apply a change. There is no command, argument or service name from the job.
var linuxUnits = map[string][]string{
	FileClamd:     {"clamav-daemon", "clamd@scan", "clamd"},
	FileFreshclam: {"clamav-freshclam", "freshclam"},
}

var windowsServices = map[string][]string{
	FileClamd:     {"clamd", "ClamD"},
	FileFreshclam: {"freshclam", "FreshClam", "ClamAV FreshClam"},
}

func (e Engine) systemctl() string {
	if e.Systemctl != "" {
		return e.Systemctl
	}
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func (e Engine) sc() string {
	if e.ScExe != "" {
		return e.ScExe
	}
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "sc.exe")
}

func (e Engine) sleep(ctx context.Context, d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// service names the service manager entry of the file's program, or "" (the manager is missing or knows none of the allowed names).
func (e Engine) service(ctx context.Context, file string) string {
	if e.goos() == "windows" {
		for _, n := range windowsServices[file] {
			res, err := e.runner().Run(ctx, e.sc(), []string{"query", n}, 4096, 15*time.Second)
			if err == nil && res.ExitCode == 0 {
				return n
			}
		}
		return ""
	}
	sc := e.systemctl()
	if sc == "" {
		return ""
	}
	for _, u := range linuxUnits[file] {
		res, err := e.runner().Run(ctx, sc, []string{"is-active", "--", u + ".service"}, 256, 10*time.Second)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(res.Stdout)) {
		case "active", "inactive", "failed", "activating", "deactivating":
			return u
		}
	}
	return ""
}

// restart restarts the service; ok is false when it could not be done.
func (e Engine) restart(ctx context.Context, file, svc string) bool {
	_ = file
	if svc == "" {
		return false
	}
	if e.goos() == "windows" {
		_, _ = e.runner().Run(ctx, e.sc(), []string{"stop", svc}, 4096, 30*time.Second) // already stopped is fine
		for i := 0; i < 10; i++ {
			if res, err := e.runner().Run(ctx, e.sc(), []string{"query", svc}, 4096, 15*time.Second); err == nil && strings.Contains(string(res.Stdout), "STOPPED") {
				break
			}
			e.sleep(ctx, time.Second)
		}
		res, err := e.runner().Run(ctx, e.sc(), []string{"start", svc}, 4096, 120*time.Second)
		return err == nil && res.ExitCode == 0
	}
	res, err := e.runner().Run(ctx, e.systemctl(), []string{"restart", "--", svc + ".service"}, 4096, 180*time.Second)
	return err == nil && res.ExitCode == 0
}

// healthy polls the service state for a short while after a restart.
func (e Engine) healthy(ctx context.Context, svc string) bool {
	if svc == "" {
		return false
	}
	for i := 0; i < 10; i++ {
		if e.goos() == "windows" {
			if res, err := e.runner().Run(ctx, e.sc(), []string{"query", svc}, 4096, 15*time.Second); err == nil && strings.Contains(string(res.Stdout), "RUNNING") {
				return true
			}
		} else if res, err := e.runner().Run(ctx, e.systemctl(), []string{"is-active", "--", svc + ".service"}, 256, 10*time.Second); err == nil && strings.TrimSpace(string(res.Stdout)) == "active" {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		e.sleep(ctx, 2*time.Second)
	}
	return false
}
