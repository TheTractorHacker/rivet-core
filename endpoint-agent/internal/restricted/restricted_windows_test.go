//go:build windows

package restricted

// EXEC-B1-2: Windows-only tests. Windows-unverified: compiled (GOOS=windows go test -c), never run here. The Windows verification plan runs them
// on a real machine; the ones that change the machine (create the account, run a job) need an elevated SYSTEM context and are opt-in through
// RIVET_WINDOWS_RESTRICTED_TEST=1.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/store"
)

func TestTheWindowsContextIsOffUnlessTheFlagIsOn(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Skip(err)
	}
	if New(Options{Store: st}) != nil {
		t.Fatal("restricted context present with windows_exec_contexts off")
	}
	if New(Options{WindowsEnabled: true}) != nil {
		t.Fatal("restricted context present without a store for its password")
	}
	if New(Options{WindowsEnabled: true, Store: st}) == nil {
		t.Fatal("no restricted context with the flag on")
	}
}

func TestTheAgentDirectoriesAreDeniedToTheAccount(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "RivetIT", "Agent"))
	if err != nil {
		t.Skip(err)
	}
	w := &Windows{Store: st}
	dirs := strings.Join(w.protectedDirs(), "|")
	exe, _ := os.Executable()
	for _, want := range []string{filepath.Dir(exe), st.Dir, filepath.Dir(st.Dir)} {
		if !strings.Contains(dirs, want) {
			t.Errorf("%s is not denied to the account: %s", want, dirs)
		}
	}
}

// TestWindowsRestrictedJobEndToEnd creates RivetRestricted and runs a job as it. Opt-in, on a disposable Windows machine, as SYSTEM
// (psexec -s): RIVET_WINDOWS_RESTRICTED_TEST=1.
func TestWindowsRestrictedJobEndToEnd(t *testing.T) {
	if os.Getenv("RIVET_WINDOWS_RESTRICTED_TEST") != "1" {
		t.Skip("opt-in: RIVET_WINDOWS_RESTRICTED_TEST=1 on a disposable machine, as SYSTEM")
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{WindowsEnabled: true, Store: st})
	if err := r.Available(); err != nil {
		t.Fatal(err)
	}
	l, err := r.Begin(context.Background(), api.Job{JobID: "w1", ExecutionContext: Context})
	if err != nil {
		t.Fatal(err)
	}
	defer l.End()
	sc, err := jobs.BuildJobCommandIn(l.Dir, jobs.TypePowerShell, "whoami; whoami /priv; [Environment]::CurrentDirectory; Get-Content \"$env:ProgramData\\RivetIT\\Agent\\config.json\"", nil)
	if err != nil {
		t.Fatal(err)
	}
	res := jobs.RunBounded(context.Background(), jobs.ExecSpec{Name: sc.Name, Args: sc.Args, Env: sc.Env, Timeout: 60e9, MaxOutput: 65536,
		Dir: l.Dir, BaseEnv: l.Env, Prepare: l.Prepare, KillTreeOnExit: true, RequireContainer: true})
	t.Logf("%+v\n%s", res, res.Output)
	if !strings.Contains(strings.ToLower(res.Output), strings.ToLower(WindowsUser)) {
		t.Fatal("the job did not run as the restricted account")
	}
	if strings.Contains(res.Output, "server_url") {
		t.Fatal("the restricted account read the agent's config.json")
	}
}

// Red team 2026-12-06 (core-agent Info; Windows-unverified, compiled only): the account's grant on the agent's window station and desktop never includes the
// rights that reach what SYSTEM processes do there (clipboard, hooks, journal, desktop switching) nor the right to change the object's DACL or owner.
func TestWindowStationGrantIsMinimal(t *testing.T) {
	const (
		winstaClipboard, winstaExit, winstaWriteAttrs, winstaCreateDesktop, winstaReadScreen = 0x4, 0x40, 0x10, 0x8, 0x200
		deskHook, deskJournalRecord, deskJournalPlayback, deskSwitch                         = 0x8, 0x10, 0x20, 0x100
		deleteRight, writeDAC, writeOwner                                                    = 0x10000, 0x40000, 0x80000
	)
	if winstaAccess&(winstaClipboard|winstaExit|winstaWriteAttrs|winstaCreateDesktop|winstaReadScreen) != 0 {
		t.Errorf("window station mask %#x grants more than user32 initialisation needs", winstaAccess)
	}
	if desktopAccess&(deskHook|deskJournalRecord|deskJournalPlayback|deskSwitch) != 0 {
		t.Errorf("desktop mask %#x grants hooks, journal or desktop switching", desktopAccess)
	}
	if (readControl|winstaAccess|desktopAccess)&(deleteRight|writeDAC|writeOwner) != 0 {
		t.Errorf("the grant includes DELETE, WRITE_DAC or WRITE_OWNER")
	}
}
