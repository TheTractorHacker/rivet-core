//go:build windows

package jobs

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Real Windows PowerShell: a script that does not fit the command line behaves like a short one.
func TestPowerShellRunsLongScripts(t *testing.T) {
	long := "# " + strings.Repeat("😀", 9000) + "\r\n"
	huge := strings.Repeat("$x = 'é😀'\r\n", 7000)
	for name, c := range map[string]struct {
		script, params, out string
		code                int
	}{
		"one long line":          {"$t = '" + strings.Repeat("ä", 11500) + "'; Write-Output $t.Length", "", "11500", 0},
		"non-ASCII and params":   {long + "Write-Output \"$name $n é😀\"", `{"name":"José","n":7}`, "José 7 é😀", 0},
		"several variables":      {huge + "Write-Output $x.Length", "", "3", 0},
		"exit code":              {long + "exit 7", "", "", 7},
		"an error ends it":       {long + "throw 'broken'", "", "broken", 1},
		"the last command fails": {long + "cmd /c exit 3", "", "", 1},
		"short: the same":        {"cmd /c exit 3", "", "", 1},
		"ends in a comment":      {long + "Write-Output ok # done", "", "ok", 0},
		"ends in a continuation": {long + "Write-Output ok `", "", "ok", 0},
		"not left for children":  {long + "Write-Output \"left: $(@(Get-ChildItem Env:RIVETIT_JOB_SCRIPT_*).Count)\"", "", "left: 0", 0},
	} {
		sc, err := BuildScriptCommand(c.script, []byte(c.params))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		r := RunBounded(context.Background(), ExecSpec{Name: sc.Name, Args: sc.Args, Env: sc.Env, Timeout: 2 * time.Minute, MaxOutput: 4096})
		if r.StartErr != nil || !r.HaveExit || r.ExitCode != c.code || !strings.Contains(r.Output, c.out) {
			t.Errorf("%s: exit %d (want %d), start error %v, output %q", name, r.ExitCode, c.code, r.StartErr, r.Output)
		}
	}
}
