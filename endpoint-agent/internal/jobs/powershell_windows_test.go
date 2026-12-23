//go:build windows

package jobs

import (
	"context"
	"os"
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

// Constrained language mode, as WDAC or AppLocker set it. The CI job forces it for the whole machine (__PSLockdownPolicy) and sets RIVET_TEST_CONSTRAINED.
func TestConstrainedPowerShell(t *testing.T) {
	if os.Getenv("RIVET_TEST_CONSTRAINED") == "" {
		t.Skip("the machine is not in constrained language mode")
	}
	run := func(script, params string) (int, string) {
		t.Helper()
		sc, err := BuildScriptCommand(script, []byte(params))
		if err != nil {
			t.Fatal(err)
		}
		r := RunBounded(context.Background(), ExecSpec{Name: sc.Name, Args: sc.Args, Env: sc.Env, Timeout: 5 * time.Minute, MaxOutput: 1 << 20})
		if r.StartErr != nil || !r.HaveExit {
			t.Fatalf("start error %v, exit code known: %v", r.StartErr, r.HaveExit)
		}
		return r.ExitCode, strings.ReplaceAll(r.Output, "\r", "")
	}
	if _, out := run("\"mode $($ExecutionContext.SessionState.LanguageMode)\"", ""); !strings.Contains(out, "mode ConstrainedLanguage") {
		t.Fatalf("not constrained: %q", out)
	}
	const refused = "Not run: PowerShell is in constrained language mode"
	long := "# " + strings.Repeat("a long comment ", 900) + "\r\n"
	for _, c := range []struct {
		name, script, params string
		code                 int
		out                  string
	}{
		{"ordinary, with words in it", "function f { param($a) process{} end{\"got $a\"} }\nf 1\n'begin{'", "", 0, "got 1\nbegin{\n"},
		{"ordinary, with server parameters", "\"n=$n $name $($Params.n)\"", `{"n":7,"name":"José"}`, 0, "n=7 "},
		{"ordinary, error and return", "Write-Error 'x'; return", "", 1, ""},
		{"param with a default", "param($WhatIfOnly=$true)\nif($WhatIfOnly){'dry run'}else{'DELETING'}", "", 0, "dry run\n"},
		{"param in constrained mode still", "param($a='x')\n\"$a $($ExecutionContext.SessionState.LanguageMode)\"", "", 0, "x ConstrainedLanguage\n"},
		{"CmdletBinding", "[CmdletBinding()]\nparam([int]$n=5)\n\"n=$n\"", "", 0, "n=5\n"},
		{"param, error and return", "param($a)\n'one'\nWrite-Error 'x'; return", "", 1, "one\n"},
		{"param, native error at the end", "param($a)\ncmd /c exit 3", "", 1, ""},
		{"param, exit 3", "param($a)\nexit 3", "", 3, ""},
		{"param, syntax error", "param($a)\n'NOT RUN' }", "", 1, ""},
		{"begin, process and end", "begin{'b'}\nprocess{'p'}\nend{'e'}", "", 1, refused},
		{"param and process", "param($a)\nprocess{'NOT RUN'}", "", 1, refused},
		{"help, CmdletBinding, param and process", "<# .SYNOPSIS\nx #>\n[CmdletBinding()]\nparam($a)\nbegin{'NOT RUN'}\nprocess{'NOT RUN'}", "", 1, refused},
		{"using, then process", "using namespace System.Text\nprocess{'NOT RUN'}", "", 1, refused},
		{"begin and end", "begin{'b'}\nend{'e'}", "", 0, "b\ne\n"},
		{"param, a process block in a function", "param($a='process{')\nfunction f{ process{\"p$_\"} }\n1,2 | f\n$a", "", 0, "p1\np2\nprocess{\n"},
		{"help and requires before param", "<#\n.SYNOPSIS\nparam(\n#>\n#requires -version 5.1\nparam($a='own')\n$a", "", 0, "own\n"},
		{"byte order mark", "\ufeff'first'\n'second'", "", 0, "first\nsecond\n"},
		{"byte order mark, param", "\ufeffparam($a='own')\n$a", "", 0, "own\n"},
		{"only mentions them", "'param($n=1)'\n@'\nbegin{1}\n'@\n# using namespace X\n\"n=$n\"", `{"n":7}`, 0, "param($n=1)\nbegin{1}\nn=7\n"},
		{"using namespace", "using namespace System.Text\n'used'", "", 0, "used\n"},
		{"not left for children", "param($a)\n\"left: $(@(Get-ChildItem Env:RIVETIT_JOB_SCRIPT_*).Count)\"", "", 0, "left: 0\n"},
		{"param and server parameters", "param($n=5)\n'NOT RUN'", `{"n":7}`, 1, refused},
		{"too long", long + "'NOT RUN'", "", 1, refused},
		{"too long, with param", long + "param($a)\n'NOT RUN'", "", 1, refused},
	} {
		code, out := run(c.script, c.params)
		if code != c.code || !strings.Contains(out, c.out) {
			t.Errorf("%s: exit %d (want %d), output %.3000q (want %q)", c.name, code, c.code, out, c.out)
		}
		if strings.Contains(out, "PropertySetterNotSupported") { // (Write-Error quotes the whole command line, so the words OutputEncoding alone say nothing)
			t.Errorf("%s: an error of the agent's own lines in %.3000q", c.name, out)
		}
		for _, line := range strings.Split(out, "\n") {
			if line == "NOT RUN" || line == "DELETING" {
				t.Errorf("%s: went on to %q", c.name, line)
			}
		}
	}
}
