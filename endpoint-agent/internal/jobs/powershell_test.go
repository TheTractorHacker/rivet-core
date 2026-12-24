package jobs

import (
	"context"
	"encoding/base64"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// decoded is the command text PowerShell gets, and the script it runs in the end.
func decoded(t *testing.T, args, env []string) (command, script string, chars int) {
	t.Helper()
	if args[len(args)-2] != "-EncodedCommand" {
		t.Fatalf("args %q", args[:len(args)-1])
	}
	raw, err := base64.StdEncoding.DecodeString(args[len(args)-1])
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	command = string(utf16.Decode(u))
	for _, a := range args {
		chars += len(a) + 3
	}
	for _, e := range env {
		if name, v, _ := strings.Cut(e, "="); strings.HasPrefix(name, scriptEnv) && name != scriptEnv+"TEXT" {
			if n := len(utf16.Encode([]rune(v))) + len(name); n > 32766 || !utf8.ValidString(v) {
				t.Errorf("%s holds %d units, valid UTF-8 %v", name, n, utf8.ValidString(v))
			}
			script += v
		}
	}
	return command, script, chars
}

// The server takes 10,000 characters for a library script, whatever characters they are, and up to 100 KB for a free-form one.
func TestPowerShellScriptsOfEverySizeFit(t *testing.T) {
	params := []byte(`{"computer":"X","count":3}`)
	for name, script := range map[string]string{
		"10,000 letters, one line":     strings.Repeat("a", 10000),
		"10,000 letters with accents":  strings.Repeat("ä", 10000),
		"10,000 emoji":                 strings.Repeat("😀", 10000),
		"emoji at an odd offset":       "x" + strings.Repeat("😀", 20000),
		"100 KB in one line":           strings.Repeat("Write-Output 'é';", 5688),
		"lines, quotes and separators": strings.Repeat("$a = \"=;%PATH%`n\" # 'q' \r\n", 500),
	} {
		args, env, err := powerShellArgs(script, params)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		command, carried, chars := decoded(t, args, env)
		if chars > 32000 {
			t.Errorf("%s: a command line of %d characters", name, chars)
		}
		if carried == "" {
			if !strings.HasSuffix(command, script) {
				t.Errorf("%s: the script is not on the command line", name)
			}
			continue
		}
		if carried != script {
			t.Errorf("%s: the script changed on the way", name)
		}
		if len(command) > 2500 || !strings.HasSuffix(command, ");if(-not $?){exit 1};Remove-Item Env:"+scriptEnv+"*;$RivetItArgs=@{};"+scriptArgs+scriptRun) || strings.Contains(command, script[:20]) {
			t.Errorf("%s: command %.200q", name, command)
		}
		if !strings.Contains(command, "$Params=ConvertFrom-Json $env:RIVETIT_JOB_PARAMS;") {
			t.Errorf("%s: no parameters in %q", name, command)
		}
	}
}

// What fitted before is started exactly as before.
func TestPowerShellShortScriptStaysOnTheCommandLine(t *testing.T) {
	args, env, err := powerShellArgs("Write-Output 1", nil)
	if err != nil {
		t.Fatal(err)
	}
	command, carried, _ := decoded(t, args, env)
	if carried != "" || len(env) != 0 || command != "$ProgressPreference='SilentlyContinue';if($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage'){[Console]::OutputEncoding=[Text.Encoding]::UTF8};Write-Output 1" {
		t.Errorf("env %q command %q", env, command)
	}
}

// A script that must come first in its text is never put behind the prelude, however short it is, and its text is not touched.
func TestPowerShellScriptWithAParamBlockIsNotPutBehindOtherText(t *testing.T) {
	for _, script := range []string{"param($DryRun=$true)", "# note\r\nPARAM (\r\n$a)", "[CmdletBinding()]param()", "using namespace System.Text\n1", "begin{1}", "process{1}", "end {1}", "dynamicparam{}"} {
		args, env, err := powerShellArgs(script, nil)
		if err != nil {
			t.Fatal(err)
		}
		command, carried, _ := decoded(t, args, env)
		if carried != script || strings.Contains(command, script) || !slices.Contains(env, scriptEnv+"TEXT="+encodedCommand(script)) {
			t.Errorf("%q: carried %q, command %q", script, carried, command)
		}
	}
}

// An ordinary script stays on the command line whatever words it has in it: what it does must not depend on them.
func TestPowerShellWordsInsideAScriptChangeNothing(t *testing.T) {
	for _, script := range []string{"Get-Process | Sort-Object Id", "function f { param($a) begin{} process{$a} end{} }\nf 1", "$sb = { using }", "# param\n'param($a)'", "$end = 1; $begin = 2"} {
		args, env, err := powerShellArgs(script, []byte(`{"n":1}`))
		if err != nil {
			t.Fatal(err)
		}
		if command, carried, _ := decoded(t, args, env); carried != "" || !strings.HasSuffix(command, "$n=[long]1;"+script) {
			t.Errorf("%q: carried %q, command %q", script, carried, command)
		}
	}
}

// What a script prints and how it ends is the same whether it is short or long. Windows PowerShell on Windows, PowerShell 7 elsewhere when it is installed.
func TestPowerShellLongAndShortScriptsRunTheSame(t *testing.T) {
	shell, native := "pwsh", "sh -c 'exit 3'"
	if runtime.GOOS == "windows" {
		shell, native = "powershell.exe", "cmd /c exit 3"
	}
	if _, err := exec.LookPath(shell); err != nil {
		t.Skipf("%s is not installed", shell)
	}
	run := func(t *testing.T, script, params string) (int, string) {
		t.Helper()
		args, env, err := powerShellArgs(script, []byte(params))
		if err != nil {
			t.Fatal(err)
		}
		r := RunBounded(context.Background(), ExecSpec{Name: shell, Args: args, Env: env, Timeout: 5 * time.Minute, MaxOutput: 1 << 20})
		if r.StartErr != nil || !r.HaveExit {
			t.Fatalf("start error %v, exit code known: %v", r.StartErr, r.HaveExit)
		}
		return r.ExitCode, strings.ReplaceAll(r.Output, "\r", "")
	}
	long := "# " + strings.Repeat("a long comment ", 900) + "\r\n"
	if _, env, err := powerShellArgs(long, nil); err != nil || len(env) == 0 {
		t.Fatalf("the long form is not long enough: %v", err)
	}
	// exactly the 10,000 characters the server takes, with accents and emoji
	full := func(start, end string) string {
		start += "$t='"
		end = "'\n" + end
		return start + strings.Repeat("ä😀", (10000-utf8.RuneCountInString(start+end))/2) + end
	}
	bomToo := map[string]bool{"param with a default": true, "using namespace": true, "begin, process and end": true, "error, exit 3": true, "comment at the end": true,
		"server parameters without param": true, "requires": true, "10,000 characters": true}
	const where = "\"[$PSScriptRoot][$PSCommandPath][$($MyInvocation.MyCommand.Path)]\""
	const server = `{"n":7,"name":"José","Force":true}`
	for _, c := range []struct {
		name, script, params string
		code                 int
		out                  string // all of the output, when the script makes no error; otherwise a part of it
		errs                 bool
	}{
		{"param with a default", "param($WhatIfOnly=$true)\nif($WhatIfOnly){'dry run'}else{'DELETING'}", "", 0, "dry run", false},
		{"param and server parameters", "param([int]$n=5,$name='nobody',$z='own',[switch]$Force)\n\"$n $name $z $Force\"", server, 0, "7 José own True", false},
		{"param, a date as text", "param([string]$at='never')\n$at", `{"at":"2026-01-02T03:04:05Z"}`, 0, "2026-01-02T03:04:05Z", false},
		{"server parameters without param", "\"$n $name $($Params.n)\"", server, 0, "7 José 7", false},
		{"param, a server parameter it does not have", "param($z='own')\n\"$z $n\"", server, 0, "own 7", false},
		{"param, the value has the name of an alias: not bound", "param([Alias('server')]$computer='own')\n\"$computer $server\"", `{"server":"PC-1"}`, 0, "own PC-1", false},
		{"param, null replaces the default", "param($n=5,[string]$z='own',[int]$k=3)\n\"[$n][$z][$k]\"", `{"n":null,"z":null,"k":null}`, 0, "[][][0]", false},
		{"param of a type the value does not fit", "param([datetime]$name)\n'NOT RUN'", server, 1, "José", true},
		{"mandatory param without a value", "param([Parameter(Mandatory=$true)]$q)\n\"q=$q\"", "", 1, "", true},
		{"CmdletBinding", "[CmdletBinding()]\nparam([int]$n=5)\nWrite-Verbose 'quiet'\n\"n=$n\"", "", 0, "n=5", false},
		{"CmdletBinding, then an error", "[CmdletBinding()]\nparam([int]$n=5)\n\"n=$n\"\nWrite-Error 'x'\nreturn", "", 1, "n=5\n", true},
		{"using namespace", "using namespace System.Text\n[StringBuilder]::new('built').ToString()", "", 0, "built", false},
		{"using, param and a class", "using namespace System.Text\nparam($n=1)\nclass Box { [string]$v='boxed' }\n[Box]::new().v\n$n", server, 0, "boxed\n7", false},
		{"requires", "#requires -version 5.1\n'met'", "", 0, "met", false},
		{"begin, process and end", "begin{'b'}\nprocess{'p'}\nend{'e'}", "", 0, "b\np\ne", false},
		{"end fails", "begin{'b'}\nend{Write-Error 'x'}", "", 1, "b\n", true},
		{"functions", "function g{param($a) \"g$a\"; return}\ng 1\ng 2", "", 0, "g1\ng2", false},
		{"script variables", "$script:x=5\nfunction bump{$script:x++}\nbump\n\"$x $script:x\"", "", 0, "6 6", false},
		{"here-strings", "$a=@'\n}} $n `\n'@\n$a\n@\"\nn=$n\n\"@", server, 0, "}} $n `\nn=7", false},
		{"comment at the end", "'c' # done", "", 0, "c", false},
		{"continuation at the end", "'d' `", "", 0, "d", false},
		{"param, continuation at the end", "param($a='d')\n$a `", "", 0, "d", false},
		{"error, return", "Write-Error 'x'; return", "", 1, "", true},
		{"guard clause", "if(-not (Test-Path './no such file')){ Write-Error 'missing'; return }\n'after'", "", 1, "missing", true},
		{"native error, return", native + "; return", "", 1, "", false},
		{"native error, break", native + "; break", "", 1, "", false},
		{"error, break", "Write-Error 'x'; break", "", 1, "", true},
		{"error, break to a label that is not there", "Write-Error 'x'; break nowhere", "", 1, "", true},
		{"caught error, return", "try{ throw 'x' }catch{ 'caught'; return }\n'after'", "", 0, "caught", false},
		{"return a value", "'done'; return 5\n'after'", "", 0, "done\n5", false},
		{"error, then a command that works", "Write-Error 'x'; 'done'", "", 0, "done\n", true},
		{"error, exit 3", "Write-Error 'x'; exit 3", "", 3, "", true},
		{"error, exit 0", "Write-Error 'x'; exit 0", "", 0, "", true},
		{"exit in a function", "param($a)\nfunction q{ exit 4 }\n'one'\nq\n'after'", "", 4, "one", false},
		{"throw", "'one'; throw 'broken'; 'after'", "", 1, "broken", true},
		{"stop at errors", "'one'; $ErrorActionPreference='Stop'; Write-Error 'x'; 'after'", "", 1, "one\n", true},
		{"syntax error", "'one' }", "", 1, "", true},
		{"only mentions them in a string", "'param($n=1) begin{1}'\n\"using namespace $n\"", server, 0, "param($n=1) begin{1}\nusing namespace 7", false},
		{"only mentions them in comments", "# param($n=1)\n<# begin{1}\nusing namespace System.Text #>\n\"n=$n\"", server, 0, "n=7", false},
		{"only mentions them in a here-string", "@'\nparam($n=1)\nbegin{1}\nusing namespace X\n'@\n\"n=$n\"", server, 0, "param($n=1)\nbegin{1}\nusing namespace X\nn=7", false},
		{"help before param", "<#\n.SYNOPSIS\nparam(\n.PARAMETER q\nit's begin{ \n#>\n[CmdletBinding()]\nparam($q='own')\n\"q=$q\"", "", 0, "q=own", false},
		{"requires before param", "#requires -version 5.1\nparam($q='own')\n\"q=$q\"", "", 0, "q=own", false},
		{"requires before param, not met: not checked", "#requires -version 99.0\nparam($q='own')\n\"q=$q\"", "", 0, "q=own", false},
		{"param and process", "param($q='own')\nbegin{'b'}\nprocess{\"p $q $n\"}\nend{'e'}", server, 0, "b\np own 7\ne", false},
		{"no file of its own", where, "", 0, "[][][]", false},
		{"no file of its own, param", "param($a)\n" + where, "", 0, "[][][]", false},
		{"defaults, server parameters and what was given", "[CmdletBinding()]\nparam([int]$n=5,[string]$z='own',[int]$twice=$n*2,[ValidateRange(1,9)][int]$k=3)\n\"$n $z $twice $k $(@($PSBoundParameters.Keys) -join ',')\"", server, 0, "7 own 14 3 n", false},
		{"server parameter that is not valid", "param([ValidateRange(1,5)][int]$n=2)\n'NOT RUN'", server, 1, "", true},
		{"10,000 characters", full("", "\"$($t.Length) $($t.Substring(0,3)) $name\""), server, 0, "FULL0 ä😀 José", false},
		{"10,000 characters, param", full("param($z='öwn😀')\n", "\"$($t.Length) $($t.Substring(0,3)) $z\""), "", 0, "FULL1 ä😀 öwn😀", false},
	} {
		if strings.HasPrefix(c.out, "FULL") { // the length PowerShell must count: an accent is one unit, an emoji two
			c.out = strconv.Itoa(strings.Count(c.script, "ä😀")*3) + c.out[len("FULL0"):]
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel() // starting Windows PowerShell takes many seconds
			for form, script := range map[string]string{"short": c.script, "long": long + c.script, "byte order mark": "\ufeff" + c.script} {
				if form == "byte order mark" && !bomToo[c.name] {
					continue
				}
				code, out := run(t, script, c.params)
				if code != c.code {
					t.Errorf("%s: exit %d, want %d", form, code, c.code)
				}
				if c.errs && !strings.Contains(out, c.out) || !c.errs && strings.TrimRight(out, "\n") != c.out {
					t.Errorf("%s: printed %.3000q, want %q", form, out, c.out)
				}
				for _, line := range strings.Split(out, "\n") {
					if line == "after" || line == "NOT RUN" || line == "DELETING" {
						t.Errorf("%s: went on to %q", form, line)
					}
				}
			}
		})
	}
}
