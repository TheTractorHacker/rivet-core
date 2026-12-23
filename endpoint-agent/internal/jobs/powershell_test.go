package jobs

import (
	"context"
	"encoding/base64"
	"os/exec"
	"runtime"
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
		if name, v, _ := strings.Cut(e, "="); strings.HasPrefix(name, scriptEnv) {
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
		if carried != scriptStart+script+scriptEnd {
			t.Errorf("%s: the script changed on the way", name)
		}
		if len(command) > 1000 || !strings.HasSuffix(command, ");Remove-Item Env:"+scriptEnv+"*;. $RivetItJob") || strings.Contains(command, script[:20]) {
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
	if carried != "" || len(env) != 0 || command != "$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;Write-Output 1" {
		t.Errorf("env %q command %q", env, command)
	}
}

// How a script ends decides the exit code the same way in both forms: on the command line and, for a long script, as a script block. Windows PowerShell on Windows,
// PowerShell 7 elsewhere when it is installed.
func TestPowerShellLongAndShortScriptsEndTheSame(t *testing.T) {
	shell, native := "pwsh", "sh -c 'exit 3'"
	if runtime.GOOS == "windows" {
		shell, native = "powershell.exe", "cmd /c exit 3"
	}
	if _, err := exec.LookPath(shell); err != nil {
		t.Skipf("%s is not installed", shell)
	}
	run := func(t *testing.T, script string) (int, string) {
		t.Helper()
		args, env, err := powerShellArgs(script, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := RunBounded(context.Background(), ExecSpec{Name: shell, Args: args, Env: env, Timeout: 2 * time.Minute, MaxOutput: 1 << 20})
		if r.StartErr != nil || !r.HaveExit {
			t.Fatalf("start error %v, exit code known: %v", r.StartErr, r.HaveExit)
		}
		return r.ExitCode, r.Output
	}
	long := "# " + strings.Repeat("a long comment ", 900) + "\r\n"
	if _, env, err := powerShellArgs(long, nil); err != nil || len(env) == 0 {
		t.Fatalf("the long form is not long enough: %v", err)
	}
	for _, c := range []struct {
		script string
		code   int
	}{
		{"Write-Error 'x'; return", 1},
		{"if(-not (Test-Path './no such file')){ Write-Error 'missing'; return }\r\nWrite-Output 'after'", 1},
		{native + "; return", 1},
		{"try{ throw 'x' }catch{ Write-Error 'caught'; return }", 1},
		{"Write-Error 'x'; break", 1},
		{native + "; break", 1},
		{"Write-Error 'x'; continue", 1},
		{"return", 0},
		{"Write-Output 'done'; return 5", 0},
		{"Write-Output 'done'; return\r\nWrite-Output 'after'", 0},
		{"Write-Error 'x'; Write-Output 'done'", 0},
		{"[int]'abc'; Write-Output 'done'", 0},
		{"Write-Error 'x'; exit 3", 3},
		{"Write-Error 'x'; exit 0", 0},
		{"Write-Error 'x'", 1},
		{"$ErrorActionPreference='Stop'; Write-Error 'x'; Write-Output 'after'", 1},
		{"trap{ Write-Output 'trapped'; continue }; throw 'x'; Write-Output 'done'", 0},
	} {
		t.Run(c.script, func(t *testing.T) {
			t.Parallel() // starting Windows PowerShell takes many seconds
			shortCode, shortOut := run(t, c.script)
			longCode, longOut := run(t, long+c.script)
			if shortCode != c.code || longCode != c.code {
				t.Errorf("short exits with %d, long with %d, want %d", shortCode, longCode, c.code)
			}
			for _, word := range []string{"done", "after", "trapped"} {
				// as a line: the error text on Windows quotes the command
				short, long := strings.Contains(strings.ReplaceAll(shortOut, "\r", ""), word+"\n"), strings.Contains(strings.ReplaceAll(longOut, "\r", ""), word+"\n")
				if short != long {
					t.Errorf("%q printed: short %v, long %v\nlong: %.2000q", word, short, long, longOut)
				}
			}
		})
	}
}
