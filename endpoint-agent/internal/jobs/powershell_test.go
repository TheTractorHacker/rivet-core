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
	run := func(script string) (int, string) {
		t.Helper()
		args, env, err := powerShellArgs(script, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := RunBounded(context.Background(), ExecSpec{Name: shell, Args: args, Env: env, Timeout: 2 * time.Minute, MaxOutput: 8192})
		if r.StartErr != nil || !r.HaveExit {
			t.Fatalf("start error %v, exit code known: %v", r.StartErr, r.HaveExit)
		}
		return r.ExitCode, r.Output
	}
	long := "# " + strings.Repeat("😀", 9000) + "\r\n"
	for _, c := range []struct {
		script string
		code   int
	}{
		{"Write-Error 'x'; return", 1},
		{"if(-not (Test-Path './no such file')){ Write-Error 'missing'; return }\r\nWrite-Output 'after'", 1},
		{native + "; return", 1},
		{"[int]'abc'; return", 1},
		{"foreach($i in 1,2){ Write-Error 'x'; return }", 1},
		{"try{ throw 'x' }catch{ Write-Error 'caught'; return }", 1},
		{"Write-Error 'x'; break", 1},
		{native + "; break", 1},
		{"Write-Error 'x'; continue", 1},
		{"return", 0},
		{"Write-Output 'done'; return 5", 0},
		{"Write-Output 'done'; return\r\nWrite-Output 'after'", 0},
		{"Write-Output 'done'; break\r\nWrite-Output 'after'", 0},
		{"Write-Error 'x'; Write-Output 'done'", 0},
		{"Write-Error 'x'; Write-Output 'done'; return", 0},
		{"[int]'abc'; Write-Output 'done'", 0},
		{"exit 3", 3},
		{"Write-Error 'x'; exit 3", 3},
		{"Write-Error 'x'; exit 0", 0},
		{"Write-Error 'x'", 1},
		{"$ErrorActionPreference='Stop'; Write-Error 'x'; Write-Output 'after'", 1},
		{"trap{ Write-Output 'trapped'; continue }; throw 'x'; Write-Output 'done'", 0},
		{"function hello{ return 'done' }; hello", 0},
	} {
		shortCode, shortOut := run(c.script)
		longCode, longOut := run(long + c.script)
		if shortCode != c.code || longCode != c.code {
			t.Errorf("%q: short exits with %d, long with %d, want %d\n%s", c.script, shortCode, longCode, c.code, longOut)
		}
		for _, word := range []string{"done", "after", "trapped"} {
			if want := strings.Contains(shortOut, word+"\n") || strings.Contains(shortOut, word+"\r\n"); want != (strings.Contains(longOut, word+"\n") || strings.Contains(longOut, word+"\r\n")) {
				t.Errorf("%q: output differs:\nshort %q\nlong  %q", c.script, shortOut, longOut)
			}
		}
	}
}
