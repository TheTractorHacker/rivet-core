package jobs

import (
	"encoding/base64"
	"strings"
	"testing"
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
		if carried != script+scriptEnd {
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
