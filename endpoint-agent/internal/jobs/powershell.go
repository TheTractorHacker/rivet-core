package jobs

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
)

const (
	maxEncodedCommandChars = 30000 // CreateProcess command line limit is 32767

	// scriptEnv names the environment variables a longer script travels in, numbered from 1.
	scriptEnv = "RIVETIT_JOB_SCRIPT_"

	// scriptStart and scriptEnd go around a script that is run as a script block: PowerShell exits with 1 when the last command of -EncodedCommand failed, but running a
	// block counts as a success whatever its last command did, so the block looks for itself. A top-level `return` ends only the begin block and a top-level `break` or
	// `continue` only the loop of one turn; the end block runs after all of them and still sees whether the last command failed. No try/finally: that would change
	// which errors end a script. The start is on the first line of the script, so line numbers in messages stay right. Two line ends before the end, so a comment or a
	// line continuation at the end of the script does not swallow it.
	scriptStart = "begin{foreach($RivetItJob in 1){"
	scriptEnd   = "\n\n}}end{if(-not $?){exit 1}}"
)

// powerShellArgs builds the arguments and environment of a PowerShell job. It is platform independent so it is tested on Linux; shell_windows.go uses it.
//
// The script travels in a base64 -EncodedCommand. One that does not fit a command line (about 11,000 characters with the parameters, fewer when characters such as
// emoji take two units) travels in the environment of the new process instead, like the parameters: no file is written that somebody could read or replace, the text the
// signature was checked on goes from this process straight into the child, and only administrators can read a SYSTEM process's environment. The command line then only
// puts the parts together, removes them from the environment (the script's own children do not get them) and runs the text in the same scope. The params travel ONLY in
// the environment (see PowerShellParamsSetup), so no server-controlled value is ever interpolated into a command line.
func powerShellArgs(script string, params []byte) (args, env []string, err error) {
	prelude := "$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
	pp, env, err := PowerShellParamsSetup(params)
	if err != nil {
		return nil, nil, err
	}
	prelude += pp
	enc := encodedCommand(prelude + script)
	if len(enc) > maxEncodedCommandChars {
		parts := envParts(scriptStart + script + scriptEnd)
		read := make([]string, len(parts))
		for i, p := range parts {
			name := fmt.Sprintf("%s%d", scriptEnv, i+1)
			env = append(env, name+"="+p)
			read[i] = "$env:" + name
		}
		enc = encodedCommand(prelude + "$RivetItJob=[ScriptBlock]::Create(" + strings.Join(read, "+") + ");Remove-Item Env:" + scriptEnv + "*;. $RivetItJob")
	}
	return []string{"-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc}, env, nil
}

// encodedCommand is the base64 of the UTF-16LE text, as -EncodedCommand takes it.
func encodedCommand(s string) string {
	u16 := utf16.Encode([]rune(s))
	raw := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		raw = append(raw, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// envParts cuts a text into pieces that each fit an environment variable, never inside a character.
func envParts(s string) []string {
	var parts []string
	start, units := 0, 0
	for i, r := range s {
		n := max(utf16.RuneLen(r), 1)
		if units+n > maxWindowsEnvValue {
			parts, start, units = append(parts, s[start:i]), i, 0
		}
		units += n
	}
	return append(parts, s[start:])
}
