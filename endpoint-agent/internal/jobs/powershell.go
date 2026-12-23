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

	// scriptArgs hands the server's parameters to the param block of the script, by name. The prelude has set a variable for each, but a param block sets its own.
	// (ConvertFrom-Json of PowerShell 7 turns a text that looks like a date into one; the script gets the text.)
	scriptArgs = "foreach($RivetItName in $RivetItJob.Ast.ParamBlock.Parameters.Name.VariablePath.UserPath){" +
		"if($RivetItName -and $Params.PSObject.Properties[$RivetItName]){$RivetItOne=$Params.$RivetItName;" +
		"if($RivetItOne -is [datetime]){$RivetItOne=[Environment]::GetEnvironmentVariable('RIVETIT_PARAM_'+$RivetItName)};" +
		"$RivetItArgs[$RivetItName]=$RivetItOne}};"

	// scriptRun runs $RivetItJob, the text exactly as it was signed and in a block of its own, in the current scope, and exits with 1 when its last command failed, as
	// PowerShell does for -EncodedCommand. `. $RivetItJob` alone would count as a success whatever happened in it. A steppable pipeline (what proxy commands use) sends the
	// output on as it comes and leaves $? as the script left it, also after `return`; it is read in the same expression, before anything else sets it. A top-level `break`
	// or `continue` ends the loop of one turn, and $? is then still the script's. `exit N` ends the process with N.
	scriptRun = "$RivetItRun={. $RivetItJob @RivetItArgs}.GetSteppablePipeline();$RivetItOk=$true;" +
		"foreach($RivetItOnce in 1){$RivetItOk=@($RivetItRun.Begin($false,$ExecutionContext),$RivetItRun.Process(),$RivetItRun.End(),$?)[-1]};" +
		"if(-not($? -and $RivetItOk)){exit 1}"

	// Constrained language mode (WDAC, AppLocker) refuses the .NET calls above, so a script cannot get a block of its own there. One that fits a command line is then started as
	// the whole command of a second PowerShell: nothing comes before it, and that process judges its end itself. Variables cannot be handed over that way, so with job
	// parameters it is not run at all, and neither is a script that does not fit: a clear message is better than a script that runs without its values.
	//
	// That second PowerShell takes its standard input, which is empty, for the input of the script, so a process block would run zero times instead of once. PowerShell's own
	// parser says whether there is one (as a function the text is read, not run); only a clear "no" starts the script.
	constrainedIf  = "if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){"
	constrainedRun = "if(-not $?){exit 1};$RivetItText=$env:" + scriptEnv + "TEXT;Remove-Item Env:" + scriptEnv + "*;" +
		"if($function:RivetItJob.Ast -and $null -eq $function:RivetItJob.Ast.ProcessBlock){$global:LASTEXITCODE=1;" +
		"& \"$PSHOME\\powershell.exe\" -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand $RivetItText;exit $LASTEXITCODE};" +
		constrainedNo + "There a script with a process block cannot be run. Put its commands in the end block, or leave the blocks out.';exit 1};"
	constrainedNo      = "Write-Output 'Not run: PowerShell is in constrained language mode on this computer. "
	constrainedTooLong = constrainedNo + "There a script can have about 11,000 characters, and this one is longer.';exit 1};"
	constrainedParams  = constrainedNo + "There job parameters cannot be given to a script that starts with param, using or begin/process/end blocks. Use the parameters as variables, without such a start.';exit 1};"
)

// powerShellArgs builds the arguments and environment of a PowerShell job. It is platform independent so it is tested on Linux; shell_windows.go uses it.
//
// A script travels in a base64 -EncodedCommand, after the prelude. One that does not fit a command line (about 11,000 characters with the parameters, fewer when characters
// such as emoji take two units), or that must not follow other text (startsOwnBlock), travels in the environment of the new process instead, like the parameters: no file is
// written that somebody could read or replace, the text the signature was checked on goes from this process straight into the child, and only administrators can read a SYSTEM
// process's environment. The command line then only puts the parts together, removes them from the environment (the script's own children do not get them) and runs the text in
// the same scope. The params travel ONLY in the environment (see PowerShellParamsSetup), so no server-controlled value is ever interpolated into a command line.
func powerShellArgs(script string, params []byte) (args, env []string, err error) {
	// constrained language mode refuses the second setting, with an error in front of the script's own output
	prelude := "$ProgressPreference='SilentlyContinue';if($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage'){[Console]::OutputEncoding=[Text.Encoding]::UTF8};"
	pp, env, err := PowerShellParamsSetup(params)
	if err != nil {
		return nil, nil, err
	}
	prelude += pp
	script = strings.TrimPrefix(script, "\ufeff") // a byte order mark is not text; behind the prelude it would become part of the first word, and that command would be lost
	if strings.HasSuffix(script, "`") {
		script += "\n\n" // a line continuation needs a line to continue on; at the very end it is a syntax error
	}
	enc := encodedCommand(prelude + script)
	if own := startsOwnBlock(script); own || len(enc) > maxEncodedCommandChars {
		parts := envParts(script)
		read := make([]string, len(parts))
		for i, p := range parts {
			name := fmt.Sprintf("%s%d", scriptEnv, i+1)
			env = append(env, name+"="+p)
			read[i] = "$env:" + name
		}
		whole := strings.Join(read, "+")
		constrained := constrainedTooLong
		if text := encodedCommand(script); len(text) <= maxEncodedCommandChars && own {
			constrained = constrainedParams
			if pp == "" {
				constrained = "Set-Item function:RivetItJob -Value (" + whole + ");" + constrainedRun
				env = append(env, scriptEnv+"TEXT="+text)
			}
		}
		run := constrainedIf + constrained + "$RivetItJob=[ScriptBlock]::Create(" + whole + ");if(-not $?){exit 1};Remove-Item Env:" + scriptEnv + "*;$RivetItArgs=@{};"
		if pp != "" {
			run += scriptArgs
		}
		enc = encodedCommand(prelude + run + scriptRun)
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
