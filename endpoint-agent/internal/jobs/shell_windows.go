//go:build windows

package jobs

import (
	"os"
	"path/filepath"
)

// BuildScriptCommand builds the PowerShell invocation (see powerShellArgs for how the script and the parameters travel).
func BuildScriptCommand(script string, params []byte) (ScriptCmd, error) {
	args, env, err := powerShellArgs(script, params)
	if err != nil {
		return ScriptCmd{}, err
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	return ScriptCmd{Name: ps, Args: args, Env: env}, nil
}

// BuildJobCommand is BuildScriptCommand on Windows: PowerShell is the only script runner.
func BuildJobCommand(typ, script string, params []byte) (ScriptCmd, error) {
	return BuildScriptCommand(script, params)
}

// BuildJobCommandIn is BuildJobCommand: the script travels on the command line or in the environment, no file is written, so the work directory is not needed
// here (it is still the process's working directory, ContextLaunch.Dir).
func BuildJobCommandIn(_ string, typ, script string, params []byte) (ScriptCmd, error) {
	return BuildJobCommand(typ, script, params)
}

func pythonAvailable() bool { return false }
