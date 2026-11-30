// Package childenv builds the environment of every program the agent starts (scripts, remote tools, package managers, installers, system
// tools). It is an ALLOW-LIST: a child gets a fixed machine PATH and the few variables programs need to find the system, the locale and a
// temporary folder, never the agent's own environment. The agent's environment can carry its configuration (RIVETIT_AGENT_STATE_DIR, systemd's
// STATE_DIRECTORY pointing at the folder with the device token), an enrollment token at install time (RIVETIT_ENROLL_TOKEN), proxy credentials
// set for the service, or anything an administrator put into the unit or the service's registry environment (EXEC-A1-5).
//
// The functions are pure (a lookup function in, a slice out) so the Windows rules are tested on Linux.
package childenv

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// UnixPath is the fixed PATH of a child on Linux: the agent's own PATH is not trusted to name the tools a job or a package manager runs.
const UnixPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// unixPass are passed from the agent's environment when set: where home and the temporary folder are, the time zone, who the process runs as
// and the locale. None of them carries a secret.
var unixPass = []string{"HOME", "TMPDIR", "TZ", "USER", "LOGNAME", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY"}

// windowsPass are the variables a Windows child inherits when they are set: the ones PowerShell and the command-line tools of Windows resolve
// things with (PATHEXT is how `whoami` becomes whoami.exe; without COMPUTERNAME `$env:COMPUTERNAME` is empty; without the processor
// variables some installers and architecture checks misbehave). None carries a secret and all are part of the machine-wide environment a
// Windows service always has.
var windowsPass = []string{
	"COMPUTERNAME", "ComSpec", "PATHEXT", "PSModulePath", "ALLUSERSPROFILE", "PUBLIC", "DriverData",
	"ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432",
	"USERNAME", "USERDOMAIN", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH",
	"PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "NUMBER_OF_PROCESSORS", "OS",
}

// proxyVars are passed only to children that fetch from the network on the agent's behalf (package managers, the MeshCentral installer):
// on a network that is only reachable through a proxy configured for the service, apt and dnf need them. A job script never gets them (they
// may carry proxy credentials).
var proxyVars = []string{"http_proxy", "https_proxy", "no_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"}

// DefaultPathExt is Windows' own default PATHEXT, used when the agent's environment lacks it.
const DefaultPathExt = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.CPL"

// Options select what a child gets beyond the base set.
type Options struct {
	// Proxy passes the proxy variables (package managers and installers that download).
	Proxy bool
}

// For builds the environment for goos from lookup (os.LookupEnv in production).
func For(goos string, lookup func(string) (string, bool), o Options) []string {
	var env []string
	if goos == "windows" {
		env = windows(lookup)
	} else {
		env = []string{"PATH=" + UnixPath}
		for _, k := range unixPass {
			if v, ok := lookup(k); ok && v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	if o.Proxy {
		for _, k := range proxyVars {
			if v, ok := lookup(k); ok && v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	return env
}

// Base is For(runtime.GOOS, os.LookupEnv, Options{}): the environment of a child that needs nothing beyond the system.
func Base() []string { return For(runtime.GOOS, os.LookupEnv, Options{}) }

// Network is Base plus the proxy variables.
func Network() []string { return For(runtime.GOOS, os.LookupEnv, Options{Proxy: true}) }

// windows builds a Windows child's environment. The first real Windows run (docs/rmm/WINDOWS_VERIFICATION.md) showed that a four-variable
// environment made `whoami`, `quser`, `w32tm` and other native tools unresolvable in PowerShell scripts (no PATHEXT) and left
// $env:COMPUTERNAME empty; this is the list that fixed it.
func windows(lookup func(string) (string, bool)) []string {
	get := func(k string) string { v, _ := lookup(k); return v }
	sr := get("SystemRoot")
	if sr == "" {
		sr = get("windir")
	}
	if sr == "" {
		sr = `C:\Windows`
	}
	sys32 := sr + `\System32`
	// A fixed, machine-only PATH: the agent's own PATH may hold per-user or installer entries a child should not pick tools from.
	path := strings.Join([]string{sys32, sr, sys32 + `\Wbem`, sys32 + `\WindowsPowerShell\v1.0`}, ";")
	env := []string{"SystemRoot=" + sr, "windir=" + sr, "PATH=" + path}
	for _, k := range []string{"SystemDrive", "ProgramData", "ProgramFiles", "TEMP", "TMP"} {
		if v := get(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	seen := map[string]bool{}
	for _, k := range windowsPass {
		if v, ok := lookup(k); ok && v != "" {
			env = append(env, k+"="+v)
			seen[strings.ToUpper(k)] = true
		}
	}
	if !seen["PATHEXT"] {
		env = append(env, "PATHEXT="+DefaultPathExt)
	}
	if !seen["COMSPEC"] {
		env = append(env, "ComSpec="+filepath.Join(sys32, "cmd.exe"))
	}
	return env
}
