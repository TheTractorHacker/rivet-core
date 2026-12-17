package jobs

import (
	"fmt"
	"runtime"
	"sort"
)

// Job types. "powershell" and "shell" are the platform script runners: the
// server signs whichever one fits the device (it learns the platform and the
// capability list from the check-in); an agent that is handed the other one
// answers with a failed result whose reason is ReasonUnsupportedPlatform.
// "python" runs a Python 3 script (Linux); the capability "job:python" is only
// announced when python3 is installed.
const (
	TypePowerShell = "powershell"
	TypeShell      = "shell"
	TypePython     = "python"
	TypeCollect    = "collect"
	TypeReboot     = "reboot"

	// Remote tools (RMM Phase 6). They are implemented by handlers the agent
	// injects (Executor.Remote) and run on every OS the agent supports.
	TypeSvcList    = "svc_list"
	TypeSvcControl = "svc_control"
	TypeProcList   = "proc_list"
	TypeProcKill   = "proc_kill"
	TypeFileGet    = "file_get"
	TypeFilePut    = "file_put"
	// TypeStorageScan walks the local volumes and reports the largest directories and files (sizes and paths only; RMM Storage tab).
	TypeStorageScan = "storage_scan"

	// The pushed MeshCentral agent install and removal (internal/mesh/job.go: same wire names). Handled like the
	// remote tools: injected handlers, withdrawn by config.disable_remote.
	TypeMeshInstall   = "mesh_install"
	TypeMeshUninstall = "mesh_uninstall"
)

// RemoteTypes are the remote tool job types.
var RemoteTypes = []string{TypeSvcList, TypeSvcControl, TypeProcList, TypeProcKill, TypeFileGet, TypeFilePut, TypeStorageScan, TypeMeshInstall, TypeMeshUninstall}

// Patch management (RMM Phase 4): same injected-handler mechanism as the remote tools (internal/patch), but withdrawn by their own local switch,
// config.disable_patching, not by disable_remote. They run on Windows (Windows Update Agent) and Linux (apt, dnf, yum, zypper).
const (
	TypePatchScan      = "patch_scan"
	TypePatchInstall   = "patch_install"
	TypePatchConfigure = "patch_configure"
)

// PatchTypes are the patch management job types.
var PatchTypes = []string{TypePatchScan, TypePatchInstall, TypePatchConfigure}

// IsPatchType reports whether typ is a patch management job type.
func IsPatchType(typ string) bool {
	for _, t := range PatchTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// Software deployment (RMM Phase 5): the same injected-handler mechanism (internal/deploy), withdrawn by its own local switch, config.disable_software.
const (
	TypeSoftwareDetect  = "software_detect"
	TypeSoftwareInstall = "software_install"
)

// SoftwareTypes are the software deployment job types.
var SoftwareTypes = []string{TypeSoftwareDetect, TypeSoftwareInstall}

// IsSoftwareType reports whether typ is a software deployment job type.
func IsSoftwareType(typ string) bool {
	for _, t := range SoftwareTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// ClamAV (Security, ClamAV lane): the same injected-handler mechanism (internal/clamav). They are withdrawn by config.disable_remote (they start local programs and
// move files like the remote tools do). They run on Windows and Linux; ClamAV itself is a separate program the agent only starts.
const (
	TypeClamavStatus     = "clamav_status"
	TypeClamavScan       = "clamav_scan"
	TypeClamavQuarantine = "clamav_quarantine"
)

// ClamavTypes are the ClamAV job types.
var ClamavTypes = []string{TypeClamavStatus, TypeClamavScan, TypeClamavQuarantine}

// IsClamavType reports whether typ is a ClamAV job type.
func IsClamavType(typ string) bool {
	for _, t := range ClamavTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// Security configuration (Security, configuration management lane): the agent half of a deployment (internal/secconfig). Handler jobs like ClamAV's, withdrawn
// by config.disable_remote because they write a configuration file and restart a service. The names are at most 20 characters (the server registry's limit).
const (
	TypeSecConfigApply = "sec_config_apply"
	TypeSecConfigHash  = "sec_config_hash"
)

// SecConfigTypes are the security configuration job types.
var SecConfigTypes = []string{TypeSecConfigApply, TypeSecConfigHash}

// IsSecConfigType reports whether typ is a security configuration job type.
func IsSecConfigType(typ string) bool {
	for _, t := range SecConfigTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// IsRemoteType reports whether typ is one of the remote tool job types.
func IsRemoteType(typ string) bool {
	for _, t := range RemoteTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// IsHandlerType reports whether typ is run by an injected handler (Executor.Remote): a remote tool, patch or software job. Verify and process both
// decide with it, so a type cannot be dispatched by one and refused by the other.
func IsHandlerType(typ string) bool {
	return IsRemoteType(typ) || IsPatchType(typ) || IsSoftwareType(typ) || IsClamavType(typ) || IsSecConfigType(typ)
}

// ReasonUnsupportedPlatform is the local reason (and the output prefix) of a
// job that is authentic but cannot run on this OS.
const ReasonUnsupportedPlatform = "unsupported_platform"

// supportedOn reports whether a job type can run on the given GOOS.
func supportedOn(goos, typ string) bool {
	switch typ {
	case TypeCollect, TypeReboot, TypeSvcList, TypeSvcControl, TypeProcList, TypeProcKill, TypeFileGet, TypeFilePut, TypeStorageScan, TypeMeshInstall, TypeMeshUninstall:
		return true
	case TypePatchConfigure:
		return goos == "windows"
	case TypePatchScan, TypePatchInstall, TypeSoftwareDetect, TypeSoftwareInstall, TypeClamavStatus, TypeClamavScan, TypeClamavQuarantine, TypeSecConfigApply, TypeSecConfigHash:
		return goos == "windows" || goos == "linux"
	case TypePowerShell:
		return goos == "windows"
	case TypeShell, TypePython:
		return goos != "windows"
	}
	return false
}

// SupportsType reports whether this agent can run the job type.
func SupportsType(typ string) bool { return supportedOn(runtime.GOOS, typ) }

// ScriptType is the script job type native to this OS.
func ScriptType() string {
	if runtime.GOOS == "windows" {
		return TypePowerShell
	}
	return TypeShell
}

// JobTypes lists the job types this agent runs, sorted.
func JobTypes() []string {
	var out []string
	for _, t := range append(append([]string{TypePowerShell, TypeShell, TypePython, TypeCollect, TypeReboot}, RemoteTypes...), append(append(append(append([]string{}, PatchTypes...), SoftwareTypes...), ClamavTypes...), SecConfigTypes...)...) {
		if t == TypePython && !pythonAvailable() {
			continue
		}
		if SupportsType(t) {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func unsupportedMessage(typ string) string {
	return fmt.Sprintf("%s: job type %q cannot run on %s/%s; nothing was executed", ReasonUnsupportedPlatform, typ, runtime.GOOS, runtime.GOARCH)
}

// ScriptCmd is a ready-to-run interpreter invocation. Cleanup (may be nil)
// removes any temporary file and must be called after the process ended.
type ScriptCmd struct {
	Name    string
	Args    []string
	Env     []string
	Cleanup func()
}
