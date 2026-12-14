// Package restricted runs script jobs in the RESTRICTED execution context (EXEC-B1): as one fixed, non-administrative local account that the
// agent (root / Local SYSTEM) creates on the device the first time a restricted job arrives.
//
//   - Linux: the system user rivet-restricted (no login shell, locked password, no sudo, no supplementary group). The job is started through the
//     agent's own binary as a tiny launch helper: the kernel switches the child to the account at fork time (SysProcAttr.Credential:
//     setgroups([]), setgid, setuid), then the helper, already unprivileged, verifies it cannot regain root, sets no_new_privs, lowers its
//     resource limits and umask, and executes the interpreter. The job runs in a private 0700 work directory that is not the agent's, with an
//     allow-listed environment, inside its own cgroup, and nothing of the account survives the job.
//   - Windows (Windows-unverified, behind the config flag windows_exec_contexts, off by default): the local standard user RivetRestricted.
//
// When anything of that cannot be established the job is REFUSED (identity_failed, context_unavailable) and nothing runs; it is never run as
// root / SYSTEM instead. The agent's own files stay out of the account's reach through their permissions (state directory 0700 root, every
// file in it 0600; Windows: SYSTEM and Administrators only, plus an explicit deny for the account).
package restricted

import (
	"errors"

	"rivetit-agent/internal/jobs"
)

// Names of the context and of the account it runs as.
const (
	Context     = jobs.ContextRestricted
	Capability  = "exec:restricted"
	LinuxUser   = "rivet-restricted"
	WindowsUser = "RivetRestricted"
)

// Runner is the restricted context of this operating system and build.
type Runner interface {
	jobs.ContextRunner
	// Available reports whether the context can be used now (the agent announces exec:restricted only then): nil = yes.
	Available() error
}

// Fixed cause words of a refusal (they go into the report's fixed text; details are only logged).
const (
	causeNotRoot        = "not_root"
	causeHelper         = "helper_unusable"
	causeHelperFailed   = "helper_failed"
	causeAccountCreate  = "account_create_failed"
	causeAccountUnsafe  = "account_unsafe"
	causeAccountMissing = "account_missing"
	causeWorkdir        = "workdir_failed"
	causeCleanup        = "cleanup_incomplete"
	causeProcessLeft    = "account_process_left"
	causeUnsupported    = "execution_context_unsupported"
	causeDisabled       = "windows_exec_contexts_off"
)

func identityFailed(cause string, err error) error {
	return &jobs.ContextError{Reason: jobs.RefuseIdentityFailed, Cause: "restricted_" + cause, Err: err}
}

func unavailable(cause string, err error) error {
	return &jobs.ContextError{Reason: jobs.RefuseContextUnavailable, Cause: "restricted_" + cause, Err: err}
}

func unsupported(cause string, err error) error {
	return &jobs.ContextError{Reason: jobs.RefuseContextUnsupported, Cause: "restricted_" + cause, Err: err}
}

// isIdentityFailure reports whether err is an identity_failed refusal (the account could not be created or is unsafe).
func isIdentityFailure(err error) bool {
	var ce *jobs.ContextError
	return errors.As(err, &ce) && ce.Reason == jobs.RefuseIdentityFailed
}
