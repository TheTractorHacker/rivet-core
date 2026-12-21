// Package secconfig implements the sec_config_apply and sec_config_hash jobs (RivetCore Security, configuration management lane): the agent half of a
// configuration deployment.
//
// A deployment is one signed job per managed file. The job carries the whole (small, ASCII) file body in flat string chunks, so there is no second
// download to authenticate: the job signature already covers it. The agent re-checks everything the server also checked (it is not trusted for syntax):
// provider, operating system, SHA-256 of the assembled body, size, and the file's own content against a closed list of settings. It then backs up the
// current file (root-only), writes the new one atomically (temp file in the same directory, correct mode, fsync, rename), restarts the one service that
// reads the file through a closed allowlist (never a shell, never a command from the server), verifies the file hash and the service state, and rolls
// back from the backup on any failure. Every state is reported (downloading, validating, applying, verifying, successful, failed, rolled_back) together
// with the effective hash, which is what the server's drift detector compares.
//
// The target files are a closed allowlist per provider (ClamAV: clamd.conf and freshclam.conf). Wazuh's ossec.conf is deliberately not touched.
package secconfig

// Job type wire names (the same strings as jobs.TypeSecConfig*; a test keeps them equal). The registry limits a name to 20 characters.
const (
	JobApply = "sec_config_apply"
	JobHash  = "sec_config_hash"
)

// Capability strings announced in the check-in.
const (
	CapApply = "securitycfg:apply"
	CapHash  = "securitycfg:hash"
	// CapPreserve: the agent accepts the job parameter `preserve` (Linux only). It does not announce securitycfg:set.
	CapPreserve = "securitycfg:preserve"
)

// Providers and files.
const (
	ProviderClamAV = "clamav"
	FileClamd      = "clamd.conf"
	FileFreshclam  = "freshclam.conf"
)

// Limits of the wire contract (the server enforces the same ones).
const (
	MaxBodyBytes   = 12288 // 12 chunks of 1024 bytes
	ChunkBytes     = 1024
	MaxChunks      = 12
	MaxLineBytes   = 512
	maxFileOnDisk  = 1 << 20
	backupsPerFile = 10
)

// Report states, in the order a deployment passes them. These are the DeploymentState values of the server.
const (
	StDownloading = "downloading"
	StValidating  = "validating"
	StApplying    = "applying"
	StVerifying   = "verifying"
	StSuccessful  = "successful"
	StFailed      = "failed"
	StRolledBack  = "rolled_back"
)

// Detail codes of a refused or failed job.
const (
	DetailInvalidParams = "invalid_params"
	DetailUnsupported   = "unsupported"
	DetailOSMismatch    = "os_mismatch"
	DetailProvider      = "provider_mismatch"
	DetailHashMismatch  = "hash_mismatch"
	DetailInvalidConfig = "invalid_config"
	DetailNotInstalled  = "not_installed"
	DetailUnsafePath    = "unsafe_path"
	DetailNoStateDir    = "no_state_dir"
	DetailBackupFailed  = "backup_failed"
	DetailWriteFailed   = "write_failed"
	DetailReloadFailed  = "reload_failed"
	DetailUnhealthy     = "unhealthy_after_apply"
	DetailVerifyFailed  = "verify_failed"
	DetailRollbackFail  = "rollback_failed"
	DetailPrivilegeDrop = "privilege_drop_not_kept"
	DetailPreserveBad   = "preserve_unreadable"
)
