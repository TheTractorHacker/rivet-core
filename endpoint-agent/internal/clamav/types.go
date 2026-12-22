// Package clamav implements the clamav_status, clamav_scan and clamav_quarantine jobs (RivetCore Security, ClamAV lane).
//
// ClamAV stays a separate program: this package only starts its command line tools (clamscan, clamdscan, freshclam, clamd) from an argv list and
// reads what they print. It never links a ClamAV library. It is not an EDR: there is no real-time blocking here, only detection of what is installed,
// on-demand scans and a quarantine the server asks for. Nothing a scan finds is ever deleted or moved by the scan itself.
//
// The server is not trusted for syntax: every parameter is re-validated (unknown keys, relative paths, parent references, an id that is not 32 hex
// characters are refused before anything runs). The agent never runs a shell.
package clamav

// Job type wire names (the same strings as jobs.TypeClamav*; a test keeps them equal).
const (
	JobStatus     = "clamav_status"
	JobScan       = "clamav_scan"
	JobQuarantine = "clamav_quarantine"
)

// Capability strings announced in the check-in.
const (
	CapStatus     = "clamav:status"
	CapScan       = "clamav:scan"
	CapQuarantine = "clamav:quarantine"
	// CapSHA256: clamav_quarantine accepts and checks the `sha256` parameter, and scan findings carry the file hash.
	CapSHA256 = "clamav:sha256"
	// CapVerified: scan findings carry "verified": true when a second run confirmed them, and clamav_quarantine scans the file again (and checks it is
	// still the same file) right before the move.
	CapVerified = "clamav:verified"
)

// Limits of the wire contract.
const (
	MaxPaths           = 20
	MaxPathBytes       = 1024
	MaxPathsBytes      = 1024 // the whole `paths` parameter (the server accepts no string parameter longer than that)
	DefaultMaxFindings = 200
	MaxMaxFindings     = 500
	DefaultMaxMinutes  = 60
	MaxMaxMinutes      = 480
	maxDetail          = 200
	maxThreat          = 120
	maxList            = 200
)

// Detail codes of a refused or failed job.
const (
	DetailInvalidParams = "invalid_params"
	DetailUnsupported   = "unsupported"
	DetailNotInstalled  = "not_installed"
	DetailBusy          = "busy"
	DetailScanError     = "scan_error"
)

// Quarantine actions.
const (
	ActQuarantine = "quarantine"
	ActRestore    = "restore"
	ActDelete     = "delete"
	ActList       = "list"
)
