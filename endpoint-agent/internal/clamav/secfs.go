package clamav

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
)

// The quarantine never resolves a job-supplied path by name more than once. It opens the parent directory without following a link in any
// component (secureDir), then works on names relative to that handle (secfs_*.go: openat2/openat on Linux, a component walk on macOS, handles
// opened without following reparse points on Windows). Hard links, a file that was swapped after it was checked and a move across file systems
// are handled in the same layer.

var (
	errLinkInPath   = errors.New("link_in_path")
	errHardLinked   = errors.New("hard_linked")
	errHashMismatch = errors.New("sha256_mismatch")
	errChanged      = errors.New("changed_during_move")
	errCrossDevice  = errors.New("cross_device") // internal: the caller copies instead
	errNoSecureFS   = errors.New("unsupported")
	// Windows: the system does not do a rename relative to a directory handle, which the move needs to be safe (it fails closed).
	errNoRelRename = errors.New("relative_rename_unsupported")
	// Windows: a renamed file did not land in the held directory and could not simply be put back. Its content is kept (put back by copy, or the file
	// stays where it landed when even that failed); the job fails with this reason so that somebody looks at it.
	errMisplacedFile    = errors.New("misplaced_file")
	errPermsNotRestored = errors.New("permissions_not_restored") // a restore was refused: the recorded permissions could not be given; file and record stay in the quarantine
	errRestoreStranded  = errors.New("restore_incomplete")       // the same, and the file could not be moved back: it stays where it is, private
)

// misplacedError is errMisplacedFile that also says where the file is: put back or copied back failed, so it stays where it landed.
type misplacedError struct{ Where string }

func (e *misplacedError) Error() string        { return errMisplacedFile.Error() }
func (e *misplacedError) Is(target error) bool { return target == errMisplacedFile }

// misplacedAt is the error for a file that is left at where (when where is unknown, the plain error).
func misplacedAt(where string) error {
	if where == "" {
		return errMisplacedFile
	}
	return &misplacedError{Where: where}
}

// fileMeta identifies an open file: the (device, index) pair names the object, so a name that was swapped for another file is noticed.
type fileMeta struct {
	Size     int64
	Perm     uint32
	Links    uint64
	Dev      uint64
	Ino      uint64
	HasOwner bool // UID and GID are meaningful (not on Windows)
	UID, GID uint32
}

func (m fileMeta) same(o fileMeta) bool { return m.Dev == o.Dev && m.Ino == o.Ino }

// Test hooks (zero in production).
var (
	testAfterParentOpen  func(dir string) // called once the parent is held and before any name is used
	testForceCrossDevice bool             // a rename reports "different file system"
	testNoOpenat2        bool             // Linux: use the component-by-component fallback
)

func isExist(err error) bool { return errors.Is(err, fs.ErrExist) }

// finalize is what a file gets while it is still open and still has a temporary or private name, before it gets its final one.
type finalize struct {
	Perm    os.FileMode
	SetPerm bool   // give the file Perm even when it is 0 (a file whose mode was 000 comes back as 000)
	ACL     string // Windows: the DACL (SDDL) to give back; falls back to Inherit when it cannot be applied
	Owner   *Owner // nil: leave the owner alone
	Inherit bool   // Windows: take the ACL of the destination directory
	Protect bool   // Windows: a private ACL (SYSTEM and Administrators only)
	Skip    bool   // do not touch the file (it is hard linked: the change would reach the other names)
}

// apply sets the owner and then the mode (chown can clear setuid bits, so the mode goes last). An owner that cannot be given (the agent is not root)
// is not an error: the file is then owned by whoever created it.
func (f finalize) apply(h *os.File) error {
	if f.Skip {
		return nil
	}
	if f.Owner != nil {
		if err := h.Chown(f.Owner.UID, f.Owner.GID); err != nil && os.Geteuid() == 0 {
			return err
		}
	}
	return setFileProtection(h, f)
}

// Owner is the recorded owner of a quarantined file (Linux and macOS).
type Owner struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

func randName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return ".rivet-" + hex.EncodeToString(b[:])
}
