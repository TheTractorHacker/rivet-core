package clamav

import (
	"errors"
	"io/fs"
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
)

// fileMeta identifies an open file: the (device, index) pair names the object, so a name that was swapped for another file is noticed.
type fileMeta struct {
	Size  int64
	Perm  uint32
	Links uint64
	Dev   uint64
	Ino   uint64
}

func (m fileMeta) same(o fileMeta) bool { return m.Dev == o.Dev && m.Ino == o.Ino }

// Test hooks (zero in production).
var (
	testAfterParentOpen  func(dir string) // called once the parent is held and before any name is used
	testForceCrossDevice bool             // a rename reports "different file system"
	testNoOpenat2        bool             // Linux: use the component-by-component fallback
)

func isExist(err error) bool { return errors.Is(err, fs.ErrExist) }
