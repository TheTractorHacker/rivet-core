//go:build !linux && !darwin && !windows

package clamav

import "os"

// No safe directory handles on this platform: the quarantine is refused. (The agent ships for Linux and Windows only.)
type secureDir struct{}

func (d *secureDir) Close() {}

type heldFile struct {
	f    *os.File
	meta fileMeta
	dir  *secureDir
	name string
}

func (h *heldFile) Close()                                      {}
func (h *heldFile) moveTo(dst *secureDir, name string) error    { return errNoSecureFS }
func (h *heldFile) removeSource() error                         { return errNoSecureFS }
func (h *heldFile) protect(f finalize) error                    { return errNoSecureFS }
func setFileProtection(h *os.File, f finalize) error            { return errNoSecureFS }
func openSecureDir(path string) (*secureDir, error)             { return nil, errNoSecureFS }
func (d *secureDir) openRegular(name string) (*heldFile, error) { return nil, errNoSecureFS }
func (d *secureDir) createExcl(name string, perm os.FileMode) (*os.File, error) {
	return nil, errNoSecureFS
}
func (d *secureDir) removeName(name string) error      { return errNoSecureFS }
func (d *secureDir) renameWithin(old, nw string) error { return errNoSecureFS }
func (d *secureDir) has(name string) bool              { return false }
func openSecureDirRO(path string) (*secureDir, error)  { return nil, errNoSecureFS }
func (h *heldFile) aclString() string                  { return "" }
func (d *secureDir) renameHeld(out *os.File, tmp, name string) error {
	return errNoSecureFS
}

func (h *heldFile) stillAt(d *secureDir, name string) bool { return false }

// copyAttrsTo: a copy takes no attribute from the source here (there is no read-only attribute to carry).
func (h *heldFile) copyAttrsTo(out *os.File) {}
