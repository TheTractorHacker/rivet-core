//go:build !linux && !darwin && !windows

package clamav

import "os"

// No safe directory handles on this platform: the quarantine is refused. (The agent ships for Linux and Windows only.)
type secureDir struct{}

func (d *secureDir) Close() {}

type heldFile struct {
	f    *os.File
	meta fileMeta
}

func (h *heldFile) Close()                                      {}
func (h *heldFile) moveTo(dst *secureDir, name string) error    { return errNoSecureFS }
func (h *heldFile) removeSource() error                         { return errNoSecureFS }
func (h *heldFile) chmod(perm os.FileMode) error                { return errNoSecureFS }
func openSecureDir(path string) (*secureDir, error)             { return nil, errNoSecureFS }
func (d *secureDir) openRegular(name string) (*heldFile, error) { return nil, errNoSecureFS }
func (d *secureDir) createExcl(name string, perm os.FileMode) (*os.File, error) {
	return nil, errNoSecureFS
}
func (d *secureDir) removeName(name string) error { return errNoSecureFS }
