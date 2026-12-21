//go:build darwin

package clamav

import (
	"errors"

	"golang.org/x/sys/unix"
)

// macOS has no openat2: the path is walked one component at a time with O_NOFOLLOW. (A system link such as /tmp or /var is refused with link_in_path;
// the job must name the real path, for example /private/tmp.)
func openDirNoLinks(path string) (int, error) { return walkOpenDir(path) }

// renameNoReplace is renameatx_np(RENAME_EXCL); where the file system lacks it, a hard link followed by an unlink.
func renameNoReplace(odir int, old string, ndir int, nw string) error {
	err := unix.RenameatxNp(odir, old, ndir, nw, unix.RENAME_EXCL)
	if err == nil || !(errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS)) {
		return err
	}
	if err := unix.Linkat(odir, old, ndir, nw, 0); err != nil {
		return err
	}
	return unix.Unlinkat(odir, old, 0)
}
