//go:build linux

package clamav

import (
	"errors"

	"golang.org/x/sys/unix"
)

// openDirNoLinks uses openat2 with RESOLVE_NO_SYMLINKS (the kernel refuses a link in any component, atomically) and falls back to a component-by-component
// O_NOFOLLOW walk where the call is missing (before Linux 5.6), blocked (seccomp) or not supported by the build.
func openDirNoLinks(path string) (int, error) {
	if !testNoOpenat2 {
		how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
		fd, err := unix.Openat2(unix.AT_FDCWD, path, &how)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, unix.ELOOP):
			return -1, errLinkInPath
		case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
			return -1, errNoParent
		case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM), errors.Is(err, unix.EINVAL), errors.Is(err, unix.E2BIG), errors.Is(err, unix.EOPNOTSUPP):
			// fall through to the walk
		default:
			return -1, err
		}
	}
	return walkOpenDir(path)
}

// renameNoReplace is renameat2(RENAME_NOREPLACE); on a file system without it, a hard link followed by an unlink (link fails when the target exists).
func renameNoReplace(odir int, old string, ndir int, nw string) error {
	err := unix.Renameat2(odir, old, ndir, nw, unix.RENAME_NOREPLACE)
	if err == nil || !(errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP)) {
		return err
	}
	if err := unix.Linkat(odir, old, ndir, nw, 0); err != nil {
		return err
	}
	return unix.Unlinkat(odir, old, 0)
}
