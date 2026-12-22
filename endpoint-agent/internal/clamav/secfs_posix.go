//go:build linux || darwin

package clamav

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// secureDir is a directory held open by file descriptor. Names are only ever used relative to it.
type secureDir struct {
	fd   int
	path string
}

func (d *secureDir) Close() {
	if d != nil && d.fd >= 0 {
		_ = unix.Close(d.fd)
		d.fd = -1
	}
}

// openSecureDir opens an absolute, clean directory path and refuses a link (symbolic link or magic link) in any component.
func openSecureDir(path string) (*secureDir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errNoParent
	}
	fd, err := openDirNoLinks(path)
	if err != nil {
		return nil, err
	}
	d := &secureDir{fd: fd, path: path}
	if testAfterParentOpen != nil {
		testAfterParentOpen(path)
	}
	return d, nil
}

// walkOpenDir opens path one component at a time with O_NOFOLLOW, each relative to the previous descriptor. It is the portable form and the
// fallback where openat2 is missing (kernels older than 5.6, or a sandbox that blocks the call).
func walkOpenDir(path string) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	cur, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(cur, part, flags, 0)
		if err != nil {
			var st unix.Stat_t
			isLink := false
			if (errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)) && unix.Fstatat(cur, part, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				isLink = true
			}
			_ = unix.Close(cur)
			switch {
			case isLink || errors.Is(err, unix.ELOOP):
				return -1, errLinkInPath
			case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
				return -1, errNoParent
			}
			return -1, err
		}
		_ = unix.Close(cur)
		cur = next
	}
	return cur, nil
}

func metaOf(st *unix.Stat_t) fileMeta {
	return fileMeta{Size: int64(st.Size), Perm: uint32(st.Mode & 0o777), Links: uint64(st.Nlink), Dev: uint64(st.Dev), Ino: uint64(st.Ino), HasOwner: true, UID: st.Uid, GID: st.Gid}
}

// heldFile is a regular file opened without following a link, together with the name it was found under.
type heldFile struct {
	f    *os.File
	meta fileMeta
	dir  *secureDir
	name string
}

func (h *heldFile) Close() {
	if h != nil && h.f != nil {
		h.f.Close()
	}
}

// openRegular opens name in d for reading. A link, directory, device, FIFO or socket at the name is errNotRegular.
func (d *secureDir) openRegular(name string) (*heldFile, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errNotRegular
	}
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, errNotRegular
		}
		return nil, err
	}
	var st2 unix.Stat_t
	if err := unix.Fstat(fd, &st2); err != nil || st2.Mode&unix.S_IFMT != unix.S_IFREG || !metaOf(&st).same(metaOf(&st2)) {
		_ = unix.Close(fd)
		return nil, errNotRegular // swapped between the check and the open
	}
	_ = unix.SetNonblock(fd, false)
	return &heldFile{f: os.NewFile(uintptr(fd), name), meta: metaOf(&st2), dir: d, name: name}, nil
}

func (d *secureDir) stillIs(name string, want fileMeta) bool {
	var st unix.Stat_t
	if unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	return metaOf(&st).same(want)
}

// moveTo renames the held file to name in dst, never replacing anything. errCrossDevice means the caller must copy.
func (h *heldFile) moveTo(dst *secureDir, name string) error {
	if testForceCrossDevice {
		return errCrossDevice
	}
	if !h.dir.stillIs(h.name, h.meta) {
		return errChanged
	}
	if err := renameNoReplace(h.dir.fd, h.name, dst.fd, name); err != nil {
		switch {
		case errors.Is(err, unix.EEXIST):
			return errExists
		case errors.Is(err, unix.EXDEV):
			return errCrossDevice
		}
		return err
	}
	if !dst.stillIs(name, h.meta) {
		// the name was swapped for another file in the instant before the rename: put back what was moved, if the old place is still free
		_ = renameNoReplace(dst.fd, name, h.dir.fd, h.name)
		return errChanged
	}
	h.dir, h.name = dst, name
	return nil
}

// removeSource unlinks the held name once its content was copied, if it is still the same file.
func (h *heldFile) removeSource() error {
	if !h.dir.stillIs(h.name, h.meta) {
		return errChanged
	}
	return unix.Unlinkat(h.dir.fd, h.name, 0)
}

// protect gives the file the permission bits of f (after a move, best effort: the directory it is in is private anyway).
func (h *heldFile) protect(f finalize) error { return f.apply(h.f) }

func setFileProtection(h *os.File, f finalize) error {
	if f.Perm == 0 && !f.SetPerm {
		return nil
	}
	return h.Chmod(f.Perm)
}

// openSecureDirRO opens a directory only to read it (on Windows with no write access, so it can be held next to a handle that adds files).
func openSecureDirRO(path string) (*secureDir, error) { return openSecureDir(path) }

// aclString is the Windows DACL of the file; there is none here.
func (h *heldFile) aclString() string { return "" }

// renameHeld renames out (a file this process created in d under tmp) to name, never replacing anything. The directory's owner may swap the temporary
// name for another file at any moment, so the name is checked before and after, and what moved is put back when it is not the file that was written.
func (d *secureDir) renameHeld(out *os.File, tmp, name string) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(out.Fd()), &st); err != nil {
		return err
	}
	want := metaOf(&st)
	if !d.stillIs(tmp, want) {
		return errChanged
	}
	if err := renameNoReplace(d.fd, tmp, d.fd, name); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return errExists
		}
		return err
	}
	if !d.stillIs(name, want) {
		_ = renameNoReplace(d.fd, name, d.fd, tmp) // not what was written: put it back and let the caller remove it
		return errChanged
	}
	return nil
}

// renameWithin renames a name to another in the same directory, never replacing.
func (d *secureDir) renameWithin(old, nw string) error {
	if err := renameNoReplace(d.fd, old, d.fd, nw); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return errExists
		}
		return err
	}
	return nil
}

// has reports whether name exists in d (without following a link).
func (d *secureDir) has(name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}

// createExcl creates name in d, failing when anything (even a link) is already there.
func (d *secureDir) createExcl(name string, perm os.FileMode) (*os.File, error) {
	fd, err := unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// removeName unlinks name (a link is removed itself, never followed).
func (d *secureDir) removeName(name string) error { return unix.Unlinkat(d.fd, name, 0) }

// clearReadOnly: there is no read-only attribute to clear (unlinking needs the directory, not the file).
func (h *heldFile) clearReadOnly() error { return nil }

// stillAt reports whether the held file is, now, the file called name in the held directory (same device and inode).
func (h *heldFile) stillAt(d *secureDir, name string) bool {
	var st unix.Stat_t
	if unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	return metaOf(&st).same(h.meta)
}
