//go:build !windows

package secconfig

import (
	"os"
	"syscall"
)

// dirTrusted: every directory on the way to a target must not be writable by group or others and be owned by root. Tests (strictOwner false) skip
// this: their temp directories live under a sticky world-writable /tmp.
func dirTrusted(fi os.FileInfo, strictOwner bool) bool {
	if !strictOwner {
		return true
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return false
	}
	return true
}

// fileTrusted: the file itself is not writable by others and (strict) owned by root.
func fileTrusted(fi os.FileInfo, strictOwner bool) bool {
	if fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	if strictOwner {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return false
		}
	}
	return true
}

func chownLike(path string, like os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil // only root can give a file away; the new file then belongs to the agent's user (which is the file's owner when not root)
	}
	if st, ok := like.Sys().(*syscall.Stat_t); ok {
		return os.Chown(path, int(st.Uid), int(st.Gid))
	}
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
