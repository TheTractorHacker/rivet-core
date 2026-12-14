//go:build !windows

package remote

import (
	"os"
	"syscall"
)

// deviceOf is the device id of the file system an entry lives on (the one-filesystem rule).
func deviceOf(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}

// diskUsage is the space a file occupies (allocated blocks), not its apparent size: a sparse file does not fill the disk.
func diskUsage(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512
	}
	return fi.Size()
}

func inodeOf(fi os.FileInfo) (links uint64, key inodeKey, ok bool) {
	st, k := fi.Sys().(*syscall.Stat_t)
	if !k {
		return 0, inodeKey{}, false
	}
	return uint64(st.Nlink), inodeKey{uint64(st.Dev), uint64(st.Ino)}, true
}
