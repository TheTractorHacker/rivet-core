//go:build windows

package remote

import "os"

// Windows: a drive letter is one volume, and a mount point or junction into another volume is a reparse point (not a plain directory in Go's mode bits), so the
// walk does not need a device id. WINDOWS-UNVERIFIED: cross-compiled and vetted only.
func deviceOf(os.FileInfo) (uint64, bool) { return 0, false }

func diskUsage(fi os.FileInfo) int64 { return fi.Size() }

func inodeOf(os.FileInfo) (uint64, inodeKey, bool) { return 0, inodeKey{}, false }
