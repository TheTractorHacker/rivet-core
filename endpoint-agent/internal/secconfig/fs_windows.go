//go:build windows

package secconfig

import "os"

// On Windows the install directories are protected by their inherited ACL (Program Files, ProgramData\ClamAV); there is no portable owner/mode check
// from the standard library, so the symlink walk and the allowlist are the checks made here.
func dirTrusted(fi os.FileInfo, strictOwner bool) bool  { return true }
func fileTrusted(fi os.FileInfo, strictOwner bool) bool { return true }
func chownLike(path string, like os.FileInfo) error     { return nil }
func syncDir(dir string)                                {}
