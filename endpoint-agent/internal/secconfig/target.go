package secconfig

import (
	"os"
	"path/filepath"
)

// candidates are the absolute paths a logical file may live at, in order of preference. The list is closed: a job never names a path.
func (e Engine) candidates(file string) []string {
	if c, ok := e.Targets[file]; ok {
		return c
	}
	if e.goos() == "windows" {
		var out []string
		seen := map[string]bool{}
		for _, env := range []string{"ProgramFiles", "ProgramData", "ProgramFiles(x86)"} {
			if base := os.Getenv(env); base != "" && filepath.IsAbs(base) {
				p := filepath.Join(base, "ClamAV", file)
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
		if len(out) == 0 {
			out = []string{`C:\Program Files\ClamAV\` + file, `C:\ProgramData\ClamAV\` + file}
		}
		return out
	}
	switch file {
	case FileClamd:
		return []string{"/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf", "/usr/local/etc/clamd.conf"}
	case FileFreshclam:
		return []string{"/etc/clamav/freshclam.conf", "/etc/freshclam.conf", "/usr/local/etc/freshclam.conf"}
	}
	return nil
}

// target is a checked, existing configuration file.
type target struct {
	Path string
	Info os.FileInfo
	Data []byte
}

// resolve finds the first candidate that exists and checks it: no symlink on the way, a regular file, not writable by others, root-owned (strict).
func (e Engine) resolve(file string) (target, string) {
	for _, p := range e.candidates(file) {
		fi, err := walkNoSymlink(p, !e.TrustAnyOwner)
		switch err {
		case nil:
		case errMissing:
			continue
		default:
			return target{}, DetailUnsafePath
		}
		if !fi.Mode().IsRegular() || !fileTrusted(fi, !e.TrustAnyOwner) {
			return target{}, DetailUnsafePath
		}
		data, err := readTarget(p, fi)
		if err != nil {
			return target{}, DetailUnsafePath
		}
		return target{Path: p, Info: fi, Data: data}, ""
	}
	return target{}, DetailNotInstalled
}
