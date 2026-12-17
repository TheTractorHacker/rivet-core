package secconfig

import (
	"errors"
	"strings"
)

// allowedKeys is the closed list of settings per file (the same list the server's adapter renders). Hook settings that run programs (VirusEvent,
// OnUpdateExecute, ...), Include, User, network listeners and the proxy password are not on it: a body naming one is refused.
var allowedKeys = map[string]map[string]bool{
	FileClamd: set("LogFile", "LogTime", "LocalSocket", "MaxThreads", "MaxDirectoryRecursion", "FollowDirectorySymlinks", "FollowFileSymlinks",
		"ScanPE", "ScanELF", "ScanOLE2", "ScanPDF", "ScanHTML", "ScanArchive", "MaxFileSize", "MaxScanSize", "StreamMaxLength", "ExcludePath"),
	FileFreshclam: set("DatabaseMirror", "PrivateMirror", "Checks", "DatabaseDirectory", "UpdateLogFile", "LogTime", "NotifyClamd",
		"HTTPProxyServer", "HTTPProxyPort", "HTTPProxyUsername"),
}

func set(k ...string) map[string]bool {
	m := make(map[string]bool, len(k))
	for _, s := range k {
		m[s] = true
	}
	return m
}

// ValidateBody checks a body against the closed list: printable ASCII plus tab and line breaks, short lines, `Key value` lines of known keys, comments.
func ValidateBody(file, body string) error {
	keys := allowedKeys[file]
	if keys == nil || body == "" || len(body) > MaxBodyBytes {
		return errors.New("bad size or file")
	}
	settings := 0
	for _, r := range []byte(body) {
		if !(r == '\t' || r == '\n' || r == '\r' || (r >= 0x20 && r <= 0x7e)) {
			return errors.New("a character is not allowed")
		}
	}
	for _, line := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if len(line) > MaxLineBytes {
			return errors.New("a line is too long")
		}
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		f := strings.Fields(t)
		if len(f) < 2 || !keys[f[0]] {
			return errors.New("a setting is not on the list")
		}
		settings++
	}
	if settings == 0 {
		return errors.New("no setting")
	}
	return nil
}
