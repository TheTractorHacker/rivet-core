package secconfig

import (
	"regexp"
	"strings"
)

// privilegeDrop lists, per file, the directives that make the program give up root. They are not settable from a job (they are not on the allowed
// list), so a configuration deployment must not remove them from a file that has them.
var privilegeDrop = map[string][]string{
	FileClamd:     {"User"},
	FileFreshclam: {"DatabaseOwner"},
}

func directive(line string) (key string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' {
		return "", false
	}
	f := strings.Fields(t)
	if len(f) < 2 {
		return "", false
	}
	return f[0], true
}

// preservePrivilegeDrop returns the file text to write: body, plus the active privilege-dropping directive of the file being replaced when the body
// has none. ok is false when such a directive exists but cannot be carried over unchanged (a character outside printable ASCII, or a line that is too
// long), in which case nothing may be written.
func preservePrivilegeDrop(file, body, current string) (final string, kept []string, ok bool) {
	names := privilegeDrop[file]
	if len(names) == 0 {
		return body, nil, true
	}
	nl := "\n"
	if strings.Contains(body, "\r\n") {
		nl = "\r\n"
	}
	have := map[string]bool{}
	for _, l := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if k, is := directive(l); is {
			have[k] = true
		}
	}
	last := map[string]string{}
	for _, l := range strings.FieldsFunc(current, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if k, is := directive(l); is {
			last[k] = strings.TrimSpace(l)
		}
	}
	out := body
	for _, n := range names {
		line, present := last[n]
		if !present || have[n] {
			continue
		}
		if len(line) > MaxLineBytes {
			return "", nil, false
		}
		for _, r := range []byte(line) {
			if !(r == '\t' || (r >= 0x20 && r <= 0x7e)) {
				return "", nil, false
			}
		}
		if !strings.HasSuffix(out, "\n") {
			out += nl
		}
		out += "# kept by Rivet: the program drops its privileges" + nl + line + nl
		kept = append(kept, n)
	}
	return out, kept, true
}

// preserveDirective is the only value of the job parameter `preserve` per file.
var preserveDirective = map[string]string{FileClamd: "User", FileFreshclam: "DatabaseOwner"}

var accountRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// preserveRequested carries over the directive a job names: the last active line of the file being replaced whose first word is it (case-sensitive,
// one value, a plain account name) is appended unchanged. No such line: nothing is appended. Several such lines, or a value that is not a plain account
// name, is ok=false (preserve_unreadable) and nothing may be written.
func preserveRequested(directiveName, body, current string) (final string, kept []string, ok bool) {
	var line string
	n := 0
	for _, l := range strings.FieldsFunc(current, func(r rune) bool { return r == '\n' || r == '\r' }) {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		f := strings.Fields(t)
		if f[0] != directiveName {
			continue
		}
		n++
		if len(f) != 2 || !accountRE.MatchString(f[1]) {
			return "", nil, false
		}
		line = f[0] + " " + f[1]
	}
	if n > 1 {
		return "", nil, false
	}
	if n == 0 {
		return body, nil, true
	}
	nl := "\n"
	if strings.Contains(body, "\r\n") {
		nl = "\r\n"
	}
	if !strings.HasSuffix(body, "\n") {
		body += nl
	}
	return body + line + nl, []string{directiveName}, true
}
