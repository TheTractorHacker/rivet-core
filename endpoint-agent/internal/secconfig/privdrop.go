package secconfig

import "strings"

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
