package jobs

import (
	"strings"
	"unicode"
)

// startsOwnBlock says whether a PowerShell script begins with something that only counts at the very start of a script: a param block (attributes such as
// [CmdletBinding()] may come before it), a `using` statement, or a begin/process/end/dynamicparam/clean block. Behind other text `param` is taken for a command that does not
// exist, and the script goes on without its parameters. Only the start is read, the way PowerShell's own parser does: white space, line ends and comments are passed over, and a
// word counts only with what must follow it. The same words anywhere else (in a string, a function, a name such as Get-Process) mean nothing.
func startsOwnBlock(script string) bool {
	s := psScan{r: []rune(strings.TrimPrefix(script, "\ufeff"))}
	s.trivia(true)
	for s.at('[') { // attributes; `[int]$x = 1` has them too, but no param after them
		if !s.brackets() {
			return false
		}
		s.trivia(true)
	}
	switch strings.ToLower(s.word()) {
	case "param":
		s.trivia(true)
		return s.at('(')
	case "begin", "process", "end", "dynamicparam", "clean":
		s.trivia(true)
		return s.at('{')
	case "using":
		if s.trivia(false) == 0 {
			return false
		}
		switch strings.ToLower(s.word()) {
		case "namespace", "module", "assembly", "type", "command":
			return true
		}
	}
	return false
}

// psScan reads the start of a PowerShell script.
type psScan struct {
	r []rune
	i int
}

func (s *psScan) peek(n int) rune {
	if s.i+n < len(s.r) {
		return s.r[s.i+n]
	}
	return 0
}

func (s *psScan) at(c rune) bool { return s.i < len(s.r) && s.r[s.i] == c }

func isLineEnd(c rune) bool { return c == '\n' || c == '\r' }

// trivia passes over white space, comments, continued lines and (with lines) line ends, and returns how many characters that were.
func (s *psScan) trivia(lines bool) int {
	from := s.i
	for s.i < len(s.r) {
		c := s.r[s.i]
		switch {
		case isLineEnd(c):
			if !lines {
				return s.i - from
			}
			s.i++
		case unicode.IsSpace(c):
			s.i++
		case c == '`' && isLineEnd(s.peek(1)):
			if s.peek(1) == '\r' && s.peek(2) == '\n' {
				s.i++
			}
			s.i += 2
		case c == '#':
			for s.i < len(s.r) && !isLineEnd(s.r[s.i]) {
				s.i++
			}
		case c == '<' && s.peek(1) == '#':
			s.i += 2
			for s.i < len(s.r) && !(s.r[s.i] == '#' && s.peek(1) == '>') {
				s.i++
			}
			s.i = min(s.i+2, len(s.r))
		default:
			return s.i - from
		}
	}
	return s.i - from
}

// word reads letters, digits, `_` and `-` (a name such as param-list is one word); nothing else is a keyword.
func (s *psScan) word() string {
	from := s.i
	for s.i < len(s.r) && (unicode.IsLetter(s.r[s.i]) || unicode.IsDigit(s.r[s.i]) || s.r[s.i] == '_' || s.r[s.i] == '-') {
		s.i++
	}
	return string(s.r[from:s.i])
}

// PowerShell takes the typographic quotes for the plain ones.
func isSingleQuote(c rune) bool { return strings.ContainsRune("'\u2018\u2019\u201a\u201b", c) }
func isDoubleQuote(c rune) bool { return strings.ContainsRune("\"\u201c\u201d\u201e", c) }

// quoted passes over a string; false when it does not end.
func (s *psScan) quoted() bool {
	same := isSingleQuote
	double := isDoubleQuote(s.r[s.i])
	if double {
		same = isDoubleQuote
	}
	for s.i++; s.i < len(s.r); s.i++ {
		switch c := s.r[s.i]; {
		case double && c == '`':
			s.i++
		case same(c) && same(s.peek(1)):
			s.i++
		case same(c):
			s.i++
			return true
		}
	}
	return false
}

// hereString passes over @'...'@ or @"..."@, which ends only at the start of a line; false when it does not end.
func (s *psScan) hereString() bool {
	same := isSingleQuote
	if isDoubleQuote(s.peek(1)) {
		same = isDoubleQuote
	}
	for s.i += 2; s.i < len(s.r); s.i++ {
		if isLineEnd(s.r[s.i]) && same(s.peek(1)) && s.peek(2) == '@' {
			s.i += 3
			return true
		}
	}
	return false
}

// brackets passes over [...] with everything in it; false when it does not end.
func (s *psScan) brackets() bool {
	depth := 0
	for s.i < len(s.r) {
		switch c := s.r[s.i]; {
		case c == '#' || c == '<' && s.peek(1) == '#':
			s.trivia(false)
		case c == '`':
			s.i += 2
		case c == '@' && (isSingleQuote(s.peek(1)) || isDoubleQuote(s.peek(1))):
			if !s.hereString() {
				return false
			}
		case isSingleQuote(c) || isDoubleQuote(c):
			if !s.quoted() {
				return false
			}
		case c == '[' || c == '(' || c == '{':
			depth++
			s.i++
		case c == ']' || c == ')' || c == '}':
			depth--
			s.i++
			if depth == 0 {
				return true
			}
		default:
			s.i++
		}
	}
	return false
}
