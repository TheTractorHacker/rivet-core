//go:build linux

package jobs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"rivetit-agent/internal/childenv"
)

// A current_user job runs with no_new_privs, which stops setuid programs started by the job itself. It does not stop a program started through the
// user's own service manager (the session bus is part of the job's environment, and the manager is the user's, not the job's), so a user who can reach
// root without typing a password could reach it from the job. Such an account is refused before anything runs. An account that only belongs to the sudo,
// wheel or admin group, and has to type a password, is not refused: the job cannot type it.
//
// Causes (policy): sudo_without_password, sudo_timestamp_global, sudo_unverifiable, doas_without_password.

var (
	sudoPaths = []string{"/usr/bin/sudo", "/bin/sudo", "/usr/sbin/sudo", "/usr/local/bin/sudo"}
	doasPaths = []string{"/usr/bin/doas", "/bin/doas", "/usr/local/bin/doas", "/usr/sbin/doas"}
	doasConfs = []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"}
	// sudoTrustAny skips the root-ownership check of the tools (tests only).
	sudoTrustAny bool
)

const sudoTimeout = 10 * time.Second

func findTool(paths []string) string {
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err == nil && fi.Mode().IsRegular() && (sudoTrustAny || rootOwnedNotWritable(fi)) {
			return p
		}
	}
	return ""
}

func toolPresent(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// passwordlessRootRoute returns the cause word of a refusal, or "" when the account has no way to root without a password.
func passwordlessRootRoute(a account, groups []uint32) string {
	if c := sudoRoute(a, groups); c != "" {
		return c
	}
	return doasRoute(a, groups)
}

// ---- sudo

func sudoRoute(a account, groups []uint32) string {
	bin := findTool(sudoPaths)
	if bin == "" {
		if toolPresent(sudoPaths) {
			return "sudo_unverifiable" // present but not a root-owned file we can trust to ask
		}
		return "" // sudo is not installed
	}
	out, status := runSudo(bin, "-n", "-l", "-U", a.name)
	if out == nil {
		return "sudo_unverifiable"
	}
	names := groupNames(groups)
	v := parseSudoList(string(out), names)
	if v.noRights && !v.rules && !v.unparsed {
		return "" // sudo says the account has no sudo rights at all (it exits 1 or 0 depending on the version)
	}
	if status != 0 || v.unparsed {
		return "sudo_unverifiable"
	}
	if v.passwordless {
		return "sudo_without_password"
	}
	if v.rootRules && v.globalTimestamp {
		return "sudo_timestamp_global"
	}
	if v.rootRules && !v.timestampKnown {
		// the compiled-in default is read from `sudo -V`; a sudo that does not say is not judged
		if def := sudoDefaultTimestamp(bin); def == "global" {
			return "sudo_timestamp_global"
		} else if def == "" {
			return "sudo_unverifiable"
		}
	}
	return ""
}

func groupNames(groups []uint32) []string {
	var out []string
	for _, g := range groups {
		if n := groupName(g); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// runSudo runs sudo as the agent (root) with a fixed environment, no input and a short timeout. out is nil when it could not be run; status is the exit code.
func runSudo(bin string, args ...string) (out []byte, status int) {
	ctx, cancel := context.WithTimeout(context.Background(), sudoTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.Env = append(childenv.Base(), "LC_ALL=C", "LANGUAGE=C")
	c.Dir = "/"
	c.WaitDelay = 2 * time.Second // a child that keeps the pipe open must not hold the check past its timeout
	var buf bytes.Buffer
	c.Stdout, c.Stderr = &buf, &buf
	err := c.Run()
	if buf.Len() > 1<<20 {
		return nil, -1
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return buf.Bytes(), 0
	case errors.As(err, &ee) && ctx.Err() == nil:
		return buf.Bytes(), ee.ExitCode()
	}
	return nil, -1
}

// sudoDefaultTimestamp reads the compiled-in timestamp_type from `sudo -V` ("Type of authentication timestamp record: tty"); "" when it does not say.
func sudoDefaultTimestamp(bin string) string {
	out, status := runSudo(bin, "-V")
	if out == nil || status != 0 {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "Type of authentication timestamp record" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type sudoVerdict struct {
	noRights        bool // "is not allowed to run sudo"
	rules           bool
	rootRules       bool // a rule that can run something as root, with or without a password
	passwordless    bool // a root rule that needs no password
	globalTimestamp bool
	timestampKnown  bool // the listing itself says what timestamp_type is
	unparsed        bool // a line was not understood: the answer is not trusted
}

var (
	ruleRE   = regexp.MustCompile(`^\s+\(([^)]*)\)\s*(.*)$`)
	tagRE    = regexp.MustCompile(`^([A-Z_]+):\s*(.*)$`)
	notAllow = regexp.MustCompile(`is not allowed to run sudo on`)
)

// parseSudoList reads the output of `sudo -l -U user`. It is conservative: anything it does not understand sets unparsed, and a rule that may run as
// root without a password (any command, not only ALL) is passwordless. Defaults are read in order, so the last of a setting wins.
func parseSudoList(out string, groupNames []string) sudoVerdict {
	var v sudoVerdict
	authenticate := true
	var exempt []string
	section := ""
	for _, line := range joinContinuations(out) {
		line = strings.TrimRight(line, "\r ")
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			continue
		case notAllow.MatchString(t):
			v.noRights = true
			continue
		case strings.HasPrefix(t, "Matching Defaults entries"), strings.HasPrefix(t, "Runas and Command-specific defaults"):
			section = "defaults"
			continue
		case strings.HasPrefix(t, "User ") && strings.Contains(t, "may run the following commands"):
			section = "rules"
			continue
		case strings.HasPrefix(t, "sudo:"):
			v.unparsed = true // a diagnostic, not a listing
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			v.unparsed = true // a heading that is not one of the known ones (for example the verbose listing): the format is not the one understood
			continue
		}
		if section == "defaults" {
			for _, item := range strings.Split(t, ",") {
				item = strings.TrimSpace(item)
				if rest, ok := strings.CutPrefix(item, "Defaults"); ok {
					// "Defaults>root !authenticate", "Defaults!/usr/bin/x !authenticate": limited to a user or command, counted as if it applied to all
					if _, after, found := strings.Cut(rest, " "); found {
						item = strings.TrimSpace(after)
					}
				}
				switch {
				case item == "!authenticate":
					authenticate = false
				case item == "authenticate":
					authenticate = true
				case item == "!tty_tickets":
					v.globalTimestamp, v.timestampKnown = true, true
				case item == "tty_tickets":
					v.globalTimestamp, v.timestampKnown = false, true
				case strings.HasPrefix(item, "timestamp_type="):
					ty := strings.Trim(strings.TrimPrefix(item, "timestamp_type="), `"' `)
					v.globalTimestamp, v.timestampKnown = ty == "global", true
				case strings.HasPrefix(item, "exempt_group"):
					_, val, _ := strings.Cut(item, "=")
					exempt = append(exempt, strings.Trim(val, `"'% `))
				}
			}
			continue
		}
		m := ruleRE.FindStringSubmatch(line)
		if m == nil {
			v.unparsed = true
			continue
		}
		v.rules = true
		if !runsAsRoot(m[1]) {
			continue
		}
		v.rootRules = true
		noPass := false
		sawCommand := false
		for _, piece := range strings.Split(m[2], ",") {
			piece = strings.TrimSpace(piece)
			for {
				tm := tagRE.FindStringSubmatch(piece)
				if tm == nil {
					break
				}
				switch tm[1] {
				case "NOPASSWD":
					noPass = true
				case "PASSWD":
					noPass = false
				}
				piece = tm[2]
			}
			if piece != "" {
				sawCommand = true
				if noPass {
					v.passwordless = true
				}
			}
		}
		if !sawCommand {
			v.unparsed = true
		}
	}
	if v.rootRules && !authenticate {
		v.passwordless = true
	}
	if v.rootRules {
		for _, g := range exempt {
			if g == "" {
				v.unparsed = true // an exempt_group the listing did not name: cannot be judged
				continue
			}
			for _, mine := range groupNames {
				if mine == g {
					v.passwordless = true
				}
			}
		}
	}
	return v
}

// joinContinuations returns the lines of a listing, with the wrapped continuation of a rule (indented, not starting with "(") joined to its rule.
func joinContinuations(out string) []string {
	var lines []string
	inRules, lastRule := false, false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r ")
		t := strings.TrimSpace(l)
		if t != "" && l[0] != ' ' && l[0] != '\t' {
			inRules, lastRule = strings.Contains(t, "may run the following commands"), false
		} else if inRules && t != "" && !ruleRE.MatchString(l) && lastRule {
			lines[len(lines)-1] += " " + t
			continue
		} else if t != "" {
			lastRule = inRules && ruleRE.MatchString(l)
		}
		lines = append(lines, l)
	}
	return lines
}

// runsAsRoot reads the "(runas : group)" part of a rule: any user list that names root, uid 0 or ALL (even with exclusions: a negated name has been
// bypassed before) may become root.
func runsAsRoot(spec string) bool {
	users, _, _ := strings.Cut(spec, ":")
	for _, u := range strings.Split(users, ",") {
		u = strings.TrimSpace(u)
		switch u {
		case "ALL", "root", "#0":
			return true
		}
		if strings.HasPrefix(u, "#") && strings.Trim(u[1:], "0") == "" {
			return true
		}
	}
	return false
}

// ---- doas

// doasRoute reads doas.conf: a `permit nopass` rule for the account (or a group it is in) that is not limited to another target user. Where doas is
// installed and its configuration cannot be read, the account is not judged safe.
func doasRoute(a account, groups []uint32) string {
	if !toolPresent(doasPaths) {
		return ""
	}
	var data []byte
	found := false
	for _, p := range doasConfs {
		b, err := os.ReadFile(p)
		if err == nil {
			data, found = append(data, b...), true
			data = append(data, '\n')
		} else if !errors.Is(err, os.ErrNotExist) {
			return "sudo_unverifiable"
		}
	}
	if !found {
		return "" // doas refuses to run without a configuration
	}
	if doasNoPass(string(data), a.name, groupNames(groups)) {
		return "doas_without_password"
	}
	return ""
}

func doasNoPass(conf, user string, groups []string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(conf, "\\\n", " "), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "permit" {
			continue
		}
		nopass := false
		i := 1
		for ; i < len(f); i++ {
			switch {
			case f[i] == "nopass":
				nopass = true
				continue
			case f[i] == "nolog" || f[i] == "persist" || f[i] == "keepenv":
				continue
			case f[i] == "setenv":
				for i < len(f) && !strings.HasSuffix(f[i], "}") {
					i++
				}
				continue
			}
			break
		}
		if !nopass || i >= len(f) {
			continue
		}
		who := f[i]
		match := who == user || who == "ALL"
		if g, ok := strings.CutPrefix(who, ":"); ok {
			for _, mine := range groups {
				if mine == g {
					match = true
				}
			}
		}
		if !match {
			continue
		}
		target := "root"
		for j := i + 1; j+1 < len(f); j++ {
			if f[j] == "as" {
				target = f[j+1]
				break
			}
		}
		if target == "root" || target == "ALL" {
			return true
		}
	}
	return false
}
