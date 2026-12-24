//go:build linux

package jobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"rivetit-agent/internal/childenv"
)

// A current_user job runs with no_new_privs, which stops setuid programs started by the job itself. It does not stop a program started through the
// user's own service manager (the session bus is part of the job's environment, and the manager is the user's, not the job's), so an account that can
// reach root without typing a password could reach it from the job. The rule is therefore turned around: an account may run current_user jobs only when
// the agent has asked every setuid sudo (and read doas's configuration), the answer is fully understood, and every rule in it needs a password.
// Anything else is refused: any NOPASSWD on any rule, whoever it runs as; any option, tag, setting or line the parser does not know; an answer that
// could not be obtained. An account that only belongs to the sudo, wheel or admin group, and has to type a password, is not refused: the job cannot
// type it.
//
// Causes (policy): sudo_without_password, sudo_timestamp_global, sudo_unverifiable, doas_without_password, doas_unverifiable, empty_password, password_unverifiable. The rule that caused a
// refusal is in the error of the agent's log line "refused job (not executed)", never in the report sent to the server.

var (
	// sudoDirs are searched for a setuid sudo (together with the directories of PATH); doasDirs the same for doas. Tests point them elsewhere.
	sudoDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/run/wrappers/bin", "/run/current-system/sw/bin", "/usr/lib/cargo/bin"}
	doasDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/run/wrappers/bin", "/run/current-system/sw/bin"}
	// doasConfs are files, doasConfDirs directories of files, that doas may read (the installed binary's own configuration path is added).
	doasConfs    = []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"}
	doasConfDirs = []string{"/etc/doas.d", "/usr/local/etc/doas.d"}
	// searchPath adds the directories of PATH to the search (tests switch it off: the real sudo and doas must never be run by a test).
	searchPath = true
	// sudoTrustAny takes any executable file for a trusted setuid sudo (tests only).
	sudoTrustAny bool
)

const sudoTimeout = 10 * time.Second

// passwordlessRootRoute returns the cause word of a refusal and the detail for the agent's log (the rule that caused it), or "" when the account has no
// way to root without a password that the agent can see.
func passwordlessRootRoute(a account, groups []uint32) (string, error) {
	if c, err := emptyPassword(a); c != "" {
		return c, err
	}
	if c, err := sudoRoute(a, groups); c != "" {
		return c, err
	}
	return doasRoute(a, groups)
}

// ---- an account whose password is empty

var (
	passwdFile = "/etc/passwd"
	shadowFile = "/etc/shadow"
)

// emptyPassword refuses an account that has no password at all. Where PAM allows an empty password (nullok, the default on Debian and Ubuntu), sudo for
// such an account asks, and the answer is an empty line: the way to root then needs no secret, whatever the rules say. The agent is root, so it
// can read the hash field. What it can and cannot see:
//   - the account is in /etc/passwd with an empty field: refused;
//   - the field is `x` (or similar) and /etc/shadow has the account with an empty hash field: refused (empty_password);
//   - /etc/shadow exists, is readable and has no entry for the account: the password lives elsewhere (LDAP, SSSD, a directory service). The agent cannot see
//     it and does not judge it; the sudo rules are still read. This is documented and not refused, because every such account would be refused otherwise;
//   - /etc/passwd or /etc/shadow exists and cannot be read or understood: refused (password_unverifiable). A missing /etc/shadow is the same as
//     "not in shadow" (a system with the hashes in passwd, which is covered by the first case).
func emptyPassword(a account) (string, error) {
	if c, err := emptyPasswordText(a); c != "" {
		return c, err
	}
	// The helper is asked only for an account that has a line in /etc/shadow: it answers "user unknown" for any other (measured: exit 9 and a line
	// "check pass; user unknown" in the auth log), which would be written on every job for each LDAP or SSSD account. For a local account with a
	// password the helper writes nothing (measured with the real helper: no log line for exit 7 or 0).
	// A real hash directly in /etc/passwd (no shadow) is asked about as well: a hash of the empty string looks like any hash there too.
	if !inShadow(a.name) && !passwdHasHash(a.name) {
		return "", nil
	}
	return emptyPasswordByHelper(a)
}

// passwdHasHash reports whether the account's passwd field holds a hash itself (not empty, "x", or a locked or starred field).
func passwdHasHash(name string) bool {
	pw, err := os.ReadFile(passwdFile)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(pw), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 2 && f[0] == name {
			p := f[1]
			return p != "" && p != "x" && !strings.HasPrefix(p, "*") && !strings.HasPrefix(p, "!")
		}
	}
	return false
}

// emptyPasswordText reads the hash fields of passwd and shadow: an empty field is an empty password.
func emptyPasswordText(a account) (string, error) {
	pw, err := os.ReadFile(passwdFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "password_unverifiable", fmt.Errorf("cannot read %s: %w", passwdFile, err)
	}
	for _, l := range strings.Split(string(pw), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 2 && f[0] == a.name {
			if f[1] == "" {
				return "empty_password", fmt.Errorf("the account %s has an empty password in %s", a.name, passwdFile)
			}
			break
		}
	}
	sh, err := os.ReadFile(shadowFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "password_unverifiable", fmt.Errorf("cannot read %s: %w", shadowFile, err)
	}
	for _, l := range strings.Split(string(sh), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 2 && f[0] == a.name {
			if f[1] == "" {
				return "empty_password", fmt.Errorf("the account %s has an empty password in %s", a.name, shadowFile)
			}
			return "", nil
		}
	}
	return "", nil // not in shadow: the password is kept elsewhere, which the agent cannot see
}

// chkpwdPaths are the fixed places of pam_unix's password helper. A hash of the empty string looks like any other hash (yescrypt, sha512 and the rest
// all have a salt), so the text of shadow cannot show it; the helper can: with a single NUL on its standard input (an empty password) and "nullok" it
// answers 0 when that password is accepted. It is run as root (the agent is root) with a clean environment and a time limit.
var (
	chkpwdPaths    = []string{"/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd", "/usr/bin/unix_chkpwd", "/usr/lib/unix_chkpwd", "/run/wrappers/bin/unix_chkpwd"}
	chkpwdTimeout  = sudoTimeout
	chkpwdTrustAny bool // tests only: take a helper that is not owned by root
)

// validAccountName: the name is one argument of a program started without a shell, so anything without a control character that does not start with a
// dash is fine for the password helper (DOMAIN\user, a name in another script). A name with a space is passed on too, but when a sudo is installed it
// is refused earlier (sudo_unverifiable): the header of `sudo -l` ("User <name> may run ...") is read with a pattern that takes the name as one word.
// That fails closed and is documented; the pattern is not widened.
func validAccountName(n string) bool {
	if n == "" || len(n) > 256 || n[0] == '-' || !utf8.ValidString(n) {
		return false
	}
	for _, r := range n {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// emptyPasswordByHelper decides explicitly for every outcome:
//   - no helper at any fixed path (Alpine, NixOS, a system without pam_unix): nothing to ask; the text check above stands, no refusal;
//   - exit 0: the empty password is accepted: empty_password;
//   - exit 7 (PAM_AUTH_ERR, the normal answer for an account with a password, a locked one or one with no password hash): fine;
//   - exit 9 or 10 (measured: 9 for a name that is not in the local files): fine only when the account is not in /etc/shadow (LDAP, SSSD: the same decision as "not in shadow", not judged); an account that is in shadow gets password_unverifiable;
//   - anything else, a helper that is not owned by root or can be written by others, a name the agent will not pass on, no start, a timeout: password_unverifiable.
func emptyPasswordByHelper(a account) (string, error) {
	var bin string
	for _, p := range chkpwdPaths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			bin = p
			break
		}
	}
	if bin == "" {
		return "", nil
	}
	fi, err := os.Stat(bin)
	if err != nil {
		return "password_unverifiable", fmt.Errorf("cannot examine %s: %w", bin, err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !chkpwdTrustAny && (!ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0) {
		return "password_unverifiable", fmt.Errorf("%s is not a root-owned file that others cannot write", bin)
	}
	if !validAccountName(a.name) {
		return "password_unverifiable", fmt.Errorf("the account name %q is not one the password check will pass on", a.name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), chkpwdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, a.name, "nullok")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader([]byte{0})
	cmd.Stdout, cmd.Stderr = nil, nil
	err = cmd.Run()
	if ctx.Err() != nil {
		return "password_unverifiable", fmt.Errorf("%s did not answer in time", bin)
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() < 0 {
			return "password_unverifiable", fmt.Errorf("%s could not be run: %w", bin, err)
		}
		code = ee.ExitCode()
	}
	switch code {
	case 0:
		return "empty_password", fmt.Errorf("the account %s accepts an empty password (%s)", a.name, bin)
	case 7:
		return "", nil
	case 9, 10:
		// PAM_AUTHINFO_UNAVAIL (what the real helper answers for a name it does not find in the local files) and PAM_USER_UNKNOWN: fine only for an account
		// that is really not in /etc/shadow (LDAP, SSSD: not judged, see above); for one that is in it, the helper failed to do its job
		if !inShadow(a.name) {
			return "", nil
		}
	}
	return "password_unverifiable", fmt.Errorf("%s answered with status %d", bin, code)
}

// inShadow reports whether /etc/shadow has a line for the account (false when it cannot be read: then the text check already refused or passed it).
func inShadow(name string) bool {
	sh, err := os.ReadFile(shadowFile)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(sh), "\n") {
		if n, _, ok := strings.Cut(l, ":"); ok && n == name {
			return true
		}
	}
	return false
}

// ---- finding the tools

// pathDirs are the directories of the agent's PATH.
func pathDirs() []string {
	if !searchPath {
		return nil
	}
	var out []string
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.IsAbs(d) {
			out = append(out, d)
		}
	}
	return out
}

// findByName lists the files in dirs whose name starts with name (the ones skip excludes are not listed), as resolved paths without duplicates.
// unreadable is set when a directory exists but cannot be read.
func findByName(dirs []string, name string, skip ...string) (found []string, unreadable error) {
	seen := map[string]bool{}
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				unreadable = fmt.Errorf("cannot read %s: %w", d, err)
			}
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if !strings.HasPrefix(n, name) {
				continue
			}
			skipIt := false
			for _, s := range skip {
				if strings.HasPrefix(n, s) {
					skipIt = true
				}
			}
			if skipIt {
				continue
			}
			p, err := filepath.EvalSymlinks(filepath.Join(d, n))
			if err != nil || seen[p] {
				continue
			}
			seen[p] = true
			found = append(found, p)
		}
	}
	sort.Strings(found)
	return found, unreadable
}

func isSetuidRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().IsRegular() && fi.Mode()&os.ModeSetuid != 0 && st.Uid == 0
}

// sudoBinaries returns every sudo the account could run to become root: each setuid-root file named sudo* (not sudoedit, sudoreplay) in the known
// directories and on PATH, links resolved. A setuid sudo that is not a root-owned file nobody else can write, or a directory that cannot be read,
// makes the answer "unverifiable" (the error).
func sudoBinaries() (bins []string, unverifiable error) {
	cands, unreadable := findByName(append(append([]string{}, sudoDirs...), pathDirs()...), "sudo", "sudoedit", "sudoreplay")
	if unreadable != nil {
		unverifiable = unreadable
	}
	for _, p := range cands {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if sudoTrustAny {
			if fi.Mode()&0o111 != 0 {
				bins = append(bins, p)
			}
			continue
		}
		if fi.Mode()&os.ModeSetuid == 0 {
			continue // cannot raise anybody to root by itself
		}
		if !isSetuidRoot(fi) {
			continue // setuid to another account: not a way to root
		}
		if !rootOwnedNotWritable(fi) {
			if unverifiable == nil {
				unverifiable = fmt.Errorf("the setuid sudo %s is writable by others", p)
			}
			continue
		}
		bins = append(bins, p)
	}
	return bins, unverifiable
}

// runSudoTool runs a tool as the agent (root) with a fixed environment, no input and a short timeout; out is nil when it could not be run. Only stdout is
// returned: a warning on stderr is never evidence of anything. status is the exit code.
func runSudoTool(bin string, args ...string) (out []byte, status int) {
	ctx, cancel := context.WithTimeout(context.Background(), sudoTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.Env = append(childenv.Base(), "LC_ALL=C", "LANGUAGE=C", "LANG=C")
	c.Dir = "/"
	c.WaitDelay = 2 * time.Second // a child that keeps the pipe open must not hold the check past its timeout
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	err := c.Run()
	if o.Len() > 1<<20 {
		return nil, -1
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return o.Bytes(), 0
	case errors.As(err, &ee) && ctx.Err() == nil:
		return o.Bytes(), ee.ExitCode()
	}
	return nil, -1
}

// ---- sudo

func groupNames(groups []uint32) []string {
	var out []string
	for _, g := range groups {
		if n := groupName(g); n != "" {
			out = append(out, n)
		}
		out = append(out, "#"+strconv.FormatUint(uint64(g), 10))
	}
	return out
}

func sudoRoute(a account, groups []uint32) (string, error) {
	bins, unverifiable := sudoBinaries()
	names := groupNames(groups)
	for _, bin := range bins {
		if c, err := askSudo(bin, a.name, names); c != "" {
			return c, err
		}
	}
	if unverifiable != nil {
		return "sudo_unverifiable", unverifiable
	}
	return "", nil
}

// askSudo questions one sudo about the account.
func askSudo(bin, user string, groups []string) (string, error) {
	ver, status := runSudoTool(bin, "-V")
	first, _, _ := strings.Cut(string(ver), "\n")
	first = strings.TrimSpace(first)
	rs := strings.HasPrefix(first, "sudo-rs ")
	if out := ver; out == nil || status != 0 || (!rs && !strings.HasPrefix(first, "Sudo version ")) {
		return "sudo_unverifiable", fmt.Errorf("%s: cannot tell which sudo this is", bin)
	}
	out, status := runSudoTool(bin, "-n", "-l", "-U", user)
	if out == nil {
		return "sudo_unverifiable", fmt.Errorf("%s: sudo -l could not be run", bin)
	}
	v := parseSudoList(string(out), groups)
	switch {
	case v.noRights && !v.hasRules && v.cause == "":
		if status != 0 && status != 1 {
			return "sudo_unverifiable", fmt.Errorf("%s: sudo -l exited with status %d", bin, status)
		}
		return "", nil // no sudo rights at all (exit status 0 or 1 depending on the sudo)
	case v.cause != "":
		return v.cause, fmt.Errorf("%s: %s", bin, v.detail)
	case status != 0:
		return "sudo_unverifiable", fmt.Errorf("%s: sudo -l exited with status %d", bin, status)
	case !v.hasRules:
		return "sudo_unverifiable", fmt.Errorf("%s: sudo -l printed no rules and no refusal", bin)
	}
	if v.otherPassword {
		other := "root"
		if v.runasDefault != "" {
			if !validAccountName(v.runasDefault) {
				return "sudo_unverifiable", fmt.Errorf("%s: runas_default %q is not a name the password check will pass on", bin, v.runasDefault)
			}
			other = v.runasDefault
		}
		for _, name := range []string{"root", other} {
			if c, err := emptyPassword(account{name: name}); c != "" {
				return c, fmt.Errorf("%s: the listing asks for the password of %s: %w", bin, name, err)
			}
		}
	}
	// A ticket another terminal made must not be usable: sudo-rs has no such setting. Measured with sudo-rs 0.2.16: its tickets belong to the terminal; a ticket made in one terminal was not used from another terminal, by a process without a terminal (also after setsid, or reparented). Not tested: a systemd user service.
	if !rs {
		global := v.globalTimestamp
		if !global && !v.timestampSet {
			switch def := sudoDefaultTimestamp(ver); def {
			case "global":
				global = true
			case "":
				return "sudo_unverifiable", fmt.Errorf("%s: the timestamp type is not stated by sudo -V", bin)
			}
		}
		if global {
			return "sudo_timestamp_global", fmt.Errorf("%s: authentication tickets are shared by all terminals (timestamp_type=global)", bin)
		}
	}
	return "", nil
}

// sudoDefaultTimestamp reads the compiled-in timestamp_type from the output of `sudo -V` as root; "" when it does not say.
func sudoDefaultTimestamp(ver []byte) string {
	for _, l := range strings.Split(string(ver), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "Type of authentication timestamp record" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type sudoVerdict struct {
	noRights        bool   // "is not allowed to run sudo"
	hasRules        bool   // at least one rule was read
	cause           string // refusal cause, "" = nothing found
	detail          string // the offending rule, setting or line
	globalTimestamp bool   // the listing says timestamp_type=global (or !tty_tickets)
	timestampSet    bool   // the listing says the timestamp type (not global)
	otherPassword   bool   // rootpw, runaspw or targetpw: sudo asks for the password of another account (root unless runas_default says otherwise)
	runasDefault    string // runas_default, when the listing sets it
}

var (
	ruleRE     = regexp.MustCompile(`^\s+\(([^)]*)\)\s*(.*)$`)
	tagRE      = regexp.MustCompile(`^([A-Z_]+):\s*(.*)$`)
	optRE      = regexp.MustCompile(`^([A-Z_]+)=("(?:\\.|[^"\\])*"|(?:\\.|[^\s\\"])+)\s*(.*)$`)
	runasRE    = regexp.MustCompile(`^[A-Za-z0-9_@.%#:, !+\-]*$`)
	defaultRE  = regexp.MustCompile(`^(!?)([a-z_0-9]+)\s*(?:([+\-]?)=\s*(.*))?$`)
	notAllow   = regexp.MustCompile(`^User \S+ is not allowed to run sudo on \S+\.$`)
	rulesHead  = regexp.MustCompile(`^User \S+ may run the following commands on \S+:$`)
	defHead    = regexp.MustCompile(`^Matching Defaults entries for \S+ on \S+:$`)
	cmdDefHead = regexp.MustCompile(`^Runas and Command-specific defaults for \S+:$`)
)

// Options and tags sudo prints in front of a command. Anything else is not understood. NOPASSWD is known but refused.
var (
	knownOptions = setOf("CWD", "CHROOT", "TIMEOUT", "NOTBEFORE", "NOTAFTER", "ROLE", "TYPE", "PRIVS", "LIMITPRIVS")
	knownTags    = setOf("PASSWD", "SETENV", "NOSETENV", "EXEC", "NOEXEC", "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT", "MAIL", "NOMAIL", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT")
	// Settings that have nothing to do with who has to authenticate (sudoers(5)); the ones that do are handled by name.
	knownDefaults = setOf(strings.Fields(`always_query_group_plugin always_set_home badpass_message bsdauth_type case_insensitive_group case_insensitive_user
		closefrom closefrom_override command_timeout compress_io cwd cwd_optional dir_ignore_dot ignore_dot ignore_local_sudoers ignore_unknown_defaults
		env_check env_delete env_editor env_file env_keep env_reset exec_background fast_glob fdexec fqdn group_plugin ignore_audit_errors ignore_iolog_errors
		ignore_logfile_errors insults intercept intercept_allow_setid intercept_type intercept_verify iolog_dir iolog_file iolog_flush iolog_group iolog_mode
		iolog_user lecture lecture_file lecture_status_dir listpw log_allowed log_denied log_exit_status log_format log_host log_input log_output
		log_passwords log_server_cabundle log_server_keepalive log_server_peer_cert log_server_peer_key log_server_timeout log_servers log_subcmds
		log_year logfile logfile_mode loglinelen mail_all_cmnds mail_always mail_badpass mail_no_host mail_no_perms mail_no_user mailerflags mailerpath
		mailfrom mailsub mailto max_log_size match_group_by_gid maxseq mode_users netgroup_tuple noexec noninteractive_auth nss_other_group_names
		passprompt passprompt_override passwd_tries path_info pam_acct_mgmt pam_askpass_service pam_login_service pam_service pam_session pam_setcred
		pam_silent pwfeedback preserve_groups pwfeedback rlimit_as rlimit_core rlimit_cpu rlimit_data rlimit_fsize rlimit_locks rlimit_memlock rlimit_nofile
		rlimit_nproc rlimit_rss rlimit_stack root_sudo rootpw runas_allow_unknown_id runas_check_shell runas_default runaspw runchroot selinux set_home
		set_logname set_utmp setenv shell_noargs stay_setuid store_passwords sudoedit_checkdir sudoedit_follow sudoers_locale syslog syslog_badpri
		syslog_goodpri syslog_maxlen targetpw umask umask_override use_loginclass use_netgroups use_pty user_command_timeouts
		utmp_runas verifypw visiblepw timestamp_timeout timestampdir timestampowner editor secure_path env_editor`)...)
)

func setOf(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// splitTop splits s at sep, except inside double quotes and after a backslash.
func splitTop(s string, sep byte) []string {
	var out []string
	start, inQ := 0, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '"':
			inQ = !inQ
		case s[i] == sep && !inQ:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// parseSudoList reads the standard output of `sudo -n -l -U user`; groups are the account's group names and "#gid" forms. It accepts only a listing it
// fully understands in which every rule needs a password: the first line, option, tag, setting or rule that is not like that sets cause and detail.
func parseSudoList(out string, groups []string) sudoVerdict {
	var v sudoVerdict
	fail := func(cause, detail string) {
		if v.cause == "" {
			v.cause, v.detail = cause, detail
		}
	}
	// The raw text is looked at before anything is split: the parser may only make the answer stricter, it is never the only thing that finds a danger.
	if why := rawDanger(out); why != "" {
		fail("sudo_without_password", why)
	}
	section := ""
	for _, line := range joinContinuations(out) {
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			continue
		case line[0] != ' ' && line[0] != '\t':
			switch {
			case notAllow.MatchString(t):
				v.noRights, section = true, "none"
			case defHead.MatchString(t), cmdDefHead.MatchString(t):
				section = "defaults"
			case rulesHead.MatchString(t):
				section = "rules"
			default:
				fail("sudo_unverifiable", "unrecognised line in the sudo listing: "+t)
			}
			continue
		}
		switch section {
		case "defaults":
			for _, item := range splitTop(t, ',') {
				v.checkDefault(strings.TrimSpace(item), groups, fail)
			}
		case "rules":
			v.hasRules = true
			v.checkRule(line, fail)
		default:
			fail("sudo_unverifiable", "unrecognised line in the sudo listing: "+t)
		}
	}
	if v.noRights && v.hasRules {
		fail("sudo_unverifiable", "the sudo listing says both that the account has no rights and lists rules")
	}
	return v
}

func (v *sudoVerdict) checkDefault(item string, groups []string, fail func(cause, detail string)) {
	if rest, ok := strings.CutPrefix(item, "Defaults"); ok && rest != "" && strings.ContainsRune(":!@>", rune(rest[0])) {
		// "Defaults!/bin/x authenticate", "Defaults:user !authenticate": a setting limited to a user, host or command
		_, after, found := strings.Cut(rest, " ")
		if !found {
			fail("sudo_unverifiable", "unrecognised setting in the sudo listing: "+item)
			return
		}
		item = strings.TrimSpace(after)
	}
	m := defaultRE.FindStringSubmatch(item)
	if m == nil {
		fail("sudo_unverifiable", "unrecognised setting in the sudo listing: "+item)
		return
	}
	neg, name, val := m[1] == "!", m[2], strings.Trim(strings.TrimSpace(m[4]), `"`)
	switch name {
	case "authenticate":
		if neg { // anywhere, whatever it is limited to: a setting that is limited can only make the answer stricter, never be relied on
			fail("sudo_without_password", "setting "+item+" switches the password off")
		}
	case "exempt_group":
		if neg || val == "" || strings.ContainsAny(val, ",+ ") {
			fail("sudo_unverifiable", "unrecognised exempt_group setting: "+item)
			return
		}
		for _, g := range groups {
			if g == strings.TrimPrefix(val, "%") {
				fail("sudo_without_password", "the account is in the group of "+item+", which needs no password")
			}
		}
	case "rootpw", "runaspw", "targetpw":
		// sudo then asks for the password of another account. The rules still need "a password"; whether that password is empty is checked for the
		// account it belongs to (root, or runas_default). targetpw alone is not a reason to refuse.
		if !neg {
			v.otherPassword = true
		}
	case "runas_default":
		v.runasDefault = val
	case "timestamp_type":
		switch val {
		case "global":
			v.globalTimestamp = true
		case "tty", "ppid", "kernel":
			v.timestampSet = true
		default:
			fail("sudo_unverifiable", "unrecognised timestamp_type: "+item)
		}
	case "tty_tickets":
		if neg {
			v.globalTimestamp = true
		} else {
			v.timestampSet = true
		}
	default:
		if !knownDefaults[name] {
			fail("sudo_unverifiable", "unrecognised setting in the sudo listing: "+item)
		}
	}
}

func (v *sudoVerdict) checkRule(line string, fail func(cause, detail string)) {
	m := ruleRE.FindStringSubmatch(line)
	if m == nil || !runasRE.MatchString(m[1]) {
		fail("sudo_unverifiable", "unrecognised rule in the sudo listing: "+strings.TrimSpace(line))
		return
	}
	rule := strings.TrimSpace(line)
	if unbalancedQuotes(m[2]) {
		fail("sudo_unverifiable", "a quote that is not closed in the rule "+rule)
		return
	}
	for _, item := range splitTop(m[2], ',') {
		rest := strings.TrimSpace(item)
		for {
			if om := optRE.FindStringSubmatch(rest); om != nil {
				if !knownOptions[om[1]] {
					fail("sudo_unverifiable", "unrecognised option "+om[1]+" in the rule "+rule)
					return
				}
				rest = om[3]
				continue
			}
			if tm := tagRE.FindStringSubmatch(rest); tm != nil {
				switch {
				case tm[1] == "NOPASSWD":
					fail("sudo_without_password", "the rule "+rule+" needs no password")
					return
				case !knownTags[tm[1]]:
					fail("sudo_unverifiable", "unrecognised tag "+tm[1]+" in the rule "+rule)
					return
				}
				rest = tm[2]
				continue
			}
			break
		}
		if strings.TrimSpace(rest) == "" {
			fail("sudo_unverifiable", "a rule without a command: "+rule)
			return
		}
	}
}

// rawWords are what, anywhere in a listing and in any position (also inside a command argument, a quoted value or across a line wrap), makes the answer
// "refused": the tag that skips the password, the setting that switches it off, and the group that is exempt from it. A false refusal with a clear
// reason is acceptable, a wrong permission is not.
var rawWords = []string{"nopasswd", "!authenticate", "exempt_group"}

// squash lower-cases s and drops everything that could sit between the letters of a word without changing what a person reads: white space (line
// wraps and indentation), quotes, backslashes and invisible format characters.
func squash(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || r == '"' || r == '\'' || r == '\\' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// rawDanger returns the reason when the raw listing holds one of rawWords, "" when it does not.
func rawDanger(out string) string {
	sq := squash(out)
	for _, w := range rawWords {
		if !strings.Contains(sq, w) {
			continue
		}
		for _, l := range strings.Split(out, "\n") { // name the line when one line holds it whole
			if strings.Contains(squash(l), w) {
				return "the listing contains " + strings.ToUpper(w) + " (a rule or setting that may skip the password; any position counts): " + clipText(strings.TrimSpace(l), 200)
			}
		}
		return "the listing contains " + strings.ToUpper(w) + " across a line wrap (a rule or setting that may skip the password; any position counts)"
	}
	return ""
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// unbalancedQuotes reports whether s has an odd number of double quotes that are not escaped.
func unbalancedQuotes(s string) bool {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			n++
		}
	}
	return n%2 == 1
}

// joinContinuations returns the lines of a listing, with the wrapped continuation of a rule (indented, not starting with "(") joined to its rule.
func joinContinuations(out string) []string {
	var lines []string
	inRules, lastRule := false, false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r ")
		t := strings.TrimSpace(l)
		if t != "" && l[0] != ' ' && l[0] != '\t' {
			inRules, lastRule = rulesHead.MatchString(t), false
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

// ---- doas

// doasRoute reads the configuration doas reads. Where doas is installed and a configuration it may use cannot be read or is not understood, the
// account is not judged safe; a permit nopass rule that matches the account (or a group of it, or everybody), whoever it runs as, refuses it.
func doasRoute(a account, groups []uint32) (string, error) {
	bins, unreadable := findByName(append(append([]string{}, doasDirs...), pathDirs()...), "doas", "doas-")
	var real []string
	for _, p := range bins {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			real = append(real, p)
		}
	}
	if len(real) == 0 {
		if unreadable != nil {
			return "doas_unverifiable", unreadable
		}
		return "", nil
	}
	confs := append([]string{}, doasConfs...)
	embedded := 0
	for _, p := range real { // the path this very build reads is in the binary
		for _, c := range embeddedConfPaths(p) {
			confs = append(confs, c)
			embedded++
		}
	}
	var data []byte
	found := false
	read := func(p string) error {
		b, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		data, found = append(data, append(b, '\n')...), true
		return nil
	}
	seen := map[string]bool{}
	for _, p := range confs {
		if seen[p] {
			continue
		}
		seen[p] = true
		if err := read(p); err != nil {
			return "doas_unverifiable", fmt.Errorf("doas is installed and %s cannot be read: %w", p, err)
		}
	}
	for _, d := range doasConfDirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			return "doas_unverifiable", fmt.Errorf("doas is installed and %s cannot be read: %w", d, err)
		}
		for _, e := range ents {
			if err := read(filepath.Join(d, e.Name())); err != nil {
				return "doas_unverifiable", fmt.Errorf("doas is installed and %s cannot be read: %w", filepath.Join(d, e.Name()), err)
			}
		}
	}
	if !found {
		if embedded > 0 {
			return "", nil // the build names its configuration path and there is no file there: doas permits nothing
		}
		return "doas_unverifiable", errors.New("doas is installed and no configuration file was found (the build's own path could not be read from the binary)")
	}
	cause, detail := doasJudge(string(data), a, groupNames(groups))
	if cause != "" {
		return cause, errors.New(detail)
	}
	return "", nil
}

var embeddedPathRE = regexp.MustCompile(`/[A-Za-z0-9_./+-]*doas[A-Za-z0-9_.-]*\.conf`)

// embeddedConfPaths returns the paths ending in doas.conf that the binary contains (the configuration path of this build).
func embeddedConfPaths(bin string) []string {
	f, err := os.Open(bin)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, 8<<20)
	n, _ := f.Read(b)
	seen := map[string]bool{}
	var out []string
	for _, m := range embeddedPathRE.FindAll(b[:n], -1) {
		if p := string(m); !seen[p] && filepath.IsAbs(p) {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

var doasIdentRE = regexp.MustCompile(`^:?[A-Za-z0-9_][A-Za-z0-9_.@-]*$`)

// doasLines returns the logical lines of doas.conf in the order doas reads them: a comment runs to the end of its line (a backslash in a comment
// continues nothing), and only after that does a backslash at the end of a line join it to the next. A `#` after a quote is not taken for a comment
// (it may be part of a quoted word); the line is then returned as it is and the judge refuses a quote it cannot read anyway.
func doasLines(conf string) []string {
	var out []string
	cur := ""
	for _, l := range strings.Split(strings.ReplaceAll(conf, "\r", ""), "\n") {
		if i := strings.IndexByte(l, '#'); i >= 0 && !strings.ContainsAny(l[:i], `"'`) {
			l = l[:i]
		}
		if strings.HasSuffix(l, "\\") {
			cur += strings.TrimSuffix(l, "\\") + " "
			continue
		}
		out = append(out, cur+l)
		cur = ""
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// sameNumber reports whether s is a decimal number equal to n ("01000" is 1000: doas reads ids as numbers).
func sameNumber(s string, n int) bool {
	v, err := strconv.ParseUint(s, 10, 32)
	return err == nil && int64(v) == int64(n)
}

func sameNumberStr(a, b string) bool {
	x, e1 := strconv.ParseUint(a, 10, 32)
	y, e2 := strconv.ParseUint(b, 10, 32)
	return e1 == nil && e2 == nil && x == y
}

// doasJudge reads doas.conf. The text is looked at before it is parsed: a line that holds `nopass` (outside a comment) in any position is refused unless it
// was read completely and is clearly a rule for somebody else; a word with a backslash, a quote or a brace the parser does not know is not understood and
// refuses. A rule is for the account when its identity is the name, the numeric uid, ALL, or `:group` / `:gid` of a group of the account.
func doasJudge(conf string, a account, groups []string) (cause, detail string) {
	gids := map[string]bool{}
	for _, g := range groups {
		if n, ok := strings.CutPrefix(g, "#"); ok {
			gids[n] = true
		}
	}
	if strings.Contains(conf, "\\\r") {
		// a backslash and then a carriage return: whether doas reads that as an escaped line end or an escaped character is not something the agent
		// decides; the file is not relied on
		if strings.Contains(squash(conf), "nopass") {
			return "doas_without_password", "the doas configuration has a backslash before a carriage return and mentions nopass"
		}
		return "doas_unverifiable", "the doas configuration has a backslash before a carriage return"
	}
	for _, line := range doasLines(conf) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		mentionsNopass := strings.Contains(squash(line), "nopass")
		bad := func() (string, string) {
			if mentionsNopass {
				return "doas_without_password", "the doas line \"" + strings.TrimSpace(line) + "\" mentions nopass and is not understood"
			}
			return "doas_unverifiable", "doas configuration line not understood: " + strings.TrimSpace(line)
		}
		if strings.ContainsAny(line, "\\\"'") || (f[0] != "permit" && f[0] != "deny") || len(f) < 2 {
			return bad()
		}
		nopass := false
		i := 1
	opts:
		for ; i < len(f); i++ {
			switch f[i] {
			case "nopass":
				nopass = true
			case "nolog", "persist", "keepenv":
			case "setenv":
				if i+1 >= len(f) || f[i+1] != "{" {
					return bad()
				}
				for i < len(f) && f[i] != "}" {
					i++
				}
				if i >= len(f) {
					return bad()
				}
			default:
				break opts
			}
		}
		if i >= len(f) || strings.ContainsAny(f[i], "{}") {
			return bad()
		}
		who := f[i]
		if !doasIdentRE.MatchString(who) { // anything but a plain name or number (an invisible character, say) is not an account doas would know
			return bad()
		}
		for j := i + 1; j < len(f); j++ { // the rest is "as target" and "cmd command args..."
			if f[j] == "cmd" {
				break
			}
			if f[j] == "as" && j+1 < len(f) {
				j++
				continue
			}
			return bad()
		}
		match := who == a.name || who == "ALL" || sameNumber(who, a.uid)
		if g, ok := strings.CutPrefix(who, ":"); ok {
			for id := range gids {
				if g == id || sameNumberStr(g, id) {
					match = true
				}
			}
			for _, mine := range groups {
				if mine == g {
					match = true
				}
			}
		}
		if f[0] == "deny" {
			continue
		}
		if !nopass {
			if mentionsNopass && match { // `nopass` somewhere that is not an option of this rule (a command argument, say): not relied on
				return "doas_without_password", "the doas rule \"" + strings.TrimSpace(line) + "\" mentions nopass"
			}
			continue
		}
		if match {
			return "doas_without_password", "the doas rule \"" + strings.TrimSpace(line) + "\" needs no password"
		}
	}
	return "", ""
}
