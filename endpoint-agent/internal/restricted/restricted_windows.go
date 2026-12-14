//go:build windows

package restricted

// Windows restricted execution context (EXEC-B1-2). WINDOWS-UNVERIFIED: written, cross-compiled, vetted and unit-tested where the logic is
// portable (windows_logic.go), never run on a real Windows machine. It is OFF unless the agent's config.json sets windows_exec_contexts: true
// (New returns nil otherwise, so a restricted job is refused context_unsupported and exec:restricted is not announced). The verification plan
// is docs/rmm/WINDOWS_VERIFICATION.md, section "Execution contexts".
//
// How a job runs: the agent (Local SYSTEM) creates the local standard user RivetRestricted on first use (NetUserAdd, USER_PRIV_USER, a random
// 40-character password that is kept only DPAPI-protected in the agent's state directory and never logged), denies it interactive, Remote
// Desktop, network and service logon (LSA user rights), denies it every access to the agent's program and state directories, and refuses to
// use it while it is in any local group but Users, disabled, not a standard user, or not a local account. For each job: the batch logon right is
// granted, LogonUser(LOGON32_LOGON_BATCH) is called and the right is removed again before anything of the job runs; the logon token is
// restricted (CreateRestrictedToken, DISABLE_MAX_PRIVILEGE: every privilege but SeChangeNotify removed) and the job is started with it
// (os/exec SysProcAttr.Token = CreateProcessAsUser), suspended, inside its Job Object (A1, EXEC-A1-6; required: a child that cannot be put in
// the Job Object is killed before it ever ran), in a private work directory under %ProgramData%\RivetRestricted. When it ends the Job Object
// kills its tree and every other process running as the account (one started through WMI or COM outside the Job Object) is terminated.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"rivetit-agent/internal/api"
	"rivetit-agent/internal/jobs"
	"rivetit-agent/internal/store"
)

// failureCooldown: after the account could not be established the context is not announced for this long.
const failureCooldown = 10 * time.Minute

// Options configure the runner.
type Options struct {
	Log *slog.Logger
	// WindowsEnabled is the agent's config flag windows_exec_contexts (default false): off, this build does not run the restricted context.
	WindowsEnabled bool
	// Store is the agent's state store: the account's protected password lives in it.
	Store *store.Store
}

// New returns the Windows restricted runner, or nil while windows_exec_contexts is off (the default).
func New(o Options) Runner {
	if !o.WindowsEnabled || o.Store == nil {
		return nil
	}
	return &Windows{Store: o.Store, Log: o.Log}
}

// MaybeHelper does nothing on Windows (there is no launch helper: the logon token is handed to CreateProcessAsUser directly).
func MaybeHelper() {}

// Windows runs restricted jobs as the local standard user RivetRestricted.
type Windows struct {
	User    string // default WindowsUser
	BaseDir string // default %ProgramData%\RivetRestricted
	Store   *store.Store
	Log     *slog.Logger

	once     sync.Once
	sem      chan struct{}
	mu       sync.Mutex
	failedAt time.Time
	desktop  bool // the window station and desktop ACEs are in place (once per agent process)
}

func (w *Windows) init() {
	w.once.Do(func() {
		w.sem = make(chan struct{}, 1)
		if w.User == "" {
			w.User = WindowsUser
		}
		if w.BaseDir == "" {
			pd := os.Getenv("ProgramData")
			if pd == "" {
				pd = `C:\ProgramData`
			}
			w.BaseDir = filepath.Join(pd, "RivetRestricted")
		}
	})
}

func (w *Windows) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}

var (
	modAdvapi                   = windows.NewLazySystemDLL("advapi32.dll")
	modNetapi                   = windows.NewLazySystemDLL("netapi32.dll")
	modUser32                   = windows.NewLazySystemDLL("user32.dll")
	procLogonUserW              = modAdvapi.NewProc("LogonUserW")
	procCreateRestrictedToken   = modAdvapi.NewProc("CreateRestrictedToken")
	procLsaOpenPolicy           = modAdvapi.NewProc("LsaOpenPolicy")
	procLsaAddAccountRights     = modAdvapi.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights  = modAdvapi.NewProc("LsaRemoveAccountRights")
	procLsaClose                = modAdvapi.NewProc("LsaClose")
	procLsaNtStatusToWinError   = modAdvapi.NewProc("LsaNtStatusToWinError")
	procNetUserAdd              = modNetapi.NewProc("NetUserAdd")
	procNetUserSetInfo          = modNetapi.NewProc("NetUserSetInfo")
	procNetUserGetLocalGroups   = modNetapi.NewProc("NetUserGetLocalGroups")
	procGetProcessWindowStation = modUser32.NewProc("GetProcessWindowStation")
	procGetThreadDesktop        = modUser32.NewProc("GetThreadDesktop")
)

const (
	logon32LogonBatch      = 4
	logon32ProviderDefault = 0
	disableMaxPrivilege    = 0x1
	nerrUserNotFound       = 2221
	errorLogonFailure      = 1326
	lgIncludeIndirect      = 1
	maxPreferredLength     = 0xFFFFFFFF
	policyCreateAccount    = 0x00000010
	policyLookupNames      = 0x00000800
	fileAllAccess          = 0x001F01FF
	// The window station and desktop of the agent are SYSTEM's: the account gets what user32 initialisation needs and nothing that touches what SYSTEM
	// processes there do (red team 2026-12-06, Windows-unverified; widen only if a real run fails with 0xC0000142). Window station: ENUMDESKTOPS, READATTRIBUTES,
	// ACCESSGLOBALATOMS, ENUMERATE (no clipboard, no WRITEATTRIBUTES, no CREATEDESKTOP, no EXITWINDOWS, no READSCREEN). Desktop: READOBJECTS, CREATEWINDOW,
	// CREATEMENU, ENUMERATE, WRITEOBJECTS (no HOOKCONTROL, JOURNALRECORD, JOURNALPLAYBACK or SWITCHDESKTOP). No DELETE, WRITE_DAC or WRITE_OWNER.
	winstaAccess            = 0x0123
	desktopAccess           = 0x00C7
	readControl             = 0x00020000
	processQueryLimitedInfo = 0x1000
)

// userInfo1 is USER_INFO_1.
type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

// Available reports whether restricted jobs can run here now: the agent is Local SYSTEM on a machine with local accounts (not a domain
// controller), the account is sound or can be created, and no recent attempt failed.
func (w *Windows) Available() error {
	w.init()
	if err := isSystem(); err != nil {
		return unavailable(causeNotRoot, err)
	}
	if isDomainController() {
		return unsupported("domain_controller", errors.New("a domain controller has no local accounts"))
	}
	if err := procNetUserAdd.Find(); err != nil {
		return unavailable("netapi_missing", err)
	}
	if _, err := w.inspect(); err != nil && !errors.Is(err, errNoAccount) {
		return identityFailed(causeAccountUnsafe, err)
	}
	w.mu.Lock()
	failed := w.failedAt
	w.mu.Unlock()
	if !failed.IsZero() && time.Since(failed) < failureCooldown {
		return identityFailed(causeAccountUnsafe, errors.New("the account could not be established recently"))
	}
	return nil
}

// Begin establishes the restricted context for one job; every failure refuses it before anything runs.
func (w *Windows) Begin(ctx context.Context, j api.Job) (*jobs.ContextLaunch, error) {
	w.init()
	if j.ExecutionContext != Context {
		return nil, unsupported(causeUnsupported, fmt.Errorf("not a restricted job: %q", j.ExecutionContext))
	}
	select {
	case w.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, unavailable("agent_stopping", ctx.Err())
	}
	launch, err := w.begin()
	if err != nil {
		<-w.sem
		if isIdentityFailure(err) {
			w.mu.Lock()
			w.failedAt = time.Now()
			w.mu.Unlock()
		}
		return nil, err
	}
	return launch, nil
}

func (w *Windows) begin() (*jobs.ContextLaunch, error) {
	if err := isSystem(); err != nil {
		return nil, unavailable(causeNotRoot, err)
	}
	if isDomainController() {
		return nil, unsupported("domain_controller", errors.New("a domain controller has no local accounts"))
	}
	sid, err := w.ensureAccount()
	if err != nil {
		return nil, err
	}
	if n := killAccountProcesses(sid); n > 0 {
		w.log().Warn("terminated processes of the restricted account left from an earlier job", "count", n)
	}
	for _, d := range w.protectedDirs() {
		if err := denyAccount(d, sid); err != nil {
			return nil, unavailable("deny_acl_failed", fmt.Errorf("%s: %w", d, err))
		}
	}
	if err := w.grantDesktop(sid); err != nil {
		return nil, unavailable("desktop_acl_failed", err)
	}
	if err := enablePrivileges("SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"); err != nil {
		return nil, unavailable("privilege_failed", err)
	}
	dir, err := w.jobDir(sid)
	if err != nil {
		return nil, unavailable(causeWorkdir, err)
	}
	tok, err := w.logon()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	computer, _ := windows.ComputerName()
	sem := w.sem
	var closeOnce sync.Once
	closeTok := func() { closeOnce.Do(func() { _ = tok.Close() }) }
	return &jobs.ContextLaunch{
		Context: Context,
		User:    computer + `\` + w.User, // reported as the actual account (never a secret)
		UserID:  sid.String(),
		Dir:     dir,
		Env:     windowsJobEnv(os.LookupEnv, dir, w.User, computer),
		Prepare: func(cmd *exec.Cmd) error {
			attr := cmd.SysProcAttr
			if attr == nil {
				attr = &syscall.SysProcAttr{}
			}
			attr.Token = syscall.Token(tok) // CreateProcessAsUser with the restricted batch-logon token
			cmd.SysProcAttr = attr
			return nil
		},
		Finish: func() error { closeTok(); return nil },
		End: func() {
			closeTok()
			if n := killAccountProcesses(sid); n > 0 {
				w.log().Info("terminated processes the restricted job left running", "count", n)
			}
			if err := os.RemoveAll(dir); err != nil {
				w.log().Warn("cannot remove the restricted job's work directory", "dir", dir, "err", err)
			}
			<-sem
		},
	}, nil
}

// ---- the account ----

// isSystem: the agent runs as Local SYSTEM (CreateProcessAsUser needs SeAssignPrimaryTokenPrivilege, which an elevated administrator lacks).
func isSystem() error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if s := tu.User.Sid.String(); s != sidSystem {
		return fmt.Errorf("the agent runs as %s, not Local SYSTEM", s)
	}
	return nil
}

// enablePrivileges enables privileges the agent's (SYSTEM) token holds but may not have enabled: CreateProcessAsUser with a token that is not
// the caller's own needs SeAssignPrimaryTokenPrivilege and SeIncreaseQuotaPrivilege.
func enablePrivileges(names ...string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	for _, n := range names {
		var luid windows.LUID
		n16, _ := windows.UTF16PtrFromString(n)
		if err := windows.LookupPrivilegeValue(nil, n16, &luid); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
	}
	return nil
}

// isDomainController: a domain controller has no local accounts (NetUserAdd would create a DOMAIN account).
func isDomainController() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\ProductOptions`, registry.QUERY_VALUE)
	if err != nil {
		return true // unknown: fail closed
	}
	defer k.Close()
	v, _, err := k.GetStringValue("ProductType")
	return err != nil || strings.EqualFold(v, "LanmanNT")
}

// qualified is COMPUTER\User: the LOCAL account, never a domain account of the same name.
func (w *Windows) qualified() (string, string, error) {
	computer, err := windows.ComputerName()
	if err != nil {
		return "", "", err
	}
	return computer, computer + `\` + w.User, nil
}

// inspect checks an existing account (errNoAccount when there is none) and returns its SID.
func (w *Windows) inspect() (*windows.SID, error) {
	name16, err := windows.UTF16PtrFromString(w.User)
	if err != nil {
		return nil, err
	}
	var buf *byte
	if err := windows.NetUserGetInfo(nil, name16, 1, &buf); err != nil {
		if errno, ok := err.(syscall.Errno); ok && errno == nerrUserNotFound {
			return nil, errNoAccount
		}
		return nil, fmt.Errorf("NetUserGetInfo: %w", err)
	}
	info := *(*userInfo1)(unsafe.Pointer(buf))
	_ = windows.NetApiBufferFree(buf)
	if err := checkWindowsAccount(info.Priv, info.Flags); err != nil {
		return nil, err
	}
	computer, qn, err := w.qualified()
	if err != nil {
		return nil, err
	}
	sid, domain, typ, err := windows.LookupSID("", qn)
	if err != nil {
		return nil, fmt.Errorf("LookupAccountName: %w", err)
	}
	if typ != windows.SidTypeUser || !strings.EqualFold(domain, computer) {
		return nil, fmt.Errorf("%s is not a local user account (type %d, domain %s)", qn, typ, domain)
	}
	groups, err := localGroupSIDs(w.User)
	if err != nil {
		return nil, err
	}
	if err := checkWindowsGroups(groups); err != nil {
		return nil, err
	}
	return sid, nil
}

// ensureAccount creates the account on first use and (re)applies its logon rights; an account that is not sound is never used nor edited.
func (w *Windows) ensureAccount() (*windows.SID, error) {
	sid, err := w.inspect()
	if errors.Is(err, errNoAccount) {
		if cerr := w.create(); cerr != nil {
			return nil, identityFailed(causeAccountCreate, cerr)
		}
		w.log().Info("created the restricted job account", "user", w.User)
		sid, err = w.inspect()
	}
	if err != nil {
		return nil, identityFailed(causeAccountUnsafe, err)
	}
	if err := lsaRights(sid, denyRights, true); err != nil {
		return nil, identityFailed("user_rights_failed", err)
	}
	return sid, nil
}

func (w *Windows) create() error {
	pw, err := newPassword()
	if err != nil {
		return err
	}
	defer wipe(pw)
	name16, _ := windows.UTF16PtrFromString(w.User)
	comment, _ := windows.UTF16PtrFromString("RivetIT restricted jobs (managed by the RivetIT agent)")
	info := userInfo1{Name: name16, Password: &pw[0], Priv: userPrivUser, Comment: comment, Flags: accountFlagsOnCreate}
	var parmErr uint32
	if r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parmErr))); r != 0 {
		return fmt.Errorf("NetUserAdd: %w (parameter %d)", syscall.Errno(r), parmErr)
	}
	return w.Store.SaveRestrictedSecret(windows.UTF16ToString(pw))
}

// resetPassword sets a new random password (an administrator reset: no history or minimum-age rule applies) and stores it.
func (w *Windows) resetPassword() error {
	pw, err := newPassword()
	if err != nil {
		return err
	}
	defer wipe(pw)
	name16, _ := windows.UTF16PtrFromString(w.User)
	info := struct{ Password *uint16 }{&pw[0]} // USER_INFO_1003
	var parmErr uint32
	if r, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(name16)), 1003, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parmErr))); r != 0 {
		return fmt.Errorf("NetUserSetInfo: %w", syscall.Errno(r))
	}
	return w.Store.SaveRestrictedSecret(windows.UTF16ToString(pw))
}

// logon returns the job's primary token: a batch logon (the batch right held only for the call) made restricted (DISABLE_MAX_PRIVILEGE).
// A lost or wrong stored password is reset once.
func (w *Windows) logon() (windows.Token, error) {
	computer, _, err := w.qualified()
	if err != nil {
		return 0, unavailable("logon_failed", err)
	}
	sid, err := w.inspect()
	if err != nil {
		return 0, identityFailed(causeAccountUnsafe, err)
	}
	try := func() (windows.Token, error) {
		pw, err := w.Store.LoadRestrictedSecret()
		if err != nil || pw == "" {
			return 0, windows.Errno(errorLogonFailure)
		}
		if err := lsaRights(sid, []string{batchRight}, true); err != nil {
			return 0, err
		}
		defer func() {
			if err := lsaRights(sid, []string{batchRight}, false); err != nil {
				w.log().Error("cannot remove the batch logon right of the restricted account", "err", err)
			}
		}()
		return logonUser(w.User, computer, pw)
	}
	tok, err := try()
	if errors.Is(err, windows.Errno(errorLogonFailure)) {
		if rerr := w.resetPassword(); rerr != nil {
			return 0, identityFailed("password_reset_failed", rerr)
		}
		tok, err = try()
	}
	if err != nil {
		return 0, identityFailed("logon_failed", err)
	}
	defer tok.Close()
	var restricted windows.Token
	if r, _, e := procCreateRestrictedToken.Call(uintptr(tok), disableMaxPrivilege, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted))); r == 0 {
		return 0, unavailable("restricted_token_failed", e)
	}
	return restricted, nil
}

func logonUser(user, domain, password string) (windows.Token, error) {
	u, _ := windows.UTF16PtrFromString(user)
	d, _ := windows.UTF16PtrFromString(domain)
	p, err := windows.UTF16FromString(password)
	if err != nil {
		return 0, err
	}
	defer wipe(p)
	var tok windows.Token
	r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&p[0])), logon32LogonBatch, logon32ProviderDefault, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		if errno, ok := e.(syscall.Errno); ok {
			return 0, windows.Errno(errno)
		}
		return 0, e
	}
	return tok, nil
}

// localGroupSIDs lists the SIDs of the local groups user is in (nested groups included).
func localGroupSIDs(user string) ([]string, error) {
	name16, _ := windows.UTF16PtrFromString(user)
	var buf *byte
	var entries, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(name16)), 0, lgIncludeIndirect, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
		uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&total)))
	if r != 0 {
		return nil, fmt.Errorf("NetUserGetLocalGroups: %w", syscall.Errno(r))
	}
	if buf == nil {
		return nil, nil
	}
	defer windows.NetApiBufferFree(buf)
	var out []string
	for _, p := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), entries) {
		sid, _, _, err := windows.LookupSID("", windows.UTF16PtrToString(p))
		if err != nil {
			return nil, err
		}
		out = append(out, sid.String())
	}
	return out, nil
}

// lsaRights adds (or removes) user rights of sid.
func lsaRights(sid *windows.SID, rights []string, add bool) error {
	var attrs windows.OBJECT_ATTRIBUTES
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var policy windows.Handle
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)), policyCreateAccount|policyLookupNames, uintptr(unsafe.Pointer(&policy))); st != 0 {
		return lsaErr("LsaOpenPolicy", st)
	}
	defer procLsaClose.Call(uintptr(policy))
	strs := make([]windows.NTUnicodeString, len(rights))
	for i, r := range rights {
		u, err := windows.UTF16FromString(r)
		if err != nil {
			return err
		}
		n := uint16((len(u) - 1) * 2)
		strs[i] = windows.NTUnicodeString{Length: n, MaximumLength: n + 2, Buffer: &u[0]}
	}
	var st uintptr
	if add {
		st, _, _ = procLsaAddAccountRights.Call(uintptr(policy), uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&strs[0])), uintptr(len(strs)))
	} else {
		st, _, _ = procLsaRemoveAccountRights.Call(uintptr(policy), uintptr(unsafe.Pointer(sid)), 0, uintptr(unsafe.Pointer(&strs[0])), uintptr(len(strs)))
	}
	if st != 0 {
		return lsaErr("LsaAccountRights", st)
	}
	return nil
}

func lsaErr(what string, status uintptr) error {
	code, _, _ := procLsaNtStatusToWinError.Call(status)
	return fmt.Errorf("%s: %w", what, syscall.Errno(code))
}

// ---- directories and the desktop ----

// protectedDirs are the agent's program directory, its state directory and (default layout) the RivetIT folder above it: the account is
// denied every access to them (an explicit, inherited deny ACE; Program Files otherwise lets every user read and execute).
func (w *Windows) protectedDirs() []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Dir(exe))
	}
	if w.Store != nil && w.Store.Dir != "" {
		out = append(out, w.Store.Dir)
		if parent := filepath.Dir(w.Store.Dir); strings.EqualFold(filepath.Base(parent), "RivetIT") {
			out = append(out, parent)
		}
	}
	return out
}

// denyAccount adds an inherited deny-everything ACE for sid to path's DACL, keeping the DACL's protection as it is. The agent's own state
// directory check re-applies its protected SYSTEM/Administrators DACL at start (that removes the ACE; the next restricted job adds it again),
// and ignores deny entries.
func denyAccount(path string, sid *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: fileAllAccess,
		AccessMode:        windows.DENY_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, dacl)
	if err != nil {
		return err
	}
	si := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		si |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		si |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, si, nil, nil, acl, nil)
}

// grantDesktop lets the account's processes connect to the agent's window station and desktop. A process started with another user's token
// inherits them (os/exec cannot set STARTUPINFO.lpDesktop), and without access its user32 initialisation fails (0xC0000142). The ACE names the
// account's SID only and carries the minimum rights (see winstaAccess); every other process there runs as SYSTEM at System integrity, which UIPI shields from
// the Medium-integrity job. The ACEs are not taken back (a per-job window station would need CreateProcessAsUser by hand).
func (w *Windows) grantDesktop(sid *windows.SID) error {
	w.mu.Lock()
	done := w.desktop
	w.mu.Unlock()
	if done {
		return nil
	}
	ws, _, e := procGetProcessWindowStation.Call()
	if ws == 0 {
		return fmt.Errorf("GetProcessWindowStation: %w", e)
	}
	if err := grantObject(windows.Handle(ws), sid, readControl|winstaAccess); err != nil {
		return err
	}
	dt, _, e := procGetThreadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
	if dt == 0 {
		return fmt.Errorf("GetThreadDesktop: %w", e)
	}
	if err := grantObject(windows.Handle(dt), sid, readControl|desktopAccess); err != nil {
		return err
	}
	w.mu.Lock()
	w.desktop = true
	w.mu.Unlock()
	return nil
}

func grantObject(h windows.Handle, sid *windows.SID, mask uint32) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// SET_ACCESS, not GRANT_ACCESS: it replaces the account's earlier ACE (the WINSTA_ALL_ACCESS one of an agent upgraded without a reboot) instead of merging with it
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.ACCESS_MASK(mask),
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, dacl)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// jobDir creates the base folder (SYSTEM and Administrators only) when needed, removes what earlier jobs left, and creates this job's
// directory atomically with its own DACL (SYSTEM, Administrators, the account).
func (w *Windows) jobDir(sid *windows.SID) (string, error) {
	if fi, err := os.Lstat(w.BaseDir); errors.Is(err, os.ErrNotExist) {
		if err := createDirSDDL(w.BaseDir, baseDirSDDL); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("%s is not a plain directory", w.BaseDir)
	} else {
		sd, err := windows.SecurityDescriptorFromString(baseDirSDDL)
		if err != nil {
			return "", err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return "", err
		}
		owner, _, err := sd.Owner()
		if err != nil {
			return "", err
		}
		if err := windows.SetNamedSecurityInfo(w.BaseDir, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
			return "", err
		}
	}
	if ents, err := os.ReadDir(w.BaseDir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "job-") {
				_ = os.RemoveAll(filepath.Join(w.BaseDir, e.Name()))
			}
		}
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	dir := filepath.Join(w.BaseDir, "job-"+hex.EncodeToString(b))
	if err := createDirSDDL(dir, workDirSDDL(sid.String())); err != nil {
		return "", err
	}
	return dir, nil
}

func createDirSDDL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(p16, &sa)
}

// ---- processes of the account ----

// killAccountProcesses terminates every process whose token user is sid (the Job Object holds the job's own tree; this also catches a process
// started for it outside the Job Object, through WMI or a COM server) and returns how many it terminated.
func killAccountProcesses(sid *windows.SID) int {
	n := 0
	for round := 0; round < 3; round++ {
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			return n
		}
		found := 0
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
			if pe.ProcessID == 0 || pe.ProcessID == uint32(os.Getpid()) {
				continue
			}
			h, oerr := windows.OpenProcess(processQueryLimitedInfo|windows.PROCESS_TERMINATE, false, pe.ProcessID)
			if oerr != nil {
				continue
			}
			var tok windows.Token
			if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) == nil {
				if tu, terr := tok.GetTokenUser(); terr == nil && tu.User.Sid.Equals(sid) {
					if windows.TerminateProcess(h, 1) == nil {
						found++
					}
				}
				_ = tok.Close()
			}
			_ = windows.CloseHandle(h)
		}
		_ = windows.CloseHandle(snap)
		n += found
		if found == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return n
}
