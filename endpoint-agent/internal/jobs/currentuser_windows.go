//go:build windows

package jobs

// UNVERIFIED on a real Windows machine (lane B2): cross-compiled and vetted only. The Windows verification plan must cover: a current_user
// job with the console user logged on runs as that user (whoami, $env:USERPROFILE, HKCU) in that session (query session / [Environment]),
// not elevated (whoami /groups shows the Mandatory Label\Medium level and "Administrators ... Group used for deny only" for an admin under
// UAC); a locked or disconnected session, an RDP session not named, no session, two sessions and none named are refused
// (session_unavailable); the job's processes are in its Job Object and die with it; a job whose user logs off is stopped (session_ended).
// The process is created on the user's non-interactive window station (os/exec passes no lpDesktop): a script runs hidden, it cannot show
// windows on the user's desktop.

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"rivetit-agent/internal/proctree"
	"rivetit-agent/internal/session"
)

// platformIdentity holds the primary token the job's process is created with.
type platformIdentity struct{ token windows.Token }

func (p platformIdentity) close() {
	if p.token != 0 {
		_ = p.token.Close()
	}
}

// currentUserBuilt: the Windows implementation is UNVERIFIED on real machines, so it is offered only when the local configuration sets
// windows_exec_contexts (default false).
func currentUserBuilt(windowsExecContexts bool) bool { return windowsExecContexts }

var enablePrivilegesOnce sync.Once

// enableLaunchPrivileges enables SeAssignPrimaryTokenPrivilege and SeIncreaseQuotaPrivilege, which Local SYSTEM holds (disabled) and
// CreateProcessAsUser may need, on the agent's own token. Best effort: it changes nothing SYSTEM could not already do.
func enableLaunchPrivileges() {
	enablePrivilegesOnce.Do(func() {
		var tok windows.Token
		if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok) != nil {
			return
		}
		defer tok.Close()
		for _, name := range []string{"SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"} {
			var luid windows.LUID
			if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid) != nil {
				continue
			}
			tp := windows.Tokenprivileges{PrivilegeCount: 1}
			tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
			_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
		}
	})
}

// platformIdentityFor obtains the session user's own token and checks it: never session 0, never a SYSTEM / LocalService / NetworkService
// token, never an elevated one, the token's session and account must be the selected session's.
func platformIdentityFor(s session.Session) (*Identity, error) {
	sid64, err := strconv.ParseUint(s.ID, 10, 32)
	if err != nil {
		return nil, contextErr(RefuseIdentityFailed, "session_id", err)
	}
	sessionID := uint32(sid64)
	if sessionID == 0 {
		return nil, contextErr(RefusePolicy, "services_session", nil)
	}
	enableLaunchPrivileges()
	var user windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &user); err != nil {
		return nil, contextErr(RefuseSessionUnavailable, "no_user_token", err)
	}
	defer user.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(user, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return nil, contextErr(RefuseIdentityFailed, "token_duplicate", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = tok.Close()
		}
	}()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, contextErr(RefuseIdentityFailed, "token_user", err)
	}
	sid := tu.User.Sid
	for _, w := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinLocalServiceSid, windows.WinNetworkServiceSid} {
		if sid.IsWellKnown(w) {
			return nil, contextErr(RefusePolicy, session.CauseRoot, nil)
		}
	}
	if tok.IsElevated() {
		return nil, contextErr(RefusePolicy, "elevated_token", nil)
	}
	// Red team 2026-12-06 and round 2 (Windows-unverified): with UAC an administrator's session holds a FILTERED token whose linked token is the full
	// administrator token, and at the default UAC level the filtered token reaches High integrity (and SYSTEM) through auto-elevation, so a current_user job for
	// it is a path to SYSTEM without the System approval chain. The token's elevation type decides: a LIMITED token must show its linked token, and the linked
	// token must not be elevated; a linked token that cannot be read is a refusal, never an allowance. Membership of a group that is administrator-equivalent
	// (Hyper-V Administrators, docker-users) in either token is refused as well.
	var elevType, en uint32
	if err := windows.GetTokenInformation(tok, windows.TokenElevationType, (*byte)(unsafe.Pointer(&elevType)), uint32(unsafe.Sizeof(elevType)), &en); err != nil {
		return nil, contextErr(RefuseIdentityFailed, "token_elevation_type", err)
	}
	checked := []windows.Token{tok}
	if elevType == 3 { // TokenElevationTypeLimited
		linked, lerr := tok.GetLinkedToken()
		if lerr != nil {
			return nil, contextErr(RefusePolicy, "admin_account_unknown", lerr)
		}
		defer linked.Close()
		if linked.IsElevated() {
			return nil, contextErr(RefusePolicy, "admin_account", nil)
		}
		checked = append(checked, linked)
	}
	for _, t := range checked {
		if adminEquivalentMember(t) {
			return nil, contextErr(RefusePolicy, "admin_equivalent_group", nil)
		}
	}
	var tsid, n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&tsid)), uint32(unsafe.Sizeof(tsid)), &n); err != nil || tsid != sessionID {
		return nil, contextErr(RefuseIdentityFailed, "token_session", fmt.Errorf("token session %d, want %d (%v)", tsid, sessionID, err))
	}
	name, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, contextErr(RefuseIdentityFailed, "account_unresolved", err)
	}
	if !strings.EqualFold(name, s.User) || !strings.EqualFold(domain, s.Domain) {
		return nil, contextErr(RefuseIdentityFailed, "account_mismatch", fmt.Errorf(`token %s\%s, session %s\%s`, domain, name, s.Domain, s.User))
	}
	env, err := tok.Environ(false) // CreateEnvironmentBlock for the user, without the agent's own environment
	if err != nil {
		return nil, contextErr(RefuseIdentityFailed, "environment", err)
	}
	dir, _ := tok.GetUserProfileDirectory()
	if dir == "" {
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, "TEMP") {
				dir = v
			}
		}
	}
	keep = true
	return &Identity{User: domain + `\` + name, UserID: sid.String(), Env: env, Dir: dir, plat: platformIdentity{token: tok}}, nil
}

// stage has nothing to do on Windows: the PowerShell body travels in -EncodedCommand.
func (id *Identity) stage(*ScriptCmd) error { return nil }

// start creates the job's process with the user's token (os/exec calls CreateProcessAsUser when SysProcAttr.Token is set), suspended, in the
// job's Job Object (proctree).
func (id *Identity) start(t *proctree.Tree, mk func() *exec.Cmd) (*exec.Cmd, error) {
	if id.plat.token == 0 {
		t.Release(false)
		return nil, errors.New("no user token")
	}
	return proctree.StartAdjusted(t, mk, func(c *exec.Cmd) { c.SysProcAttr.Token = syscall.Token(id.plat.token) })
}

// adminEquivalentMember reports whether the token lists (in any state, a filtered token marks them deny-only) a group whose members can reach administrator rights:
// BUILTIN\Hyper-V Administrators (S-1-5-32-578) or the local group docker-users.
func adminEquivalentMember(t windows.Token) bool {
	groups, err := t.GetTokenGroups()
	if err != nil {
		return true // cannot tell: refuse
	}
	hv, _ := windows.StringToSid("S-1-5-32-578")
	var docker *windows.SID
	if sid, _, _, err := windows.LookupSID("", "docker-users"); err == nil {
		docker = sid
	}
	for _, g := range groups.AllGroups() {
		if (hv != nil && g.Sid.Equals(hv)) || (docker != nil && g.Sid.Equals(docker)) {
			return true
		}
	}
	return false
}
