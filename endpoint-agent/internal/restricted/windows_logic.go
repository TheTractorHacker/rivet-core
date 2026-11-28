package restricted

// The decisions of the Windows restricted context that do not need Windows (Windows-unverified as a whole, EXEC-B1-2): the account's password,
// its environment, which local groups it may be in, the user rights it gets and the security descriptors of its work directories. They are
// pure, so they are unit-tested on every OS; restricted_windows.go applies them.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"rivetit-agent/internal/childenv"
)

// Well-known SIDs used by the Windows restricted context.
const (
	sidUsers  = "S-1-5-32-545" // BUILTIN\Users: the only local group the account may be in
	sidSystem = "S-1-5-18"
)

// denyRights are the logon rights the account is DENIED permanently: it can never log on interactively, over Remote Desktop, from the network
// or as a service.
var denyRights = []string{"SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight", "SeDenyNetworkLogonRight", "SeDenyServiceLogonRight"}

// batchRight is the one logon right LogonUser(LOGON32_LOGON_BATCH) needs. It is granted only around the agent's own LogonUser call and removed
// right after it, before the job's process starts, so the account never holds it while code of its own runs (a scheduled task the job might
// register for itself, S4U or not, cannot log on later).
const batchRight = "SeBatchLogonRight"

// passwordAlphabet: the four character classes Windows' complexity rule counts.
const (
	pwUpper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	pwLower  = "abcdefghijkmnopqrstuvwxyz"
	pwDigit  = "23456789"
	pwSymbol = "!#%+-.:=?@^_~"
	pwLength = 40
)

// newPassword returns a random password of pwLength characters with every character class present (it satisfies any complexity policy that
// does not exceed 40 characters). It is never logged and never leaves the agent except into NetUserAdd/NetUserSetInfo, LogonUser and the
// DPAPI-protected file.
func newPassword() ([]uint16, error) {
	all := pwUpper + pwLower + pwDigit + pwSymbol
	pick := func(set string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[n.Int64()], nil
	}
	b := make([]byte, pwLength)
	for i, set := range []string{pwUpper, pwLower, pwDigit, pwSymbol} {
		c, err := pick(set)
		if err != nil {
			return nil, err
		}
		b[i] = c
	}
	for i := 4; i < pwLength; i++ {
		c, err := pick(all)
		if err != nil {
			return nil, err
		}
		b[i] = c
	}
	// shuffle so the classes are not in fixed positions
	for i := len(b) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		j := n.Int64()
		b[i], b[j] = b[j], b[i]
	}
	out := make([]uint16, len(b)+1) // NUL-terminated UTF-16 for the Win32 calls
	for i, c := range b {
		out[i] = uint16(c)
		b[i] = 0
	}
	return out, nil
}

// wipe zeroes a password buffer.
func wipe(p []uint16) {
	for i := range p {
		p[i] = 0
	}
}

// checkWindowsGroups decides the account's local group membership (SIDs, nested groups included): BUILTIN\Users only. Anything else
// (Administrators, Power Users, Backup Operators, Remote Desktop Users, Remote Management Users, Hyper-V Administrators, ...) means it is not
// the account the agent created: it is never used and never edited.
func checkWindowsGroups(groupSIDs []string) error {
	var extra []string
	for _, s := range groupSIDs {
		if !strings.EqualFold(s, sidUsers) {
			extra = append(extra, s)
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("the account is a member of local groups other than Users: %s", strings.Join(extra, ", "))
	}
	return nil
}

// Windows account flags and privilege level (lmaccess.h).
const (
	ufScript             = 0x0001
	ufAccountDisable     = 0x0002
	ufPasswdCantChange   = 0x0040
	ufNormalAccount      = 0x0200
	ufDontExpirePasswd   = 0x10000
	userPrivGuest        = 0
	userPrivUser         = 1
	userPrivAdmin        = 2
	accountFlagsOnCreate = ufScript | ufNormalAccount | ufDontExpirePasswd | ufPasswdCantChange
)

// checkWindowsAccount decides an existing account from its USER_INFO_1 privilege level and flags.
func checkWindowsAccount(priv, flags uint32) error {
	if priv != userPrivUser {
		return fmt.Errorf("the account's privilege level is %d, not a standard user (1)", priv)
	}
	if flags&ufAccountDisable != 0 {
		return errors.New("the account is disabled (a local administrator switched restricted jobs off by disabling it)")
	}
	return nil
}

// workDirSDDL is the protected DACL of one job's work directory: SYSTEM, Administrators and the account (full control, inherited).
func workDirSDDL(accountSID string) string {
	return "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + accountSID + ")"
}

// baseDirSDDL is the protected DACL of the folder that holds the work directories: SYSTEM and Administrators only, owner Administrators. The
// account reaches its own job directory through the bypass-traverse privilege every token keeps, and can list or create nothing here.
const baseDirSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// windowsJobEnv is the whole base environment of a Windows restricted job: the curated Windows set of a System job (EXEC-A1-5) with every
// profile location pointed at the job's work directory and the account's own name; HOMEDRIVE/HOMEPATH (SYSTEM's) are dropped.
func windowsJobEnv(lookup func(string) (string, bool), dir, user, computer string) []string {
	override := map[string]string{
		"USERPROFILE": dir, "APPDATA": dir, "LOCALAPPDATA": dir, "TEMP": dir, "TMP": dir,
		"USERNAME": user, "USERDOMAIN": computer,
	}
	drop := map[string]bool{"HOMEDRIVE": true, "HOMEPATH": true}
	var env []string
	seen := map[string]bool{}
	for _, kv := range childenv.For("windows", lookup, childenv.Options{}) {
		k, _, _ := strings.Cut(kv, "=")
		ku := strings.ToUpper(k)
		if drop[ku] {
			continue
		}
		if v, ok := override[ku]; ok {
			kv = k + "=" + v
			seen[ku] = true
		}
		env = append(env, kv)
	}
	for _, k := range []string{"USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERNAME", "USERDOMAIN"} {
		if !seen[k] && override[k] != "" {
			env = append(env, k+"="+override[k])
		}
	}
	return env
}
