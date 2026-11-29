package restricted

import (
	"strings"
	"testing"
)

// EXEC-B1-2 (the portable part of the Windows restricted context; the Windows calls themselves are Windows-unverified).

func TestTheAccountPasswordIsLongRandomAndComplex(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p, err := newPassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != pwLength+1 || p[pwLength] != 0 {
			t.Fatalf("length/NUL: %d", len(p))
		}
		var s strings.Builder
		for _, c := range p[:pwLength] {
			s.WriteRune(rune(c))
		}
		pw := s.String()
		for _, set := range []string{pwUpper, pwLower, pwDigit, pwSymbol} {
			if !strings.ContainsAny(pw, set) {
				t.Fatalf("%q lacks a character of %q", pw, set)
			}
		}
		if strings.Trim(pw, pwUpper+pwLower+pwDigit+pwSymbol) != "" {
			t.Fatalf("%q has a character outside the alphabet", pw)
		}
		if seen[pw] {
			t.Fatal("a password repeated")
		}
		seen[pw] = true
		wipe(p)
		for _, c := range p {
			if c != 0 {
				t.Fatal("wipe left data")
			}
		}
	}
}

func TestOnlyTheUsersGroupIsAllowed(t *testing.T) {
	if err := checkWindowsGroups([]string{"S-1-5-32-545"}); err != nil {
		t.Fatal(err)
	}
	if err := checkWindowsGroups(nil); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"S-1-5-32-544", "S-1-5-32-547", "S-1-5-32-551", "S-1-5-32-555", "S-1-5-32-580", "S-1-5-21-1-2-3-512"} {
		if err := checkWindowsGroups([]string{"S-1-5-32-545", g}); err == nil {
			t.Errorf("member of %s accepted", g)
		}
	}
}

func TestOnlyAnEnabledStandardUserIsUsed(t *testing.T) {
	if err := checkWindowsAccount(userPrivUser, accountFlagsOnCreate); err != nil {
		t.Fatal(err)
	}
	if checkWindowsAccount(userPrivAdmin, accountFlagsOnCreate) == nil || checkWindowsAccount(userPrivGuest, accountFlagsOnCreate) == nil {
		t.Fatal("an administrator or guest account was accepted")
	}
	if checkWindowsAccount(userPrivUser, accountFlagsOnCreate|ufAccountDisable) == nil {
		t.Fatal("a disabled account was accepted")
	}
}

func TestWorkDirectoryDescriptors(t *testing.T) {
	const sid = "S-1-5-21-1111-2222-3333-1009"
	d := workDirSDDL(sid)
	if !strings.HasPrefix(d, "D:PAI") || !strings.Contains(d, "(A;OICI;FA;;;"+sid+")") || strings.Contains(d, ";;;WD)") || strings.Contains(d, ";;;BU)") {
		t.Fatalf("%s", d)
	}
	if strings.Contains(baseDirSDDL, "BU") || strings.Contains(baseDirSDDL, "WD") || !strings.Contains(baseDirSDDL, "D:PAI") {
		t.Fatalf("%s", baseDirSDDL)
	}
	for _, r := range denyRights {
		if !strings.HasPrefix(r, "SeDeny") {
			t.Fatalf("%s is not a deny right", r)
		}
	}
	if batchRight != "SeBatchLogonRight" {
		t.Fatal(batchRight)
	}
}

func TestWindowsJobEnvironmentPointsTheProfileAtTheWorkDirectory(t *testing.T) {
	agent := map[string]string{
		"SystemRoot": `C:\Windows`, "ProgramData": `C:\ProgramData`, "TEMP": `C:\Windows\TEMP`, "TMP": `C:\Windows\TEMP`,
		"USERPROFILE": `C:\Windows\system32\config\systemprofile`, "APPDATA": `C:\Windows\system32\config\systemprofile\AppData\Roaming`,
		"USERNAME": "SYSTEM", "USERDOMAIN": "WORKGROUP", "HOMEDRIVE": "C:", "HOMEPATH": `\Windows\system32`, "COMPUTERNAME": "PC1",
		"RIVETIT_ENROLL_TOKEN": "rvte1.secret", "STATE_DIRECTORY": `C:\ProgramData\RivetIT\Agent`,
	}
	lookup := func(k string) (string, bool) { v, ok := agent[k]; return v, ok }
	dir := `C:\ProgramData\RivetRestricted\job-1`
	env := windowsJobEnv(lookup, dir, WindowsUser, "PC1")
	got := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := got[strings.ToUpper(k)]; dup {
			t.Fatalf("%s twice", k)
		}
		got[strings.ToUpper(k)] = v
	}
	for k, want := range map[string]string{"USERPROFILE": dir, "APPDATA": dir, "LOCALAPPDATA": dir, "TEMP": dir, "TMP": dir, "USERNAME": WindowsUser, "USERDOMAIN": "PC1", "SYSTEMROOT": `C:\Windows`, "COMPUTERNAME": "PC1"} {
		if got[k] != want {
			t.Errorf("%s=%q, want %q", k, got[k], want)
		}
	}
	for _, k := range []string{"HOMEDRIVE", "HOMEPATH", "RIVETIT_ENROLL_TOKEN", "STATE_DIRECTORY"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s reached the job", k)
		}
	}
	if !strings.Contains(got["PATH"], `C:\Windows\System32`) {
		t.Errorf("PATH %q", got["PATH"])
	}
}
