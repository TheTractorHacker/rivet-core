//go:build windows

package clamav

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The runner's temporary folder is a short (8.3) path; tests use its long form so the normal case compares exact names.
func init() {
	if long, err := longPath(os.TempDir()); err == nil {
		os.Setenv("TMP", long)
		os.Setenv("TEMP", long)
	}
}

func shortOf(t *testing.T, p string) string {
	t.Helper()
	in, _ := windows.UTF16PtrFromString(p)
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Skipf("no short names here: %v", err)
	}
	return windows.UTF16ToString(buf[:n])
}

func mklinkJ(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot create a junction here: %v %s", err, out)
	}
}

func TestWindowsJunctionInEveryPosition(t *testing.T) {
	e := qengine(t)
	root := t.TempDir()
	real := filepath.Join(root, "real", "sub")
	os.MkdirAll(real, 0o755)
	os.WriteFile(filepath.Join(real, "shadow"), []byte("secret"), 0o600)
	mklinkJ(t, filepath.Join(root, "alias"), filepath.Join(root, "real")) // an intermediate component
	mklinkJ(t, filepath.Join(root, "alias2"), real)                       // the parent itself
	for _, p := range []string{filepath.Join(root, "alias", "sub", "shadow"), filepath.Join(root, "alias2", "shadow")} {
		if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(p)+`}`); !strings.Contains(out, "link_in_path") {
			t.Errorf("%s: %q", p, out)
		}
	}
	// the file itself is a junction/link: not a regular file
	mklinkJ(t, filepath.Join(root, "real", "sub", "lnk"), filepath.Join(root, "real"))
	if _, out := qjob(t, e, `{"action":"quarantine","path":`+jq(filepath.Join(real, "lnk"))+`}`); out == "" {
		t.Error("a junction at the name was quarantined")
	}
	if b, err := os.ReadFile(filepath.Join(real, "shadow")); err != nil || string(b) != "secret" {
		t.Fatalf("the file behind a junction was moved: %v", err)
	}
}

// The parent is held open without FILE_SHARE_DELETE: it cannot be renamed and replaced by a junction while the job runs (or, if it can, nothing leaks).
func TestWindowsParentCannotBeSwappedWhileHeld(t *testing.T) {
	e := qengine(t)
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "bad"), []byte("bad"), 0o644)
	victim := filepath.Join(root, "victim")
	os.Mkdir(victim, 0o755)
	os.WriteFile(filepath.Join(victim, "bad"), []byte("precious"), 0o644)
	swapped := false
	testAfterParentOpen = func(p string) {
		if p == dir && os.Rename(dir, filepath.Join(root, "d.moved")) == nil {
			swapped = true
			_ = exec.Command("cmd", "/c", "mklink", "/J", dir, victim).Run()
		}
	}
	defer func() { testAfterParentOpen = nil }()
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(filepath.Join(dir, "bad"))+`}`)
	if m == nil {
		t.Fatalf("%s", out)
	}
	t.Logf("the held directory could be renamed: %v", swapped)
	if b, _ := os.ReadFile(filepath.Join(victim, "bad")); string(b) != "precious" {
		t.Fatal("the file in the other directory was touched")
	}
}

func TestWindowsDriveRoot(t *testing.T) {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	f := drive + `\rivetit-clamav-test-` + rnd8() + `.bin`
	if err := os.WriteFile(f, []byte("rootfile"), 0o644); err != nil {
		t.Skipf("cannot write in the drive root: %v", err)
	}
	defer os.Remove(f)
	e := qengine(t)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatalf("%s", out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	if _, err := os.Stat(f); err == nil {
		t.Fatal("still in the drive root")
	}
	if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(f); string(b) != "rootfile" {
		t.Fatal("not restored")
	}
}

func rnd8() string { return strconv.FormatInt(time.Now().UnixNano(), 36) }

// The quarantined file has a protected ACL naming only SYSTEM and Administrators.
func TestWindowsQuarantinedFileHasAPrivateACL(t *testing.T) {
	e := qengine(t)
	f := filepath.Join(t.TempDir(), "a")
	os.WriteFile(f, []byte("x"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	sd, err := windows.GetNamedSecurityInfo(filepath.Join(e.StateDir, "quarantine", id+".bin"), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, _ := sd.Control()
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the ACL is not protected (control %#x)", ctl)
	}
}

func TestWindowsNamesWithATilde(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	// an ordinary file whose name has a tilde
	f := filepath.Join(dir, "report~final.txt")
	os.WriteFile(f, []byte("x"), 0o644)
	if m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`); m == nil {
		t.Fatalf("a plain name with a tilde was refused: %s", out)
	}
	// the real 8.3 name of a file is accepted for that file
	long := filepath.Join(dir, "a_rather_long_file_name.txt")
	os.WriteFile(long, []byte("long"), 0o644)
	short := shortOf(t, long)
	if !strings.Contains(filepath.Base(short), "~") {
		t.Skip("8.3 names are switched off on this volume")
	}
	if m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(short)+`}`); m == nil {
		t.Fatalf("the short name of the file was refused: %s", out)
	}
	if _, err := os.Stat(long); err == nil {
		t.Fatal("the file was not moved")
	}
}

// A short name that belongs to another entry is not accepted for this one.
func TestWindowsShortNameOfAnotherFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "alpha_rather_long_name.txt")
	b := filepath.Join(dir, "beta_rather_long_name.txt")
	os.WriteFile(a, []byte("a"), 0o644)
	os.WriteFile(b, []byte("b"), 0o644)
	shortA := shortOf(t, a)
	if !strings.Contains(filepath.Base(shortA), "~") {
		t.Skip("8.3 names are switched off on this volume")
	}
	name := filepath.Base(shortA)
	if directlyUnder(b, dir, filepath.Join(dir, name), name) {
		t.Fatal("the short name of another file was accepted for this one")
	}
	if !directlyUnder(a, dir, filepath.Join(dir, name), name) {
		t.Fatal("the short name of the file itself was refused")
	}
	if directlyUnder(a, dir, filepath.Join(dir, "x~1.txt"), "x~1.txt") {
		t.Fatal("a name with a tilde that is not the file's short name was accepted")
	}
}

// The file is replaced by a link after the parent was opened and before the file is: it is not followed.
func TestWindowsFileSwappedBeforeTheOpen(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "bad")
	target := filepath.Join(dir, "precious")
	os.WriteFile(f, []byte("bad"), 0o644)
	os.WriteFile(target, []byte("precious"), 0o644)
	testAfterParentOpen = func(p string) {
		if p == dir {
			os.Remove(f)
			if err := os.Symlink(target, f); err != nil {
				_ = exec.Command("cmd", "/c", "mklink", f, target).Run()
			}
		}
	}
	defer func() { testAfterParentOpen = nil }()
	qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if b, err := os.ReadFile(target); err != nil || string(b) != "precious" {
		t.Fatalf("the link's target was moved: %v", err)
	}
}

// junctionInPlace turns an existing, empty directory into a junction without renaming or deleting it (FSCTL_SET_REPARSE_POINT).
func junctionInPlace(dir, target string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sub := windows.StringToUTF16(`\??\` + target)
	print := windows.StringToUTF16(target)
	path := append(append([]uint16{}, sub...), print...) // both end in a NUL
	b := make([]byte, 16+2*len(path))
	put32 := func(o int, v uint32) { b[o], b[o+1], b[o+2], b[o+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24) }
	put16 := func(o int, v int) { b[o], b[o+1] = byte(v), byte(v>>8) }
	put32(0, 0xA0000003) // IO_REPARSE_TAG_MOUNT_POINT
	put16(4, 8+2*len(path))
	put16(8, 0)
	put16(10, 2*(len(sub)-1))
	put16(12, 2*len(sub))
	put16(14, 2*(len(print)-1))
	for i, c := range path {
		put16(16+2*i, int(c))
	}
	var n uint32
	return windows.DeviceIoControl(h, 0x000900A4, &b[0], uint32(len(b)), nil, 0, &n, nil)
}

// An empty directory cannot be turned into a junction in place while a job holds it, and the restored file lands in the directory that was held.
func TestWindowsRestoreIntoAnEmptyDirectoryCannotBeRedirected(t *testing.T) {
	e := qengine(t)
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	os.Mkdir(dir, 0o755)
	victim := filepath.Join(root, "victim")
	os.Mkdir(victim, 0o755)
	f := filepath.Join(dir, "bad")
	os.WriteFile(f, []byte("bad"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	// dir is empty now
	var attempt error
	testAfterParentOpen = func(p string) {
		if p == dir && attempt == nil {
			attempt = junctionInPlace(dir, victim)
			if attempt == nil {
				attempt = os.ErrClosed // it worked: remember that (nil would repeat the try)
				t.Log("the empty directory could be turned into a junction while held")
			}
		}
	}
	defer func() { testAfterParentOpen = nil }()
	_, rout := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testAfterParentOpen = nil
	t.Logf("in-place junction attempt: %v; restore: %q", attempt, rout)
	if _, err := os.Stat(filepath.Join(victim, "bad")); err == nil {
		t.Fatal("the restored file went through the junction")
	}
	if attempt != os.ErrClosed {
		if b, _ := os.ReadFile(f); string(b) != "bad" {
			t.Fatalf("not restored where it was: %q", rout)
		}
	}
}

func dacl(t *testing.T, p string) (string, uint16) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, _ := sd.Control()
	// only the entries count: the owner and group parts and the auto-inherited flag may differ in how they are printed
	str := sd.String()
	if i := strings.Index(str, "("); i >= 0 {
		str = str[i:]
	}
	return str, uint16(ctl)
}

// A restored file has the permissions it had, not the private ones of the quarantine.
func TestWindowsRestoreGivesBackTheOriginalACL(t *testing.T) {
	for _, cross := range []bool{false, true} {
		testForceCrossDevice = cross
		e := qengine(t)
		dir := t.TempDir()
		f := filepath.Join(dir, "a.exe")
		os.WriteFile(f, []byte("x"), 0o644)
		before, ctlBefore := dacl(t, f)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			testForceCrossDevice = false
			t.Fatal(out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		_, ctl := dacl(t, filepath.Join(e.StateDir, "quarantine", id+".bin"))
		if ctl&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("cross=%v: the quarantined copy is not protected (control %#x)", cross, ctl)
		}
		if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
			testForceCrossDevice = false
			t.Fatal(out)
		}
		testForceCrossDevice = false
		after, ctlAfter := dacl(t, f)
		if after != before || ctlAfter&windows.SE_DACL_PROTECTED != ctlBefore&windows.SE_DACL_PROTECTED {
			t.Errorf("cross=%v: the ACL changed:\n before %s (%#x)\n after  %s (%#x)", cross, before, ctlBefore, after, ctlAfter)
		}
	}
}

// privateDir gives the directory a protected ACL that names only SYSTEM and Administrators, as the agent's state directory has.
func privateDir(t *testing.T, dir string) {
	t.Helper()
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	ent := func(sid *windows.SID) windows.EXPLICIT_ACCESS {
		return windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS, Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)}}
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{ent(system), ent(admins)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// The quarantine directory is private (SYSTEM and Administrators only, no inheritance from above). A file with inherited entries and an explicit
// extra entry, quarantined and restored, has exactly the entries it had, the inherited ones included, and nothing of the private ACL is left on it.
func TestWindowsRestoreGivesBackTheACLFromAPrivateQuarantine(t *testing.T) {
	for _, cross := range []bool{false, true} {
		testForceCrossDevice = cross
		e := qengine(t)
		if err := e.ensureDir(); err != nil {
			t.Fatal(err)
		}
		privateDir(t, filepath.Join(e.StateDir, "quarantine"))
		dir := t.TempDir()
		f := filepath.Join(dir, "a.exe")
		os.WriteFile(f, []byte("x"), 0o644)
		if out, err := exec.Command("icacls", f, "/grant", "*S-1-5-32-545:(R)").CombinedOutput(); err != nil { // Users: read, an explicit entry
			testForceCrossDevice = false
			t.Skipf("icacls: %v %s", err, out)
		}
		before, ctlBefore := dacl(t, f)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			testForceCrossDevice = false
			t.Fatal(out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		held, ctl := dacl(t, filepath.Join(e.StateDir, "quarantine", id+".bin"))
		if ctl&windows.SE_DACL_PROTECTED == 0 || strings.Contains(held, "BU") {
			t.Errorf("cross=%v: the quarantined copy is not private: %s (%#x)", cross, held, ctl)
		}
		if _, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`); out != "" {
			testForceCrossDevice = false
			t.Fatal(out)
		}
		testForceCrossDevice = false
		after, ctlAfter := dacl(t, f)
		if after != before || ctlAfter&windows.SE_DACL_PROTECTED != ctlBefore&windows.SE_DACL_PROTECTED {
			t.Errorf("cross=%v: the ACL changed:\n before %s (%#x)\n after  %s (%#x)", cross, before, ctlBefore, after, ctlAfter)
		}
	}
}

// A restore that fails (the name is taken) leaves the payload with the private ACL again, not the one it had before, and keeps its record.
func TestWindowsFailedRestoreLeavesThePayloadPrivate(t *testing.T) {
	for _, cross := range []bool{false, true} {
		e := qengine(t)
		dir := t.TempDir()
		f := filepath.Join(dir, "a.exe")
		os.WriteFile(f, []byte("x"), 0o644)
		if out, err := exec.Command("icacls", f, "/grant", "*S-1-5-32-545:(R)").CombinedOutput(); err != nil {
			t.Skipf("icacls: %v %s", err, out)
		}
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			t.Fatal(out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		os.WriteFile(f, []byte("in the way"), 0o644)
		testForceCrossDevice = cross
		_, out = qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
		testForceCrossDevice = false
		if out == "" {
			t.Fatalf("cross=%v: the restore went through", cross)
		}
		held, ctl := dacl(t, filepath.Join(e.StateDir, "quarantine", id+".bin"))
		if ctl&windows.SE_DACL_PROTECTED == 0 || strings.Contains(held, "BU") {
			t.Errorf("cross=%v: the payload is not private after the failed restore: %s (%#x)", cross, held, ctl)
		}
		if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".json")); err != nil {
			t.Errorf("cross=%v: the record is gone", cross)
		}
	}
}

// A record without an ACL (what an older agent wrote, or where reading it failed) is restored with the entries its directory hands down, not with the
// private ones of the quarantine folder (which is private here too: SYSTEM and Administrators only).
func TestWindowsRestoreWithoutARecordedACLInheritsFromTheDirectory(t *testing.T) {
	for _, cross := range []bool{false, true} {
		testForceCrossDevice = false
		e := qengine(t)
		if err := e.ensureDir(); err != nil {
			t.Fatal(err)
		}
		privateDir(t, filepath.Join(e.StateDir, "quarantine"))
		dir := t.TempDir()
		f := filepath.Join(dir, "a.exe")
		os.WriteFile(f, []byte("x"), 0o644)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			t.Fatal(out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		// forget the ACL of the record
		side := filepath.Join(e.StateDir, "quarantine", id+".json")
		b, err := os.ReadFile(side)
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		json.Unmarshal(b, &rec)
		delete(rec, "acl")
		b, _ = json.Marshal(rec)
		os.WriteFile(side, b, 0o600)
		testForceCrossDevice = cross
		_, out = qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
		testForceCrossDevice = false
		if out != "" {
			t.Fatalf("cross=%v: %s", cross, out)
		}
		ref := filepath.Join(dir, "reference.txt") // a file created now in the same directory has what the directory hands down
		os.WriteFile(ref, []byte("r"), 0o644)
		want, wctl := dacl(t, ref)
		got, gctl := dacl(t, f)
		if got != want || gctl&windows.SE_DACL_PROTECTED != 0 || wctl&windows.SE_DACL_PROTECTED != 0 {
			t.Errorf("cross=%v: the restored file does not inherit from its directory:\n want %s (%#x)\n got  %s (%#x)", cross, want, wctl, got, gctl)
		}
	}
}

// A record whose ACL cannot be applied is refused: the file stays in the quarantine (private) with its record, and nothing appears at the original path.
func TestWindowsRestoreWithAnACLThatCannotBeAppliedIsRefused(t *testing.T) {
	for _, cross := range []bool{false, true} {
		testForceCrossDevice = false
		e := qengine(t)
		if err := e.ensureDir(); err != nil {
			t.Fatal(err)
		}
		q := filepath.Join(e.StateDir, "quarantine")
		privateDir(t, q)
		f := filepath.Join(t.TempDir(), "a.exe")
		os.WriteFile(f, []byte("x"), 0o644)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			t.Fatal(out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		side := filepath.Join(q, id+".json")
		b, err := os.ReadFile(side)
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		json.Unmarshal(b, &rec)
		rec["acl"] = "D:(A;;GA;;;this-is-not-a-sid)"
		b, _ = json.Marshal(rec)
		os.WriteFile(side, b, 0o600)
		testForceCrossDevice = cross
		got, out := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
		testForceCrossDevice = false
		if got != nil || out == "" {
			t.Fatalf("cross=%v: the restore went through: %v", cross, got)
		}
		if _, err := os.Stat(f); err == nil {
			t.Errorf("cross=%v: a file is at the original path", cross)
		}
		for _, n := range []string{id + ".json", id + ".bin"} {
			if _, err := os.Stat(filepath.Join(q, n)); err != nil {
				t.Errorf("cross=%v: %s is gone: %v", cross, n, err)
			}
		}
	}
}

// TestJunctionHelperProcess is the attacker of TestWindowsNoFileLandsOutsideWhileADirectoryIsAttacked, run as a second process: until the stop file
// appears it keeps trying to turn the directory named in the target file into a junction to the victim, in place, as fast as it can.
func TestJunctionHelperProcess(t *testing.T) {
	ctl := os.Getenv("RIVET_JUNCTION_HELPER")
	if ctl == "" {
		t.Skip("helper process")
	}
	victim := os.Getenv("RIVET_JUNCTION_VICTIM")
	for {
		if _, err := os.Stat(filepath.Join(ctl, "stop")); err == nil {
			return
		}
		b, err := os.ReadFile(filepath.Join(ctl, "target"))
		if err != nil || len(b) == 0 {
			continue
		}
		_ = junctionInPlace(string(b), victim)
	}
}

// While a restore into an empty directory runs, another process keeps trying to turn that directory into a junction. The restore may succeed or be
// refused, but no file may ever land in the victim directory, and the file must never be lost (restored or still in the quarantine).
func TestWindowsNoFileLandsOutsideWhileADirectoryIsAttacked(t *testing.T) {
	e := qengine(t)
	root := t.TempDir()
	victim := filepath.Join(root, "victim")
	os.Mkdir(victim, 0o755)
	ctl := filepath.Join(root, "ctl")
	os.Mkdir(ctl, 0o755)
	cmd := exec.Command(os.Args[0], "-test.run=^TestJunctionHelperProcess$")
	cmd.Env = append(os.Environ(), "RIVET_JUNCTION_HELPER="+ctl, "RIVET_JUNCTION_VICTIM="+victim)
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a helper process: %v", err)
	}
	defer func() {
		os.WriteFile(filepath.Join(ctl, "stop"), nil, 0o600)
		_ = cmd.Wait()
	}()
	restored, refused, junctioned := 0, 0, 0
	for i := 0; i < 300; i++ {
		dir := filepath.Join(root, "d"+strconv.Itoa(i))
		os.Mkdir(dir, 0o755)
		f := filepath.Join(dir, "bad")
		os.WriteFile(f, []byte("bad"), 0o644)
		m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
		if m == nil {
			t.Fatalf("iteration %d: %s", i, out)
		}
		id := m["item"].(map[string]any)["id"].(string)
		// the helper starts attacking the empty directory the moment the restore has it open, and goes on during the rename
		testAfterParentOpen = func(p string) {
			if p == dir {
				os.WriteFile(filepath.Join(ctl, "target"), []byte(dir), 0o600)
			}
		}
		_, rout := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
		testAfterParentOpen = nil
		os.WriteFile(filepath.Join(ctl, "target"), nil, 0o600)
		if ents, _ := os.ReadDir(victim); len(ents) != 0 {
			t.Fatalf("iteration %d: a file landed in the victim directory: %v (restore said %q)", i, ents, rout)
		}
		if rout == "" {
			restored++
			if b, _ := os.ReadFile(f); string(b) != "bad" {
				t.Fatalf("iteration %d: restored with the wrong content", i)
			}
		} else {
			refused++
			// not restored: the file must still be held
			if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".bin")); err != nil {
				if b, _ := os.ReadFile(f); string(b) != "bad" {
					t.Fatalf("iteration %d: the file is lost (restore said %q)", i, rout)
				}
			}
		}
		if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeDir == 0 {
			junctioned++
		}
	}
	t.Logf("300 restores while the directory was attacked: %d restored, %d refused, %d directories ended as junctions", restored, refused, junctioned)
}

// A restore whose renamed file is reported to be somewhere else (the final-path check is made to say so once): the file is renamed back into the
// quarantine, nothing is left in the destination, and the job fails with its own reason.
func TestWindowsMisplacedFileIsPutBackByRename(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "bad.exe")
	os.WriteFile(f, []byte("payload"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	calls := 0
	testFinalPath = func(h windows.Handle) (string, error) {
		calls++
		if calls == 1 {
			return filepath.Join(os.TempDir(), "somewhere-else", "bad.exe"), nil
		}
		return finalPath(h)
	}
	defer func() { testFinalPath = nil }()
	_, rout := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testFinalPath = nil
	if !strings.Contains(rout, "misplaced_file") {
		t.Fatalf("restore said %q", rout)
	}
	if _, err := os.Stat(f); err == nil {
		t.Fatal("a file was left in the destination")
	}
	if b, err := os.ReadFile(filepath.Join(e.StateDir, "quarantine", id+".bin")); err != nil || string(b) != "payload" {
		t.Fatalf("the payload is not back in the quarantine: %v %q", err, b)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "quarantine", id+".json")); err != nil {
		t.Fatal("the record is gone")
	}
}

// The same, with the rename back switched off: the content is copied back into the quarantine and the misplaced file is deleted through its handle.
func TestWindowsMisplacedFileIsCopiedBackWhenARenameFails(t *testing.T) {
	e := qengine(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "bad.exe")
	os.WriteFile(f, []byte("payload"), 0o644)
	m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
	if m == nil {
		t.Fatal(out)
	}
	id := m["item"].(map[string]any)["id"].(string)
	calls := 0
	testFinalPath = func(h windows.Handle) (string, error) {
		calls++
		if calls == 1 {
			return filepath.Join(os.TempDir(), "somewhere-else", "bad.exe"), nil
		}
		return finalPath(h)
	}
	testSkipPutBackRename = true
	defer func() { testFinalPath, testSkipPutBackRename = nil, false }()
	_, rout := qjob(t, e, `{"action":"restore","id":"`+id+`"}`)
	testFinalPath, testSkipPutBackRename = nil, false
	if !strings.Contains(rout, "misplaced_file") {
		t.Fatalf("restore said %q", rout)
	}
	if _, err := os.Stat(f); err == nil {
		t.Fatal("the misplaced file was not deleted")
	}
	if b, err := os.ReadFile(filepath.Join(e.StateDir, "quarantine", id+".bin")); err != nil || string(b) != "payload" {
		t.Fatalf("the payload was not copied back: %v %q", err, b)
	}
}

// A stranded file that was read-only can still be deleted (the attribute is cleared on the held handle first).
func TestWindowsStrandedReadOnlyFileCanBeDeleted(t *testing.T) {
	e, id, f := strandMode(t, 0o444)
	if fi, err := os.Stat(f); err != nil || fi.Mode().Perm()&0o200 != 0 {
		t.Fatalf("the file is not read-only: %v %v", fi, err)
	}
	if m, out := qjob(t, e, `{"action":"delete","id":"`+id+`"}`); m == nil {
		t.Fatal(out)
	}
	if _, err := os.Stat(f); err == nil {
		t.Error("the file is still there")
	}
}

// A read-only file in the normal quarantine can be deleted (also when it came in across volumes, where the read-only source has to be removed), and a
// restore gives the read-only attribute back.
func TestWindowsReadOnlyFileInTheQuarantine(t *testing.T) {
	for _, cross := range []bool{false, true} {
		for _, action := range []string{"delete", "restore"} {
			e := qengine(t)
			f := filepath.Join(t.TempDir(), "ro.exe")
			os.WriteFile(f, []byte("x"), 0o644)
			os.Chmod(f, 0o444)
			testForceCrossDevice = cross
			m, out := qjob(t, e, `{"action":"quarantine","path":`+jq(f)+`}`)
			if m == nil {
				testForceCrossDevice = false
				t.Errorf("cross=%v: quarantine of a read-only file: %s", cross, out)
				continue
			}
			id := m["item"].(map[string]any)["id"].(string)
			if _, err := os.Stat(f); err == nil {
				t.Errorf("cross=%v: the source is still there", cross)
			}
			_, out = qjob(t, e, `{"action":"`+action+`","id":"`+id+`"}`)
			testForceCrossDevice = false
			if out != "" {
				t.Errorf("cross=%v %s: %s", cross, action, out)
				continue
			}
			if action == "delete" {
				if _, err := os.Stat(qfile(e, id, ".bin")); err == nil {
					t.Errorf("cross=%v: the payload is still there", cross)
				}
				continue
			}
			if fi, err := os.Stat(f); err != nil || fi.Mode().Perm()&0o200 != 0 {
				t.Errorf("cross=%v: the restored file is not read-only again: %v %v", cross, fi, err)
			}
			_ = os.Chmod(f, 0o644)
		}
	}
}
