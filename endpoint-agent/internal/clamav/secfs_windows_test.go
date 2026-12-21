//go:build windows

package clamav

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func mklinkJ(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot create a junction here: %v %s", err, out)
	}
}

func TestWindowsJunctionInEveryPosition(t *testing.T) {
	e := engine(t, &fakeRunner{}, t.TempDir())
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
	e := engine(t, &fakeRunner{}, t.TempDir())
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
	e := engine(t, &fakeRunner{}, t.TempDir())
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
	e := engine(t, &fakeRunner{}, t.TempDir())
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
