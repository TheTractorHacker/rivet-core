//go:build linux

package clamav

import (
	"os"
	"path/filepath"
	"testing"
)

// The temporary file of a copy lives in a directory somebody else may own: if its name is swapped for another file, that file is never given the
// final name.
func TestRenameHeldNoticesASwappedTemporaryName(t *testing.T) {
	dir := t.TempDir()
	d, err := openSecureDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	out, err := d.createExcl(".rivet-tmp", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	os.Remove(filepath.Join(dir, ".rivet-tmp"))
	os.WriteFile(filepath.Join(dir, ".rivet-tmp"), []byte("somebody else's file"), 0o600)
	if err := d.renameHeld(out, ".rivet-tmp", "final"); err == nil {
		t.Fatal("a swapped temporary file was renamed")
	}
	if _, err := os.Stat(filepath.Join(dir, "final")); err == nil {
		t.Fatal("the final name exists")
	}
	// the normal case
	out2, _ := d.createExcl(".rivet-ok", 0o600)
	defer out2.Close()
	if err := d.renameHeld(out2, ".rivet-ok", "final"); err != nil {
		t.Fatal(err)
	}
	if err := d.renameHeld(out2, ".rivet-ok", "final"); err == nil {
		t.Fatal("renamed twice")
	}
}

// A file whose mode was 000 is given 000 back, not the creation mode.
func TestModeZeroIsGivenBack(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	os.WriteFile(f, []byte("x"), 0o644)
	h, err := os.OpenFile(f, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := (finalize{SetPerm: true, Perm: 0}).apply(h); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(f); st.Mode().Perm() != 0 {
		t.Fatalf("%v", st.Mode())
	}
	if err := (finalize{Perm: 0}).apply(h); err != nil {
		t.Fatal(err)
	}
}
