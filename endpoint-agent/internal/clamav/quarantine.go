package clamav

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"rivetit-agent/internal/remote"
)

// Record is the sidecar of a quarantined file (<id>.json next to <id>.bin). The server keeps its own row; this is what lets the agent restore.
type Record struct {
	ID            string `json:"id"`
	OriginalPath  string `json:"original_path"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	Mode          uint32 `json:"mode"`
	Threat        string `json:"threat,omitempty"`
	QuarantinedAt string `json:"quarantined_at"`
}

type quarantineOut struct {
	V      int      `json:"v"`
	OK     bool     `json:"ok"`
	Action string   `json:"action"`
	Item   *Record  `json:"item,omitempty"`
	Items  []Record `json:"items,omitempty"`
	More   bool     `json:"truncated,omitempty"`
}

var (
	errNotRegular = errors.New("not_a_regular_file")
	errExists     = errors.New("destination_exists")
	errTampered   = errors.New("quarantine_tampered")
	errNoParent   = errors.New("parent_missing")
	errInside     = errors.New("inside_quarantine")
)

func (e Engine) ensureDir() error {
	if e.StateDir == "" {
		return errors.New("no_state_dir")
	}
	d := e.quarantineDir()
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	// On Windows the mode bits do nothing; the directory inherits the ACL of the agent's state directory, which is created for SYSTEM and Administrators only.
	return os.Chmod(d, 0o700)
}

// Quarantine is clamav_quarantine: move a file into the root-only directory, restore it, delete it, or list what is held.
func (e Engine) Quarantine(ctx context.Context, raw json.RawMessage, maxOut int) remote.Result {
	p, err := ParseQuarantineParams(raw)
	if err != nil {
		return remote.Cannot(DetailInvalidParams)
	}
	if !e.supported() {
		return remote.Cannot(DetailUnsupported)
	}
	if !quarantineMu.TryLock() {
		return remote.Fail(DetailBusy, nil)
	}
	defer quarantineMu.Unlock()
	if err := e.ensureDir(); err != nil {
		return remote.Fail("quarantine_unavailable", map[string]any{"message": clip(err.Error(), maxDetail)})
	}
	out := quarantineOut{V: 1, OK: true, Action: p.Action}
	switch p.Action {
	case ActQuarantine:
		rec, err := e.quarantineFile(p.Path, p.Threat)
		if err != nil {
			return remote.Fail(errCode(err), map[string]any{"message": clip(err.Error(), maxDetail)})
		}
		out.Item = &rec
	case ActRestore:
		rec, err := e.restore(p.ID)
		if err != nil {
			return remote.Fail(errCode(err), map[string]any{"message": clip(err.Error(), maxDetail)})
		}
		out.Item = &rec
	case ActDelete:
		rec, err := e.deleteItem(p.ID)
		if err != nil {
			return remote.Fail(errCode(err), map[string]any{"message": clip(err.Error(), maxDetail)})
		}
		out.Item = &rec
	case ActList:
		out.Items, out.More = e.list()
	}
	return ok(out, maxOut)
}

func errCode(err error) string {
	switch {
	case errors.Is(err, errNotRegular), errors.Is(err, errExists), errors.Is(err, errTampered), errors.Is(err, errNoParent), errors.Is(err, errInside):
		return err.Error()
	case errors.Is(err, os.ErrNotExist):
		return "not_found"
	}
	return "io_error"
}

func (e Engine) payload(id string) string { return filepath.Join(e.quarantineDir(), id+".bin") }
func (e Engine) sidecar(id string) string { return filepath.Join(e.quarantineDir(), id+".json") }

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (e Engine) inside(p string) bool {
	q := filepath.Clean(e.quarantineDir())
	c := filepath.Clean(p)
	return c == q || strings.HasPrefix(c, q+string(filepath.Separator))
}

// quarantineFile moves one regular file (never a link or directory) into the quarantine and writes its sidecar.
func (e Engine) quarantineFile(path, threat string) (Record, error) {
	if e.inside(path) {
		return Record{}, errInside
	}
	li, err := os.Lstat(path)
	if err != nil {
		return Record{}, err
	}
	if !li.Mode().IsRegular() {
		return Record{}, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return Record{}, err
	}
	fi, err := f.Stat()
	if err != nil || !os.SameFile(li, fi) || !fi.Mode().IsRegular() { // the path was swapped between the check and the open
		f.Close()
		return Record{}, errNotRegular
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	// Close before moving: on Windows an open handle (no FILE_SHARE_DELETE) makes rename and remove fail.
	f.Close()
	if err != nil {
		return Record{}, err
	}
	id, err := newID()
	if err != nil {
		return Record{}, err
	}
	rec := Record{ID: id, OriginalPath: path, SHA256: hex.EncodeToString(h.Sum(nil)), Size: fi.Size(), Mode: uint32(fi.Mode().Perm()), Threat: threat, QuarantinedAt: rfc3339(e.now())}
	// Sidecar first: a payload is never held without a record of where it came from.
	if err := writeJSON(e.sidecar(id), rec); err != nil {
		return Record{}, err
	}
	if err := moveFile(path, e.payload(id), li); err != nil {
		_ = os.Remove(e.sidecar(id))
		return Record{}, err
	}
	return rec, nil
}

// moveFile renames src to dst and, when they are on different file systems, copies it and removes the original. No handle on src may be open when
// it is called (Windows refuses to rename or remove an open file). It first re-checks that src is still the file that was inspected (want), so a
// swap after the hash is refused. dst is made mode 0600 (no execute bit) either way.
func moveFile(src, dst string, want os.FileInfo) error {
	cur, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !cur.Mode().IsRegular() || !os.SameFile(want, cur) {
		return errNotRegular
	}
	if err := os.Rename(src, dst); err == nil {
		return os.Chmod(dst, 0o600)
	}
	open, err := os.Open(src)
	if err != nil {
		return err
	}
	if fi, err := open.Stat(); err != nil || !os.SameFile(want, fi) {
		open.Close()
		return errNotRegular
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, open); err != nil {
		open.Close()
		out.Close()
		_ = os.Remove(dst)
		return err
	}
	open.Close() // release the source before removing it (Windows)
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	if err := os.Remove(src); err != nil {
		_ = os.Remove(dst) // keep exactly one copy: the original
		return err
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func (e Engine) readRecord(id string) (Record, error) {
	b, err := os.ReadFile(e.sidecar(id))
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil || r.ID != id {
		return Record{}, errTampered
	}
	return r, nil
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// restore puts the file back where it came from. It never overwrites, never creates directories, and refuses a payload whose hash changed.
func (e Engine) restore(id string) (Record, error) {
	rec, err := e.readRecord(id)
	if err != nil {
		return Record{}, err
	}
	if !absClean(rec.OriginalPath) || e.inside(rec.OriginalPath) {
		return Record{}, errTampered
	}
	sum, err := fileSHA(e.payload(id))
	if err != nil {
		return Record{}, err
	}
	if sum != rec.SHA256 {
		return Record{}, errTampered
	}
	if st, err := os.Stat(filepath.Dir(rec.OriginalPath)); err != nil || !st.IsDir() {
		return Record{}, errNoParent
	}
	if _, err := os.Lstat(rec.OriginalPath); err == nil {
		return Record{}, errExists
	}
	pi, err := os.Lstat(e.payload(id))
	if err != nil {
		return Record{}, err
	}
	if err := moveFile(e.payload(id), rec.OriginalPath, pi); err != nil {
		return Record{}, err
	}
	_ = os.Chmod(rec.OriginalPath, os.FileMode(rec.Mode)&^0o111) // restored without any execute bit; the owner can set it again
	_ = os.Remove(e.sidecar(id))
	return rec, nil
}

func (e Engine) deleteItem(id string) (Record, error) {
	rec, err := e.readRecord(id)
	if err != nil {
		return Record{}, err
	}
	if err := os.Remove(e.payload(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Record{}, err
	}
	if err := os.Remove(e.sidecar(id)); err != nil {
		return Record{}, err
	}
	return rec, nil
}

func (e Engine) list() ([]Record, bool) {
	ents, err := os.ReadDir(e.quarantineDir())
	if err != nil {
		return []Record{}, false
	}
	items := []Record{}
	more := false
	for _, ent := range ents {
		id, isJSON := strings.CutSuffix(ent.Name(), ".json")
		if !isJSON || !ValidID(id) {
			continue
		}
		if len(items) >= maxList {
			more = true
			break
		}
		if r, err := e.readRecord(id); err == nil {
			items = append(items, r)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].QuarantinedAt < items[j].QuarantinedAt })
	return items, more
}
