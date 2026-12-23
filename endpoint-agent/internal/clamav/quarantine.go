package clamav

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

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
	Owner         *Owner `json:"owner,omitempty"`       // the owner and group the file had (Linux, macOS), given back by a restore
	HardLinked    int    `json:"hard_linked,omitempty"` // how many other names the file had when it was scanned: copies of it remain
	ACL           string `json:"acl,omitempty"`         // Windows: the file's DACL (SDDL), given back by a restore
	State         string `json:"state,omitempty"`       // only in a list: "restore_incomplete" when a restore left the file at its original path (see restore)
}

type quarantineOut struct {
	V      int      `json:"v"`
	OK     bool     `json:"ok"`
	Action string   `json:"action"`
	Item   *Record  `json:"item,omitempty"`
	Items  []Record `json:"items,omitempty"`
	More   bool     `json:"truncated,omitempty"`
	// Note is a fixed sentence for a delete that removed only the record (the folder of the file is gone or was renamed; the file may still exist).
	Note string `json:"note,omitempty"`
}

var (
	errNotRegular = errors.New("not_a_regular_file")
	errExists     = errors.New("destination_exists")
	errTampered   = errors.New("quarantine_tampered")
	errNoParent   = errors.New("parent_missing")
	errInside     = errors.New("inside_quarantine")
)

// errMessage explains a refusal in words an administrator can act on.
func errMessage(err error) string {
	switch {
	case errors.Is(err, errLinkInPath):
		return "a symbolic link, junction or mount point is part of the path; name the real path (for example /private/tmp on macOS, /run instead of /var/run)"
	case errors.Is(err, errHardLinked):
		return "the file has more than one hard link; moving one name would not remove the content"
	case errors.Is(err, errHashMismatch):
		return "the file's SHA-256 differs from the one recorded when it was scanned"
	case errors.Is(err, errChanged):
		return "the file changed while it was being moved"
	case errors.Is(err, errNotInfected):
		return "the scanner does not report this file as infected now; a path that the scanner is set to exclude (clamd ExcludePath) looks the same, so check its settings"
	case errors.Is(err, errNoRelRename):
		return "this Windows does not rename a file relative to a directory handle; the move is refused rather than done unsafely"
	case errors.Is(err, errPermsNotRestored):
		return "restore refused, its permissions could not be given; fix the cause and restore again, or delete it; the file stays in the quarantine at" + whereIs(err)
	case errors.Is(err, errRestoreStrandedNoMarker):
		return "restore not finished and not recorded, so it cannot be finished from here; its record is kept; remove or restore the private file by hand; it is at" + whereIs(err)
	case errors.Is(err, errRestoreStranded):
		if w := whereIs(err); w != "" {
			return "restore not finished; restore again to finish, or delete it to remove file and record; the file (private) is at" + w
		}
		return "restore not finished; the file could not be moved back and its place could not be confirmed; its record is kept; look for it where it was quarantined from"
	case errors.Is(err, errNoParent) && whereIs(err) != "":
		return "the folder of the file is gone or cannot be opened; create it again to finish the restore, or delete the item to remove its record; the file was at" + whereIs(err)
	case errors.Is(err, errTampered) && whereIs(err) != "":
		return "not the quarantined file (other content or identity, a link, another name for it, or an identity not known); it was not touched and the record stays; it is at" + whereIs(err)
	case errors.Is(err, errMisplacedFile):
		var m *misplacedError
		if errors.As(err, &m) {
			return "the moved file did not arrive in the directory that was held and could not be put back; it is at " + m.Where
		}
		return "the moved file did not arrive in the directory that was held; it was put back or copied back: check this device"
	}
	return err.Error()
}

// reprotectErr is a refusal for permissions (errPermsNotRestored) that came from the copy path: the held source was already given the recorded owner and
// mode, so it must be made private again, unlike a refusal after a rename (where the file was moved back and made private already).
type reprotectErr struct{ err error }

func (r *reprotectErr) Error() string { return r.err.Error() }
func (r *reprotectErr) Unwrap() error { return r.err }

// errRestoreStrandedNoMarker is errRestoreStranded for a file that lies at its place but whose marker could not be written (the product cannot finish it).
var errRestoreStrandedNoMarker = fmt.Errorf("%w", errRestoreStranded)

// pathError is an error that also says where the file is now. Its text is the code of the wrapped error.
type pathError struct {
	err  error
	Path string
}

func (p *pathError) Error() string { return p.err.Error() }
func (p *pathError) Unwrap() error { return p.err }

// whereIs is " <path>" for an error that says where the file is, else "".
func whereIs(err error) string {
	var p *pathError
	if errors.As(err, &p) && p.Path != "" {
		return " " + p.Path
	}
	return ""
}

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
		return remote.Fail("quarantine_unavailable", map[string]any{"message": clip(errMessage(err), maxDetail)})
	}
	out := quarantineOut{V: 1, OK: true, Action: p.Action}
	switch p.Action {
	case ActQuarantine:
		rec, err := e.quarantineFile(ctx, p.Path, p.Threat, p.SHA256)
		if err != nil {
			return remote.Fail(errCode(err), map[string]any{"message": clip(errMessage(err), maxDetail)})
		}
		out.Item = &rec
	case ActRestore:
		rec, err := e.restore(p.ID)
		if err != nil {
			return remote.Fail(errCode(err), map[string]any{"message": clip(errMessage(err), maxDetail)})
		}
		out.Item = &rec
	case ActDelete:
		rec, err := e.deleteItem(p.ID)
		if err != nil {
			return remote.Fail(errCode(err), map[string]any{"message": clip(errMessage(err), maxDetail)})
		}
		if rec.State == stateRecordOnly {
			out.Note = "only the record was removed; the folder of the file is gone or was renamed, so the file may still exist elsewhere"
		}
		out.Item = &rec
	case ActList:
		out.Items, out.More = e.list()
	}
	return ok(out, maxOut)
}

func errCode(err error) string {
	switch {
	case errors.Is(err, errNotRegular), errors.Is(err, errExists), errors.Is(err, errTampered), errors.Is(err, errNoParent), errors.Is(err, errInside), errors.Is(err, errLinkInPath), errors.Is(err, errHardLinked), errors.Is(err, errHashMismatch), errors.Is(err, errChanged), errors.Is(err, errNotInfected), errors.Is(err, errScanUnavail), errors.Is(err, errPathNotClean), errors.Is(err, errVerifyFailure), errors.Is(err, errNoRelRename), errors.Is(err, errMisplacedFile), errors.Is(err, errPermsNotRestored), errors.Is(err, errRestoreStranded):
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

// openQuarantine holds the quarantine directory. It lives in the agent's own state directory (created for the administrators only), so a link in
// the configured state path is resolved once here; the directory is then used through its handle.
func (e Engine) openQuarantine() (*secureDir, string, error) {
	real, err := filepath.EvalSymlinks(e.quarantineDir())
	if err != nil {
		return nil, "", err
	}
	d, err := openSecureDir(real)
	return d, real, err
}

func (e Engine) insideAny(p string, real string) bool { return e.inside(p) || insideDir(real, p) }

func insideDir(dir, p string) bool {
	q, c := filepath.Clean(dir), filepath.Clean(p)
	return c == q || strings.HasPrefix(c, q+string(filepath.Separator))
}

func hashHeld(h *heldFile) (string, error) {
	if _, err := h.f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hh := sha256.New()
	if _, err := io.Copy(hh, h.f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hh.Sum(nil)), nil
}

// testPostRestoreProtectFails makes the step after the rename of a restore fail (tests only).
var testPostRestoreProtectFails bool

// testSendBackFails makes the move back of a refused restore fail, and testCopyApplyFails makes the permissions of a restored copy fail (tests only).
var testSendBackFails, testCopyApplyFails, testUnconfirmed, testMarkerWriteFails bool

// moveHeld moves the held file to name in dst without replacing anything.
//
// On one file system it is a rename, after pre was applied to the open file (so it never exists under its final name with the wrong owner or mode).
// Across file systems, or when forceCopy is set (a hard-linked file: a change of owner or mode would reach the other names), the content is copied into a
// fresh temporary file in dst, which gets pre while still open and private, is checked against sum and only then renamed to its final name; the source
// is removed afterwards. Whatever fails, nothing is left behind in dst. post (best effort, after a rename) gives the moved file its final permissions.
func moveHeld(h *heldFile, dst *secureDir, name string, pre, post finalize, sum string, forceCopy bool) error {
	err := moveHeldTo(h, dst, name, pre, post, sum, forceCopy)
	var rp *reprotectErr
	if err != nil && !forceCopy && (errors.As(err, &rp) || (!errors.Is(err, errPermsNotRestored) && !errors.Is(err, errRestoreStranded))) {
		h.reprotect(pre) // pre was put on the held file before the move; a move that failed must not leave the file with it
	}
	return err
}

func moveHeldTo(h *heldFile, dst *secureDir, name string, pre, post finalize, sum string, forceCopy bool) error {
	if !forceCopy {
		// The recorded ACL goes on after the rename, not before: on Windows a DACL that inherits is completed from the directory the file is in when it
		// is set, and in the quarantine that is the private directory, which would replace the entries the old directory handed down. Before the move
		// the file only takes the (private) entries of the quarantine directory.
		early := pre
		early.ACL = ""
		if err := early.apply(h.f); err != nil {
			return err
		}
		srcDir, srcName := h.dir, h.name
		err := h.moveTo(dst, name)
		if err == nil {
			_ = h.protect(post)
			// A restore (it has Inherit, with or without a recorded ACL) takes its permissions after the rename: inside the private quarantine
			// folder an inheriting ACL would be completed from that folder and the file would end up readable for SYSTEM and Administrators only.
			if (pre.ACL != "" || pre.Inherit) && !pre.Skip {
				perr := h.protect(finalize{ACL: pre.ACL, Inherit: true})
				if perr == nil && testPostRestoreProtectFails {
					perr = errPermsNotRestored
				}
				if perr != nil {
					// The recorded permissions could not be given. The file must not stay with wider access than it had: it goes back into the
					// quarantine (private again) and the restore is refused; the record stays.
					return h.sendBack(srcDir, srcName, pre, dst, name)
				}
			}
			return nil
		}
		if !errors.Is(err, errCrossDevice) {
			return err
		}
	}
	tmp := randName()
	out, err := dst.createExcl(tmp, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		out.Close()
		_ = dst.removeName(tmp)
		return err
	}
	if _, err := h.f.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	hh := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, hh), h.f); err != nil {
		return fail(err)
	}
	if hex.EncodeToString(hh.Sum(nil)) != sum {
		return fail(errChanged) // the content changed while it was copied
	}
	// the copy is a new file, so the change that a shared (hard-linked) source could not take is made here
	fin := pre
	if pre.Skip {
		fin = post
	}
	fin.Skip = false
	applyErr := fin.apply(out)
	if applyErr == nil && pre.Inherit && testCopyApplyFails {
		applyErr = errors.New("test")
	}
	if err := applyErr; err != nil {
		if pre.Inherit { // a restore: the permissions of the file could not be given; the source is untouched and stays in the quarantine
			return fail(&reprotectErr{errPermsNotRestored})
		}
		return fail(err)
	}
	h.copyAttrsTo(out)
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	// the file stays open across the rename: the name is checked (or, on Windows, the handle itself is renamed) so a swapped name is noticed
	if err := dst.renameHeld(out, tmp, name); err != nil {
		out.Close()
		_ = dst.removeName(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = dst.removeName(name)
		return err
	}
	if err := h.removeSource(); err != nil {
		_ = dst.removeName(name) // keep exactly one copy: the original
		return err
	}
	return nil
}

// sendBack undoes a restore whose permissions could not be given: the file is made private again and moved back to where it was held. When it cannot be
// moved back it stays private where it is; the error says so only when the file was found there again by its identity, otherwise (unconfirmedErr) the
// message does not claim a place.
func (h *heldFile) sendBack(srcDir *secureDir, srcName string, pre finalize, dst *secureDir, dstName string) error {
	h.reprotect(pre)
	if srcDir == nil || testSendBackFails || h.moveTo(srcDir, srcName) != nil {
		if testUnconfirmed {
			return &unconfirmedErr{errRestoreStranded}
		}
		if dst != nil && h.stillAt(dst, dstName) {
			return errRestoreStranded
		}
		return &unconfirmedErr{errRestoreStranded}
	}
	return errPermsNotRestored
}

// unconfirmedErr is errRestoreStranded for a file whose place could not be confirmed after the move back failed.
type unconfirmedErr struct{ err error }

func (u *unconfirmedErr) Error() string { return u.err.Error() }
func (u *unconfirmedErr) Unwrap() error { return u.err }

// reprotect covers the case of a restore that failed after the recorded owner, mode and ACL were put on the payload: the file that is still held
// (wherever it is now) gets the private ACL and mode of the quarantine again. A move that did not touch the file (pre.Skip) changed nothing to undo.
func (h *heldFile) reprotect(pre finalize) {
	if pre.Skip {
		return
	}
	f := finalize{Perm: 0o600, SetPerm: true, Protect: true}
	if runtime.GOOS != "windows" {
		f.Owner = &Owner{UID: os.Getuid(), GID: os.Getgid()} // the agent's own, as the payload had when it came in
	}
	_ = h.protect(f)
}

// quarantineFile moves one regular file (never a link or directory) into the quarantine and writes its sidecar. The parent directory is opened
// without following a link in any component and the file is read, hashed and moved through that handle. wantSHA, when the job supplies it, is the hash
// recorded at scan time: a file with another hash stays where it is. A file with other hard links is moved by its scanned name only (nothing else is
// followed or changed) and the record says how many other names remain.
func (e Engine) quarantineFile(ctx context.Context, path, threat, wantSHA string) (Record, error) {
	if e.inside(path) {
		return Record{}, errInside
	}
	qd, real, err := e.openQuarantine()
	if err != nil {
		return Record{}, err
	}
	defer qd.Close()
	if insideDir(real, path) {
		return Record{}, errInside
	}
	if !absClean(path) {
		return Record{}, errPathNotClean
	}
	// Only a file that is infected right now is moved. It is read and hashed first, with no handle held, then scanned alone by its name (a scanner
	// cannot always read a file that is held open), then opened again for the move: it must be the very file that was scanned (device, inode, hash).
	// Whatever a job or an older scan claimed, a file that the scanner does not call infected stays where it is.
	c, err := statCandidate(path, 0)
	if err != nil {
		return Record{}, err
	}
	if wantSHA != "" && wantSHA != c.sum {
		return Record{}, errHashMismatch
	}
	cr, err := e.confirmInfected(ctx, []string{path}, time.Now().Add(confirmTime))
	if err != nil {
		return Record{}, err
	}
	sig, hit := cr.Found[path]
	if !hit {
		if cr.Unreadable[path] {
			return Record{}, errVerifyFailure // the scanner could not read the file: the answer is not "clean", it is "not known" (scan_failed)
		}
		return Record{}, errNotInfected
	}
	pd, err := openSecureDirRO(filepath.Dir(path)) // the file leaves through its own handle: the parent is only read
	if err != nil {
		return Record{}, err
	}
	defer pd.Close()
	h, err := pd.openRegular(filepath.Base(path))
	if err != nil {
		return Record{}, err
	}
	defer h.Close()
	sum, err := hashHeld(h)
	if err != nil {
		return Record{}, err
	}
	if !h.meta.same(c.meta) || sum != c.sum {
		return Record{}, errChanged
	}
	if threat == "" {
		threat = sig
	}
	id, err := newID()
	if err != nil {
		return Record{}, err
	}
	rec := Record{ID: id, OriginalPath: path, SHA256: sum, Size: h.meta.Size, Mode: h.meta.Perm & 0o777, Threat: threat, QuarantinedAt: rfc3339(e.now())}
	if h.meta.HasOwner {
		rec.Owner = &Owner{UID: int(h.meta.UID), GID: int(h.meta.GID)}
	}
	rec.ACL = h.aclString()
	linked := h.meta.Links > 1
	if linked {
		rec.HardLinked = int(h.meta.Links - 1)
	}
	// Sidecar first: a payload is never held without a record of where it came from.
	if err := writeJSONIn(qd, id+".json", rec); err != nil {
		return Record{}, err
	}
	// A hard-linked file is copied rather than renamed so that its permissions (shared with the other names) are never changed.
	if err := moveHeld(h, qd, id+".bin", finalize{Skip: true}, finalize{Perm: 0o600, SetPerm: true, Skip: linked, Protect: true}, sum, linked); err != nil {
		// A payload that did get there (a lost race after the rename) stays recorded and visible; so does the record of a file that is not safely
		// back where it came from.
		if !qd.has(id+".bin") && !errors.Is(err, errMisplacedFile) {
			_ = qd.removeName(id + ".json")
		}
		return Record{}, err
	}
	return rec, nil
}

func writeJSONIn(d *secureDir, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := d.createExcl(name, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = d.removeName(name)
	}
	return err
}

func readIn(d *secureDir, name string) ([]byte, error) {
	h, err := d.openRegular(name)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if h.meta.Size > 1<<20 {
		return nil, errTampered
	}
	return io.ReadAll(io.LimitReader(h.f, 1<<20))
}

func readRecordIn(d *secureDir, id string) (Record, error) {
	b, err := readIn(d, id+".json")
	if err != nil {
		if errors.Is(err, errNotRegular) {
			return Record{}, errTampered
		}
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil || r.ID != id {
		return Record{}, errTampered
	}
	return r, nil
}

func (e Engine) readRecord(id string) (Record, error) {
	qd, _, err := e.openQuarantine()
	if err != nil {
		return Record{}, err
	}
	defer qd.Close()
	return readRecordIn(qd, id)
}

// restore puts the file back where it came from. It never overwrites, never creates directories, never follows a link in the destination path, and
// refuses a payload whose hash changed.
func (e Engine) restore(id string) (Record, error) {
	qd, real, err := e.openQuarantine()
	if err != nil {
		return Record{}, err
	}
	defer qd.Close()
	rec, err := readRecordIn(qd, id)
	if err != nil {
		return Record{}, err
	}
	if !absClean(rec.OriginalPath) || e.insideAny(rec.OriginalPath, real) || !validSum(rec.SHA256) {
		return Record{}, errTampered
	}
	h, err := qd.openRegular(id + ".bin")
	if err != nil {
		if errors.Is(err, errNotRegular) {
			return Record{}, errTampered
		}
		if errors.Is(err, os.ErrNotExist) && qd.has(id+strandedSuffix) {
			return finishStranded(qd, rec, id, false) // an earlier restore left the file at its place: finish it
		}
		return Record{}, err
	}
	defer h.Close()
	sum, err := hashHeld(h)
	if err != nil {
		return Record{}, err
	}
	if sum != rec.SHA256 {
		return Record{}, errTampered
	}
	pd, err := openSecureDir(filepath.Dir(rec.OriginalPath))
	if err != nil {
		return Record{}, err
	}
	defer pd.Close()
	// restored without any execute bit, with the recorded owner and group, set on the open file before it gets its final name
	pre := finalize{Perm: os.FileMode(rec.Mode) & 0o666, SetPerm: true, Owner: rec.Owner, Inherit: true, ACL: rec.ACL}
	err = moveHeld(h, pd, filepath.Base(rec.OriginalPath), pre, finalize{}, sum, h.meta.Links > 1)
	switch {
	case errors.Is(err, errPermsNotRestored):
		return Record{}, &pathError{errPermsNotRestored, filepath.Join(real, id+".bin")}
	case errors.Is(err, errRestoreStranded):
		var un *unconfirmedErr
		if errors.As(err, &un) {
			return Record{}, &pathError{errRestoreStranded, ""} // no claim about a place, and no marker to finish from
		}
		// the file lies at its original path, private: remember that and which file it is (device and file index), so that the next restore
		// finishes it and a delete removes it, only for that very file. The marker is written to a temporary file and renamed, so that there is
		// never a half marker; when that fails the job says so.
		if werr := writeStrandedMarker(qd, id, strandedID{V: 1, Dev: h.meta.Dev, Ino: h.meta.Ino}); werr != nil {
			return Record{}, &pathError{errRestoreStrandedNoMarker, rec.OriginalPath}
		}
		return Record{}, &pathError{errRestoreStranded, rec.OriginalPath}
	case err != nil:
		return Record{}, err
	}
	_ = qd.removeName(id + ".json")
	return rec, nil
}

// strandedSuffix names the marker file of a restore that left the file at its original path (restore_incomplete).
const strandedSuffix = ".stranded"

// stateRecordOnly is the State of the item a delete answers with when only the record could be removed.
const stateRecordOnly = "record_removed_only"

// writeStrandedMarker writes the marker through a temporary name and renames it; whatever fails, no half marker is left.
func writeStrandedMarker(qd *secureDir, id string, m strandedID) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := id + strandedSuffix + ".tmp"
	_ = qd.removeName(tmp)
	f, err := qd.createExcl(tmp, 0o600)
	if err != nil {
		return err
	}
	if testMarkerWriteFails {
		f.Close()
		_ = qd.removeName(tmp)
		return errors.New("test")
	}
	_, werr := f.Write(b)
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = qd.renameWithin(tmp, id+strandedSuffix)
	}
	if werr != nil {
		_ = qd.removeName(tmp)
		_ = qd.removeName(id + strandedSuffix)
	}
	return werr
}

// strandedID is what the marker of a stranded restore remembers about the file: its device (volume) and inode (file index).
type strandedID struct {
	V   int    `json:"v"`
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

func readStrandedID(qd *secureDir, id string) (strandedID, bool) {
	b, err := readIn(qd, id+strandedSuffix)
	var m strandedID
	if err != nil || json.Unmarshal(b, &m) != nil || m.V != 1 || (m.Dev == 0 && m.Ino == 0) {
		return m, false // a marker without an identity: unknown, never guessed
	}
	return m, true
}

// finishStranded handles an item whose restore left the file at its original path with the private permissions (the marker exists, the payload is
// gone). The file there must be the very file the marker names (device and file index) and still hash to the recorded SHA-256; a marker that names no
// file counts as unknown and refuses. Restoring (only for a file with no other name) gives it its permissions and removes the record; deleting removes
// the file and the record. A file or a folder that is gone is not an error for a delete.
func finishStranded(qd *secureDir, rec Record, id string, del bool) (Record, error) {
	forget := func() (Record, error) {
		_ = qd.removeName(id + strandedSuffix)
		_ = qd.removeName(id + ".json")
		return rec, nil
	}
	pd, err := openSecureDir(filepath.Dir(rec.OriginalPath))
	if err != nil {
		if errors.Is(err, errNoParent) || errors.Is(err, os.ErrNotExist) {
			if del {
				// the folder is gone, or was renamed: the file may still exist somewhere else. Only the record is removed, and the item says so.
				rec.State = stateRecordOnly
				return forget()
			}
			return Record{}, &pathError{errNoParent, rec.OriginalPath}
		}
		return Record{}, err
	}
	defer pd.Close()
	h, err := pd.openRegular(filepath.Base(rec.OriginalPath))
	if err != nil {
		if del && errors.Is(err, os.ErrNotExist) {
			return forget()
		}
		if errors.Is(err, errNotRegular) || errors.Is(err, errLinkInPath) {
			return Record{}, &pathError{errTampered, rec.OriginalPath}
		}
		return Record{}, err
	}
	defer h.Close()
	want, known := readStrandedID(qd, id)
	if !known || h.meta.Dev != want.Dev || h.meta.Ino != want.Ino {
		return Record{}, &pathError{errTampered, rec.OriginalPath} // not (known to be) the file that was quarantined: neither finished nor removed
	}
	sum, err := hashHeld(h)
	if err != nil {
		return Record{}, err
	}
	if sum != rec.SHA256 {
		return Record{}, &pathError{errTampered, rec.OriginalPath}
	}
	if del {
		if err := h.removeSource(); err != nil {
			return Record{}, err
		}
	} else {
		if h.meta.Links > 1 {
			return Record{}, &pathError{errTampered, rec.OriginalPath} // another name for it exists: not finished
		}
		pre := finalize{Perm: os.FileMode(rec.Mode) & 0o666, SetPerm: true, Owner: rec.Owner, Inherit: true, ACL: rec.ACL}
		early := pre
		early.ACL = ""
		if err := early.apply(h.f); err != nil {
			return Record{}, &pathError{errRestoreStranded, rec.OriginalPath}
		}
		if err := h.protect(finalize{ACL: pre.ACL, Inherit: true}); err != nil || testPostRestoreProtectFails {
			h.reprotect(pre)
			return Record{}, &pathError{errRestoreStranded, rec.OriginalPath}
		}
	}
	return forget()
}

func validSum(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

// deleteItem removes the two held names inside the quarantine directory handle; a link put there is removed itself, never followed.
func (e Engine) deleteItem(id string) (Record, error) {
	qd, _, err := e.openQuarantine()
	if err != nil {
		return Record{}, err
	}
	defer qd.Close()
	rec, err := readRecordIn(qd, id)
	if err != nil {
		return Record{}, err
	}
	if qd.has(id + strandedSuffix) {
		return finishStranded(qd, rec, id, true)
	}
	if err := qd.removeName(id + ".bin"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Record{}, err
	}
	if err := qd.removeName(id + ".json"); err != nil {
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
			if _, serr := os.Lstat(filepath.Join(e.quarantineDir(), id+strandedSuffix)); serr == nil {
				r.State = "restore_incomplete"
			}
			items = append(items, r)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].QuarantinedAt < items[j].QuarantinedAt })
	return items, more
}
