//go:build windows

package clamav

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows: every directory on the way is opened with FILE_FLAG_OPEN_REPARSE_POINT and refused when it is a reparse point (symbolic link, junction,
// mount point). The handles stay open until the operation ends, without FILE_SHARE_DELETE, so no component can be renamed or replaced meanwhile. After
// every open (directory, file, new file) the handle's own final path is read back and must be exactly the held parent's path plus the name: a child that
// was reached any other way (a junction put in place in between, a short name, a different volume) is refused. A file is opened the same way, hashed
// through that handle, and moved by renaming that handle (SetFileInformationByHandle) into the destination directory handle, so the file that was hashed
// is the file that moves, whatever happens to its name.

const (
	fileAddFile      = 0x00000002
	fileShareRW      = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	errNotSameDevice = syscall.Errno(17)
	writeDAC         = 0x00040000
)

type secureDir struct {
	hs    []windows.Handle // every component starting with the volume root; the last is the directory itself
	path  string
	final string // the normalized final path of the directory handle, without the \\?\ prefix
}

func (d *secureDir) Close() {
	if d == nil {
		return
	}
	for i := len(d.hs) - 1; i >= 0; i-- {
		_ = windows.CloseHandle(d.hs[i])
	}
	d.hs = nil
}

func (d *secureDir) last() windows.Handle { return d.hs[len(d.hs)-1] }

func openNoReparse(path string, access, share, disp, flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(p, access, share, nil, disp, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func handleInfo(h windows.Handle) (windows.ByHandleFileInformation, error) {
	var bi windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(h, &bi)
	return bi, err
}

// finalPath is the normalized path the handle really refers to (no \\?\ prefix).
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) > len(buf) {
			buf = make([]uint16, n+1)
			continue
		}
		p := windows.UTF16ToString(buf[:n])
		return strings.TrimPrefix(p, `\\?\`), nil
	}
}

func samePath(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, `\`), strings.TrimRight(b, `\`))
}

// directlyUnder reports whether the handle's final path is exactly name inside parent (the final path of a held directory). A different name is accepted
// only when it is the 8.3 short name of that very entry: GetLongPathName of the path as it was given must name the entry the handle is. If that cannot
// be decided the answer is no.
func directlyUnder(final, parent, given, name string) bool {
	if !samePath(filepath.Dir(final), parent) {
		return false
	}
	base := filepath.Base(final)
	if strings.EqualFold(base, name) {
		return true
	}
	if !strings.Contains(name, "~") {
		return false
	}
	long, err := longPath(given)
	return err == nil && strings.EqualFold(filepath.Base(long), base)
}

func longPath(p string) (string, error) {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	for {
		n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
		if err != nil {
			return "", err
		}
		if int(n) > len(buf) {
			buf = make([]uint16, n+1)
			continue
		}
		return windows.UTF16ToString(buf[:n]), nil
	}
}

// openSecureDir holds the directory for writing into it (the last component; the directories above it are held for reading only).
func openSecureDir(path string) (*secureDir, error) { return openSecureDirMode(path, true) }

// openSecureDirRO holds a directory that is only read (a file leaves it through its own handle). It can be held next to a writing handle of the same
// directory, which a second writing handle could not.
func openSecureDirRO(path string) (*secureDir, error) { return openSecureDirMode(path, false) }

func openSecureDirMode(path string, write bool) (*secureDir, error) {
	vol := filepath.VolumeName(path)
	if vol == "" || strings.HasPrefix(vol, `\\`) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errNoParent
	}
	d := &secureDir{path: path}
	cur := vol + `\`
	parts := []string{""} // the volume root first, then each component
	for _, part := range strings.Split(strings.Trim(strings.TrimPrefix(path, vol), `\`), `\`) {
		if part != "" {
			parts = append(parts, part)
		}
	}
	for i, part := range parts {
		if i > 0 {
			cur = filepath.Join(cur, part)
		}
		access, share := uint32(windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE), uint32(fileShareRW)
		if write && i == len(parts)-1 {
			// Adding a file needs write access to this directory. The share mode cannot refuse other writers: the rename into the directory opens it
			// for writing itself and would fail with a sharing violation. The directory is checked right before and right after instead.
			access |= fileAddFile
		}
		h, err := openNoReparse(cur, access, share, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
		if err != nil {
			d.Close()
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return nil, errNoParent
			}
			return nil, err
		}
		d.hs = append(d.hs, h)
		bi, err := handleInfo(h)
		if err != nil {
			d.Close()
			return nil, err
		}
		if bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			d.Close()
			return nil, errLinkInPath
		}
		if bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			d.Close()
			return nil, errNoParent
		}
		fp, err := finalPath(h)
		if err != nil || (i == 0 && !samePath(fp, cur)) || (i > 0 && !directlyUnder(fp, d.final, cur, part)) {
			d.Close()
			return nil, errLinkInPath // reached through something other than the plain path
		}
		d.final = fp
	}
	if testAfterParentOpen != nil {
		testAfterParentOpen(path)
	}
	return d, nil
}

// child opens name inside d and checks where the handle really is.
func (d *secureDir) child(name string, access, share, disp, flags uint32) (windows.Handle, error) {
	if name == "" || strings.ContainsAny(name, `\/:`) {
		return windows.InvalidHandle, errNotRegular
	}
	h, err := openNoReparse(filepath.Join(d.path, name), access, share, disp, flags)
	if err != nil {
		return windows.InvalidHandle, err
	}
	fp, err := finalPath(h)
	if err != nil || !directlyUnder(fp, d.final, filepath.Join(d.path, name), name) {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, errLinkInPath
	}
	return h, nil
}

type heldFile struct {
	f    *os.File
	h    windows.Handle
	meta fileMeta
	dir  *secureDir // where the file was found (and where it is put back to when a move goes wrong)
	name string
}

var errMisplaced = errors.New("misplaced") // internal: a renamed file is not where it was sent

// Test hooks (nil/false in production): the final-path check after a rename can be made to report another place, and the first way of putting a
// misplaced file back (a rename) can be switched off so that the copy is the way back.
var (
	testFinalPath         func(h windows.Handle) (string, error)
	testSkipPutBackRename bool
)

// renamedPath is the final path of a file that was just renamed.
func renamedPath(h windows.Handle) (string, error) {
	if testFinalPath != nil {
		return testFinalPath(h)
	}
	return finalPath(h)
}

func (h *heldFile) Close() {
	if h != nil && h.f != nil {
		h.f.Close()
	}
}

func (d *secureDir) openRegular(name string) (*heldFile, error) {
	h, err := d.child(name, windows.GENERIC_READ|windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES|writeDAC, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, errNotRegular // directories cannot be opened this way
		}
		return nil, err
	}
	bi, err := handleInfo(h)
	if err != nil || bi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		_ = windows.CloseHandle(h)
		return nil, errNotRegular
	}
	meta := fileMeta{Size: int64(bi.FileSizeHigh)<<32 | int64(bi.FileSizeLow), Perm: 0o600, Links: uint64(bi.NumberOfLinks),
		Dev: uint64(bi.VolumeSerialNumber), Ino: uint64(bi.FileIndexHigh)<<32 | uint64(bi.FileIndexLow)}
	return &heldFile{f: os.NewFile(uintptr(h), name), h: h, meta: meta, dir: d, name: name}, nil
}

// renameInfo encodes a FILE_RENAME_INFO (no replacing) whose target is a name inside the directory handle root.
func renameInfo(root windows.Handle, name string) []byte {
	w := utf16.Encode([]rune(name))
	ptr := int(unsafe.Sizeof(uintptr(0)))
	size := ptr + ptr + 4 + 2*len(w) + 2
	if size%ptr != 0 {
		size += ptr - size%ptr
	}
	b := make([]byte, size)
	if ptr == 8 {
		binary.LittleEndian.PutUint64(b[ptr:], uint64(root))
	} else {
		binary.LittleEndian.PutUint32(b[ptr:], uint32(root))
	}
	binary.LittleEndian.PutUint32(b[2*ptr:], uint32(2*len(w)))
	for i, c := range w {
		binary.LittleEndian.PutUint16(b[2*ptr+4+2*i:], c)
	}
	return b
}

// stillPlain reports whether the held directory is still a plain directory (an empty one can be turned into a junction or mount point in place).
func (d *secureDir) stillPlain() bool {
	bi, err := handleInfo(d.last())
	return err == nil && bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
}

// renameHandle renames the open file h to name inside the held directory dst, relative to dst's handle (NtSetInformationFile with RootDirectory), so
// no path is looked up again: whatever happens to the directory's name, the file lands in the directory that is held. A placeholder file of our own
// is created in the directory first and kept open (delete on close) until the rename is done: a directory that is not empty cannot be turned into a
// junction or mount point, so the directory cannot change under the rename. The directory is checked to be plain after the placeholder exists, and the
// file's own final path afterwards: it must be exactly dst plus the name, or errMisplaced is returned (the caller puts the file back). A system that
// does not do the relative rename fails closed (errNoRelRename); there is no fallback to a path.
func renameHandle(h windows.Handle, dst *secureDir, name string) error {
	ph, err := dst.child(randName(), windows.GENERIC_WRITE|windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.CREATE_NEW, windows.FILE_FLAG_DELETE_ON_CLOSE)
	if err != nil {
		return err // a placeholder that landed outside is deleted by child (it checks the final path)
	}
	defer windows.CloseHandle(ph) // deletes the placeholder
	if !dst.stillPlain() {
		return errLinkInPath
	}
	b := renameInfo(dst.last(), name)
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(h, &iosb, &b[0], uint32(len(b)), windows.FileRenameInformation)
	switch {
	case err == nil:
		if fp, ferr := renamedPath(h); ferr != nil || !directlyUnder(fp, dst.final, filepath.Join(dst.path, name), name) {
			return errMisplaced
		}
		return nil
	case errors.Is(err, windows.STATUS_INVALID_PARAMETER), errors.Is(err, windows.STATUS_NOT_SUPPORTED), errors.Is(err, windows.STATUS_INVALID_INFO_CLASS):
		return errNoRelRename
	case errors.Is(err, errNotSameDevice), errors.Is(err, windows.STATUS_NOT_SAME_DEVICE):
		return errCrossDevice
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS), errors.Is(err, windows.ERROR_FILE_EXISTS), errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION):
		return errExists
	}
	return err
}

// putBack brings a misplaced file back to the directory and name it came from: by renaming it, and when that fails by copying its content there
// (never replacing anything) and only then deleting the misplaced file through its handle. When even the copy fails the misplaced file is kept
// (nothing is lost) and the error says so. Either way the caller reports errMisplacedFile.
func (h *heldFile) putBack() error {
	if h.dir == nil {
		return errMisplacedFile
	}
	if !testSkipPutBackRename {
		if err := renameHandle(h.h, h.dir, h.name); err == nil {
			return nil
		}
	}
	out, err := h.dir.createExcl(h.name, 0o600)
	if err != nil {
		return err
	}
	_, serr := h.f.Seek(0, io.SeekStart)
	if serr == nil {
		_, serr = io.Copy(out, h.f)
	}
	if serr == nil {
		serr = out.Sync()
	}
	out.Close()
	if serr != nil {
		_ = h.dir.removeName(h.name) // an incomplete copy is not the file
		return serr
	}
	return deleteHandle(h.h)
}

// renameHeld renames the file this process created (out) by its handle: a name that was swapped meanwhile is never what moves.
func (d *secureDir) renameHeld(out *os.File, tmp, name string) error {
	err := renameHandle(windows.Handle(out.Fd()), d, name)
	if errors.Is(err, errMisplaced) {
		// our own temporary copy landed somewhere else: its content is also in the source, which stays; take the copy away through its handle
		where, _ := renamedPath(windows.Handle(out.Fd()))
		if deleteHandle(windows.Handle(out.Fd())) != nil {
			return misplacedAt(where)
		}
		return errChanged
	}
	return err
}

// aclString is the file's DACL as SDDL (with the flag that says whether it is protected), "" when it cannot be read.
func (h *heldFile) aclString() string {
	sd, err := windows.GetSecurityInfo(h.h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	return sd.String()
}

// applySDDL gives the open file back the DACL it was recorded with, protected or inheriting as it was.
func applySDDL(h windows.Handle, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return err
	}
	flag := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctrl&windows.SE_DACL_PROTECTED != 0 {
		flag = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|flag, nil, nil, dacl, nil)
}

func (h *heldFile) moveTo(dst *secureDir, name string) error {
	if testForceCrossDevice {
		return errCrossDevice
	}
	err := renameHandle(h.h, dst, name)
	if errors.Is(err, errMisplaced) {
		// the file did not land in the held directory: bring it back to where it came from, and make the job fail with a reason of its own. When it
		// cannot be brought back it stays where it landed, and the error says where.
		where, _ := renamedPath(h.h)
		if h.putBack() != nil {
			return misplacedAt(where)
		}
		return errMisplacedFile
	}
	if err == nil {
		h.dir, h.name = dst, name
	}
	return err
}

func deleteHandle(h windows.Handle) error {
	del := uint32(1) // FILE_DISPOSITION_INFO{DeleteFile}
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4)
}

func (h *heldFile) removeSource() error { return deleteHandleRO(h.h) }

// deleteHandleRO deletes the file of the handle; a read-only file refuses that ("access denied"), so the attribute is cleared on the held handle and the
// delete tried again, and put back when it still fails (the file then stays as it was). The handle needs FILE_WRITE_ATTRIBUTES.
func deleteHandleRO(h windows.Handle) error {
	err := deleteHandle(h)
	if err == nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	bi, ierr := handleInfo(h)
	if ierr != nil || bi.FileAttributes&windows.FILE_ATTRIBUTE_READONLY == 0 {
		return err
	}
	if serr := setAttributes(h, bi.FileAttributes&^windows.FILE_ATTRIBUTE_READONLY); serr != nil {
		return err
	}
	if err2 := deleteHandle(h); err2 != nil {
		_ = setAttributes(h, bi.FileAttributes)
		return err2
	}
	return nil
}

// setAttributes sets the file attributes through the handle (zero times leave the times as they are).
func setAttributes(h windows.Handle, attrs uint32) error {
	if attrs == 0 {
		attrs = windows.FILE_ATTRIBUTE_NORMAL
	}
	info := fileBasicInfo{FileAttributes: attrs}
	return windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
}

// copyAttrsTo gives a copy the read-only attribute of the held source (a move across volumes is a copy; the attribute must survive it).
func (h *heldFile) copyAttrsTo(out *os.File) {
	bi, err := handleInfo(h.h)
	if err != nil || bi.FileAttributes&windows.FILE_ATTRIBUTE_READONLY == 0 {
		return
	}
	oh := windows.Handle(out.Fd())
	if ob, err := handleInfo(oh); err == nil {
		_ = setAttributes(oh, ob.FileAttributes|windows.FILE_ATTRIBUTE_READONLY)
	}
}

// setFileProtection: Windows has no owner or mode bits to give; the ACL is what counts (see protect).
func setFileProtection(h *os.File, f finalize) error { return protectHandle(windows.Handle(h.Fd()), f) }

func (h *heldFile) protect(f finalize) error { return protectHandle(h.h, f) }

// protectHandle gives a quarantined file a protected ACL that grants only SYSTEM and Administrators (a file renamed on the same volume keeps the ACL it
// had, which may let the user read it), and gives a restored file the ACL its new directory hands down.
func protectHandle(h windows.Handle, f finalize) error {
	if f.ACL != "" && !f.Protect {
		// a recorded ACL that cannot be applied is an error: falling back to inheritance could give a stricter file wider access
		return applySDDL(h, f.ACL)
	}
	switch {
	case f.Protect:
		system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			return err
		}
		admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return err
		}
		acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
			{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS, Inheritance: windows.NO_INHERITANCE, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(system)}},
			{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS, Inheritance: windows.NO_INHERITANCE, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(admins)}},
		}, nil)
		if err != nil {
			return err
		}
		return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	case f.Inherit:
		// an empty (not NULL) ACL, unprotected: the file then takes the ACL its directory hands down
		empty := [8]byte{2, 0, 8, 0, 0, 0, 0, 0} // ACL{AclRevision 2, AclSize 8, AceCount 0}
		return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, (*windows.ACL)(unsafe.Pointer(&empty[0])), nil)
	}
	return nil
}

func (d *secureDir) createExcl(name string, perm os.FileMode) (*os.File, error) {
	h, err := d.child(name, windows.GENERIC_WRITE|windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES|writeDAC, 0, windows.CREATE_NEW, 0)
	if err != nil {
		if errors.Is(err, errLinkInPath) {
			// created somewhere it should not be: take it away again
			if h2, e2 := openNoReparse(filepath.Join(d.path, name), windows.DELETE, windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, 0); e2 == nil {
				_ = deleteHandle(h2)
				_ = windows.CloseHandle(h2)
			}
		}
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

// removeName deletes name through a handle opened without following (a link is deleted itself) whose final path is checked.
func (d *secureDir) removeName(name string) error {
	h, err := d.child(name, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return deleteHandleRO(h)
}

func (d *secureDir) renameWithin(old, nw string) error {
	h, err := d.child(old, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := renameHandle(h, d, nw); err != nil {
		if errors.Is(err, errMisplaced) {
			// the file was renamed inside the held directory but is not there: send it back by its handle, or report it
			where, _ := renamedPath(h)
			if renameHandle(h, d, old) != nil {
				return misplacedAt(where)
			}
			return errChanged
		}
		return err
	}
	return nil
}

func (d *secureDir) has(name string) bool {
	h, err := openNoReparse(filepath.Join(d.path, name), windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return false
	}
	_ = windows.CloseHandle(h)
	return true
}

// fileBasicInfo is FILE_BASIC_INFO (zero times mean "leave as they are").
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// stillAt reports whether the held file is, now, the file called name in the held directory (its final path says so).
func (h *heldFile) stillAt(d *secureDir, name string) bool {
	p, err := renamedPath(h.h)
	return err == nil && samePath(p, filepath.Join(d.final, name))
}
