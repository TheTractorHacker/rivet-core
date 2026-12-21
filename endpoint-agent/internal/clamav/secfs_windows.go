//go:build windows

package clamav

import (
	"encoding/binary"
	"errors"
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

func openSecureDir(path string) (*secureDir, error) {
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
		h, err := openNoReparse(cur, windows.FILE_LIST_DIRECTORY|fileAddFile|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, fileShareRW, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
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
}

func (h *heldFile) Close() {
	if h != nil && h.f != nil {
		h.f.Close()
	}
}

func (d *secureDir) openRegular(name string) (*heldFile, error) {
	h, err := d.child(name, windows.GENERIC_READ|windows.DELETE|windows.FILE_READ_ATTRIBUTES|writeDAC, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0)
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
	return &heldFile{f: os.NewFile(uintptr(h), name), h: h, meta: meta}, nil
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

func renameHandle(h windows.Handle, dst *secureDir, name string) error {
	// RootDirectory must stay NULL for SetFileInformationByHandle, so the target is the absolute path of the held destination directory plus the name; the
	// directory is pinned by its handle (no FILE_SHARE_DELETE), so the path cannot lead anywhere else while the job runs.
	b := renameInfo(0, filepath.Join(dst.final, name))
	err := windows.SetFileInformationByHandle(h, windows.FileRenameInfo, &b[0], uint32(len(b)))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errNotSameDevice):
		return errCrossDevice
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS), errors.Is(err, windows.ERROR_FILE_EXISTS):
		return errExists
	}
	return err
}

func (h *heldFile) moveTo(dst *secureDir, name string) error {
	if testForceCrossDevice {
		return errCrossDevice
	}
	return renameHandle(h.h, dst, name)
}

func deleteHandle(h windows.Handle) error {
	del := uint32(1) // FILE_DISPOSITION_INFO{DeleteFile}
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4)
}

func (h *heldFile) removeSource() error { return deleteHandle(h.h) }

// setFileProtection: Windows has no owner or mode bits to give; the ACL is what counts (see protect).
func setFileProtection(h *os.File, f finalize) error { return protectHandle(windows.Handle(h.Fd()), f) }

func (h *heldFile) protect(f finalize) error { return protectHandle(h.h, f) }

// protectHandle gives a quarantined file a protected ACL that grants only SYSTEM and Administrators (a file renamed on the same volume keeps the ACL it
// had, which may let the user read it), and gives a restored file the ACL its new directory hands down.
func protectHandle(h windows.Handle, f finalize) error {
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
	h, err := d.child(name, windows.GENERIC_WRITE|windows.DELETE|writeDAC, 0, windows.CREATE_NEW, 0)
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
	h, err := d.child(name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return deleteHandle(h)
}

func (d *secureDir) renameWithin(old, nw string) error {
	h, err := d.child(old, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := renameHandle(h, d, nw); err != nil {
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
