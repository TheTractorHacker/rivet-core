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
// mount point). The handles stay open until the operation ends, without FILE_SHARE_DELETE, so no component can be renamed or replaced meanwhile. A file
// is opened the same way, hashed through that handle, and moved by renaming that handle (SetFileInformationByHandle), so the file that was hashed is
// the file that moves, whatever happens to its name. This code is compiled and vetted in CI but has not been run on Windows.

const (
	fileAddFile      = 0x00000002
	fileShareRW      = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	errNotSameDevice = syscall.Errno(17)
)

type secureDir struct {
	hs   []windows.Handle // every component, outermost first; the last is the directory itself
	path string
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

func openSecureDir(path string) (*secureDir, error) {
	vol := filepath.VolumeName(path)
	if vol == "" || strings.HasPrefix(vol, `\\`) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errNoParent
	}
	d := &secureDir{path: path}
	cur := vol + `\`
	for _, part := range strings.Split(strings.Trim(strings.TrimPrefix(path, vol), `\`), `\`) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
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
	}
	if len(d.hs) == 0 {
		return nil, errNoParent // a volume root is never a parent here
	}
	if testAfterParentOpen != nil {
		testAfterParentOpen(path)
	}
	return d, nil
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
	h, err := openNoReparse(filepath.Join(d.path, name), windows.GENERIC_READ|windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, 0)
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

func (h *heldFile) moveTo(dst *secureDir, name string) error {
	if testForceCrossDevice {
		return errCrossDevice
	}
	b := renameInfo(dst.last(), name)
	err := windows.SetFileInformationByHandle(h.h, windows.FileRenameInfo, &b[0], uint32(len(b)))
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

func (h *heldFile) removeSource() error {
	del := uint32(1) // FILE_DISPOSITION_INFO{DeleteFile}
	return windows.SetFileInformationByHandle(h.h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4)
}

func (h *heldFile) chmod(perm os.FileMode) error { return nil } // mode bits mean nothing here; the directory ACL applies

func (d *secureDir) createExcl(name string, perm os.FileMode) (*os.File, error) {
	h, err := openNoReparse(filepath.Join(d.path, name), windows.GENERIC_WRITE, 0, windows.CREATE_NEW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

func (d *secureDir) removeName(name string) error {
	p, err := windows.UTF16PtrFromString(filepath.Join(d.path, name))
	if err != nil {
		return err
	}
	return windows.DeleteFile(p) // a link is deleted itself, not followed
}
