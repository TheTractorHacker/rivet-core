package secconfig

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var (
	errSymlink = errors.New("symlink")
	errUnsafe  = errors.New("unsafe")
	errMissing = errors.New("missing")
)

// walkNoSymlink Lstats every component of the absolute, clean path p. A symlink anywhere on the way is refused (errSymlink), a missing component is
// errMissing. The final Lstat result is returned. Parent directories must not be writable by group or others (so nobody else can swap a component
// between this check and the rename); with strictOwner they and the file must also be owned by root (unix).
func walkNoSymlink(p string, strictOwner bool) (os.FileInfo, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return nil, errUnsafe
	}
	vol := filepath.VolumeName(p)
	rest := strings.TrimPrefix(p, vol)
	cur := vol + string(filepath.Separator)
	parts := strings.Split(strings.Trim(rest, `/\`), string(filepath.Separator))
	var last os.FileInfo
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, errUnsafe
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, errMissing
			}
			return nil, errUnsafe
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, errSymlink
		}
		isLast := i == len(parts)-1
		if !isLast {
			if !fi.IsDir() || !dirTrusted(fi, strictOwner) {
				return nil, errUnsafe
			}
		}
		last = fi
	}
	return last, nil
}

// readTarget reads a regular, non-symlink file of at most maxFileOnDisk bytes.
func readTarget(p string, fi os.FileInfo) ([]byte, error) {
	if !fi.Mode().IsRegular() || fi.Size() > maxFileOnDisk {
		return nil, errUnsafe
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// the opened file must still be the one that was checked (not swapped for a symlink or another file in between)
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(fi, ofi) {
		return nil, errUnsafe
	}
	buf := make([]byte, 0, fi.Size()+1)
	tmp := make([]byte, 32<<10)
	for {
		n, rerr := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if len(buf) > maxFileOnDisk {
			return nil, errUnsafe
		}
		if rerr != nil {
			break
		}
	}
	return buf, nil
}

// writeAtomic writes data to path through a temp file in the same directory: mode set, contents fsynced, renamed over the target, directory fsynced.
// like (may be nil) is an existing file whose owner the new file takes (unix, root only).
func writeAtomic(path string, data []byte, mode os.FileMode, like os.FileInfo) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".rivet-"+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if like != nil {
		if err := chownLike(tmp, like); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	done = true
	syncDir(dir)
	return nil
}

// privateDir makes sure d exists with mode 0700.
func privateDir(d string) error {
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	return os.Chmod(d, 0o700)
}
