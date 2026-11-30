package rnp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// MaxInput is the largest plaintext or detached input this slice reads.
	MaxInput = 32 << 20
	// MaxOutput is the memory cap passed to rnp_output_to_memory.
	MaxOutput = 40 << 20
)

var (
	ErrExists   = errors.New("refusing to overwrite an existing file")
	ErrTooLarge = errors.New("input exceeds the memory limit")
	ErrEmpty    = errors.New("input is empty")
	ErrRelative = errors.New("path must be absolute")
)

func readLimited(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: %s", ErrRelative, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() == 0 {
		return nil, ErrEmpty
	}
	if info.Size() > MaxInput {
		return nil, ErrTooLarge
	}
	return os.ReadFile(path)
}

// ReadRegularLimited opens path without following a symlink, checks that the
// handle is a regular file, and stops at MaxInput+1 bytes.
func ReadRegularLimited(path string) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readCap(f)
}

// commitNew writes data to a temporary file in the destination directory
// and publishes it only if dst does not exist. On Linux the publish is
// renameat2(RENAME_NOREPLACE), so a crash leaves the temp name, not a
// truncated dst. The temp name starts with .rnparmor- and is removed on
// failure. Callers must not log data.
func commitNew(dst string, data []byte, mode os.FileMode) error {
	if !filepath.IsAbs(dst) {
		return fmt.Errorf("%w: %s", ErrRelative, dst)
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, filepath.Base(dst))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".rnparmor-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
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
	if err := publish(tmp, dst); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// PublishExclusive creates dst only when that name is absent. A symlink,
// hard link, or any other existing directory entry is left unchanged.
func PublishExclusive(dst string, data []byte, mode os.FileMode) error {
	return commitNew(dst, data, mode)
}

// replaceRegularFile publishes data onto an existing regular file.
// The temporary file is in the same directory, and one rename takes the
// destination name. The existing permission is kept. The mode argument is
// ignored so a caller cannot force 0644 after the bytes are in place.
// On failure the temporary file is removed and dst stays where it was.
func replaceRegularFile(dst string, data []byte, _ os.FileMode) error {
	info, err := os.Lstat(dst)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrCertRing
	}
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".rnparmor-cert-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(info.Mode().Perm()); err != nil {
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
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func openDirInfo(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrRelative
	}
	return info, nil
}
