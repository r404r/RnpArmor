//go:build !linux

package rnp

import (
	"os"
	"path/filepath"
)

// publish copies tmp onto a new dst created with O_EXCL. This is not
// atomic. The Linux path uses renameat2 and is the one exercised by tests.
func publish(tmp, dst string) error {
	in, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	defer wipe(in)
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return ErrExists
		}
		return err
	}
	_, werr := f.Write(in)
	serr := f.Sync()
	cerr := f.Close()
	os.Remove(tmp)
	if werr != nil || serr != nil || cerr != nil {
		os.Remove(dst)
		if werr != nil {
			return werr
		}
		if serr != nil {
			return serr
		}
		return cerr
	}
	return nil
}

func dirIdentity(path string) (uint64, uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	if !info.IsDir() {
		return 0, 0, os.ErrNotExist
	}
	// Non-Linux builds have no stable directory inode here. Bind and apply
	// still compare the path. Linux is the path exercised by tests.
	return 1, 1, nil
}

// replaceRegularFile moves dst aside, then moves the temporary file into
// its place. If the second rename fails, the original name is restored.
func replaceRegularFile(dst string, data []byte, mode os.FileMode) error {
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
	bf, err := os.CreateTemp(dir, ".rnparmor-cert-bak-*")
	if err != nil {
		return err
	}
	bak := bf.Name()
	bf.Close()
	if err := os.Remove(bak); err != nil {
		return err
	}
	if err := os.Rename(dst, bak); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(bak, dst)
		return err
	}
	ok = true
	os.Remove(bak)
	return nil
}
