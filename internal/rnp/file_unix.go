//go:build unix

package rnp

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openRegular(path string) (*os.File, error) {
	// O_NONBLOCK returns instead of waiting when path is a FIFO. The flag
	// is cleared once Stat shows a regular file, so later reads block normally.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, os.ErrPermission) {
			return nil, ErrCertRing
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, ErrCertRing
	}
	if err := unix.SetNonblock(int(f.Fd()), false); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// holdMergeLock serializes this process and another RnpArmor that takes the
// same lock. It does not stop a writer that ignores the lock file.
func holdMergeLock(dir string) (func(), error) {
	f, err := os.OpenFile(dir+string(os.PathSeparator)+".rnparmor-merge.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, nil
}

func fileIDOf(f *os.File) (FileID, error) {
	info, err := f.Stat()
	if err != nil {
		return FileID{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return FileID{}, errors.New("file identity unavailable")
	}
	return FileID{dev: uint64(st.Dev), ino: uint64(st.Ino), ok: true}, nil
}

func openDirectory(path string) (*os.File, FileID, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, FileID{}, err
	}
	id, err := fileIDOf(f)
	if err != nil {
		f.Close()
		return nil, FileID{}, err
	}
	return f, id, nil
}

// retainStaged keeps the temp file open. Abort unlinks it by the directory
// handle, which still works after that directory is renamed. Closing here
// would make the following write fail.
func retainStaged(f *os.File) (*os.File, error) {
	if f == nil {
		return nil, errors.New("missing staged file")
	}
	return f, nil
}

func deleteHeld(f *os.File) error { return nil }

func unlinkLeaf(dir *os.File, leaf string) error {
	if dir == nil || leaf == "" {
		return errors.New("missing directory handle")
	}
	return unix.Unlinkat(int(dir.Fd()), leaf, 0)
}
