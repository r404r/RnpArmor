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
