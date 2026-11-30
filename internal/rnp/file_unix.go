//go:build unix

package rnp

import (
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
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

func readCap(f *os.File) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 32<<10)
	remain := MaxInput + 1
	for remain > 0 {
		n, err := f.Read(tmp[:min(len(tmp), remain)])
		buf = append(buf, tmp[:n]...)
		remain -= n
		if err == io.EOF {
			break
		}
		if err != nil {
			wipe(buf)
			return nil, err
		}
		if n == 0 {
			break
		}
	}
	if remain == 0 {
		wipe(buf)
		return nil, ErrTooLarge
	}
	if len(buf) == 0 {
		return nil, ErrEmpty
	}
	return buf, nil
}
