//go:build linux

package rnp

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

func publish(tmp, dst string) error {
	err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
	if err == unix.EEXIST {
		return ErrExists
	}
	return err
}

func publishDecrypt(tmp, dst string) error {
	err := publish(tmp, dst)
	if err == nil || errors.Is(err, ErrExists) {
		return err
	}
	if err == unix.ENOTSUP || err == unix.EINVAL || err == unix.EXDEV {
		return fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return err
}
