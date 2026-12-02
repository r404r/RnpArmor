//go:build darwin

package rnp

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// publishDecrypt is the studio-decrypt output only. renameatx_np with
// RENAME_EXCL fails when the name exists and does not replace it.
func publishDecrypt(tmp, dst string) error {
	err := unix.RenameatxNp(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dst, unix.RENAME_EXCL)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EEXIST) {
		return ErrExists
	}
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EXDEV) {
		return fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return err
}
