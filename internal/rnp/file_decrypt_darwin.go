//go:build darwin

package rnp

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// publishDecrypt is the studio-decrypt output only. renameatx_np with
// RENAME_EXCL fails when the name exists and does not replace it.
// EEXIST is a conflict. ENOTSUP, EINVAL, and EXDEV mean this filesystem
// cannot do an exclusive same-volume rename. The numbers are compared
// directly so a localized message cannot decide the result.
func publishDecrypt(tmp, dst string) error {
	err := unix.RenameatxNp(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dst, unix.RENAME_EXCL)
	if err == nil {
		return nil
	}
	if err == unix.EEXIST || errors.Is(err, unix.EEXIST) {
		return ErrExists
	}
	if err == unix.ENOTSUP || err == unix.EINVAL || err == unix.EXDEV ||
		errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EXDEV) {
		return fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return err
}
