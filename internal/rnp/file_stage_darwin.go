//go:build darwin

package rnp

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// publishStaged renames leaf onto destLeaf inside dir. RENAME_EXCL refuses
// an existing name. Both names are relative to the held directory.
func publishStaged(dir, _ *os.File, leaf, destLeaf string) error {
	if dir == nil || leaf == "" || destLeaf == "" {
		return errors.New("decrypt output is not staged")
	}
	err := unix.RenameatxNp(int(dir.Fd()), leaf, int(dir.Fd()), destLeaf, unix.RENAME_EXCL)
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
