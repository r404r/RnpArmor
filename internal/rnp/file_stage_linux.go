//go:build linux

package rnp

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// publishStaged renames leaf onto destLeaf inside dir. RENAME_NOREPLACE
// refuses an existing name. Both names are relative to the held directory.
func publishStaged(dir, _ *os.File, leaf, destLeaf string) error {
	if dir == nil || leaf == "" || destLeaf == "" {
		return errors.New("decrypt output is not staged")
	}
	err := unix.Renameat2(int(dir.Fd()), leaf, int(dir.Fd()), destLeaf, unix.RENAME_NOREPLACE)
	if err == nil || errors.Is(err, ErrExists) {
		return err
	}
	if err == unix.EEXIST {
		return ErrExists
	}
	if err == unix.ENOTSUP || err == unix.EINVAL || err == unix.EXDEV {
		return fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return err
}
