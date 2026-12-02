//go:build windows

package rnp

import (
	"errors"
	"fmt"
	"os"
)

// publishDecrypt is the studio-decrypt output only. A same-directory
// rename refuses a name that already exists. A cross-device error is
// reported as unsupported. The non-atomic copy is not used.
func publishDecrypt(tmp, dst string) error {
	err := os.Rename(tmp, dst)
	if err == nil {
		return nil
	}
	if os.IsExist(err) {
		return ErrExists
	}
	if errors.Is(err, os.ErrExist) {
		return ErrExists
	}
	var link *os.LinkError
	if errors.As(err, &link) && link.Err != nil {
		text := link.Err.Error()
		if text == "The system cannot move the file to a different disk drive." {
			return fmt.Errorf("%w", ErrAtomicUnsupported)
		}
	}
	return err
}
