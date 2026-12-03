//go:build windows

package rnp

import (
	"errors"
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// publishDecrypt is the studio-decrypt output only. MoveFileEx without
// MOVEFILE_REPLACE_EXISTING and without MOVEFILE_COPY_ALLOWED is a
// same-volume exclusive publish. A name that already exists fails, including
// one created after the temp file was staged. Conflict and a different
// volume are decided from the error number, not from a localized sentence.
func publishDecrypt(tmp, dst string) error {
	from, err := windowsLongPath(tmp)
	if err != nil {
		return err
	}
	to, err := windowsLongPath(dst)
	if err != nil {
		return err
	}
	err = windows.MoveFileEx(from, to, 0)
	if err == nil {
		return nil
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return ErrExists
	}
	if errors.Is(err, windows.ERROR_NOT_SAME_DEVICE) {
		return fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return err
}

// windowsLongPath adds the \\?\ prefix Go uses for paths that do not fit
// in MAX_PATH. The destination from StageDecrypt is already absolute.
func windowsLongPath(path string) (*uint16, error) {
	if path == "" {
		return nil, syscall.EINVAL
	}
	p := path
	if !strings.HasPrefix(p, `\\?\`) && len(p) >= 248 {
		switch {
		case strings.HasPrefix(p, `\\`):
			p = `\\?\UNC\` + strings.TrimPrefix(p, `\\`)
		default:
			p = `\\?\` + p
		}
	}
	return windows.UTF16PtrFromString(p)
}
