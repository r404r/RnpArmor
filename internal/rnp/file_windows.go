//go:build windows

package rnp

import (
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openRegular(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// FILE_FLAG_OPEN_REPARSE_POINT opens the named object itself. A link
	// swapped in after a previous stat is not followed to its target.
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		windows.CloseHandle(h)
		return nil, ErrCertRing
	}
	return os.NewFile(uintptr(h), path), nil
}

// holdMergeLock serializes this process and another RnpArmor that takes the
// same lock. It does not stop a writer that ignores the lock file.
func holdMergeLock(dir string) (func(), error) {
	path := filepath.Join(dir, ".rnparmor-merge.lock")
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return func() {
		_ = windows.UnlockFileEx(h, 0, 1, 0, &ol)
		windows.CloseHandle(h)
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
