//go:build windows

package rnp

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openStageDirectory(path string) (*os.File, FileID, error) {
	p, err := windowsLongPath(path)
	if err != nil {
		return nil, FileID{}, err
	}
	// FILE_GENERIC_WRITE includes FILE_ADD_FILE, which a relative create needs.
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, FileID{}, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, FileID{}, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return nil, FileID{}, ErrCertRing
	}
	f := os.NewFile(uintptr(h), path)
	return f, FileID{
		dev: uint64(info.VolumeSerialNumber),
		ino: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
		ok:  true,
	}, nil
}

type fileRenameInformation struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

func ntCollision(err error) bool {
	st, ok := err.(windows.NTStatus)
	if !ok {
		return false
	}
	return st == windows.STATUS_OBJECT_NAME_COLLISION || st.Errno() == windows.ERROR_ALREADY_EXISTS || st.Errno() == windows.ERROR_FILE_EXISTS
}

// createStaged opens a new file relative to dir with DELETE access.
// FileDispositionInfo cannot delete a handle opened without DELETE.
func createStaged(dir *os.File) (*os.File, string, error) {
	if dir == nil {
		return nil, "", errors.New("missing directory handle")
	}
	var rnd [8]byte
	for range 32 {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		leaf := ".rnparmor-" + hex.EncodeToString(rnd[:])
		name, err := windows.NewNTUnicodeString(leaf)
		if err != nil {
			return nil, "", err
		}
		oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(dir.Fd()), ObjectName: name}
		oa.Length = uint32(unsafe.Sizeof(*oa))
		var iosb windows.IO_STATUS_BLOCK
		var alloc int64
		var h windows.Handle
		err = windows.NtCreateFile(
			&h,
			windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE|windows.DELETE,
			oa,
			&iosb,
			&alloc,
			windows.FILE_ATTRIBUTE_NORMAL,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_CREATE,
			windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE,
			0,
			0,
		)
		if ntCollision(err) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(h), leaf), leaf, nil
	}
	return nil, "", errors.New("could not create a decrypt temp file")
}

// publishStaged renames the open temp handle onto destLeaf inside dir.
// ReplaceIfExists stays 0, so an existing name is left untouched.
func publishStaged(dir, held *os.File, _, destLeaf string) error {
	if dir == nil || held == nil || destLeaf == "" {
		return errors.New("decrypt output is not staged")
	}
	utf16, err := windows.UTF16FromString(destLeaf)
	if err != nil {
		return err
	}
	nameLen := len(utf16)*2 - 2
	if nameLen < 2 {
		return errors.New("decrypt output is not staged")
	}
	// FILE_RENAME_INFORMATION on 64-bit Windows is 24 bytes. That size already
	// includes one WCHAR. The buffer is the structure size plus the remaining
	// name bytes, not the name field's offset plus the name.
	// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information#remarks
	var dummy fileRenameInformation
	bufferSize := int(unsafe.Sizeof(dummy)) + nameLen - 2
	if min := windowsRenameBytes(nameLen); bufferSize < min {
		bufferSize = min
	}
	buffer := make([]byte, bufferSize)
	info := (*fileRenameInformation)(unsafe.Pointer(&buffer[0]))
	info.ReplaceIfExists = 0
	info.RootDirectory = windows.Handle(dir.Fd())
	info.FileNameLength = uint32(nameLen)
	copy((*[windows.MAX_LONG_PATH]uint16)(unsafe.Pointer(&info.FileName[0]))[:nameLen/2:nameLen/2], utf16)
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtSetInformationFile(windows.Handle(held.Fd()), &iosb, &buffer[0], uint32(bufferSize), windows.FileRenameInformation)
	if err == nil {
		return nil
	}
	if ntCollision(err) {
		return ErrExists
	}
	if st, ok := err.(windows.NTStatus); ok && st.Errno() == windows.ERROR_NOT_SAME_DEVICE {
		return fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return err
}
