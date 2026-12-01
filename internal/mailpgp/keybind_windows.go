//go:build windows

package mailpgp

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

func dirIdentity(path string) (uint64, uint64, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return 0, 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return 0, 0, windows.ERROR_DIRECTORY
	}

	// Mirror FILE_ID_INFO so its 64-bit volume serial keeps the output buffer
	// aligned. A byte array alone can be placed at an unaligned stack offset.
	var id struct {
		volumeSerialNumber uint64
		fileID             [16]byte
	}
	buffer := unsafe.Slice((*byte)(unsafe.Pointer(&id)), unsafe.Sizeof(id))
	err = windows.GetFileInformationByHandleEx(handle, windows.FileIdInfo, &buffer[0], uint32(len(buffer)))
	if err == nil && id.fileID != ([16]byte{}) {
		sum := sha256.Sum256(buffer)
		return binary.LittleEndian.Uint64(sum[:8]), binary.LittleEndian.Uint64(sum[8:16]), nil
	}
	if err != nil && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) &&
		!errors.Is(err, windows.ERROR_INVALID_PARAMETER) && !errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return 0, 0, err
	}

	// File systems without a 128-bit ID can supply the legacy file index.
	index := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	if index == 0 {
		return 0, 0, windows.ERROR_NOT_SUPPORTED
	}
	return uint64(info.VolumeSerialNumber), index, nil
}
