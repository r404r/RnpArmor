package rnp

// windowsRenameBytes is the minimum FILE_RENAME_INFORMATION buffer on
// 64-bit Windows. The structure is 24 bytes. nameBytes is the UTF-16
// length of the file name in bytes, which is FileNameLength and does not
// include the trailing NUL. The buffer is the structure plus that full
// length: one WCHAR is 26 bytes, and a 20-byte 8.3 name is 44.
// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information#remarks
func windowsRenameBytes(nameBytes int) int {
	const structSize = 24
	if nameBytes < 2 {
		nameBytes = 2
	}
	return structSize + nameBytes
}
