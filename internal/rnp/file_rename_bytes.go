package rnp

// windowsRenameBytes is the minimum FILE_RENAME_INFORMATION buffer on
// 64-bit Windows. The structure is 24 bytes and already includes one WCHAR.
// nameBytes is the UTF-16 length of the file name without the trailing NUL.
// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information#remarks
func windowsRenameBytes(nameBytes int) int {
	const structSize = 24
	if nameBytes < 2 {
		nameBytes = 2
	}
	return structSize + nameBytes - 2
}
