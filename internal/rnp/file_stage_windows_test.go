//go:build windows

package rnp

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestShortFileRenameBuffer(t *testing.T) {
	for _, name := range []string{"a", "n", "NAME~1.TXT"} {
		utf16, err := windows.UTF16FromString(name)
		if err != nil {
			t.Fatal(err)
		}
		nameLen := len(utf16)*2 - 2
		var dummy fileRenameInformation
		size := int(unsafe.Sizeof(dummy))
		if size < 24 {
			t.Fatalf("FILE_RENAME_INFORMATION is %d bytes", size)
		}
		buf := size + nameLen - 2
		if buf < windowsRenameBytes(nameLen) {
			t.Fatalf("%s buffer %d is below the documented minimum", name, buf)
		}
		old := int(unsafe.Offsetof(dummy.FileName)) + nameLen
		if old >= buf {
			t.Fatalf("%s offset formula %d is not shorter than %d", name, old, buf)
		}
	}
}
