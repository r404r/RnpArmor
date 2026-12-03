//go:build windows

package rnp

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestShortFileRenameBuffer(t *testing.T) {
	var dummy fileRenameInformation
	if int(unsafe.Sizeof(dummy)) != 24 {
		t.Fatalf("FILE_RENAME_INFORMATION is %d bytes", unsafe.Sizeof(dummy))
	}
	// Documented sizes, not an expression copied from the allocator.
	for _, tc := range []struct {
		name  string
		bytes int
		want  int
	}{
		{"a", 2, 26},
		{"n", 2, 26},
		{"NAME~1.TXT", 20, 44},
	} {
		utf16, err := windows.UTF16FromString(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		nameLen := len(utf16)*2 - 2
		if nameLen != tc.bytes {
			t.Fatalf("%s is %d name bytes", tc.name, nameLen)
		}
		if got := windowsRenameBytes(nameLen); got != tc.want {
			t.Fatalf("%s buffer %d", tc.name, got)
		}
	}
}
