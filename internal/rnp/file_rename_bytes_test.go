package rnp

import "testing"

func TestWindowsRenameBytesCoverShortNames(t *testing.T) {
	if got := windowsRenameBytes(2); got != 24 {
		t.Fatalf("one UTF-16 unit needs the 24-byte structure, got %d", got)
	}
	// 8.3 "NAME~1.TXT" is 10 UTF-16 units, 20 bytes, not counting NUL.
	if got := windowsRenameBytes(20); got != 42 {
		t.Fatalf("8.3 name buffer %d", got)
	}
	if windowsRenameBytes(0) != 24 {
		t.Fatal("empty name dropped below the structure size")
	}
}
