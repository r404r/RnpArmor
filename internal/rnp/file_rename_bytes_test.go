package rnp

import "testing"

func TestWindowsRenameBytesCoverShortNames(t *testing.T) {
	// Independent of the allocator: one WCHAR is 26, and 20 name bytes are 44.
	if got := windowsRenameBytes(2); got != 26 {
		t.Fatalf("one UTF-16 unit buffer %d", got)
	}
	if got := windowsRenameBytes(20); got != 44 {
		t.Fatalf("8.3 name buffer %d", got)
	}
	if windowsRenameBytes(0) != 26 {
		t.Fatal("empty name dropped below the one-character buffer")
	}
}
