//go:build linux && !android && (amd64 || arm64)

package main

import (
	"bytes"
	"os"
	"testing"
)

func TestMailGTK3BridgeRefusesMyGo1Window(t *testing.T) {
	if mygoLinuxGTKMajor != 4 {
		t.Fatalf("MyGo v1.0.0-beta.4 Linux handle is GTK 4, got major %d", mygoLinuxGTKMajor)
	}
	if mailGTK3BridgeAllowed(mygoLinuxGTKMajor) || mailGTK3BridgeAllowed(0) {
		t.Fatal("a GTK 4 window, or an unknown toolkit, must not take the GTK 3 drag-out bridge")
	}
	if !mailGTK3BridgeAllowed(3) {
		t.Fatal("the bridge itself is still the GTK 3 implementation")
	}
	src, err := os.ReadFile("mail_platform_x11.go")
	if err != nil {
		t.Fatal(err)
	}
	fnAt := bytes.Index(src, []byte("func newMailPlatform"))
	if fnAt < 0 {
		t.Fatal("newMailPlatform is missing")
	}
	fn := src[fnAt:]
	guard := bytes.Index(fn, []byte("mailGTK3BridgeAllowed"))
	open := bytes.Index(fn, []byte("purego.Dlopen"))
	if guard < 0 || open < 0 || guard > open {
		t.Fatal("libgtk-3.so.0 is opened before the isolation guard")
	}
	for _, sym := range []string{
		"gdk_atom_intern",
		"gtk_widget_get_toplevel",
		"gdk_drag_context_get_source_window",
		"gtk_selection_data_get_target",
		"gtk_selection_data_set",
		"gdk_drag_context_get_selected_action",
	} {
		if !bytes.Contains(fn, []byte(`"`+sym+`"`)) {
			t.Fatalf("GTK 3 drag-out bridge no longer names %s", sym)
		}
	}
}
