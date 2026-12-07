//go:build linux && !android && (amd64 || arm64)

package main

import (
	"bytes"
	"os"
	"slices"
	"testing"

	"github.com/egoist/mygo/transfer"
)

func TestMailGTK4BridgeDoesNotOpenGTK3(t *testing.T) {
	if mygoLinuxGTKMajor != 4 {
		t.Fatalf("MyGo v1.0.0-beta.4 Linux handle is GTK 4, got major %d", mygoLinuxGTKMajor)
	}
	src, err := os.ReadFile("mail_platform_x11.go")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(src, []byte("libgtk-3")) || bytes.Contains(src, []byte("gdk_drag_context_")) || bytes.Contains(src, []byte("gtk_selection_data_")) || bytes.Contains(src, []byte("gdk_atom_intern")) {
		t.Fatal("GTK 4 drag-out still names a GTK 3 symbol or library")
	}
	for _, needle := range []string{
		"libgtk-4.so.1",
		"gdk_drag_get_surface",
		"gdk_drag_get_selected_action",
		"g_signal_stop_emission",
		"XdndDirectSave0",
		"mailXDSDecide",
	} {
		if !bytes.Contains(src, []byte(needle)) {
			t.Fatalf("GTK 4 drag-out is missing %s", needle)
		}
	}
	fnAt := bytes.Index(src, []byte("func newMailPlatform"))
	if fnAt < 0 || bytes.Contains(src[fnAt:], []byte("libgtk-3")) {
		t.Fatal("newMailPlatform opens GTK 3")
	}
	if bytes.Contains(src, []byte("*mailCAt[int32](ev, 0) = 0")) {
		t.Fatal("xevent hook still rewrites the event")
	}
}

func TestMailXDSPreflightWritesNothing(t *testing.T) {
	reply, write := mailXDSDecide(false, false, 0)
	if reply != 'F' || write {
		t.Fatalf("preflight = %q write %v", reply, write)
	}
	reply, write = mailXDSDecide(true, false, 0)
	if reply != 0 || !write {
		t.Fatalf("accepted drop = %q write %v", reply, write)
	}
	reply, write = mailXDSDecide(true, true, 'S')
	if reply != 'S' || write {
		t.Fatalf("repeat success = %q write %v", reply, write)
	}
	reply, write = mailXDSDecide(true, true, 'F')
	if reply != 'F' || write {
		t.Fatalf("repeat failure = %q write %v", reply, write)
	}
	dir := t.TempDir()
	if reply, write := mailXDSDecide(false, false, 0); write {
		t.Fatalf("preflight would create a file in %s (%q)", dir, reply)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("preflight left files: %v %v", entries, err)
	}
	got := localMailXDSPath("file:///tmp/sample.txt", "sample.txt")
	if got != "/tmp/sample.txt" {
		t.Fatalf("local path %q", got)
	}
	for _, bad := range []string{
		"file:///tmp/other.txt",
		"file://host/tmp/sample.txt",
		"/tmp/sample.txt",
		"file:///tmp/nested/../sample.txt",
	} {
		if localMailXDSPath(bad, "sample.txt") != "" {
			t.Fatalf("accepted unsafe destination %s", bad)
		}
	}
}

func TestMailXDSPlanBindsOneDelivery(t *testing.T) {
	if reply, write := mailXDSPlan(false, xdsIdle, false, 0); reply != 'F' || write {
		t.Fatalf("preflight %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsIdle, false, 0); reply != 0 || !write {
		t.Fatalf("first write %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsWriting, true, 0); reply != 0 || write {
		t.Fatalf("duplicate while writing %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsWriting, false, 0); reply != 'F' || write {
		t.Fatalf("different target while writing %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsDone, true, 'S'); reply != 'S' || write {
		t.Fatalf("replay %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsDone, true, 'F'); reply != 'F' || write {
		t.Fatalf("replay failure %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsDone, false, 'S'); reply != 'F' || write {
		t.Fatalf("different path after success %q write %v", reply, write)
	}
}

func TestMailXDSFormatSurvivesGDK(t *testing.T) {
	want := []string{"application/x-rnparmor-mail-drag", mailXDSFormat}
	got, err := mailGDKMimeTypes(want)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("gdk formats %q", got)
	}
	if !slices.Equal(mailX11Offer().Formats(), []transfer.Format{transfer.Format(want[0]), transfer.Format(want[1])}) {
		t.Fatalf("offer formats %v", mailX11Offer().Formats())
	}
}
