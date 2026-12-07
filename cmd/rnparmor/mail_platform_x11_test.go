//go:build linux && !android && (amd64 || arm64)

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/egoist/mygo/transfer"
	"github.com/r404r/RnpArmor/internal/mailpgp"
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
		"g_signal_connect_data",
		"\"xevent\"",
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
	if bytes.Contains(src, []byte("g_signal_stop_emission")) || bytes.Contains(src, []byte("g_signal_add_emission_hook")) {
		t.Fatal("xevent is still stopped from an emission hook")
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
	if reply, write := mailXDSPlan(true, xdsCommitted, true, 'S'); reply != 'S' || write {
		t.Fatalf("replay %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsAborted, true, 'F'); reply != 'F' || write {
		t.Fatalf("replay failure %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsCommitted, false, 'S'); reply != 'F' || write {
		t.Fatalf("different path after success %q write %v", reply, write)
	}
	if reply, write := mailXDSPlan(true, xdsCommitted, true, 'S'); reply != 'S' || write {
		t.Fatalf("second replay %q write %v", reply, write)
	}
}

func TestMailXDSCommitSurvivesCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.txt")
	payload := []byte("012345")
	s := &uiState{}
	s.mail.warnAccepted = true
	s.mail.attachments = newMailAttachmentSet([]mailpgp.Attachment{{Name: "report.txt", Bytes: payload}})
	defer s.resetMail()
	promise := s.makeMailDragSource(0, s.mail.attachments.items[0]).Begin()
	if promise == nil {
		t.Fatal("missing promise")
	}
	d := &mailGTKDrag{promise: promise, ctx: context.Background(), delivery: mailXDSDelivery{phase: xdsWriting, path: path}}
	if err := promise.writeAtExactDrop(d.ctx, path); err != nil {
		t.Fatal(err)
	}
	reply, cleanup, _ := d.noteCommit(nil)
	if reply != 'S' || cleanup || d.deliveryPhase() != xdsCommitted {
		t.Fatalf("commit reply %q cleanup %v phase %d", reply, cleanup, d.deliveryPhase())
	}
	if got := d.noteCancel(); got != 0 || d.deliveryPhase() != xdsCommitted || d.delivery.reply != 'S' {
		t.Fatalf("cancel after commit reply %q phase %d stored %q", got, d.deliveryPhase(), d.delivery.reply)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("committed file %q %v", got, err)
	}
	again, write := mailXDSPlan(false, d.deliveryPhase(), true, d.delivery.reply)
	if again != 'S' || write {
		t.Fatalf("same target after cancel %q write %v", again, write)
	}
	other, write := mailXDSPlan(false, d.deliveryPhase(), false, d.delivery.reply)
	if other != 'F' || write {
		t.Fatalf("other target after commit %q write %v", other, write)
	}
}

func TestMailXDSOtherDestinationKeepsCommittedReceipt(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first", "report.txt")
	other := filepath.Join(dir, "other", "report.txt")
	d := &mailGTKDrag{}

	if reply, write := d.noteRequest(1, 2, first, true); reply != 0 || !write {
		t.Fatalf("first destination replied %q, write = %v", reply, write)
	}
	if reply, cleanup, _ := d.noteCommit(nil); reply != 'S' || cleanup {
		t.Fatalf("commit replied %q, cleanup = %v", reply, cleanup)
	}
	if reply, write := d.noteRequest(1, 2, other, true); reply != 'F' || write {
		t.Fatalf("other destination replied %q, write = %v", reply, write)
	}
	if d.delivery.reply != 'S' || d.delivery.path != first {
		t.Fatalf("pending receipt for %q is %q, want success for %q", d.delivery.path, d.delivery.reply, first)
	}
	if reply, write := d.noteRequest(1, 2, first, true); reply != 'S' || write {
		t.Fatalf("first destination retry replied %q, write = %v", reply, write)
	}
}

func TestMailXDSCancelBeforeCommitRemovesLateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(path, []byte("012345"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &mailGTKDrag{delivery: mailXDSDelivery{phase: xdsWriting, path: path}}
	if reply := d.noteCancel(); reply != 'F' || d.deliveryPhase() != xdsAborted {
		t.Fatalf("cancel reply %q phase %d", reply, d.deliveryPhase())
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("cancel deleted a file it did not create")
	}
	reply, cleanup, cleanPath := d.noteCommit(nil)
	if reply != 0 || !cleanup || cleanPath != path {
		t.Fatalf("late success reply %q cleanup %v path %q", reply, cleanup, cleanPath)
	}
	if err := os.Remove(cleanPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("late success left the file")
	}
	if again := d.noteCancel(); again != 0 {
		t.Fatalf("second cancel replied %q", again)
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
