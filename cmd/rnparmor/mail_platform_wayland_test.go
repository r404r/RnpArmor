//go:build linux && !android && (amd64 || arm64)

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo/transfer"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func TestMailKIOPathDoesNotCrossSessions(t *testing.T) {
	k := &mailKIO{}
	first := &mailFilePromise{Context: t.Context()}
	second := &mailFilePromise{Context: t.Context()}
	k.offer = &mailKIOOffer{promise: first, accepted: true, path: mailKIORoot + "/first", token: "first"}
	if k.path(first) == "" || k.path(second) != "" {
		t.Fatal("path did not stay on the offer's promise")
	}
	live := func(p *mailFilePromise) string { return k.path(p) }
	k.offer = &mailKIOOffer{promise: second, accepted: true, path: mailKIORoot + "/second", token: "second"}
	if live(first) != "" {
		t.Fatal("the first promise published the second session")
	}
	if k.path(second) == "" {
		t.Fatal("the second session did not publish its own path")
	}
}

// Run with RNPARMOR_TEST_KIO_BUS=1 inside dbus-run-session. This exercises the
// real local bus and filesystem without a desktop, compositor, or private keys.
func TestMailKIOBus(t *testing.T) {
	if os.Getenv("RNPARMOR_TEST_KIO_BUS") != "1" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Skip("requires an isolated D-Bus session and RNPARMOR_TEST_KIO_BUS=1")
	}
	client, err := exec.LookPath("dbus-send")
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	lib, err := purego.Dlopen("libgio-2.0.so.0", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		t.Fatal(err)
	}
	defer purego.Dlclose(lib)
	var iterate func(uintptr, int32) int32
	if !bindMailGTK(lib, []mailGTKBinding{{&iterate, "g_main_context_iteration"}}) {
		t.Fatal("GLib main context is unavailable")
	}
	k := newMailKIO(lib, 1, 2)
	if k == nil {
		t.Fatal("could not export KIO handler")
	}
	defer k.close()
	ui := make(chan func(), 12)
	k.onMain = func(fn func()) { ui <- fn }

	call := func(path, method string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		argv := []string{"--session", "--print-reply", "--dest=" + k.service, path, method}
		for _, arg := range args {
			argv = append(argv, "string:"+arg)
		}
		type result struct {
			output []byte
			err    error
		}
		done := make(chan result, 1)
		go func() {
			b, err := exec.CommandContext(ctx, client, argv...).CombinedOutput()
			done <- result{b, err}
		}()
		for {
			iterate(0, 0)
			select {
			case fn := <-ui:
				fn()
			case r := <-done:
				return string(r.output), r.err
			case <-time.After(time.Millisecond):
			}
		}
	}
	invoke := func(path, dir string) (string, error) {
		return call(path, mailKIOInterface+"."+mailKIOMethod, dir)
	}
	makeOffer := func() *mailFilePromise {
		set := newMailAttachmentSet([]mailpgp.Attachment{{Name: "合成.txt", Bytes: []byte("synthetic")}})
		t.Cleanup(set.retireAndWait)
		items, release := set.borrow()
		p := &mailFilePromise{Context: set.ctx, item: items[0], set: set, release: release}
		data := k.begin(p, nil)
		service, _ := data.Read(mailKIOServiceFormat)
		path, _ := data.Read(mailKIOPathFormat)
		if string(service) != k.service || len(path) != 0 {
			t.Fatal("incorrect MIME offer or an early capability disclosure")
		}
		return p
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "合成.txt")
	if err := os.WriteFile(name, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	p := makeOffer()
	path := k.offer.path // Deliberately test even a caller who guesses it.
	if k.path(p) != "" {
		t.Fatal("hover published the path")
	}
	if out, err := invoke(path, dir); err == nil {
		t.Fatalf("early bus request succeeded: %s", out)
	}
	k.accept(p)
	if out, err := invoke(path, dir); err == nil {
		t.Fatalf("unpublished bus request succeeded: %s", out)
	}
	if k.path(p) != path {
		t.Fatal("DROP did not publish the path")
	}
	if out, err := call(mailKIORoot, "org.freedesktop.DBus.Introspectable.Introspect"); err != nil || strings.Contains(out, k.offer.token) {
		t.Fatalf("bus must not enumerate the drop path: %s %v", out, err)
	}
	k.endDrag(p, transfer.Result{Operation: transfer.Copy})
	if out, err := invoke(path, dir+"/"); err != nil || !strings.HasPrefix(out, "method return") {
		t.Fatalf("COPY did not succeed: %s %v", out, err)
	}
	for path, want := range map[string]string{name: "existing", filepath.Join(dir, "合成 (2).txt"): "synthetic"} {
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Fatalf("wrong output for %s: %q %v", path, b, err)
		}
	}
	if out, err := invoke(path, dir); err == nil {
		t.Fatalf("replay succeeded: %s", out)
	}

	for _, invalid := range []string{"smb://host/share", dir + "/../"} {
		p = makeOffer()
		k.accept(p)
		path = k.path(p)
		if out, err := invoke(path, invalid); err == nil || !strings.Contains(out, "org.rnparmor.MailDrop.Error") {
			t.Fatalf("invalid directory should fail: %s %v", out, err)
		}
	}
	p = makeOffer()
	k.accept(p)
	path = k.path(p)
	k.endDrag(p, transfer.Result{Canceled: true, Escaped: true})
	if out, err := invoke(path, dir); err == nil {
		t.Fatalf("canceled request succeeded: %s", out)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("unexpected outputs from failed requests: %v %v", files, err)
	}
}
