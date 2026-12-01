package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func TestMailDeferredDelivery(t *testing.T) {
	newOffer := func(t *testing.T) (*mailDeferredDelivery, *mailAttachmentSet, []byte) {
		t.Helper()
		data := []byte("synthetic attachment")
		set := newMailAttachmentSet([]mailpgp.Attachment{{Name: "example.txt", Bytes: data}})
		items, release := set.borrow()
		p := &mailFilePromise{Context: set.ctx, item: items[0], set: set, release: release}
		d := newMailDeferredDelivery(p)
		t.Cleanup(func() {
			d.abandon()
			set.retireAndWait()
		})
		return d, set, data
	}
	t.Run("missing receiver expires", func(t *testing.T) {
		d, set, data := newOffer(t)
		expired := make(chan struct{})
		d.waitForReceiver(0, func() { close(expired) })
		select {
		case <-expired:
		case <-time.After(2 * time.Second):
			t.Fatal("receiver timeout did not release the lease")
		}
		set.retireAndWait()
		if d.begin() || !bytes.Equal(data, make([]byte, len(data))) {
			t.Fatal("expired promise can deliver or retains attachment bytes")
		}
	})
	t.Run("canceled write creates no output", func(t *testing.T) {
		d, set, _ := newOffer(t)
		if !d.begin() {
			t.Fatal("receiver could not claim a pending promise")
		}
		defer d.complete()
		d.abandon()
		set.retire()
		path := filepath.Join(t.TempDir(), "example.txt")
		if err := d.promise.writeAtExactDrop(d.ctx, path); !errors.Is(err, context.Canceled) {
			t.Fatalf("write should be canceled: %v", err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("canceled write left output: %v", err)
		}
	})
	t.Run("only one delivery and saved bytes survive close", func(t *testing.T) {
		d, set, _ := newOffer(t)
		path := filepath.Join(t.TempDir(), "example.txt")
		if !d.begin() {
			t.Fatal("receiver could not claim a pending promise")
		}
		func() {
			defer d.complete()
			if d.begin() {
				t.Error("a second receiver claimed the attachment")
			}
			if err := d.promise.writeAtExactDrop(d.ctx, path); err != nil {
				t.Error(err)
			}
		}()
		set.retireAndWait()
		if got, err := os.ReadFile(path); string(got) != "synthetic attachment" || err != nil {
			t.Fatalf("saved copy did not survive: %q %v", got, err)
		}
	})
}
