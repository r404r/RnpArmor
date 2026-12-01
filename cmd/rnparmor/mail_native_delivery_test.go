package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func TestMailNativeDeliveryDefersReadAndRetainsAsyncLease(t *testing.T) {
	data := []byte("synthetic attachment")
	set := newMailAttachmentSet([]mailpgp.Attachment{{Name: "sample.txt", Bytes: data}})
	items, release := set.borrow()
	promise := &mailFilePromise{Context: set.ctx, item: items[0], release: release}
	d := newMailNativeDelivery(promise)
	t.Cleanup(func() {
		d.cancel()
		set.retire()
	})
	got := make([]byte, len(data))
	if n, err := d.readAt(got, 0); n != 0 || !errors.Is(err, errMailDropPending) || !bytes.Equal(got, make([]byte, len(got))) {
		t.Fatal("plaintext was accessible during drag format negotiation")
	}
	if d.beginAsync() {
		t.Fatal("an asynchronous operation started before drop")
	}
	if !d.acceptDrop() || !d.beginAsync() {
		t.Fatal("could not start accepted asynchronous transfer")
	}
	d.finishDrag(true)
	if !d.inOperation() {
		t.Fatal("native drag return prematurely released the asynchronous transfer")
	}
	if n, err := d.readAt(got, 0); n != len(data) || err != nil || !bytes.Equal(data, got) {
		t.Fatal("asynchronous transfer did not return the attachment")
	}
	d.finishAsync()
	if n, err := d.readAt(got, 0); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("attachment was still available after EndOperation")
	}
}

func TestMailNativeDeliveryCancellationDiscardsPreflightStream(t *testing.T) {
	data := []byte("synthetic attachment")
	set := newMailAttachmentSet([]mailpgp.Attachment{{Name: "sample.txt", Bytes: data}})
	items, release := set.borrow()
	d := newMailNativeDelivery(&mailFilePromise{Context: set.ctx, item: items[0], release: release})
	d.finishDrag(false)
	set.retire()
	if d.acceptDrop() {
		t.Fatal("canceled drag still accepted a drop")
	}
	if n, err := d.readAt(make([]byte, len(data)), 0); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled preflight stream was still readable")
	}
	if !bytes.Equal(data, make([]byte, len(data))) {
		t.Fatal("retired attachment bytes were not wiped")
	}
}
