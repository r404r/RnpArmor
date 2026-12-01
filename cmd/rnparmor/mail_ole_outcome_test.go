package main

import (
	"context"
	"errors"
	"testing"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func TestMailOLECompletion(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hr, effects uint32
		want        mailOLEOutcome
	}{
		{"COPY confirmed", 0, 1, mailOLECopied},
		{"COPY with scrolling bit", 0, 0x80000001, mailOLECopied},
		{"success without explicit effect", 0, 0, mailOLEUnconfirmed},
		{"move does not confirm COPY", 0, 2, mailOLEUnconfirmed},
		{"OLE canceled", 0x00040101, 0, mailOLECanceled},
		{"operation aborted", 0x800703e3, 0, mailOLECanceled},
		{"user canceled the copy", 0x80270000, 1, mailOLECanceled},
		{"copy engine canceled", 0x80270001, 1, mailOLECanceled},
		{"failure with misleading COPY", 0x80004005, 1, mailOLEFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mailOLECompletion(tc.hr, tc.effects); got != tc.want {
				t.Fatalf("completion = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestMailOLEEndOperationReleasesLeaseOnce(t *testing.T) {
	set := newMailAttachmentSet([]mailpgp.Attachment{{Name: "a.txt", Bytes: []byte("synthetic")}})
	t.Cleanup(set.retireAndWait)
	items, release := set.borrow()
	d := newMailNativeDelivery(&mailFilePromise{Context: set.ctx, item: items[0], set: set, release: release})
	defer d.cancel()
	if d.finishAsync() || !d.acceptDrop() || !d.beginAsync() || d.beginAsync() {
		t.Fatal("invalid async negotiation")
	}
	// A fast receiver can finish before the drag's native call returns.
	if !d.finishAsync() || d.finishAsync() || d.inOperation() {
		t.Fatal("EndOperation did not consume the async lease once")
	}
	if _, err := d.readAt(make([]byte, 1), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("stream survived EndOperation: %v", err)
	}
	d.finishDrag(true)
}

func TestMailOLECloseAfterAcceptPreventsAsyncStart(t *testing.T) {
	set := newMailAttachmentSet([]mailpgp.Attachment{{Name: "a.txt", Bytes: []byte("synthetic")}})
	t.Cleanup(set.retireAndWait)
	items, release := set.borrow()
	d := newMailNativeDelivery(&mailFilePromise{Context: set.ctx, item: items[0], set: set, release: release})
	defer d.cancel()
	if !d.acceptDrop() {
		t.Fatal("initial drop was not accepted")
	}
	set.retire()
	if d.beginAsync() || d.finishAsync() {
		t.Fatal("closed source still negotiates extraction")
	}
	if _, err := d.readAt(make([]byte, 1), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("stream survived source close: %v", err)
	}
}
