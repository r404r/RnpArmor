package main

import (
	"context"
	"errors"
	"io"
	"sync"
)

var errMailDropPending = errors.New("file has not been dropped")

// Native format negotiation may expose descriptors and stream handles.
// Only the native drop transition opens the gate for plaintext reads.
type mailNativeDelivery struct {
	mu       sync.Mutex
	promise  *mailFilePromise
	stop     func() bool
	dropped  bool
	returned bool
	async    bool
}

func newMailNativeDelivery(p *mailFilePromise) *mailNativeDelivery {
	d := &mailNativeDelivery{promise: p}
	d.mu.Lock()
	d.stop = context.AfterFunc(p.Context, d.cancel)
	d.mu.Unlock()
	return d
}

func (d *mailNativeDelivery) acceptDrop() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.promise == nil || d.returned || d.promise.Context.Err() != nil {
		return false
	}
	d.dropped = true
	return true
}

func (d *mailNativeDelivery) beginAsync() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.dropped || d.returned || d.async || d.promise == nil || d.promise.Context.Err() != nil {
		return false
	}
	d.async = true
	return true
}

func (d *mailNativeDelivery) inOperation() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.async && d.promise != nil
}

func (d *mailNativeDelivery) finishAsync() bool {
	d.mu.Lock()
	if !d.async || d.promise == nil {
		d.mu.Unlock()
		return false
	}
	d.async = false
	p := d.detach()
	d.mu.Unlock()
	p.Release()
	return true
}

func (d *mailNativeDelivery) finishDrag(success bool) {
	d.mu.Lock()
	d.returned = true
	var p *mailFilePromise
	if !success || !d.async {
		p = d.detach()
	}
	d.mu.Unlock()
	if p != nil {
		p.Release()
	}
}

func (d *mailNativeDelivery) cancel() {
	d.mu.Lock()
	p := d.detach()
	d.mu.Unlock()
	if p != nil {
		p.Release()
	}
}

// detach is called with mu held. Release runs outside mu because a consumer
// may be reading the promise while a context cancellation races with it.
func (d *mailNativeDelivery) detach() *mailFilePromise {
	p := d.promise
	d.promise = nil
	if d.stop != nil {
		d.stop()
		d.stop = nil
	}
	return p
}

func (d *mailNativeDelivery) readAt(dst []byte, offset int64) (int, error) {
	d.mu.Lock()
	p, allowed := d.promise, d.dropped
	d.mu.Unlock()
	if p == nil {
		return 0, context.Canceled
	}
	if !allowed {
		return 0, errMailDropPending
	}
	return p.readAt(dst, offset)
}

func (p *mailFilePromise) readAt(dst []byte, offset int64) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.release == nil || p.Context.Err() != nil {
		return 0, context.Canceled
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if offset < 0 || offset >= int64(len(p.item.Bytes)) {
		return 0, io.EOF
	}
	n := copy(dst, p.item.Bytes[offset:])
	if n < len(dst) {
		return n, io.EOF
	}
	return n, nil
}
