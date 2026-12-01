package main

import (
	"context"
	"sync"
	"time"
)

// A file promise is retained by the native receiver after its source loop
// ends. The receiver must claim it once, and any open destination belongs
// to the attachment set's close barrier until cleanup is complete.
type mailDeferredDelivery struct {
	promise *mailFilePromise
	ctx     context.Context
	cancel  context.CancelFunc

	mu      sync.Mutex
	started bool
	closed  bool
	stop    func() bool
	expiry  *time.Timer
}

func newMailDeferredDelivery(p *mailFilePromise) *mailDeferredDelivery {
	ctx, cancel := context.WithCancel(p.Context)
	d := &mailDeferredDelivery{promise: p, ctx: ctx, cancel: cancel}
	d.mu.Lock()
	d.stop = context.AfterFunc(ctx, d.abandon)
	d.mu.Unlock()
	return d
}

func (d *mailDeferredDelivery) waitForReceiver(timeout time.Duration, expired func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started || d.closed || d.ctx.Err() != nil {
		return
	}
	d.expiry = time.AfterFunc(timeout, func() {
		d.mu.Lock()
		if d.started || d.closed || d.ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		d.closeLocked()
		d.mu.Unlock()
		d.promise.Release()
		expired()
	})
}

func (d *mailDeferredDelivery) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.promise
	if d.closed || d.started || d.ctx.Err() != nil || p.set == nil || !p.set.beginWrite() {
		return false
	}
	d.started = true
	if d.expiry != nil {
		d.expiry.Stop()
	}
	return true
}

func (d *mailDeferredDelivery) complete() {
	d.mu.Lock()
	d.closeLocked()
	d.mu.Unlock()
	d.promise.Release()
	d.promise.set.writes.Done()
}

func (d *mailDeferredDelivery) abandon() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closeLocked()
	started := d.started
	d.mu.Unlock()
	if !started {
		d.promise.Release()
	}
}

func (d *mailDeferredDelivery) closeLocked() {
	d.closed = true
	d.stop()
	d.cancel()
	if d.expiry != nil {
		d.expiry.Stop()
	}
}
