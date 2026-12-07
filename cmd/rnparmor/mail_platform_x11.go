//go:build linux && !android && (amd64 || arm64)

package main

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
)

const mailXDSFormat = "XdndDirectSave0"

// mygoLinuxGTKMajor is the toolkit behind Window.NativeHandle on this pin.
// MyGo v1.0.0-beta.4 builds a GTK 4 window. Bind that library only.
const mygoLinuxGTKMajor = 4

// gtkMajorLoaded reports whether this process already mapped libgtk-N.
func gtkMajorLoaded(major int) bool {
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte("libgtk-"+strconv.Itoa(major)+".so"))
}

// MyGo owns the GTK drag gesture. This bridge answers X Direct Save on
// X11 and publishes the KIO directory promise on Wayland. It binds the
// GTK 4 library MyGo already loaded and does not open an older GTK.
type mailGTK struct {
	window        uintptr
	lib           uintptr
	dpy           uintptr
	xdsAtom       uintptr
	selAtom       uintptr
	textAtom      uintptr
	display       uintptr
	xeventHandler uintptr
	active        *mailGTKDrag
	kio           *mailKIO

	dragSurface    func(uintptr) uintptr
	surfaceXID     func(uintptr) uintptr
	xdisplay       func(uintptr) uintptr
	selectedAction func(uintptr) int32
	ref            func(uintptr) uintptr
	unref          func(uintptr)
	connectSignal  func(uintptr, string, uintptr, uintptr, uintptr, uint32) uintptr
	disconnect     func(uintptr, uintptr)
	change         func(dpy, win, prop, typ uintptr, format, mode int32, data *byte, n int32) int32
	getProperty    func(dpy, win, prop uintptr, off, length int64, del int32, req uintptr, actual *uintptr, format *int32, nitems, after *uintptr, data **byte) int32
	deleteProp     func(dpy, win, prop uintptr) int32
	sendEvent      func(dpy, win uintptr, propagate int32, mask int64, ev *byte) int32
	internAtom     func(dpy uintptr, name *byte, only int32) uintptr
	selectionOwner func(dpy, sel uintptr) uintptr
	flush          func(uintptr) int32
	xfree          func(*byte) int32
	onDrop         uintptr
	onXEvent       uintptr
}

type mailGTKDrag struct {
	promise  *mailFilePromise
	name     string
	drag     uintptr
	xid      uintptr
	handler  uintptr
	report   func(string)
	accepted bool
	canceled bool
	ctx      context.Context
	cancel   context.CancelFunc
	delivery mailXDSDelivery
	pending  []mailXDSRequest
	replied  bool
	stop     func() bool
}

const (
	xdsIdle = iota
	xdsWriting
	xdsCommitted
	xdsAborted
)

// mailXDSDelivery is the one write belonging to this drag. Commit and
// cancel share this state. A committed delivery stays S for the same
// target; a later cancel does not turn that file into a failure.
type mailXDSDelivery struct {
	mu     sync.Mutex
	owner  uintptr
	target uint64
	path   string
	reply  byte
	phase  int
}

// mailXDSRequest is a copy of the selection fields. The handler must not
// keep the X event after it returns. owner is the SelectionRequest owner.
type mailXDSRequest struct {
	owner, requestor, selection, target, property, when uint64
}

// mailXDSAdvance is the only receipt transition. kind is 'R' for a
// selection request, 'C' for the write finishing, or 'X' for cancel.
// A zero reply means the caller must not answer yet. cleanup is set only
// when this attempt created a complete file and cancel won before commit.
func mailXDSAdvance(phase int, prior byte, kind byte, accepted, same, commitOK bool) (next int, reply byte, write, cleanup bool) {
	switch kind {
	case 'C':
		if phase == xdsCommitted {
			return phase, 0, false, false
		}
		if phase == xdsAborted {
			return phase, 0, false, commitOK
		}
		if !commitOK {
			return xdsAborted, 'F', false, false
		}
		return xdsCommitted, 'S', false, false
	case 'X':
		if phase == xdsCommitted || phase == xdsAborted {
			return phase, 0, false, false
		}
		return xdsAborted, 'F', false, false
	default:
		switch phase {
		case xdsCommitted:
			if same {
				return phase, 'S', false, false
			}
			return phase, 'F', false, false
		case xdsAborted:
			return phase, 'F', false, false
		case xdsWriting:
			if !accepted || !same {
				return phase, 'F', false, false
			}
			return phase, 0, false, false
		default:
			if !accepted {
				return phase, 'F', false, false
			}
			return xdsWriting, 0, true, false
		}
	}
}

// mailXDSPlan is one SelectionRequest against the delivery already bound
// to this drag. same is true only when the owner, target, and path match
// that delivery. A different request never starts a second write. A zero
// reply means the write is still running and the caller must not answer yet.
func mailXDSPlan(accepted bool, phase int, same bool, prior byte) (reply byte, write bool) {
	_, reply, write, _ = mailXDSAdvance(phase, prior, 'R', accepted, same, false)
	return reply, write
}

// mailXDSDecide is the X Direct Save gate. A preflight (the drop has not
// been accepted) replies F and does not write. A repeated request in the
// same session replies with the earlier result and does not write again.
func mailXDSDecide(accepted, wrote bool, prior byte) (reply byte, write bool) {
	phase := xdsIdle
	if wrote {
		phase = xdsCommitted
		if prior == 'F' {
			phase = xdsAborted
		}
	}
	return mailXDSPlan(accepted, phase, true, prior)
}

func newMailPlatform(w *mygo.Window) mailPlatform {
	if w == nil || w.NativeHandle() == 0 || gtkMajorLoaded(3) {
		return nil
	}
	lib, err := purego.Dlopen("libgtk-4.so.1", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil
	}
	x := &mailGTK{window: w.NativeHandle(), lib: lib}
	var displayDefault func() uintptr
	var x11Type, waylandType func() uintptr
	var isType func(uintptr, uintptr) int32
	bindings := []mailGTKBinding{
		{&displayDefault, "gdk_display_get_default"},
		{&x11Type, "gdk_x11_display_get_type"},
		{&waylandType, "gdk_wayland_display_get_type"},
		{&isType, "g_type_check_instance_is_a"},
		{&x.connectSignal, "g_signal_connect_data"},
		{&x.disconnect, "g_signal_handler_disconnect"},
		{&x.ref, "g_object_ref"},
		{&x.unref, "g_object_unref"},
		{&x.dragSurface, "gdk_drag_get_surface"},
		{&x.surfaceXID, "gdk_x11_surface_get_xid"},
		{&x.xdisplay, "gdk_x11_display_get_xdisplay"},
		{&x.selectedAction, "gdk_drag_get_selected_action"},
	}
	if !bindMailGTK(lib, bindings) {
		purego.Dlclose(lib)
		return nil
	}
	display := displayDefault()
	if display == 0 {
		purego.Dlclose(lib)
		return nil
	}
	x.display = display
	// A normal handler installed before gdk_drag_begin runs ahead of GDK's
	// own handler. Returning true stops that handler. An emission hook
	// cannot stop the signal, so GDK would answer the same request with
	// failure after us.
	x.onXEvent = purego.NewCallback(func(got uintptr, ev uintptr, _ uintptr) int32 {
		if ev == 0 || got != x.display {
			return 0
		}
		switch mailCField[int32](ev, 0) {
		case 30: // SelectionRequest
			if x.serveXDS(ev) {
				return 1
			}
		case 29: // SelectionClear. Return false so GDK still handles it.
			x.noteSelectionClear(ev)
		}
		return 0
	})
	switch {
	case isType(display, x11Type()) != 0:
		if !x.bindX11(lib, display) {
			purego.Dlclose(lib)
			return nil
		}
		x.xeventHandler = x.connectSignal(display, "xevent", x.onXEvent, 0, 0, 0)
		if x.xeventHandler == 0 {
			purego.Dlclose(lib)
			return nil
		}
	case isType(display, waylandType()) != 0:
		x.kio = newMailKIO(lib, 1, 1)
		if x.kio == nil {
			purego.Dlclose(lib)
			return nil
		}
	default:
		purego.Dlclose(lib)
		return nil
	}
	x.onDrop = purego.NewCallback(func(drag uintptr, _ uintptr) {
		d := x.active
		if d != nil && d.drag == drag && x.selectedAction(drag) == 1 { // GDK_ACTION_COPY
			d.accepted = true
			if x.kio != nil {
				x.kio.accept(d.promise)
			}
		}
	})
	w.OnClosed(func() {
		x.finish(transfer.Result{Canceled: true})
		if x.kio != nil {
			x.kio.close()
		}
		if x.xeventHandler != 0 && x.display != 0 && x.disconnect != nil {
			x.disconnect(x.display, x.xeventHandler)
			x.xeventHandler = 0
		}
		if x.lib != 0 {
			purego.Dlclose(x.lib)
			x.lib = 0
		}
	})
	return x
}

func (x *mailGTK) bindX11(lib, display uintptr) bool {
	if !bindMailGTK(lib, []mailGTKBinding{
		{&x.change, "XChangeProperty"},
		{&x.getProperty, "XGetWindowProperty"},
		{&x.deleteProp, "XDeleteProperty"},
		{&x.sendEvent, "XSendEvent"},
		{&x.internAtom, "XInternAtom"},
		{&x.selectionOwner, "XGetSelectionOwner"},
		{&x.flush, "XFlush"},
		{&x.xfree, "XFree"},
	}) {
		return false
	}
	x.dpy = x.xdisplay(display)
	if x.dpy == 0 {
		return false
	}
	x.xdsAtom = x.intern(mailXDSFormat)
	x.selAtom = x.intern("XdndSelection")
	x.textAtom = x.intern("text/plain")
	return x.xdsAtom != 0 && x.selAtom != 0 && x.textAtom != 0
}

func (x *mailGTK) intern(name string) uintptr {
	buf := append([]byte(name), 0)
	return x.internAtom(x.dpy, &buf[0], 0)
}

// mailCField reads a C value at offset of a foreign pointer. The address
// stays in a Go variable so the conversion is one expression.
func mailCField[T any](p uintptr, offset uintptr) T {
	return *mailCAt[T](p, offset)
}

func mailCAt[T any](p uintptr, offset uintptr) *T {
	return (*T)(unsafe.Add(*(*unsafe.Pointer)(unsafe.Pointer(&p)), offset))
}

func (x *mailGTK) HoverFiles(ui.Element) ([]string, bool) { return nil, false }

func (x *mailGTK) BindAttachmentDrag(w *mygo.Window, row ui.Element, source mailDragSource) {
	if x.dpy == 0 && x.kio == nil {
		return
	}
	var started *mailGTKDrag
	row.DragDataFrom(func() transfer.Data {
		if x.active != nil || (x.kio != nil && x.kio.offer != nil) {
			return transfer.Data{}
		}
		promise := source.Begin()
		if promise == nil {
			return transfer.Data{}
		}
		var data transfer.Data
		if x.kio != nil {
			data = x.kio.begin(promise, source.ReportFailure)
			if len(data.Formats()) == 0 {
				promise.Release()
				source.ReportFailure("drag_failed")
				return data
			}
			// Live closes over this promise. A later drag installs its own
			// callback, and a late read of this one cannot publish that path.
			bound := promise
			transfer.SetNextDragLive(func(format transfer.Format) ([]byte, bool, error) {
				if string(format) != mailKIOPathFormat {
					return nil, false, nil
				}
				if path := x.kio.path(bound); path != "" {
					return []byte(path), true, nil
				}
				return []byte{}, true, nil
			})
		} else {
			// The provider lists XdndDirectSave0 before gdk_drag_begin.
			// The file bytes are not in the drag. The selection hook writes
			// them after a COPY, at the path the target negotiated.
			data = mailX11Offer()
		}
		ctx, cancel := context.WithCancel(promise.Context)
		d := &mailGTKDrag{promise: promise, name: source.Name, report: source.ReportFailure, ctx: ctx, cancel: cancel}
		x.active, started = d, d
		d.stop = context.AfterFunc(promise.Context, func() {
			mygo.RunOnMain(func() {
				if x.active == d {
					w.CancelDataDrag()
				}
			})
		})
		return data
	}, transfer.DragOptions{
		Operations: transfer.Copy,
		Native:     func(handle uintptr) { x.attach(handle) },
		Done: func(result transfer.Result) {
			if started != nil && x.active == started {
				x.finish(result)
			}
		},
	})
}

func (x *mailGTK) attach(handle uintptr) {
	d := x.active
	if handle == 0 || d == nil || x.ref == nil {
		return
	}
	d.drag = x.ref(handle)
	d.handler = x.connectSignal(handle, "drop-performed", x.onDrop, 0, 0, 0)
	if x.kio != nil || x.dpy == 0 {
		return
	}
	surface := x.dragSurface(handle)
	if surface == 0 {
		return
	}
	d.xid = x.surfaceXID(surface)
	if d.xid == 0 || d.name == "" {
		return
	}
	name := []byte(d.name)
	x.change(x.dpy, d.xid, x.xdsAtom, x.textAtom, 8, 0, &name[0], int32(len(name)))
}

func mailX11Offer() transfer.Data {
	return transfer.New(transfer.NewItem(
		transfer.Bytes("application/x-rnparmor-mail-drag", []byte("1")),
		transfer.Bytes(transfer.Format(mailXDSFormat), []byte("1")),
	))
}

func (x *mailGTK) serveXDS(ev uintptr) bool {
	d := x.active
	if d == nil || d.xid == 0 || x.dpy == 0 || x.selectionOwner == nil {
		return false
	}
	req := mailXDSRequest{
		owner:     mailCField[uint64](ev, 32),
		requestor: mailCField[uint64](ev, 40),
		selection: mailCField[uint64](ev, 48),
		target:    mailCField[uint64](ev, 56),
		property:  mailCField[uint64](ev, 64),
		when:      mailCField[uint64](ev, 72),
	}
	if req.owner != uint64(d.xid) || req.selection != uint64(x.selAtom) || req.target != uint64(x.xdsAtom) {
		return false
	}
	if x.selectionOwner(x.dpy, x.selAtom) != d.xid {
		return false
	}
	if req.property == 0 {
		req.property = req.target
	}
	path := x.destination(d)
	dropAccepted := d.accepted && d.ctx != nil && d.ctx.Err() == nil
	reply, write := d.noteRequest(d.xid, req.target, path, dropAccepted)
	if write {
		d.pending = append(d.pending[:0], req)
		d.replied = false
		x.startWrite(d)
		return true
	}
	if reply == 0 {
		d.pending = append(d.pending, req)
		return true
	}
	x.replyCopied(req, reply)
	return true
}

// noteRequest applies one selection request. A committed delivery replays
// S for the same target even after the drag context has been canceled.
func (d *mailGTKDrag) noteRequest(owner uintptr, target uint64, path string, dropAccepted bool) (reply byte, write bool) {
	d.delivery.mu.Lock()
	defer d.delivery.mu.Unlock()
	same := d.delivery.phase != xdsIdle && d.delivery.owner == owner && d.delivery.target == target && path != "" && d.delivery.path == path
	accepted := dropAccepted && !d.canceled && path != ""
	next, reply, write, _ := mailXDSAdvance(d.delivery.phase, d.delivery.reply, 'R', accepted, same, false)
	// This reply is for the current request only. A request for a different
	// destination must not change the pending receipt for the bound delivery.
	if write {
		d.delivery.phase = next
		d.delivery.owner = owner
		d.delivery.target = target
		d.delivery.path = path
		d.delivery.reply = 0
	}
	return reply, write
}

// noteCommit records the finished write. Cancel that already won asks the
// caller to remove the file this attempt created. A successful commit stays
// S for a later cancel.
func (d *mailGTKDrag) noteCommit(err error) (reply byte, cleanup bool, path string) {
	d.delivery.mu.Lock()
	defer d.delivery.mu.Unlock()
	next, reply, _, cleanup := mailXDSAdvance(d.delivery.phase, d.delivery.reply, 'C', true, true, err == nil)
	d.delivery.phase = next
	if reply != 0 {
		d.delivery.reply = reply
	}
	if cleanup {
		path = d.delivery.path
	}
	return reply, cleanup, path
}

// noteCancel fails a delivery that has not been committed and leaves a
// committed delivery at S. It does not delete a path: the write removes a
// partial file, and noteCommit removes a complete file only when cancel won.
func (d *mailGTKDrag) noteCancel() (reply byte) {
	d.delivery.mu.Lock()
	defer d.delivery.mu.Unlock()
	d.canceled = true
	next, reply, _, _ := mailXDSAdvance(d.delivery.phase, d.delivery.reply, 'X', true, true, false)
	d.delivery.phase = next
	if reply != 0 {
		d.delivery.reply = reply
	}
	return reply
}

func (d *mailGTKDrag) deliveryPhase() int {
	d.delivery.mu.Lock()
	defer d.delivery.mu.Unlock()
	return d.delivery.phase
}

func (x *mailGTK) startWrite(d *mailGTKDrag) {
	promise := d.promise
	d.delivery.mu.Lock()
	path := d.delivery.path
	d.delivery.mu.Unlock()
	if promise == nil || promise.set == nil || !promise.set.beginWrite() {
		d.noteCommit(errors.New("mail drag write did not start"))
		x.flushReply(d)
		return
	}
	go func() {
		err := promise.writeAtExactDrop(d.ctx, path)
		reply, cleanup, cleanPath := d.noteCommit(err)
		if cleanup && cleanPath != "" {
			_ = os.Remove(cleanPath)
		}
		promise.Release()
		promise.set.writes.Done()
		mygo.RunOnMain(func() { x.completeWrite(d, err, reply) })
	}()
}

func (x *mailGTK) completeWrite(d *mailGTKDrag, err error, reply byte) {
	x.flushReply(d)
	if reply == 'F' && err != nil && !errors.Is(err, context.Canceled) && d.report != nil {
		msg := "drag_failed"
		if errors.Is(err, os.ErrExist) {
			msg = "drag_collision"
		}
		d.report(msg)
	}
}

func (x *mailGTK) flushReply(d *mailGTKDrag) {
	if d.replied {
		return
	}
	d.delivery.mu.Lock()
	reply := d.delivery.reply
	d.delivery.mu.Unlock()
	if reply == 0 {
		reply = 'F'
	}
	for _, req := range d.pending {
		x.replyCopied(req, reply)
	}
	d.pending = nil
	d.replied = true
}

func (x *mailGTK) replyCopied(req mailXDSRequest, reply byte) {
	b := reply
	x.change(x.dpy, uintptr(req.requestor), uintptr(req.property), uintptr(req.target), 8, 0, &b, 1)
	notify := [24]uint64{31, 0, 1, uint64(x.dpy), req.requestor, req.selection, req.target, req.property, req.when}
	x.sendEvent(x.dpy, uintptr(req.requestor), 0, 0, (*byte)(unsafe.Pointer(&notify[0])))
	x.flush(x.dpy)
}

// noteSelectionClear cancels this drag when GTK loses XdndSelection.
// The event itself is left for GTK. A delivery that already committed
// stays S; only a write that has not committed is answered F.
func (x *mailGTK) noteSelectionClear(ev uintptr) {
	d := x.active
	if d == nil || d.xid == 0 {
		return
	}
	if mailCField[uint64](ev, 32) != uint64(d.xid) || mailCField[uint64](ev, 40) != uint64(x.selAtom) {
		return
	}
	x.cancelDrag(d)
}

func (x *mailGTK) cancelDrag(d *mailGTKDrag) {
	reply := d.noteCancel()
	if d.cancel != nil {
		d.cancel()
	}
	if reply != 0 {
		x.flushReply(d)
	}
}

func (x *mailGTK) destination(d *mailGTKDrag) string {
	var actual uintptr
	var format int32
	var nitems, leftover uintptr
	var data *byte
	status := x.getProperty(x.dpy, d.xid, x.xdsAtom, 0, 2048, 0, 0, &actual, &format, &nitems, &leftover, &data)
	if data != nil {
		defer x.xfree(data)
	}
	if status != 0 || data == nil || actual != x.textAtom || format != 8 || leftover != 0 || nitems == 0 || nitems >= 8192 {
		return ""
	}
	return localMailXDSPath(string(unsafe.Slice(data, nitems)), d.name)
}

func localMailXDSPath(destination, name string) string {
	u, err := url.Parse(destination)
	if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") ||
		u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.ContainsRune(u.Path, 0) || !filepath.IsAbs(u.Path) || filepath.Clean(u.Path) != u.Path || filepath.Base(u.Path) != name {
		return ""
	}
	return u.Path
}

// mailGDKMimeTypes asks GDK to build a content-format list and reads it
// back. No window is required. The names come back unchanged, including
// the exact XdndDirectSave0 atom.
func mailGDKMimeTypes(names []string) ([]string, error) {
	lib, err := purego.Dlopen("libgtk-4.so.1", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	defer purego.Dlclose(lib)
	var newFmt func(**byte, uint32) uintptr
	var getFmt func(uintptr, *uintptr) uintptr
	var unref func(uintptr)
	if !bindMailGTK(lib, []mailGTKBinding{
		{&newFmt, "gdk_content_formats_new"},
		{&getFmt, "gdk_content_formats_get_mime_types"},
		{&unref, "gdk_content_formats_unref"},
	}) {
		return nil, errors.New("gdk content format symbols are missing")
	}
	ptrs := make([]*byte, len(names)+1)
	keep := make([][]byte, len(names))
	for i, name := range names {
		keep[i] = append([]byte(name), 0)
		ptrs[i] = &keep[i][0]
	}
	formats := newFmt(&ptrs[0], uint32(len(names)))
	if formats == 0 {
		return nil, errors.New("gdk_content_formats_new failed")
	}
	defer unref(formats)
	var n uintptr
	arr := getFmt(formats, &n)
	if arr == 0 || int(n) != len(names) {
		return nil, errors.New("gdk returned a different mime count")
	}
	out := make([]string, n)
	for i := uintptr(0); i < n; i++ {
		out[i] = mailCString(mailCField[uintptr](arr, i*unsafe.Sizeof(uintptr(0))))
	}
	return out, nil
}

func mailCString(p uintptr) string {
	if p == 0 {
		return ""
	}
	var b []byte
	for i := uintptr(0); i < 512; i++ {
		c := mailCField[byte](p, i)
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

func (x *mailGTK) finish(result transfer.Result) {
	d := x.active
	if d == nil {
		return
	}
	x.active = nil
	phase := d.deliveryPhase()
	writing := phase == xdsWriting
	// A file that already committed must keep its success reply.
	failed := phase != xdsCommitted && (result.Canceled || result.Err != nil || result.Operation != transfer.Copy)
	if failed {
		x.cancelDrag(d)
	}
	if d.stop != nil {
		d.stop()
	}
	if d.xid != 0 && x.deleteProp != nil {
		x.deleteProp(x.dpy, d.xid, x.xdsAtom)
	}
	if d.drag != 0 {
		if d.handler != 0 && x.disconnect != nil {
			x.disconnect(d.drag, d.handler)
		}
		if x.unref != nil {
			x.unref(d.drag)
		}
		d.drag = 0
	}
	// The writer releases the promise. Waiting here would hold the GTK
	// thread on the same lock the write holds, then still answer success.
	if writing {
		return
	}
	if d.cancel != nil {
		d.cancel()
	}
	if x.kio == nil {
		d.promise.Release()
	} else {
		x.kio.endDrag(d.promise, result)
	}
}
