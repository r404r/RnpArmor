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

// errMailXDSNotReady means the target has not published a file URI yet.
// The selection reply is F and no plaintext file is created.
var errMailXDSNotReady = errors.New("xds destination is not ready")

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
	window     uintptr
	lib        uintptr
	dpy        uintptr
	xdsAtom    uintptr
	selAtom    uintptr
	textAtom   uintptr
	hookSignal uint32
	hookID     uintptr
	active     *mailGTKDrag
	kio        *mailKIO

	dragSurface    func(uintptr) uintptr
	surfaceXID     func(uintptr) uintptr
	xdisplay       func(uintptr) uintptr
	selectedAction func(uintptr) int32
	ref            func(uintptr) uintptr
	unref          func(uintptr)
	connectSignal  func(uintptr, string, uintptr, uintptr, uintptr, uint32) uintptr
	disconnect     func(uintptr, uintptr)
	removeHook     func(uint32, uintptr)
	mainContext    func() uintptr
	iterate        func(uintptr, int32) int32
	wake           func(uintptr)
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
	promise   *mailFilePromise
	name      string
	drag      uintptr
	xid       uintptr
	handler   uintptr
	writeDone chan struct{}
	writeErr  error
	report    func(string)
	accepted  bool
	wrote     bool
	reply     byte
	stop      func() bool
}

// mailXDSDecide is the X Direct Save gate. A preflight (the drop has not
// been accepted) replies F and does not write. A repeated request in the
// same session replies with the earlier result and does not write again.
func mailXDSDecide(accepted, wrote bool, prior byte) (reply byte, write bool) {
	if !accepted {
		return 'F', false
	}
	if wrote {
		if prior == 0 {
			prior = 'S'
		}
		return prior, false
	}
	return 0, true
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
	var signalLookup func(string, uintptr) uint32
	var addHook mailAddSignalHook
	bindings := []mailGTKBinding{
		{&displayDefault, "gdk_display_get_default"},
		{&x11Type, "gdk_x11_display_get_type"},
		{&waylandType, "gdk_wayland_display_get_type"},
		{&isType, "g_type_check_instance_is_a"},
		{&signalLookup, "g_signal_lookup"},
		{&addHook, "g_signal_add_emission_hook"},
		{&x.removeHook, "g_signal_remove_emission_hook"},
		{&x.connectSignal, "g_signal_connect_data"},
		{&x.disconnect, "g_signal_handler_disconnect"},
		{&x.ref, "g_object_ref"},
		{&x.unref, "g_object_unref"},
		{&x.dragSurface, "gdk_drag_get_surface"},
		{&x.surfaceXID, "gdk_x11_surface_get_xid"},
		{&x.xdisplay, "gdk_x11_display_get_xdisplay"},
		{&x.selectedAction, "gdk_drag_get_selected_action"},
		{&x.mainContext, "g_main_context_default"},
		{&x.iterate, "g_main_context_iteration"},
		{&x.wake, "g_main_context_wakeup"},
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
	switch {
	case isType(display, x11Type()) != 0:
		if !x.bindX11(lib, display) {
			purego.Dlclose(lib)
			return nil
		}
		class := mailCField[uintptr](display, 0)
		gtype := mailCField[uintptr](class, 0)
		x.hookSignal = signalLookup("xevent", gtype)
		if x.hookSignal == 0 {
			purego.Dlclose(lib)
			return nil
		}
		x.onXEvent = purego.NewCallback(func(_ uintptr, n uint32, params uintptr, _ uintptr) int32 {
			if n >= 2 && params != 0 {
				ev := mailCField[uintptr](params, 32)
				if ev != 0 && mailCField[int32](ev, 0) == 30 && x.serveXDS(ev) {
					*mailCAt[int32](ev, 0) = 0
				}
			}
			return 1
		})
		x.hookID = addHook(x.hookSignal, 0, x.onXEvent, 0, 0)
		if x.hookID == 0 {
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
		if x.hookID != 0 {
			x.removeHook(x.hookSignal, x.hookID)
			x.hookID = 0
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
		} else {
			// A real MIME so the GTK drag can start. The file bytes are not
			// in it. X Direct Save delivers the attachment after the drop.
			data = transfer.New(transfer.NewItem(transfer.Bytes("application/x-rnparmor-mail-drag", []byte("1"))))
		}
		d := &mailGTKDrag{promise: promise, name: source.Name, report: source.ReportFailure}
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
		Live: func(format transfer.Format) ([]byte, bool, error) {
			if x.kio == nil || string(format) != mailKIOPathFormat {
				return nil, false, nil
			}
			d := x.active
			if d == nil {
				return []byte{}, true, nil
			}
			if path := x.kio.path(d.promise); path != "" {
				return []byte(path), true, nil
			}
			return []byte{}, true, nil
		},
		Native: func(handle uintptr) { x.attach(handle) },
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

func (x *mailGTK) serveXDS(ev uintptr) bool {
	d := x.active
	if d == nil || d.xid == 0 || x.dpy == 0 || x.selectionOwner == nil {
		return false
	}
	selection := mailCField[uint64](ev, 48)
	target := mailCField[uint64](ev, 56)
	if selection != uint64(x.selAtom) || target != uint64(x.xdsAtom) {
		return false
	}
	if x.selectionOwner(x.dpy, x.selAtom) != d.xid {
		return false
	}
	reply, write := mailXDSDecide(d.accepted && d.promise.Context.Err() == nil, d.wrote, d.reply)
	if write {
		err := x.writeNegotiated(d)
		if errors.Is(err, errMailXDSNotReady) {
			reply = 'F'
		} else {
			d.wrote = true
			reply = 'F'
			if err == nil {
				reply = 'S'
			} else if d.report != nil && !errors.Is(err, context.Canceled) {
				msg := "drag_failed"
				if errors.Is(err, os.ErrExist) {
					msg = "drag_collision"
				}
				d.report(msg)
			}
			d.reply = reply
		}
	}
	x.replySelection(ev, reply)
	return true
}

func (x *mailGTK) replySelection(ev uintptr, reply byte) {
	requestor := mailCField[uint64](ev, 40)
	selection := mailCField[uint64](ev, 48)
	target := mailCField[uint64](ev, 56)
	property := mailCField[uint64](ev, 64)
	when := mailCField[uint64](ev, 72)
	if property == 0 {
		property = target
	}
	b := reply
	x.change(x.dpy, uintptr(requestor), uintptr(property), uintptr(target), 8, 0, &b, 1)
	notify := [24]uint64{31, 0, 1, uint64(x.dpy), requestor, selection, target, property, when}
	x.sendEvent(x.dpy, uintptr(requestor), 0, 0, (*byte)(unsafe.Pointer(&notify[0])))
	x.flush(x.dpy)
}

// GTK needs the selection reply before its native callback returns. The
// write runs off-thread while the GLib context dispatches UI and cancel.
func (x *mailGTK) writeNegotiated(d *mailGTKDrag) error {
	main := x.mainContext()
	if d.writeDone == nil {
		path := x.destination(d)
		if path == "" {
			return errMailXDSNotReady
		}
		promise := d.promise
		if promise.set == nil || !promise.set.beginWrite() {
			return context.Canceled
		}
		d.writeDone = make(chan struct{})
		go func() {
			d.writeErr = promise.writeAtExactDrop(promise.Context, path)
			promise.Release()
			promise.set.writes.Done()
			close(d.writeDone)
			x.wake(main)
		}()
	}
	for {
		select {
		case <-d.writeDone:
			return d.writeErr
		default:
			x.iterate(main, 1)
		}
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
	if status != 0 || data == nil || format != 8 || leftover != 0 || nitems == 0 || nitems >= 8192 {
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

func (x *mailGTK) finish(result transfer.Result) {
	d := x.active
	if d == nil {
		return
	}
	x.active = nil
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
	}
	if x.kio == nil {
		d.promise.Release()
	} else {
		x.kio.endDrag(d.promise, result)
	}
}
