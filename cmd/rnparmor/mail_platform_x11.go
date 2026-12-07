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
// MyGo v1.0.0-beta.4 builds a GTK 4 window. A GTK 3 pointer is a different
// object, so the drag-out symbols below must not see this handle.
const mygoLinuxGTKMajor = 4

// mailGTK3BridgeAllowed is the isolation rule for the X11 Direct Save and
// Wayland KIO bridge. Only a real GTK 3 window may be bound. On this pin
// the answer is no: that drag-out and its hover preflight are an explicit
// regression until a GTK 4 port. MyGo's own OnFileDrop still delivers paths.
func mailGTK3BridgeAllowed(nativeMajor int) bool {
	return nativeMajor == 3
}

// gtkMajorLoaded reports whether this process already mapped libgtk-N.
func gtkMajorLoaded(major int) bool {
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return false
	}
	return bytes.Contains(b, []byte("libgtk-"+strconv.Itoa(major)+".so"))
}

// MyGo owns the GTK drag gesture. This bridge supplies X Direct Save
// on X11 and the KIO directory promise on Wayland.
type mailGTK struct {
	window         uintptr
	xds, text      uintptr
	dragSignal     uint32
	hookID         uintptr
	active         *mailGTKDrag
	hover          *mailGTKHoverAdapter
	kio            *mailKIO
	selectedAction func(uintptr) int32

	getObject       func(*mailGValue) uintptr
	getTopLevel     func(uintptr) uintptr
	dragSource      func(uintptr) uintptr
	ref             func(uintptr) uintptr
	unref           func(uintptr)
	free            func(*byte)
	writeProperty   func(uintptr, uintptr, uintptr, int32, int32, *byte, int32)
	readProperty    func(uintptr, uintptr, uintptr, uintptr, uintptr, int32, *uintptr, *int32, *int32, **byte) int32
	deleteProperty  func(uintptr, uintptr)
	connectSignal   func(uintptr, string, uintptr, uintptr, uintptr, uint32) uintptr
	removeHook      func(uint32, uintptr)
	disconnect      func(uintptr, uintptr)
	onDropPerformed uintptr
	onSelection     uintptr
	selectionTarget func(uintptr) uintptr
	setSelection    func(uintptr, uintptr, int32, *byte, int32)
	mainContext     func() uintptr
	iterate         func(uintptr, int32) int32
	wake            func(uintptr)
}

type mailGValue struct {
	gType uintptr
	data  [2]uintptr
}

type mailGTKDrag struct {
	promise     *mailFilePromise
	name        string
	gdkWindow   uintptr
	context     uintptr
	handler     uintptr
	widget      uintptr
	dataHandler uintptr
	writeDone   chan struct{}
	writeErr    error
	report      func(string)
	accepted    bool
	stop        func() bool
}

func newMailPlatform(w *mygo.Window) mailPlatform {
	if w == nil || w.NativeHandle() == 0 || !mailGTK3BridgeAllowed(mygoLinuxGTKMajor) {
		return nil
	}
	// A second guard: opening libgtk-3.so.0 in a process that already
	// mapped GTK 4 registers GdkDisplayManager again and aborts.
	if gtkMajorLoaded(4) {
		return nil
	}
	x := &mailGTK{window: w.NativeHandle()}
	var atom func(string, int32) uintptr
	var defaultDisplay, widgetType func() uintptr
	var isType func(uintptr, uintptr) int32
	var signalLookup func(string, uintptr) uint32
	var addHook mailAddSignalHook
	bindings := []mailGTKBinding{
		{&atom, "gdk_atom_intern"}, {&defaultDisplay, "gdk_display_get_default"},
		{&isType, "g_type_check_instance_is_a"},
		{&widgetType, "gtk_widget_get_type"}, {&signalLookup, "g_signal_lookup"},
		{&addHook, "g_signal_add_emission_hook"}, {&x.removeHook, "g_signal_remove_emission_hook"},
		{&x.connectSignal, "g_signal_connect_data"}, {&x.disconnect, "g_signal_handler_disconnect"},
		{&x.getObject, "g_value_get_object"}, {&x.getTopLevel, "gtk_widget_get_toplevel"},
		{&x.dragSource, "gdk_drag_context_get_source_window"}, {&x.ref, "g_object_ref"},
		{&x.unref, "g_object_unref"}, {&x.free, "g_free"},
		{&x.writeProperty, "gdk_property_change"}, {&x.readProperty, "gdk_property_get"},
		{&x.deleteProperty, "gdk_property_delete"}, {&x.selectionTarget, "gtk_selection_data_get_target"},
		{&x.setSelection, "gtk_selection_data_set"}, {&x.selectedAction, "gdk_drag_context_get_selected_action"}, {&x.mainContext, "g_main_context_default"},
		{&x.iterate, "g_main_context_iteration"}, {&x.wake, "g_main_context_wakeup"},
	}
	// MyGo loaded GTK when creating the window. Use the same runtime.
	lib, err := purego.Dlopen("libgtk-3.so.0", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil
	}
	defer purego.Dlclose(lib)
	if !bindMailGTK(lib, bindings) {
		return nil
	}
	display := defaultDisplay()
	if display == 0 {
		return nil
	}
	var x11Type, waylandType func() uintptr
	switch {
	case bindMailGTK(lib, []mailGTKBinding{{&x11Type, "gdk_x11_display_get_type"}}) && isType(display, x11Type()) != 0:
		x.xds, x.text = atom(mailXDSFormat, 0), atom("text/plain", 0)
		if x.xds == 0 || x.text == 0 {
			return nil
		}
	case bindMailGTK(lib, []mailGTKBinding{{&waylandType, "gdk_wayland_display_get_type"}}) && isType(display, waylandType()) != 0:
		x.kio = newMailKIO(lib, atom(mailKIOServiceFormat, 0), atom(mailKIOPathFormat, 0))
	default:
		return nil
	}
	x.dragSignal = signalLookup("drag-begin", widgetType())
	if x.dragSignal == 0 {
		if x.kio != nil {
			x.kio.close()
		}
		return nil
	}
	x.onDropPerformed = purego.NewCallback(func(ctx uintptr, _ uint32, _ uintptr) {
		if active := x.active; active != nil && active.context == ctx {
			active.accepted = true
			if x.kio != nil && x.selectedAction(ctx) == 2 { // GDK_ACTION_COPY
				x.kio.accept(active.promise)
			}
		}
	})
	x.onSelection = purego.NewCallback(func(_ uintptr, ctx, selection uintptr, _, _ uint32, _ uintptr) {
		d := x.active
		if d == nil || d.context != ctx || selection == 0 {
			return
		}
		target := x.selectionTarget(selection)
		if x.kio != nil && target == x.kio.pathTarget {
			// GTK has already provided the empty placeholder. Only a fresh
			// selection request after native COPY obtains the capability.
			if path := x.kio.path(d.promise); path != "" {
				data := []byte(path)
				x.setSelection(selection, target, 8, &data[0], int32(len(data)))
			}
			return
		}
		if target != x.xds || x.xds == 0 {
			return
		}
		reply := byte('F')
		if d.accepted && d.gdkWindow != 0 && d.promise.Context.Err() == nil {
			err := x.writeNegotiated(d)
			if err == nil {
				reply = 'S'
			} else if d.report != nil && !errors.Is(err, context.Canceled) {
				msg := "drag_failed"
				if errors.Is(err, os.ErrExist) {
					msg = "drag_collision"
				}
				d.report(msg)
			}
		}
		x.setSelection(selection, x.xds, 8, &reply, 1)
	})
	// The GValue array holds the source widget and its GdkDragContext.
	hook := purego.NewCallback(func(_ uintptr, count uint32, values *mailGValue, _ uintptr) int32 {
		active := x.active
		if active != nil && active.context == 0 && count == 2 && values != nil {
			args := unsafe.Slice(values, count)
			widget := x.getObject(&args[0])
			if widget != 0 && x.getTopLevel(widget) == x.window {
				ctx := x.getObject(&args[1])
				if ctx != 0 {
					active.context = x.ref(ctx)
					active.handler = x.connectSignal(ctx, "drop-performed", x.onDropPerformed, 0, 0, 0)
					active.widget = x.ref(widget)
					active.dataHandler = x.connectSignal(widget, "drag-data-get", x.onSelection, 0, 0, 1)
					if window := x.dragSource(ctx); x.xds != 0 && window != 0 {
						active.gdkWindow = x.ref(window)
						name := []byte(active.name)
						x.writeProperty(window, x.xds, x.text, 8, 0, &name[0], int32(len(name)))
					}
				}
			}
		}
		return 1
	})
	x.hookID = addHook(x.dragSignal, 0, hook, 0, 0)
	if x.hookID == 0 {
		if x.kio != nil {
			x.kio.close()
		}
		return nil
	}
	x.hover = newMailGTKHover(w, x, lib, atom("text/uri-list", 0), widgetType(), signalLookup, addHook)
	w.OnClosed(func() {
		if x.hover != nil {
			x.hover.close()
		}
		x.finish(transfer.Result{Canceled: true})
		if x.kio != nil {
			x.kio.close()
		}
		x.removeHook(x.dragSignal, x.hookID)
	})
	return x
}

func (x *mailGTK) HoverFiles(ui.Element) ([]string, bool) {
	if x.hover == nil {
		return nil, false
	}
	return x.hover.files()
}

func (x *mailGTK) BindAttachmentDrag(w *mygo.Window, row ui.Element, source mailDragSource) {
	if x.xds == 0 && x.kio == nil {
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
			data = transfer.New(transfer.NewItem(transfer.Bytes(mailXDSFormat, []byte{'F'})))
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
	}, transfer.DragOptions{Operations: transfer.Copy, Done: func(result transfer.Result) {
		if started != nil && x.active == started {
			x.finish(result)
		}
	}})
}

// GTK needs the selection reply before its native callback returns. The
// write runs off-thread while the GLib context dispatches UI/cancel events.
func (x *mailGTK) writeNegotiated(d *mailGTKDrag) error {
	main := x.mainContext()
	if d.writeDone == nil {
		path := x.destination(d)
		if path == "" {
			return os.ErrInvalid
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
	var format, size int32
	var data *byte
	ok := x.readProperty(d.gdkWindow, x.xds, x.text, 0, 8192, 0, nil, &format, &size, &data)
	if data != nil {
		defer x.free(data)
	}
	if ok == 0 || data == nil || format != 8 || size <= 0 || size >= 8192 {
		return ""
	}
	return localMailXDSPath(string(unsafe.Slice(data, size)), d.name)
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
	d.stop()
	if d.gdkWindow != 0 {
		x.deleteProperty(d.gdkWindow, x.xds)
		x.unref(d.gdkWindow)
	}
	if d.widget != 0 {
		if d.dataHandler != 0 {
			x.disconnect(d.widget, d.dataHandler)
		}
		x.unref(d.widget)
	}
	if d.context != 0 {
		if d.handler != 0 {
			x.disconnect(d.context, d.handler)
		}
		x.unref(d.context)
	}
	if x.kio == nil {
		d.promise.Release()
	} else {
		x.kio.endDrag(d.promise, result)
	}
}
