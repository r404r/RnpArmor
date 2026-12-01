//go:build linux && !android && (amd64 || arm64)

package main

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
)

const mailXDSFormat = "XdndDirectSave0"

// MyGo's GTK backend owns the drag gesture and selection. This bridge
// supplies the XDS property handshake missing from DragData.
type mailX11 struct {
	window     uintptr
	xds, text  uintptr
	dragSignal uint32
	hookID     uintptr
	active     *mailX11Drag
	hover      *mailX11HoverAdapter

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
}

type mailGValue struct {
	gType uintptr
	data  [2]uintptr
}

type mailX11Drag struct {
	promise   *mailFilePromise
	name      string
	gdkWindow uintptr
	context   uintptr
	handler   uintptr
	accepted  bool
	stop      func() bool
}

func newMailPlatform(w *mygo.Window) mailPlatform {
	if w == nil || w.NativeHandle() == 0 {
		return nil
	}
	x := &mailX11{window: w.NativeHandle()}
	var atom func(string, int32) uintptr
	var defaultDisplay, x11DisplayType, widgetType func() uintptr
	var isType func(uintptr, uintptr) int32
	var signalLookup func(string, uintptr) uint32
	var addHook mailAddSignalHook
	bindings := []mailGTKBinding{
		{&atom, "gdk_atom_intern"}, {&defaultDisplay, "gdk_display_get_default"},
		{&x11DisplayType, "gdk_x11_display_get_type"}, {&isType, "g_type_check_instance_is_a"},
		{&widgetType, "gtk_widget_get_type"}, {&signalLookup, "g_signal_lookup"},
		{&addHook, "g_signal_add_emission_hook"}, {&x.removeHook, "g_signal_remove_emission_hook"},
		{&x.connectSignal, "g_signal_connect_data"}, {&x.disconnect, "g_signal_handler_disconnect"},
		{&x.getObject, "g_value_get_object"}, {&x.getTopLevel, "gtk_widget_get_toplevel"},
		{&x.dragSource, "gdk_drag_context_get_source_window"}, {&x.ref, "g_object_ref"},
		{&x.unref, "g_object_unref"}, {&x.free, "g_free"},
		{&x.writeProperty, "gdk_property_change"}, {&x.readProperty, "gdk_property_get"},
		{&x.deleteProperty, "gdk_property_delete"},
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
	if display == 0 || isType(display, x11DisplayType()) == 0 {
		return nil
	}
	x.xds, x.text = atom(mailXDSFormat, 0), atom("text/plain", 0)
	x.dragSignal = signalLookup("drag-begin", widgetType())
	if x.dragSignal == 0 || x.xds == 0 || x.text == 0 {
		return nil
	}
	x.onDropPerformed = purego.NewCallback(func(ctx uintptr, _ uint32, _ uintptr) {
		if active := x.active; active != nil && active.context == ctx {
			active.accepted = true
		}
	})
	// The GValue array holds the source widget and its GdkDragContext.
	hook := purego.NewCallback(func(_ uintptr, count uint32, values *mailGValue, _ uintptr) int32 {
		active := x.active
		if active != nil && active.context == 0 && count == 2 && values != nil {
			args := unsafe.Slice(values, count)
			widget := x.getObject(&args[0])
			if widget != 0 && x.getTopLevel(widget) == x.window {
				ctx := x.getObject(&args[1])
				if window := x.dragSource(ctx); window != 0 {
					active.context, active.gdkWindow = x.ref(ctx), x.ref(window)
					active.handler = x.connectSignal(ctx, "drop-performed", x.onDropPerformed, 0, 0, 0)
					name := []byte(active.name)
					x.writeProperty(window, x.xds, x.text, 8, 0, &name[0], int32(len(name)))
				}
			}
		}
		return 1
	})
	x.hookID = addHook(x.dragSignal, 0, hook, 0, 0)
	if x.hookID == 0 {
		return nil
	}
	x.hover = newMailX11Hover(w, x, lib, atom("text/uri-list", 0), widgetType(), signalLookup, addHook)
	w.OnClosed(func() {
		if x.hover != nil {
			x.hover.close()
		}
		x.finish()
		x.removeHook(x.dragSignal, x.hookID)
	})
	return x
}

func (x *mailX11) HoverFiles(ui.Element) ([]string, bool) {
	if x.hover == nil {
		return nil, false
	}
	return x.hover.files()
}

func (x *mailX11) BindAttachmentDrag(w *mygo.Window, row ui.Element, source mailDragSource) {
	var started *mailX11Drag
	row.DragDataFrom(func() transfer.Data {
		if x.active != nil {
			return transfer.Data{}
		}
		promise := source.Begin()
		if promise == nil {
			return transfer.Data{}
		}
		d := &mailX11Drag{promise: promise, name: source.Name}
		x.active, started = d, d
		d.stop = context.AfterFunc(promise.Context, func() {
			mygo.RunOnMain(func() {
				if x.active == d {
					w.CancelDataDrag()
				}
			})
		})
		return transfer.New(transfer.NewItem(transfer.Lazy(mailXDSFormat, func() ([]byte, error) {
			if !d.accepted || d.gdkWindow == 0 || d.promise.Context.Err() != nil {
				return []byte{'F'}, nil
			}
			dir := x.destination(d)
			if dir == "" {
				return []byte{'F'}, nil
			}
			// GTK requires an S/F reply in this callback. Write only
			// to the accepted local destination, with O_EXCL.
			if _, err := d.promise.WriteAtDrop(d.promise.Context, dir); err != nil {
				return []byte{'F'}, nil
			}
			return []byte{'S'}, nil
		})))
	}, transfer.DragOptions{Operations: transfer.Copy, Done: func(transfer.Result) {
		if started != nil && x.active == started {
			x.finish()
		}
	}})
}

func (x *mailX11) destination(d *mailX11Drag) string {
	var format, size int32
	var data *byte
	ok := x.readProperty(d.gdkWindow, x.xds, x.text, 0, 8192, 0, nil, &format, &size, &data)
	if data != nil {
		defer x.free(data)
	}
	if ok == 0 || data == nil || format != 8 || size <= 0 || size >= 8192 {
		return ""
	}
	return localMailXDSDirectory(string(unsafe.Slice(data, size)), d.name)
}

func localMailXDSDirectory(destination, name string) string {
	u, err := url.Parse(destination)
	if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") ||
		u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.ContainsRune(u.Path, 0) || !filepath.IsAbs(u.Path) || filepath.Clean(u.Path) != u.Path || filepath.Base(u.Path) != name {
		return ""
	}
	return filepath.Dir(u.Path)
}

func (x *mailX11) finish() {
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
	if d.context != 0 {
		if d.handler != 0 {
			x.disconnect(d.context, d.handler)
		}
		x.unref(d.context)
	}
	d.promise.Release()
}
