//go:build linux && !android && (amd64 || arm64)

package main

import (
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
)

type mailGTKBinding struct {
	target any
	symbol string
}

type mailAddSignalHook func(signal uint32, detail, callback, data, destroy uintptr) uintptr

func bindMailGTK(lib uintptr, bindings []mailGTKBinding) bool {
	for _, binding := range bindings {
		fn, err := purego.Dlsym(lib, binding.symbol)
		if err != nil {
			return false
		}
		purego.RegisterFunc(binding.target, fn)
	}
	return true
}

type mailGTKList struct {
	data       uintptr
	next, prev *mailGTKList
}

type mailX11HoverAdapter struct {
	window *mygo.Window
	x11    *mailX11
	uri    uintptr
	hooks  map[uint32]uintptr
	drag   *mailX11Hover

	getTime     func(*mailGValue) uint32
	getBoxed    func(*mailGValue) uintptr
	getTargets  func(uintptr) *mailGTKList
	requestData func(uintptr, uintptr, uintptr, uint32)
	dataTarget  func(uintptr) uintptr
	dataLen     func(uintptr) int32
	dataBytes   func(uintptr) *byte
}

type mailX11Hover struct {
	widget, context uintptr
	time, request   uint32
	asked, known    bool
	paths           []string
}

func newMailX11Hover(w *mygo.Window, x *mailX11, lib, uri, widgetType uintptr,
	lookup func(string, uintptr) uint32, addHook mailAddSignalHook,
) *mailX11HoverAdapter {
	h := &mailX11HoverAdapter{window: w, x11: x, uri: uri, hooks: make(map[uint32]uintptr)}
	if uri == 0 || !bindMailGTK(lib, []mailGTKBinding{
		{&h.getTime, "g_value_get_uint"},
		{&h.getBoxed, "g_value_get_boxed"},
		{&h.getTargets, "gdk_drag_context_list_targets"},
		{&h.requestData, "gtk_drag_get_data"},
		{&h.dataTarget, "gtk_selection_data_get_target"},
		{&h.dataLen, "gtk_selection_data_get_length"},
		{&h.dataBytes, "gtk_selection_data_get_data"},
	}) {
		return nil
	}
	for _, s := range []struct {
		name   string
		count  uint32
		handle func(uintptr, uintptr, []mailGValue)
	}{
		{"drag-motion", 5, h.motion},
		{"drag-data-received", 7, h.receive},
		{"drag-leave", 3, h.leave},
		{"drag-drop", 5, h.leave},
	} {
		signal := lookup(s.name, widgetType)
		if signal == 0 {
			h.close()
			return nil
		}
		callback := purego.NewCallback(func(_ uintptr, n uint32, values *mailGValue, _ uintptr) int32 {
			if n == s.count && values != nil {
				args := unsafe.Slice(values, n)
				widget := x.getObject(&args[0])
				if widget != 0 && x.getTopLevel(widget) == x.window {
					s.handle(widget, x.getObject(&args[1]), args)
				}
			}
			return 1
		})
		id := addHook(signal, 0, callback, 0, 0)
		if id == 0 {
			h.close()
			return nil
		}
		h.hooks[signal] = id
	}
	return h
}

func (h *mailX11HoverAdapter) motion(widget, ctx uintptr, args []mailGValue) {
	if ctx == 0 {
		return
	}
	if d := h.drag; d != nil && d.context == ctx {
		d.time = h.getTime(&args[4])
		return
	}
	h.clear()
	for target := h.getTargets(ctx); target != nil; target = target.next {
		if target.data == h.uri {
			h.drag = &mailX11Hover{widget: widget, context: h.x11.ref(ctx), time: h.getTime(&args[4])}
			return
		}
	}
}

func (h *mailX11HoverAdapter) files() ([]string, bool) {
	d := h.drag
	if d == nil {
		return nil, false
	}
	if !d.asked {
		d.asked, d.request = true, d.time
		h.requestData(d.widget, d.context, h.uri, d.request)
	}
	return d.paths, d.known
}

func (h *mailX11HoverAdapter) receive(widget, ctx uintptr, args []mailGValue) {
	d := h.drag
	if d == nil || d.widget != widget || d.context != ctx || !d.asked || d.known ||
		h.getTime(&args[6]) != d.request {
		return
	}
	data := h.getBoxed(&args[4])
	if data == 0 || h.dataTarget(data) != h.uri {
		return
	}
	size, raw := h.dataLen(data), h.dataBytes(data)
	if size <= 0 || size > 64<<10 || raw == nil {
		return
	}
	payload := unsafe.Slice(raw, size)
	d.paths, _ = transfer.New(transfer.NewItem(transfer.Bytes(transfer.URIList, payload))).Files()
	d.known = true
	h.window.Invalidate()
}

func (h *mailX11HoverAdapter) leave(_ uintptr, ctx uintptr, _ []mailGValue) {
	if h.drag != nil && h.drag.context == ctx {
		h.clear()
	}
}

func (h *mailX11HoverAdapter) clear() {
	if h.drag != nil {
		h.x11.unref(h.drag.context)
		h.drag = nil
	}
}

func (h *mailX11HoverAdapter) close() {
	h.clear()
	for signal, id := range h.hooks {
		h.x11.removeHook(signal, id)
	}
}
