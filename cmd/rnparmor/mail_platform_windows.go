//go:build windows && (amd64 || arm64)

package main

import (
	"context"
	"errors"
	"io"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
	"golang.org/x/sys/windows"
)

const (
	mailWinOK             = 0
	mailWinFalse          = 1
	mailWinNotImpl        = 0x80004001
	mailWinNoInterface    = 0x80004002
	mailWinPointer        = 0x80004003
	mailWinFail           = 0x80004005
	mailWinPending        = 0x8000000a
	mailWinOutOfMemory    = 0x8007000e
	mailWinFormatError    = 0x80040064
	mailWinIndexError     = 0x80040068
	mailWinTymedError     = 0x80040069
	mailWinAspectError    = 0x8004006b
	mailWinNoAdvise       = 0x80040003
	mailWinInvalidStream  = 0x80030001
	mailWinReverted       = 0x80030102
	mailWinDrop           = 0x00040100
	mailWinDefaultCursors = 0x00040102
	mailWinHGlobal        = 1
	mailWinIStream        = 4
	mailWinContent        = 1
)

var (
	mailOle32        = windows.NewLazySystemDLL("ole32.dll")
	mailUser32       = windows.NewLazySystemDLL("user32.dll")
	mailKernel32     = windows.NewLazySystemDLL("kernel32.dll")
	mailShell32      = windows.NewLazySystemDLL("shell32.dll")
	mailOleInit      = mailOle32.NewProc("OleInitialize")
	mailOleUninit    = mailOle32.NewProc("OleUninitialize")
	mailDoDragDrop   = mailOle32.NewProc("DoDragDrop")
	mailTaskAlloc    = mailOle32.NewProc("CoTaskMemAlloc")
	mailRegFormat    = mailUser32.NewProc("RegisterClipboardFormatW")
	mailKeyState     = mailUser32.NewProc("GetAsyncKeyState")
	mailUnlockMouse  = mailUser32.NewProc("ReleaseCapture")
	mailGlobalAlloc  = mailKernel32.NewProc("GlobalAlloc")
	mailGlobalFree   = mailKernel32.NewProc("GlobalFree")
	mailGlobalLock   = mailKernel32.NewProc("GlobalLock")
	mailGlobalUnlock = mailKernel32.NewProc("GlobalUnlock")
	mailEnumFormats  = mailShell32.NewProc("SHCreateStdEnumFmtEtc")
)

type mailWinPlatform struct {
	descriptor, contents, inLoop uint16
	active                       bool // main UI thread
}

func newMailPlatform(w *mygo.Window) mailPlatform {
	if w == nil || w.NativeHandle() == 0 {
		return nil
	}
	for _, p := range []*windows.LazyProc{mailOleInit, mailOleUninit, mailDoDragDrop,
		mailTaskAlloc, mailRegFormat, mailKeyState, mailUnlockMouse, mailGlobalAlloc,
		mailGlobalFree, mailGlobalLock, mailGlobalUnlock, mailEnumFormats} {
		if p.Find() != nil {
			return nil
		}
	}
	register := func(name string) uint16 {
		s, _ := windows.UTF16PtrFromString(name)
		n, _, _ := mailRegFormat.Call(uintptr(unsafe.Pointer(s)))
		return uint16(n)
	}
	p := &mailWinPlatform{
		descriptor: register("FileGroupDescriptorW"),
		contents:   register("FileContents"), inLoop: register("InShellDragLoop"),
	}
	if p.descriptor == 0 || p.contents == 0 || p.inLoop == 0 {
		return nil
	}
	return p
}

func (*mailWinPlatform) HoverFiles(ui.Element) ([]string, bool) {
	// MyGo owns the HWND's IDropTarget. Its public hover signal carries
	// formats only. The incoming DROPFILES is still checked on drop.
	return nil, false
}

func (p *mailWinPlatform) BindAttachmentDrag(w *mygo.Window, row ui.Element, source mailDragSource) {
	row.DragDataFrom(func() transfer.Data {
		if p.active {
			return transfer.Data{}
		}
		promise := source.Begin()
		if promise == nil {
			return transfer.Data{}
		}
		p.active = true
		// Leave MyGo's input callback before OLE starts its modal STA
		// message loop. No MyGo drag or CF_HDROP is started.
		go func() {
			ran := false
			mygo.RunOnMain(func() {
				ran = true
				defer func() { p.active = false }()
				button, _, _ := mailKeyState.Call(1) // VK_LBUTTON
				if w.IsDestroyed() || uint16(button)&0x8000 == 0 || promise.Context.Err() != nil {
					promise.Release()
					return
				}
				p.runDrag(source, promise)
			})
			if !ran {
				promise.Release()
			}
		}()
		return transfer.Data{}
	})
}

type mailWinOffer struct {
	platform  *mailWinPlatform
	delivery  *mailNativeDelivery
	ctx       context.Context
	name      string
	size      int64
	asyncMode atomic.Bool
	effect    atomic.Uint32
	report    func(string)
	reported  atomic.Bool
}

func (p *mailWinPlatform) runDrag(source mailDragSource, promise *mailFilePromise) {
	initialized, _, _ := mailOleInit.Call(0)
	if mailWinFailed(initialized) {
		promise.Release()
		source.ReportFailure("drag_failed")
		return
	}
	defer mailOleUninit.Call()
	offer := &mailWinOffer{platform: p, delivery: newMailNativeDelivery(promise),
		ctx: promise.Context, name: source.Name, size: source.Size, report: source.ReportFailure}
	offer.asyncMode.Store(true)
	tables := mailWinTables()
	data := newMailWinCOM(offer, &tables.data[0], &tables.async[0], mailWinData)
	input := newMailWinCOM(offer, &tables.source[0], nil, mailWinSource)
	defer data.release()
	defer input.release()
	mailUnlockMouse.Call()
	var effect uint32
	hr, _, _ := mailDoDragDrop.Call(data.pointer(0), input.pointer(0), mailWinCopy, uintptr(unsafe.Pointer(&effect)))
	success := uint32(hr) == mailWinDrop && effect&mailWinCopy != 0
	offer.delivery.finishDrag(success)
	if mailOLECompletion(uint32(hr), effect) == mailOLEFailed {
		offer.reportFailure()
	}
}

func (o *mailWinOffer) reportFailure() {
	if o.ctx.Err() != nil || o.report == nil || !o.reported.CompareAndSwap(false, true) {
		return
	}
	go mygo.RunOnMain(func() {
		if o.ctx.Err() == nil {
			o.report("drag_failed")
		}
	})
}

func mailWinFailed(hr uintptr) bool { return int32(hr) < 0 }

type mailWinCOMKind uint8

const (
	mailWinData mailWinCOMKind = iota
	mailWinSource
	mailWinStream
)

type mailWinCOM struct {
	header *[2]uintptr
	pin    runtime.Pinner
	refs   atomic.Uint32
	kind   mailWinCOMKind
	offer  *mailWinOffer
	mu     sync.Mutex
	pos    int64
}

var mailWinObjects sync.Map // foreign interface address -> pinned COM object

func newMailWinCOM(offer *mailWinOffer, first, second *uintptr, kind mailWinCOMKind) *mailWinCOM {
	obj := &mailWinCOM{header: new([2]uintptr), offer: offer, kind: kind}
	obj.header[0], obj.header[1] = uintptr(unsafe.Pointer(first)), uintptr(unsafe.Pointer(second))
	obj.pin.Pin(obj.header)
	obj.refs.Store(1)
	mailWinObjects.Store(obj.pointer(0), obj)
	if second != nil {
		mailWinObjects.Store(obj.pointer(1), obj)
	}
	return obj
}

func (o *mailWinCOM) pointer(index int) uintptr { return uintptr(unsafe.Pointer(&o.header[index])) }
func (o *mailWinCOM) add() uintptr              { return uintptr(o.refs.Add(1)) }
func (o *mailWinCOM) release() uintptr {
	left := o.refs.Add(^uint32(0))
	if left == 0 {
		mailWinObjects.Delete(o.pointer(0))
		if o.header[1] != 0 {
			mailWinObjects.Delete(o.pointer(1))
		}
		o.pin.Unpin()
		if o.kind == mailWinData {
			o.offer.delivery.cancel()
		}
	}
	return uintptr(left)
}

func mailWinObject(this uintptr) *mailWinCOM {
	v, _ := mailWinObjects.Load(this)
	return v.(*mailWinCOM)
}

func mailWinNative(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

func mailWinBaseIID(n uint32) windows.GUID {
	return windows.GUID{Data1: n, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
}

var (
	mailIUnknown    = mailWinBaseIID(0)
	mailIDataObject = mailWinBaseIID(0x10e)
	mailIDropSource = mailWinBaseIID(0x121)
	mailIStream     = mailWinBaseIID(0x0c)
	mailISequential = windows.GUID{Data1: 0x0c733a30, Data2: 0x2a1c, Data3: 0x11ce, Data4: [8]byte{0xad, 0xe5, 0, 0xaa, 0, 0x44, 0x77, 0x3d}}
	mailIAsync      = windows.GUID{Data1: 0x3d8b0590, Data2: 0xf691, Data3: 0x11d2, Data4: [8]byte{0x8e, 0xa9, 0, 0x60, 0x97, 0xdf, 0x5b, 0xd4}}
)

func mailWinQuery(this, riid, out uintptr) uintptr {
	if out == 0 || riid == 0 {
		return mailWinPointer
	}
	o := mailWinObject(this)
	value := (*uintptr)(mailWinNative(out))
	*value = 0
	iid := *(*windows.GUID)(mailWinNative(riid))
	switch {
	case iid == mailIUnknown:
		*value = o.pointer(0)
	case o.kind == mailWinData && iid == mailIDataObject:
		*value = o.pointer(0)
	case o.kind == mailWinData && iid == mailIAsync:
		*value = o.pointer(1)
	case o.kind == mailWinSource && iid == mailIDropSource:
		*value = o.pointer(0)
	case o.kind == mailWinStream && (iid == mailISequential || iid == mailIStream):
		*value = o.pointer(0)
	default:
		return mailWinNoInterface
	}
	o.add()
	return mailWinOK
}

type mailWinVTables struct {
	data   [12]uintptr
	async  [8]uintptr
	source [5]uintptr
	stream [14]uintptr
}

var mailWinTableOnce sync.Once
var mailWinTable mailWinVTables

func mailWinTables() *mailWinVTables {
	mailWinTableOnce.Do(initMailWinTables)
	return &mailWinTable
}

func initMailWinTables() {
	table := &mailWinTable
	object := [...]uintptr{
		syscall.NewCallback(mailWinQuery),
		syscall.NewCallback(func(this uintptr) uintptr { return mailWinObject(this).add() }),
		syscall.NewCallback(func(this uintptr) uintptr { return mailWinObject(this).release() }),
	}
	for _, dest := range [][]uintptr{table.data[:], table.async[:], table.source[:], table.stream[:]} {
		copy(dest, object[:])
	}
	copy(table.data[3:], []uintptr{
		syscall.NewCallback(mailWinGetData),
		syscall.NewCallback(func(_, _, _ uintptr) uintptr { return mailWinNotImpl }), // GetDataHere
		syscall.NewCallback(mailWinQueryData),
		syscall.NewCallback(func(_, _, _ uintptr) uintptr { return mailWinNotImpl }),    // GetCanonicalFormatEtc
		syscall.NewCallback(func(_, _, _, _ uintptr) uintptr { return mailWinNotImpl }), // SetData
		syscall.NewCallback(mailWinEnumData),
		syscall.NewCallback(func(_, _, _, _, _ uintptr) uintptr { return mailWinNoAdvise }),
		syscall.NewCallback(func(_, _ uintptr) uintptr { return mailWinNoAdvise }),
		syscall.NewCallback(func(_, _ uintptr) uintptr { return mailWinNoAdvise }),
	})
	copy(table.async[3:], []uintptr{
		syscall.NewCallback(func(this, on uintptr) uintptr {
			mailWinObject(this).offer.asyncMode.Store(uint32(on) != 0)
			return mailWinOK
		}),
		syscall.NewCallback(func(this, out uintptr) uintptr {
			return mailWinBool(out, mailWinObject(this).offer.asyncMode.Load())
		}),
		syscall.NewCallback(func(this, _ uintptr) uintptr {
			if !mailWinObject(this).offer.delivery.beginAsync() {
				return mailWinFail
			}
			return mailWinOK
		}),
		syscall.NewCallback(func(this, out uintptr) uintptr {
			return mailWinBool(out, mailWinObject(this).offer.delivery.inOperation())
		}),
		syscall.NewCallback(func(this, hr, _, effects uintptr) uintptr {
			o := mailWinObject(this).offer
			if o.delivery.finishAsync() && mailOLECompletion(uint32(hr), uint32(effects)) == mailOLEFailed {
				o.reportFailure()
			}
			return mailWinOK
		}),
	})
	copy(table.source[3:], []uintptr{
		syscall.NewCallback(func(this, escape, keys uintptr) uintptr {
			o := mailWinObject(this).offer
			if uint32(escape) != 0 || o.ctx.Err() != nil {
				return mailWinCancel
			}
			if uint32(keys)&1 != 0 { // MK_LBUTTON
				return mailWinOK
			}
			if o.effect.Load()&mailWinCopy == 0 || !o.delivery.acceptDrop() {
				return mailWinCancel
			}
			return mailWinDrop
		}),
		syscall.NewCallback(func(this, effect uintptr) uintptr {
			mailWinObject(this).offer.effect.Store(uint32(effect))
			return mailWinDefaultCursors
		}),
	})
	copy(table.stream[3:], []uintptr{
		syscall.NewCallback(mailWinRead),
		syscall.NewCallback(func(_, _, _, _ uintptr) uintptr { return mailWinInvalidStream }), // Write
		syscall.NewCallback(mailWinSeek),
		syscall.NewCallback(func(_, _ uintptr) uintptr { return mailWinInvalidStream }), // SetSize
		syscall.NewCallback(mailWinCopyTo),
		syscall.NewCallback(func(_, _ uintptr) uintptr { return mailWinOK }),                  // Commit
		syscall.NewCallback(func(_ uintptr) uintptr { return mailWinInvalidStream }),          // Revert
		syscall.NewCallback(func(_, _, _, _ uintptr) uintptr { return mailWinInvalidStream }), // LockRegion
		syscall.NewCallback(func(_, _, _, _ uintptr) uintptr { return mailWinInvalidStream }), // UnlockRegion
		syscall.NewCallback(mailWinStat),
		syscall.NewCallback(mailWinClone),
	})
}

func mailWinBool(out uintptr, yes bool) uintptr {
	if out == 0 {
		return mailWinPointer
	}
	p := (*int32)(mailWinNative(out))
	*p = 0
	if yes {
		*p = 1
	}
	return mailWinOK
}

type mailWinFormat struct {
	format uint16
	device uintptr
	aspect uint32
	index  int32
	tymed  uint32
}

type mailWinMedium struct {
	tymed   uint32
	handle  uintptr
	release uintptr
}

type mailWinDescriptor struct {
	count                      uint32
	flags                      uint32
	class                      windows.GUID
	size, point                [2]int32
	attributes                 uint32
	created, accessed, written [2]uint32
	sizeHigh, sizeLow          uint32
	name                       [260]uint16
}

// 64-bit Windows SDK layout checks, including the leading cItems DWORD.
var (
	_ [596 - unsafe.Sizeof(mailWinDescriptor{})]byte
	_ [unsafe.Sizeof(mailWinDescriptor{}) - 596]byte
	_ [32 - unsafe.Sizeof(mailWinFormat{})]byte
	_ [unsafe.Sizeof(mailWinFormat{}) - 32]byte
	_ [24 - unsafe.Sizeof(mailWinMedium{})]byte
	_ [unsafe.Sizeof(mailWinMedium{}) - 24]byte
)

func mailWinQueryData(this, format uintptr) uintptr {
	if format == 0 {
		return mailWinPointer
	}
	p := mailWinObject(this).offer.platform
	f := (*mailWinFormat)(mailWinNative(format))
	if f.aspect != mailWinContent {
		return mailWinAspectError
	}
	switch f.format {
	case p.descriptor, p.inLoop:
		if f.index != -1 {
			return mailWinIndexError
		}
		if f.tymed&mailWinHGlobal == 0 {
			return mailWinTymedError
		}
	case p.contents:
		if f.index != 0 {
			return mailWinIndexError
		}
		if f.tymed&mailWinIStream == 0 {
			return mailWinTymedError
		}
	default:
		return mailWinFormatError
	}
	return mailWinOK
}

func mailWinGetData(this, format, medium uintptr) uintptr {
	if medium == 0 {
		return mailWinPointer
	}
	m := (*mailWinMedium)(mailWinNative(medium))
	*m = mailWinMedium{}
	if hr := mailWinQueryData(this, format); hr != mailWinOK {
		return hr
	}
	o := mailWinObject(this).offer
	f := (*mailWinFormat)(mailWinNative(format))
	switch f.format {
	case o.platform.contents:
		s := newMailWinCOM(o, &mailWinTables().stream[0], nil, mailWinStream)
		*m = mailWinMedium{tymed: mailWinIStream, handle: s.pointer(0)}
		return mailWinOK
	case o.platform.inLoop:
		o.delivery.mu.Lock()
		dragging := !o.delivery.dropped && !o.delivery.returned
		o.delivery.mu.Unlock()
		return mailWinGlobalMedium(m, 4, func(ptr unsafe.Pointer) {
			if dragging {
				*(*uint32)(ptr) = 1
			}
		})
	default:
		return mailWinGlobalMedium(m, unsafe.Sizeof(mailWinDescriptor{}), func(ptr unsafe.Pointer) {
			entry := (*mailWinDescriptor)(ptr)
			entry.count = 1
			entry.flags = 0x80000044 // FD_UNICODE | FD_FILESIZE | FD_ATTRIBUTES
			entry.attributes = 0x80  // FILE_ATTRIBUTE_NORMAL
			entry.sizeHigh, entry.sizeLow = uint32(uint64(o.size)>>32), uint32(o.size)
			copy(entry.name[:259], utf16.Encode([]rune(o.name)))
		})
	}
}

func mailWinGlobalMedium(m *mailWinMedium, size uintptr, populate func(unsafe.Pointer)) uintptr {
	mem, _, _ := mailGlobalAlloc.Call(0x42, size) // GMEM_MOVEABLE | GMEM_ZEROINIT
	if mem == 0 {
		return mailWinOutOfMemory
	}
	ptr, _, _ := mailGlobalLock.Call(mem)
	if ptr == 0 {
		mailGlobalFree.Call(mem)
		return mailWinOutOfMemory
	}
	populate(mailWinNative(ptr))
	mailGlobalUnlock.Call(mem)
	*m = mailWinMedium{tymed: mailWinHGlobal, handle: mem}
	return mailWinOK
}

func mailWinEnumData(this, direction, out uintptr) uintptr {
	if out == 0 {
		return mailWinPointer
	}
	*(*uintptr)(mailWinNative(out)) = 0
	if uint32(direction) != 1 {
		return mailWinNotImpl
	} // DATADIR_GET
	p := mailWinObject(this).offer.platform
	formats := [...]mailWinFormat{
		{format: p.descriptor, aspect: mailWinContent, index: -1, tymed: mailWinHGlobal},
		{format: p.contents, aspect: mailWinContent, index: 0, tymed: mailWinIStream},
		{format: p.inLoop, aspect: mailWinContent, index: -1, tymed: mailWinHGlobal},
	}
	hr, _, _ := mailEnumFormats.Call(uintptr(len(formats)), uintptr(unsafe.Pointer(&formats[0])), out)
	runtime.KeepAlive(formats)
	return hr
}

func mailWinRead(this, data, size, read uintptr) uintptr {
	if read != 0 {
		*(*uint32)(mailWinNative(read)) = 0
	}
	if data == 0 && uint32(size) != 0 {
		return mailWinPointer
	}
	o := mailWinObject(this)
	n, err := o.read(unsafe.Slice((*byte)(mailWinNative(data)), uint32(size)))
	if read != 0 {
		*(*uint32)(mailWinNative(read)) = uint32(n)
	}
	return mailWinReadResult(err)
}

func (o *mailWinCOM) read(dst []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n, err := o.offer.delivery.readAt(dst, o.pos)
	o.pos += int64(n)
	return n, err
}

func mailWinReadResult(err error) uintptr {
	switch {
	case err == nil:
		return mailWinOK
	case errors.Is(err, io.EOF):
		return mailWinFalse
	case errors.Is(err, errMailDropPending):
		return mailWinPending
	default:
		return mailWinReverted
	}
}

func mailWinSeek(this, move, origin, out uintptr) uintptr {
	o := mailWinObject(this)
	o.mu.Lock()
	defer o.mu.Unlock()
	var base int64
	switch uint32(origin) {
	case 0: // STREAM_SEEK_SET
	case 1:
		base = o.pos
	case 2:
		base = o.offer.size
	default:
		return mailWinInvalidStream
	}
	delta := int64(move)
	if delta < -base || delta > math.MaxInt64-base {
		return mailWinInvalidStream
	}
	o.pos = base + delta
	if out != 0 {
		*(*uint64)(mailWinNative(out)) = uint64(o.pos)
	}
	return mailWinOK
}

func mailWinCopyTo(this, dst, requested, read, written uintptr) uintptr {
	if read != 0 {
		*(*uint64)(mailWinNative(read)) = 0
	}
	if written != 0 {
		*(*uint64)(mailWinNative(written)) = 0
	}
	if dst == 0 {
		return mailWinPointer
	}
	o := mailWinObject(this)
	vtable := *(*uintptr)(mailWinNative(dst))
	nativeWrite := *(*uintptr)(mailWinNative(vtable + 4*unsafe.Sizeof(uintptr(0))))
	var scratch [64 << 10]byte
	defer clear(scratch[:])
	var totalIn, totalOut uint64
	defer func() {
		if read != 0 {
			*(*uint64)(mailWinNative(read)) = totalIn
		}
		if written != 0 {
			*(*uint64)(mailWinNative(written)) = totalOut
		}
	}()
	for totalIn < uint64(requested) {
		count := min(uint64(len(scratch)), uint64(requested)-totalIn)
		n, err := o.read(scratch[:count])
		totalIn += uint64(n)
		if n > 0 {
			var sent uint32
			h, _, _ := syscall.SyscallN(nativeWrite, dst, uintptr(unsafe.Pointer(&scratch[0])), uintptr(n), uintptr(unsafe.Pointer(&sent)))
			totalOut += uint64(sent)
			if mailWinFailed(h) {
				return h
			}
			if int(sent) != n {
				return 0x8003001d
			} // STG_E_WRITEFAULT
		}
		if err != nil {
			return mailWinReadResult(err)
		}
	}
	return mailWinOK
}

type mailWinStatInfo struct {
	name                       uintptr
	kind                       uint32
	size                       uint64
	created, accessed, written [2]uint32
	mode, supportedLocks       uint32
	class                      windows.GUID
	state, reserved            uint32
}

func mailWinStat(this, out, flags uintptr) uintptr {
	if out == 0 {
		return mailWinPointer
	}
	o := mailWinObject(this).offer
	value := (*mailWinStatInfo)(mailWinNative(out))
	*value = mailWinStatInfo{kind: 2, size: uint64(o.size)} // STGTY_STREAM
	if uint32(flags)&1 == 0 {                               // STATFLAG_NONAME
		name, _ := windows.UTF16FromString(o.name)
		ptr, _, _ := mailTaskAlloc.Call(uintptr(len(name) * 2))
		if ptr == 0 {
			return mailWinOutOfMemory
		}
		copy(unsafe.Slice((*uint16)(mailWinNative(ptr)), len(name)), name)
		value.name = ptr
	}
	return mailWinOK
}

func mailWinClone(this, out uintptr) uintptr {
	if out == 0 {
		return mailWinPointer
	}
	u := mailWinObject(this)
	u.mu.Lock()
	pos := u.pos
	u.mu.Unlock()
	v := newMailWinCOM(u.offer, &mailWinTables().stream[0], nil, mailWinStream)
	v.pos = pos
	*(*uintptr)(mailWinNative(out)) = v.pointer(0)
	return mailWinOK
}
