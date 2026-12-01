//go:build darwin && (amd64 || arm64)

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
)

type mailMacPoint struct{ X, Y float64 }
type mailMacSize struct{ Width, Height float64 }
type mailMacRect struct {
	Origin mailMacPoint
	Size   mailMacSize
}

type mailMacPlatform struct {
	active bool // AppKit main thread
}
type mailMacOffer struct {
	owner    *mailMacPlatform
	delivery *mailDeferredDelivery
	source   mailDragSource
	queue    objc.ID
	ended    bool // AppKit main thread
}

var (
	mailMacOffers  sync.Map // retained Objective-C delegate ID -> active offer
	mailMacKey     byte
	mailMacOnce    sync.Once
	mailMacClass   objc.Class
	mailMacAssoc   func(objc.ID, *byte, objc.ID, uintptr)
	mailMacFrame   func(objc.ID, objc.SEL, mailMacRect, objc.ID)
	mailMacPointOf func(objc.ID, objc.SEL) mailMacPoint
	mailMacLocal   func(objc.ID, objc.SEL, mailMacPoint, objc.ID) mailMacPoint
)

func newMailPlatform(w *mygo.Window) mailPlatform {
	if w == nil || w.NativeHandle() == 0 {
		return nil
	}
	mailMacOnce.Do(initMailMacRuntime)
	if mailMacClass == 0 {
		return nil
	}
	return &mailMacPlatform{}
}

func initMailMacRuntime() {
	if objc.GetClass("NSFilePromiseProvider") == 0 || objc.GetClass("NSFileCoordinator") == 0 {
		return
	}
	objs, err := purego.Dlopen("/usr/lib/libobjc.A.dylib", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return
	}
	defer purego.Dlclose(objs)
	send, err := purego.Dlsym(objs, "objc_msgSend")
	if err != nil {
		return
	}
	assoc, err := purego.Dlsym(objs, "objc_setAssociatedObject")
	if err != nil {
		return
	}
	purego.RegisterFunc(&mailMacAssoc, assoc)
	purego.RegisterFunc(&mailMacFrame, send)
	purego.RegisterFunc(&mailMacPointOf, send)
	purego.RegisterFunc(&mailMacLocal, send)
	dragging := objc.GetProtocol("NSDraggingSource")
	promising := objc.GetProtocol("NSFilePromiseProviderDelegate")
	if dragging == nil || promising == nil {
		return
	}
	method := func(name string, fn any) objc.MethodDef {
		return objc.MethodDef{Cmd: objc.RegisterName(name), Fn: fn}
	}
	mailMacClass, _ = objc.RegisterClass("RnpArmorMailFilePromiseDelegate", objc.GetClass("NSObject"),
		[]*objc.Protocol{dragging, promising}, nil, []objc.MethodDef{
			method("draggingSession:sourceOperationMaskForDraggingContext:", func(self objc.ID, _ objc.SEL, _ objc.ID, _ int) uint {
				if o := mailMacLookup(self); o != nil && o.delivery.ctx.Err() == nil {
					return 1 // NSDragOperationCopy
				}
				return 0
			}),
			method("draggingSession:endedAtPoint:operation:", func(self objc.ID, _ objc.SEL, _ objc.ID, _ mailMacPoint, operation uint) {
				if o := mailMacLookup(self); o != nil {
					o.end(self, operation&1 != 0)
				}
			}),
			method("filePromiseProvider:fileNameForType:", func(self objc.ID, _ objc.SEL, _, _ objc.ID) objc.ID {
				if o := mailMacLookup(self); o != nil {
					return mailMacString(o.source.Name)
				}
				return 0
			}),
			method("operationQueueForFilePromiseProvider:", func(self objc.ID, _ objc.SEL, _ objc.ID) objc.ID {
				if o := mailMacLookup(self); o != nil {
					return o.queue
				}
				return 0
			}),
			method("filePromiseProvider:writePromiseToURL:completionHandler:", func(self objc.ID, _ objc.SEL, _, dest objc.ID, done objc.Block) {
				if o := mailMacLookup(self); o != nil {
					o.receive(dest, done)
				} else {
					mailMacComplete(done, mailMacError(context.Canceled))
				}
			}),
			method("dealloc", func(self objc.ID, sel objc.SEL) {
				if val, ok := mailMacOffers.LoadAndDelete(self); ok {
					o := val.(*mailMacOffer)
					o.delivery.abandon()
					mailMacSend(o.queue, "release")
				}
				self.SendSuper(sel)
			}),
		})
}

func mailMacLookup(id objc.ID) *mailMacOffer {
	v, _ := mailMacOffers.Load(id)
	result, _ := v.(*mailMacOffer)
	return result
}

func mailMacSend(id objc.ID, name string, args ...any) objc.ID {
	return id.Send(objc.RegisterName(name), args...)
}

func mailMacNew(name string) objc.ID {
	return mailMacSend(mailMacSend(objc.ID(objc.GetClass(name)), "alloc"), "init")
}

func mailMacString(s string) objc.ID {
	return mailMacSend(objc.ID(objc.GetClass("NSString")), "stringWithUTF8String:", s)
}

func (*mailMacPlatform) HoverFiles(zone ui.Element) ([]string, bool) {
	// MyGo without the optional metadata patch still supports dropping
	// files. In that build, the UI asks the user to wait for validation.
	if patched, ok := any(zone).(interface{ FileDragPaths() ([]string, bool) }); ok {
		return patched.FileDragPaths()
	}
	return nil, false
}

func (p *mailMacPlatform) BindAttachmentDrag(w *mygo.Window, row ui.Element, source mailDragSource) {
	row.DragDataFrom(func() transfer.Data {
		if p.active {
			return transfer.Data{}
		}
		app := mailMacSend(objc.ID(objc.GetClass("NSApplication")), "sharedApplication")
		event := mailMacSend(app, "currentEvent")
		window := objc.ID(w.NativeHandle())
		eventType := mailMacSend(event, "type")
		if event == 0 || window == 0 || mailMacSend(event, "window") != window || (eventType != 1 && eventType != 6) {
			return transfer.Data{}
		}
		promise := source.Begin()
		if promise == nil {
			return transfer.Data{}
		}
		p.active = true
		mailMacSend(event, "retain")
		go func() {
			ran := false
			mygo.RunOnMain(func() {
				ran = true
				defer mailMacSend(event, "release")
				buttons := mailMacSend(objc.ID(objc.GetClass("NSEvent")), "pressedMouseButtons")
				if buttons&1 == 0 || w.IsDestroyed() || promise.Context.Err() != nil {
					p.active = false
					promise.Release()
					return
				}
				p.start(window, event, source, promise)
			})
			if !ran {
				mailMacSend(event, "release")
				promise.Release()
			}
		}()
		return transfer.Data{}
	})
}

func (p *mailMacPlatform) start(window, event objc.ID, source mailDragSource, promise *mailFilePromise) {
	view := mailMacSend(window, "contentView")
	if view == 0 {
		p.active = false
		promise.Release()
		source.ReportFailure("drag_failed")
		return
	}
	queue := mailMacNew("NSOperationQueue")
	if queue == 0 {
		p.active = false
		promise.Release()
		source.ReportFailure("drag_failed")
		return
	}
	delegate := mailMacSend(mailMacSend(objc.ID(mailMacClass), "alloc"), "init")
	if delegate == 0 {
		mailMacSend(queue, "release")
		p.active = false
		promise.Release()
		source.ReportFailure("drag_failed")
		return
	}
	o := &mailMacOffer{owner: p, delivery: newMailDeferredDelivery(promise), source: source, queue: queue}
	mailMacOffers.Store(delegate, o)
	uti := mailMacString("public.data")
	if ext := strings.TrimPrefix(filepath.Ext(source.Name), "."); ext != "" {
		nativeType := mailMacSend(objc.ID(objc.GetClass("UTType")), "typeWithFilenameExtension:", mailMacString(ext))
		if identifier := mailMacSend(nativeType, "identifier"); identifier != 0 {
			uti = identifier
		}
	}
	provider := mailMacSend(mailMacSend(objc.ID(objc.GetClass("NSFilePromiseProvider")), "alloc"), "initWithFileType:delegate:", uti, delegate)
	if provider == 0 {
		o.end(delegate, false)
		source.ReportFailure("drag_failed")
		return
	}
	defer mailMacSend(provider, "release")
	// NSFilePromiseProvider has a weak delegate. Let the promised item
	// retain it beyond the source session until Finder consumes the promise.
	const objcAssociationRetainNonatomic = 1
	mailMacAssoc(provider, &mailMacKey, delegate, objcAssociationRetainNonatomic)
	item := mailMacSend(mailMacSend(objc.ID(objc.GetClass("NSDraggingItem")), "alloc"), "initWithPasteboardWriter:", provider)
	if item == 0 {
		o.end(delegate, false)
		source.ReportFailure("drag_failed")
		return
	}
	defer mailMacSend(item, "release")
	point := mailMacLocal(view, objc.RegisterName("convertPoint:fromView:"),
		mailMacPointOf(event, objc.RegisterName("locationInWindow")), 0)
	frame := mailMacRect{Origin: mailMacPoint{point.X - 16, point.Y - 16}, Size: mailMacSize{32, 32}}
	icon := mailMacSend(objc.ID(objc.GetClass("NSImage")), "imageNamed:", mailMacString("NSMultipleDocuments"))
	mailMacFrame(item, objc.RegisterName("setDraggingFrame:contents:"), frame, icon)
	items := mailMacSend(objc.ID(objc.GetClass("NSArray")), "arrayWithObject:", item)
	if mailMacSend(view, "beginDraggingSessionWithItems:event:source:", items, event, delegate) == 0 {
		o.end(delegate, false)
		source.ReportFailure("drag_failed")
	}
}

func (o *mailMacOffer) end(delegate objc.ID, success bool) {
	if o.ended {
		return
	}
	o.ended = true
	o.owner.active = false
	if !success {
		o.delivery.abandon()
	} else {
		o.delivery.waitForReceiver(45*time.Second, func() {
			mygo.RunOnMain(func() {
				if o.delivery.promise.Context.Err() == nil {
					o.source.ReportFailure("drag_failed")
				}
			})
		})
	}
	mailMacSend(delegate, "release")
}

func (o *mailMacOffer) receive(dest objc.ID, done objc.Block) {
	// AppKit invokes this callback after the native drop and on the
	// supplied operation queue. No other delegate call can open a file.
	if !o.delivery.begin() {
		mailMacComplete(done, mailMacError(context.Canceled))
		return
	}
	err, nativeErr := o.writeCoordinated(dest)
	canceled := o.delivery.ctx.Err() != nil || errors.Is(err, context.Canceled)
	o.delivery.complete()
	if err != nil && nativeErr == 0 {
		nativeErr = mailMacError(err)
	}
	mailMacComplete(done, nativeErr)
	if nativeErr != 0 && !canceled {
		reason := "drag_failed"
		if errors.Is(err, os.ErrExist) {
			reason = "drag_collision"
		}
		go mygo.RunOnMain(func() { o.source.ReportFailure(reason) })
	}
}

func (o *mailMacOffer) writeCoordinated(dest objc.ID) (error, objc.ID) {
	if !mailMacDestinationIsLocal(dest) {
		return os.ErrInvalid, 0
	}
	coord := mailMacSend(mailMacSend(objc.ID(objc.GetClass("NSFileCoordinator")), "alloc"),
		"initWithFilePresenter:", objc.ID(0))
	if coord == 0 {
		return os.ErrInvalid, 0
	}
	defer mailMacSend(coord, "release")
	var coordinationError objc.ID
	result := error(os.ErrInvalid)
	accessor := objc.NewBlock(func(_ objc.Block, url objc.ID) {
		if mailMacDestinationIsLocal(url) {
			path := objc.Send[string](url, objc.RegisterName("fileSystemRepresentation"))
			result = o.delivery.promise.writeAtExactDrop(o.delivery.ctx, path)
		}
	})
	defer accessor.Release()
	mailMacSend(coord, "coordinateWritingItemAtURL:options:error:byAccessor:", dest, uint(0), &coordinationError, accessor)
	return result, coordinationError
}

func mailMacDestinationIsLocal(dest objc.ID) bool {
	if dest == 0 || mailMacSend(dest, "isFileURL")&0xff == 0 {
		return false
	}
	host := mailMacSend(dest, "host")
	if host == 0 {
		return true
	}
	hostname := objc.Send[string](host, objc.RegisterName("UTF8String"))
	return hostname == "" || strings.EqualFold(hostname, "localhost")
}

func mailMacError(err error) objc.ID {
	code := 512 // NSFileWriteUnknownError
	switch {
	case errors.Is(err, context.Canceled):
		code = 3072 // NSUserCancelledError
	case errors.Is(err, os.ErrExist):
		code = 516 // NSFileWriteFileExistsError
	}
	return mailMacSend(objc.ID(objc.GetClass("NSError")), "errorWithDomain:code:userInfo:",
		mailMacString("NSCocoaErrorDomain"), code, objc.ID(0))
}

type mailMacBlockHeader struct {
	isa             uintptr
	flags, reserved int32
	invoke          uintptr
}

func mailMacComplete(block objc.Block, err objc.ID) {
	if block == 0 {
		return
	}
	// objc.Block.Invoke only knows callbacks created by purego. This
	// callback was created by AppKit, so invoke its documented Blocks ABI.
	addr := uintptr(block)
	header := *(**mailMacBlockHeader)(unsafe.Pointer(&addr))
	var call func(objc.Block, objc.ID)
	purego.RegisterFunc(&call, header.invoke)
	call(block, err)
}
