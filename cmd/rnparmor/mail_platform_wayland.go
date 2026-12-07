//go:build linux && !android && (amd64 || arm64)

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
)

const (
	mailKIOServiceFormat = "application/x-kde-ark-dndextract-service"
	mailKIOPathFormat    = "application/x-kde-ark-dndextract-path"
	mailKIOInterface     = "org.kde.ark.DndExtract"
	mailKIOMethod        = "extractSelectedFilesTo"
	mailKIORoot          = "/org/rnparmor/MailDrop"
)

const mailKIOXML = `<node><interface name="org.kde.ark.DndExtract">
  <method name="extractSelectedFilesTo"><arg name="directory" type="s" direction="in"/></method>
</interface></node>`

// GDBus dispatches the object on the GTK main context. Only the attachment
// writer runs off-thread. The advertised name is the unique session-bus name,
// so this cannot launch or impersonate a service owned by another application.
type mailKIO struct {
	conn, node, iface, pathTarget uintptr
	subtree                       uint32
	service                       string
	onMain                        func(func())
	offer                         *mailKIOOffer
	vtable                        *[11]uintptr // method, get/set property, padding

	unref      func(uintptr)
	unrefNode  func(uintptr)
	register   func(uintptr, string, *[11]uintptr, uint32, uintptr, uintptr, uintptr) uint32
	unregister func(uintptr, uint32) int32
	child      func(uintptr, uintptr) uintptr
	getString  func(uintptr, uintptr) string
	unrefValue func(uintptr)
	reply      func(uintptr, uintptr)
	fail       func(uintptr, string, string)
}

type mailKIOOffer struct {
	promise    *mailFilePromise
	report     func(string)
	path       string
	token      string
	accepted   bool
	published  bool
	invocation uintptr
	cancel     context.CancelFunc
	stop       func() bool
	expiry     *time.Timer
	writeDone  chan struct{}
	writeErr   error
}

func newMailKIO(lib, serviceTarget, pathTarget uintptr) *mailKIO {
	if serviceTarget == 0 || pathTarget == 0 || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return nil
	}
	k := &mailKIO{pathTarget: pathTarget, onMain: mygo.RunOnMain}
	var getBus func(int32, uintptr, uintptr) uintptr
	var getName func(uintptr) string
	var newNode func(string, uintptr) uintptr
	var getInterface func(uintptr, string) uintptr
	var refInterface func(uintptr) uintptr
	var allocate func(uintptr) *[2]uintptr
	var cmp func(*byte, string) int32
	if !bindMailGTK(lib, []mailGTKBinding{
		{&getBus, "g_bus_get_sync"}, {&getName, "g_dbus_connection_get_unique_name"},
		{&newNode, "g_dbus_node_info_new_for_xml"}, {&getInterface, "g_dbus_node_info_lookup_interface"},
		{&k.unref, "g_object_unref"}, {&k.unrefNode, "g_dbus_node_info_unref"},
		{&k.register, "g_dbus_connection_register_subtree"}, {&k.unregister, "g_dbus_connection_unregister_subtree"},
		{&k.child, "g_variant_get_child_value"}, {&k.getString, "g_variant_get_string"},
		{&k.unrefValue, "g_variant_unref"}, {&k.reply, "g_dbus_method_invocation_return_value"},
		{&k.fail, "g_dbus_method_invocation_return_dbus_error"},
		{&cmp, "g_strcmp0"}, {&allocate, "g_malloc0"}, {&refInterface, "g_dbus_interface_info_ref"},
	}) {
		return nil
	}
	k.conn = getBus(2, 0, 0) // G_BUS_TYPE_SESSION
	if k.conn == 0 {
		return nil
	}
	k.service = getName(k.conn)
	k.node = newNode(mailKIOXML, 0)
	if k.node != 0 {
		k.iface = getInterface(k.node, mailKIOInterface)
	}
	if !strings.HasPrefix(k.service, ":") || k.iface == 0 {
		k.close()
		return nil
	}
	method := purego.NewCallback(func(_, _ uintptr, path, _, method *byte, args, invocation, _ uintptr) {
		o := k.offer
		if o == nil || cmp(path, o.path) != 0 || cmp(method, mailKIOMethod) != 0 {
			k.reject(invocation, "This drop is not available.")
			return
		}
		arg := k.child(args, 0)
		dir := k.getString(arg, 0)
		k.unrefValue(arg)
		k.deliver(o, dir, invocation)
	})
	k.vtable = &[11]uintptr{method}
	// Do not enumerate the capability path on a shared session bus. GDBus
	// may dispatch unenumerated children through this flat subtree, but only
	// the child whose random token was sent through the MIME offer exists.
	enumerate := purego.NewCallback(func(_, _, _, _ uintptr) uintptr { return 0 })
	known := func(node *byte) bool {
		o := k.offer
		return node != nil && o != nil && o.published && o.promise.Context.Err() == nil && cmp(node, o.token) == 0
	}
	introspect := purego.NewCallback(func(_, _, _ uintptr, node *byte, _ uintptr) *[2]uintptr {
		if !known(node) {
			return nil
		}
		out := allocate(2 * unsafe.Sizeof(uintptr(0)))
		out[0] = refInterface(k.iface)
		return out
	})
	dispatch := purego.NewCallback(func(_, _, _ uintptr, iface, node *byte, _, _ uintptr) *[11]uintptr {
		if !known(node) || cmp(iface, mailKIOInterface) != 0 {
			return nil
		}
		return k.vtable
	})
	const dispatchToUnenumerated = 1
	table := [11]uintptr{enumerate, introspect, dispatch}
	k.subtree = k.register(k.conn, mailKIORoot, &table, dispatchToUnenumerated, 0, 0, 0)
	if k.subtree == 0 {
		k.close()
		return nil
	}

	return k
}

func (k *mailKIO) begin(p *mailFilePromise, report func(string)) transfer.Data {
	if k.offer != nil || k.conn == 0 {
		return transfer.Data{}
	}
	ctx, cancel := context.WithCancel(p.Context)
	token := "d" + rand.Text()
	offer := &mailKIOOffer{promise: p, report: report, cancel: cancel,
		path: mailKIORoot + "/" + token, token: token}
	k.offer = offer
	offer.stop = context.AfterFunc(ctx, func() {
		k.onMain(func() { k.cancel(offer) })
	})
	return transfer.New(transfer.NewItem(
		transfer.Bytes(mailKIOServiceFormat, []byte(k.service)),
		transfer.Bytes(mailKIOPathFormat, nil),
	))
}

func (k *mailKIO) accept(p *mailFilePromise) {
	if o := k.offer; o != nil && o.promise == p && p.Context.Err() == nil {
		o.accepted = true
	}
}

func (k *mailKIO) path(p *mailFilePromise) string {
	if o := k.offer; o != nil && o.promise == p && o.accepted && p.Context.Err() == nil {
		o.published = true
		return o.path
	}
	return ""
}

func (k *mailKIO) endDrag(p *mailFilePromise, result transfer.Result) {
	o := k.offer
	if o == nil || o.promise != p {
		return
	}
	if (result.Err != nil || result.Operation == transfer.Copy && !o.published) && p.Context.Err() == nil && o.report != nil {
		o.report("drag_failed")
	}
	if result.Operation != transfer.Copy || !o.accepted || !o.published {
		k.cancel(o)
		return
	}
	if o.invocation == 0 {
		// The compositor's finished event and the D-Bus method call do
		// not share an ordering. Keep the one-shot object for the receiver.
		o.expiry = time.AfterFunc(45*time.Second, func() {
			k.onMain(func() { k.finish(o, errMailDropPending) })
		})
	}
}

func (k *mailKIO) deliver(o *mailKIOOffer, dir string, invocation uintptr) {
	if k.offer != o || !o.accepted || !o.published || o.invocation != 0 || o.promise.Context.Err() != nil {
		k.reject(invocation, "This drop is not available.")
		return
	}
	o.invocation = invocation
	if o.expiry != nil {
		o.expiry.Stop()
	}
	dir, valid := mailKIODirectory(dir)
	if !valid {
		k.finish(o, os.ErrInvalid)
		return
	}
	p := o.promise
	if p.set == nil || !p.set.beginWrite() {
		k.finish(o, context.Canceled)
		return
	}
	ctx, cancel := context.WithCancel(p.Context)
	stop := o.cancel
	o.cancel = func() {
		cancel()
		stop()
	}
	o.writeDone = make(chan struct{})
	go func() {
		_, o.writeErr = p.WriteAtDrop(ctx, dir)
		p.Release()
		p.set.writes.Done()
		close(o.writeDone)
		k.onMain(func() { k.finish(o, o.writeErr) })
	}()
}

func mailKIODirectory(dir string) (string, bool) {
	if !filepath.IsAbs(dir) || strings.ContainsRune(dir, 0) {
		return "", false
	}
	// KIO supplies a trailing slash for directory URLs. Keep rejecting paths
	// with noncanonical interior components.
	if dir != "/" {
		dir = strings.TrimSuffix(dir, "/")
	}
	return dir, filepath.Clean(dir) == dir
}

func (k *mailKIO) cancel(o *mailKIOOffer) {
	if k.offer != o {
		return
	}
	o.cancel()
	if o.writeDone == nil {
		k.finish(o, context.Canceled)
	}
}

func (k *mailKIO) finish(o *mailKIOOffer, err error) {
	if k.offer != o {
		return
	}
	k.offer = nil
	if o.expiry != nil {
		o.expiry.Stop()
	}
	o.stop()
	o.cancel()
	o.promise.Release()
	if o.invocation != 0 {
		if err == nil {
			k.reply(o.invocation, 0) // void method result
		} else {
			k.reject(o.invocation, "The attachment could not be saved.")
		}
	}
	if err != nil && !errors.Is(err, context.Canceled) && o.promise.Context.Err() == nil && o.report != nil {
		o.report("drag_failed")
	}
}

func (k *mailKIO) reject(invocation uintptr, message string) {
	k.fail(invocation, "org.rnparmor.MailDrop.Error", message)
}

func (k *mailKIO) close() {
	if o := k.offer; o != nil {
		k.cancel(o)
		if o.writeDone != nil {
			<-o.writeDone
			k.finish(o, o.writeErr)
		}
	}
	if k.subtree != 0 {
		k.unregister(k.conn, k.subtree)
		k.subtree = 0
	}
	if k.node != 0 {
		k.unrefNode(k.node)
		k.node = 0
	}
	if k.conn != 0 {
		k.unref(k.conn)
		k.conn = 0
	}
}
