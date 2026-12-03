package rnp

import (
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
)

// maxPass leaves room for the NUL that rnp's callback buffer requires.
// librnp uses a 256-byte buffer (MAX_PASSWORD_LENGTH).
const maxPass = 255

// inCallback is set only while the password trampoline is on the stack.
// A librnp call from that trampoline would deadlock on the session lock.
var inCallback atomic.Bool

var passCB uintptr

// PassPolicy controls one session's password callback.
// The zero value is the legacy policy: a stored passphrase is offered
// for every context. Mail and the existing decrypt path depend on that.
type PassPolicy int

const (
	// PassPolicyLegacy offers the stored passphrase for any context.
	PassPolicyLegacy PassPolicy = iota
	// PassPolicyObserve never offers a passphrase. It records the
	// fingerprint of a key librnp asks to unlock.
	PassPolicyObserve
	// PassPolicyKey offers the passphrase only for "decrypt" when the
	// key fingerprint is one of the allowed keys. A symmetric request
	// is refused.
	PassPolicyKey
	// PassPolicySymmetric offers the passphrase only for
	// "decrypt (symmetric)" when librnp passes no key.
	PassPolicySymmetric
)

const (
	ctxDecrypt    = "decrypt"
	ctxDecryptSym = "decrypt (symmetric)"
)

type slot struct {
	mu       sync.Mutex
	pass     []byte
	cancel   bool
	calls    int
	tid      int
	lastCtx  string
	policy   PassPolicy
	allow    map[string]struct{}
	askedFP  string
	asked    []string
	symCalls int
	supplied int
}

var (
	slotsMu  sync.Mutex
	slots            = map[uintptr]*slot{}
	nextSlot uintptr = 1
)

func newSlot(pass []byte) (uintptr, error) {
	if len(pass) > maxPass {
		return 0, ErrPass
	}
	slotsMu.Lock()
	defer slotsMu.Unlock()
	id := nextSlot
	nextSlot++
	slots[id] = &slot{pass: append([]byte(nil), pass...)}
	return id, nil
}

func dropSlot(id uintptr) {
	if id == 0 {
		return
	}
	slotsMu.Lock()
	sl := slots[id]
	delete(slots, id)
	slotsMu.Unlock()
	if sl == nil {
		return
	}
	sl.mu.Lock()
	wipe(sl.pass)
	sl.pass = nil
	sl.cancel = true
	sl.mu.Unlock()
}

func slotByID(id uintptr) *slot {
	slotsMu.Lock()
	sl := slots[id]
	slotsMu.Unlock()
	return sl
}

// passCallback is the only rnp_password_cb trampoline.
//
// Constraints, from purego v0.11.1 and rnp.h at v0.18.1:
//   - Arguments are uintptr-sized. Strings and slices are rejected by NewCallback.
//   - The first argument is purego.CDecl so Windows 386 uses cdecl. On
//     amd64 and arm64 Windows the platform convention is a single one;
//     that path was not executed here.
//   - Return type stays uintptr-sized. On Windows purego routes through
//     syscall.NewCallbackCDecl, which rejects non-pointer-sized returns.
//     librnp reads rnp_result_t/_Bool-compatible low byte values 0/1.
//   - app_ctx is an integer slot id. It is not a Go pointer.
//   - key is not stored. rnp destroys that handle when the callback returns.
//   - pgp_context and buf are C pointers used only before return.
//   - purego never frees the trampoline. Closing a session drops the slot.
func passCallback(_ purego.CDecl, _, app, key, pgp, buf, bufLen uintptr) uintptr {
	if inCallback.Swap(true) {
		return 0
	}
	defer inCallback.Store(false)
	sl := slotByID(app)
	if sl == nil {
		return 0
	}
	// The fingerprint is read before the slot lock. keyFprint does not
	// take the session lock and does not re-enter this callback on the
	// success path. The handle is not stored.
	fp := ""
	if key != 0 {
		fp = fingerprintOf(key)
	}
	ctx := readCString(pgp, 64)
	sl.mu.Lock()
	defer sl.mu.Unlock()
	sl.calls++
	sl.tid = currentTID()
	sl.lastCtx = ctx
	switch sl.policy {
	case PassPolicyObserve:
		if ctx == ctxDecrypt && fp != "" {
			sl.noteAsked(fp)
		}
		if ctx == ctxDecryptSym {
			sl.symCalls++
		}
		return 0
	case PassPolicyKey:
		if ctx == ctxDecryptSym || key == 0 {
			if ctx == ctxDecryptSym {
				sl.symCalls++
			}
			return 0
		}
		if ctx != ctxDecrypt {
			return 0
		}
		if _, ok := sl.allow[fp]; !ok {
			return 0
		}
		if fp != "" {
			sl.noteAsked(fp)
		}
	case PassPolicySymmetric:
		if ctx != ctxDecryptSym || key != 0 {
			return 0
		}
		sl.symCalls++
	default:
		// Legacy: one passphrase for whatever librnp asks.
	}
	if sl.cancel || len(sl.pass) == 0 || buf == 0 || uintptr(len(sl.pass))+1 > bufLen {
		return 0
	}
	dst := unsafe.Slice((*byte)(cPtr(buf)), bufLen)
	copy(dst, sl.pass)
	dst[len(sl.pass)] = 0
	for i := len(sl.pass) + 1; i < len(dst); i++ {
		dst[i] = 0
	}
	sl.supplied++
	return 1
}

func fingerprintOf(key uintptr) string {
	if key == 0 || bound.keyFprint == nil {
		return ""
	}
	var p uintptr
	if bound.keyFprint(key, &p) != 0 {
		return ""
	}
	return normalizeFP(takeCStringLimit(p, 128))
}

func takeCStringLimit(p uintptr, max int) string {
	if p == 0 {
		return ""
	}
	s := readCString(p, max)
	if n := uintptr(len(s)); n > 0 && bound.bufClear != nil {
		bound.bufClear(p, n)
	}
	if bound.bufDestroy != nil {
		bound.bufDestroy(p)
	}
	return s
}

func normalizeFP(fp string) string {
	var b strings.Builder
	b.Grow(len(fp))
	for i := 0; i < len(fp); i++ {
		c := fp[i]
		switch {
		case c == ' ' || c == '\t':
			continue
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - ('a' - 'A'))
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// PassProbe is what the callback recorded for this session.
// AskedFP is set only when librnp asked for exactly one key.
// AskedFPs is every decrypt fingerprint asked for, without duplicates.
type PassProbe struct {
	AskedFP  string
	AskedFPs []string
	LastCtx  string
	Calls    int
	SymCalls int
	Supplied int
}

// SetPassPolicy replaces this session's callback policy and passphrase.
// An empty passphrase is kept only for observe and legacy. The caller's
// buffer is not wiped. The key handle is never stored.
func (s *Session) SetPassPolicy(policy PassPolicy, allow []string, pass []byte) error {
	if inCallback.Load() {
		return ErrReenter
	}
	if len(pass) > maxPass {
		return ErrPass
	}
	if policy == PassPolicyLegacy && len(pass) == 0 {
		return ErrPass
	}
	sl := slotByID(s.slot)
	if sl == nil {
		return ErrClosed
	}
	next := make(map[string]struct{}, len(allow))
	for _, fp := range allow {
		fp = normalizeFP(fp)
		if fp == "" {
			continue
		}
		next[fp] = struct{}{}
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	wipe(sl.pass)
	sl.pass = append([]byte(nil), pass...)
	sl.cancel = false
	sl.policy = policy
	sl.allow = next
	sl.askedFP = ""
	sl.asked = nil
	sl.symCalls = 0
	sl.supplied = 0
	sl.calls = 0
	sl.lastCtx = ""
	return nil
}

// ProbePass reads the callback record. It does not lock the session.
func (s *Session) ProbePass() PassProbe {
	sl := slotByID(s.slot)
	if sl == nil {
		return PassProbe{}
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	asked := append([]string(nil), sl.asked...)
	fp := ""
	if len(asked) == 1 {
		fp = asked[0]
	}
	return PassProbe{
		AskedFP:  fp,
		AskedFPs: asked,
		LastCtx:  sl.lastCtx,
		Calls:    sl.calls,
		SymCalls: sl.symCalls,
		Supplied: sl.supplied,
	}
}

// noteAsked records one decrypt fingerprint. The key handle is not stored.
// A repeated ask does not grow the list and does not mark a match.
func (sl *slot) noteAsked(fp string) {
	fp = normalizeFP(fp)
	if fp == "" {
		return
	}
	for _, have := range sl.asked {
		if have == fp {
			return
		}
	}
	sl.asked = append(sl.asked, fp)
	sl.askedFP = fp
}

func readCString(p uintptr, max int) string {
	if p == 0 || max <= 0 {
		return ""
	}
	// The password callback contract is a NUL-terminated C string of at most
	// max bytes. Reading one byte at a time stays inside that buffer. A
	// single slice of max bytes runs past a short Go allocation, which
	// checkptr rejects when the race detector is on.
	buf := make([]byte, 0, 16)
	base := cPtr(p)
	for i := 0; i < max; i++ {
		b := *(*byte)(unsafe.Add(base, i))
		if b == 0 {
			break
		}
		buf = append(buf, b)
	}
	return string(buf)
}
