package rnp

import (
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// mailOutCB is one process-lifetime trampoline for rnp_output_to_callback.
// purego does not release it. The app_ctx is a slot id, not a Go pointer.
var mailOutCB uintptr

var (
	sinksMu  sync.Mutex
	sinks            = map[uintptr]*wipeSink{}
	nextSink uintptr = 1
)

// wipeSink keeps plaintext from librnp and wipes the previous block when
// the slice grows. librnp can still realloc its own ordinary caches; this
// sink cannot see those abandoned blocks.
type wipeSink struct {
	mu   sync.Mutex
	buf  []byte
	max  int
	err  error
	dead bool
}

func newWipeSink(max int) (uintptr, *wipeSink) {
	s := &wipeSink{max: max}
	sinksMu.Lock()
	id := nextSink
	nextSink++
	sinks[id] = s
	sinksMu.Unlock()
	return id, s
}

func sinkByID(id uintptr) *wipeSink {
	sinksMu.Lock()
	s := sinks[id]
	sinksMu.Unlock()
	return s
}

func dropWipeSink(id uintptr) {
	sinksMu.Lock()
	s := sinks[id]
	delete(sinks, id)
	sinksMu.Unlock()
	if s != nil {
		s.clear()
	}
}

func (s *wipeSink) add(p []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead || s.err != nil {
		return false
	}
	if len(p) == 0 {
		return true
	}
	next, err := growAppend(s.buf, p, s.max)
	if err != nil {
		s.buf = nil
		s.err = err
		return false
	}
	s.buf = next
	return true
}

func (s *wipeSink) take() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buf
	s.buf = nil
	s.dead = true
	return b
}

func (s *wipeSink) clear() {
	s.mu.Lock()
	wipe(s.buf)
	s.buf = nil
	s.dead = true
	s.mu.Unlock()
}

// mailOutWrite is rnp_output_writer_t. A false return stops the write.
func mailOutWrite(_ purego.CDecl, app, buf, n uintptr) uintptr {
	if n == 0 {
		return 1
	}
	if buf == 0 || n > uintptr(MailMaxBytes) {
		return 0
	}
	s := sinkByID(app)
	if s == nil {
		return 0
	}
	if s.add(unsafe.Slice((*byte)(cPtr(buf)), n)) {
		return 1
	}
	return 0
}
