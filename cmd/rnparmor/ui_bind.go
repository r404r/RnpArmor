package main

import (
	"unsafe"

	"github.com/egoist/mygo/ui"
)

// focusKey names one focus target on a signal. MyGo 1.0 FocusBind panics
// when DynamicOn builds the next tree before the previous element is
// disposed, so targets are recorded here and focused without FocusBind.
type focusKey struct {
	sig   *ui.Signal[string]
	value string
}

// signalCache keeps one signal per stable field address. A view runs once
// in MyGo 1.0, so widgets edit these signals. The matching field is updated
// from the signal, and a later bind pushes a field write back into it.
type signalCache struct {
	m    map[uintptr]any
	pull []func()
	// focus is the element last built for a focus value. focusGen is the
	// mount generation that created focusSeen, so each rebuild arms one
	// watch per signal.
	focus     map[focusKey]ui.Element
	focusSeen map[*ui.Signal[string]]int
	focusGen  int
}

func (c *signalCache) get(p unsafe.Pointer) any {
	if c.m == nil {
		return nil
	}
	return c.m[uintptr(p)]
}

func (c *signalCache) put(p unsafe.Pointer, sig any) {
	if c.m == nil {
		c.m = map[uintptr]any{}
	}
	c.m[uintptr(p)] = sig
}

// bindField returns the signal mirroring p. p must stay allocated: a field
// of uiState, not a loop-local copy. The watch is created on the first bind
// and again after a Dynamic discards the previous one.
func bindField[T comparable](s *uiState, p *T) *ui.Signal[T] {
	if p == nil {
		var zero T
		return ui.NewSignal(zero)
	}
	key := unsafe.Pointer(p)
	var sig *ui.Signal[T]
	if v := s.sigs.get(key); v != nil {
		sig = v.(*ui.Signal[T])
		if sig.Peek() != *p {
			sig.Set(*p)
		}
	} else {
		sig = ui.NewSignal(*p)
		s.sigs.put(key, sig)
		s.sigs.pull = append(s.sigs.pull, func() {
			if sig.Peek() != *p {
				sig.Set(*p)
			}
		})
	}
	// DynamicOn drops watches made inside the view it rebuilds. Arm one
	// on every bind so a field write from the widget survives the next bump.
	ui.Watch(func() T { return sig.Get() }, func(v, _ T) { *p = v })
	return sig
}

func (s *uiState) bindStr(p *string) *ui.Signal[string] { return bindField(s, p) }
func (s *uiState) bindBool(p *bool) *ui.Signal[bool]    { return bindField(s, p) }

func (s *uiState) bindInt(p *int) *ui.Signal[int] {
	if p == nil {
		return ui.NewSignal(0)
	}
	s.ensureStructSignals()
	if p == &s.tab {
		return s.tabSig
	}
	if p == &s.langIdx {
		return s.langSig
	}
	return bindField(s, p)
}
func (s *uiState) bindF32(p *float32) *ui.Signal[float32] {
	return bindField(s, p)
}

// ensureStructSignals creates the tab, language and revision signals the
// root view follows. Call it on the window thread before DynamicOn.
func (s *uiState) ensureStructSignals() {
	if s.uiRev == nil {
		s.uiRev = ui.NewSignal(0)
	}
	if s.tabSig == nil {
		s.tabSig = ui.NewSignal(s.tab)
		ui.Watch(func() int { return s.tabSig.Get() }, func(v, _ int) { s.tab = v })
	}
	if s.langSig == nil {
		s.langSig = ui.NewSignal(s.langIdx)
		ui.Watch(func() int { return s.langSig.Get() }, func(v, _ int) { s.langIdx = v })
	}
}

// structRev is the key of the root view. Language changes rebuild labels.
// The workspace tab is not part of it: rebuilding the tab strip on a tab
// change drops keyboard focus before the arrow key can move. uiRev covers
// every other structural change. Password keystrokes must not change it.
func (s *uiState) structRev() int {
	s.ensureStructSignals()
	return s.uiRev.Get()*1000 + s.langSig.Get()
}

// bumpUI asks every DynamicOn(structRev) view to run again.
func (s *uiState) bumpUI() {
	s.ensureStructSignals()
	s.uiRev.Set(s.uiRev.Peek() + 1)
}

// mountView runs content again when the tab, language or structural
// revision changes. Signals created with bind* survive the rebuild.
func (s *uiState) mountView(content func()) {
	s.ensureStructSignals()
	ui.DynamicOn(s.structRev, func(int) {
		s.inView = true
		s.sigs.focusGen++
		s.sigs.focusSeen = nil
		content()
		s.studioShown = s.studioSnap()
		s.inView = false
	})
}

// installFrameSync copies field writes into their signals at the start of
// each frame. A retained view does not run again, and tests and handlers
// still assign the fields directly.
func (s *uiState) installFrameSync() {
	ui.OnFrame(func(ui.Frame) bool {
		s.pullSignals()
		s.followPreferences()
		// Stay armed so a later frame still copies field writes. A loop
		// that returns false stops for good.
		return true
	})
}

// pullSignals pushes field writes into the signals that mirror them.
func (s *uiState) pullSignals() {
	for _, fn := range s.sigs.pull {
		fn()
	}
	if s.tabSig != nil && s.tabSig.Peek() != s.tab {
		s.tabSig.Set(s.tab)
	}
	if s.langSig != nil && s.langSig.Peek() != s.langIdx {
		s.langSig.Set(s.langIdx)
	}
	if s.inView {
		return
	}
	if snap := s.studioSnap(); snap != s.studioShown {
		s.bumpUI()
	}
}

// followPreferences rebuilds when text size or contrast changes. The
// view reads those while it is built, and MyGo 1.0 does not run it again
// on its own. The first frame only records the settings view() already used.
func (s *uiState) followPreferences() {
	c := ui.Current()
	if c == nil {
		return
	}
	p := c.Preferences()
	if s.prefsReady && p == s.prefsShown {
		return
	}
	s.prefsShown = p
	s.prefsReady = true
	c.SetTheme(rnpLightTheme(p))
	s.bumpUI()
}

// armFocus records el as the element sig focuses when it holds value.
// It does not call FocusBind: a rebuild would bind the same value while
// the previous element is still mounted. also, when set, hears focus
// the way OnFocus does and replaces it, so a caller that already paints
// on focus passes that work here.
func (s *uiState) armFocus(el ui.Element, sig *ui.Signal[string], value string, also func(bool)) ui.Element {
	if sig == nil {
		if also != nil {
			el.OnFocus(also)
		}
		return el
	}
	if s.sigs.focus == nil {
		s.sigs.focus = map[focusKey]ui.Element{}
	}
	s.sigs.focus[focusKey{sig, value}] = el
	if s.sigs.focusSeen == nil {
		s.sigs.focusSeen = map[*ui.Signal[string]]int{}
	}
	if s.sigs.focusSeen[sig] != s.sigs.focusGen {
		s.sigs.focusSeen[sig] = s.sigs.focusGen
		ui.Watch(func() string { return sig.Get() }, func(v, _ string) {
			s.applyNamedFocus(sig, v)
		})
	}
	if sig.Peek() == value {
		el.AutoFocus()
	}
	ui.Watch(func() bool { return el.Focused() }, func(on, _ bool) {
		if !on || !el.Valid() {
			return
		}
		if sig.Peek() != value {
			sig.Set(value)
		}
	})
	if also != nil {
		el.OnFocus(also)
	}
	return el
}

// applyNamedFocus moves the keyboard to the element recorded for v.
func (s *uiState) applyNamedFocus(sig *ui.Signal[string], v string) {
	el, ok := s.sigs.focus[focusKey{sig, v}]
	if !ok || !el.Valid() || el.Focused() {
		return
	}
	el.Focus()
}
