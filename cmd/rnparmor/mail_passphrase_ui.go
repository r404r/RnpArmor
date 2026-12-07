package main

import (
	"strings"
	"unicode/utf8"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// The widget keeps only its masked display in MyGo's text layout and does
// not use the ordinary editor, its undo history, or an editable AX value.
// Toolkit and OS input events still supply transient strings.
type mailPassphraseInput struct {
	bytes         []byte
	caret, anchor int // UTF-8 byte offsets
}

func (p *mailPassphraseInput) clear() {
	clear(p.bytes[:cap(p.bytes)])
	*p = mailPassphraseInput{}
}

func (p *mailPassphraseInput) blank() bool {
	for _, b := range p.bytes {
		if b != ' ' && b != '\t' {
			return false
		}
	}
	return true
}

// take transfers the live bytes. Any spare capacity was cleared by edit.
func (p *mailPassphraseInput) take() []byte {
	pass := p.bytes[:len(p.bytes):len(p.bytes)]
	*p = mailPassphraseInput{}
	return pass
}

func (p *mailPassphraseInput) replace(text string) {
	if strings.ContainsAny(text, "\x00\r\n") {
		return
	}
	start, end := min(p.caret, p.anchor), max(p.caret, p.anchor)
	size := start + len(text) + len(p.bytes) - end
	if size > cap(p.bytes) {
		grown := make([]byte, size, max(size, cap(p.bytes)*2))
		copy(grown, p.bytes[:start])
		copy(grown[start+len(text):], p.bytes[end:])
		clear(p.bytes[:cap(p.bytes)])
		p.bytes = grown
	} else {
		buf := p.bytes[:max(size, len(p.bytes))]
		copy(buf[start+len(text):], p.bytes[end:])
		clear(buf[size:])
		p.bytes = buf[:size]
	}
	copy(p.bytes[start:], text)
	p.caret = start + len(text)
	p.anchor = p.caret
}

func (p *mailPassphraseInput) selectAll() {
	p.anchor, p.caret = 0, len(p.bytes)
}

func (p *mailPassphraseInput) previous() int {
	_, size := utf8.DecodeLastRune(p.bytes[:p.caret])
	return p.caret - size
}

func (p *mailPassphraseInput) next() int {
	_, size := utf8.DecodeRune(p.bytes[p.caret:])
	return p.caret + size
}

func (p *mailPassphraseInput) move(to int, extend bool) {
	p.caret = to
	if !extend {
		p.anchor = to
	}
}

func (p *mailPassphraseInput) input(ev ui.InputEvent, clipboard func() string, submit func()) bool {
	switch ev.Kind {
	case ui.InputText:
		p.replace(ev.Text)
		return true
	case ui.InputCompose:
		// The OS can show its candidate window. Its preedit text is not
		// kept in the app. Only a committed InputText becomes part of the key.
		return true
	case ui.InputCommand:
		switch ev.Text {
		case "paste", "pasteAndMatchStyle":
			p.replace(clipboard())
		case "selectAll":
			p.selectAll()
		case "delete":
			p.replace("")
		}
		return true
	case ui.InputKeyDown:
		if ev.Mods&(ui.Ctrl|ui.Super) != 0 {
			switch ev.Key {
			case ui.KeyA:
				p.selectAll()
			case ui.KeyV:
				p.replace(clipboard())
			case ui.KeyC, ui.KeyX, ui.KeyZ, ui.KeyY:
				// The masked field never exports text or records undo.
			default:
				return false
			}
			return true
		}
		extend := ev.Mods&ui.Shift != 0
		switch ev.Key {
		case ui.KeyBackspace:
			if p.anchor == p.caret {
				p.anchor = p.previous()
			}
			p.replace("")
		case ui.KeyDelete:
			if p.anchor == p.caret {
				p.anchor = p.next()
			}
			p.replace("")
		case ui.KeyLeft:
			to := p.previous()
			if !extend && p.anchor != p.caret {
				to = min(p.anchor, p.caret)
			}
			p.move(to, extend)
		case ui.KeyRight:
			to := p.next()
			if !extend && p.anchor != p.caret {
				to = max(p.anchor, p.caret)
			}
			p.move(to, extend)
		case ui.KeyHome:
			p.move(0, extend)
		case ui.KeyEnd:
			p.move(len(p.bytes), extend)
		case ui.KeyEnter:
			if submit != nil {
				submit()
			}
		default:
			return false
		}
		return true
	}
	return false
}

// passInputClient keeps a passphrase in its byte buffer and lets the
// system type into it. NoInputMethod skips composition. Copy and cut are
// swallowed so a masked field never exports the secret.
type passInputClient struct {
	p       *mailPassphraseInput
	clip    func() string
	repaint func()
}

func (c *passInputClient) NoInputMethod() bool { return true }

func (c *passInputClient) TextForRange(r ui.TextInputRange) (string, ui.TextInputRange) {
	s := string(c.p.bytes)
	n := ui.UTF16Len(s)
	if r.Start < 0 {
		r.Start = 0
	}
	if r.End > n {
		r.End = n
	}
	if r.End < r.Start {
		r.End = r.Start
	}
	return s[ui.UTF16ByteOffset(s, r.Start):ui.UTF16ByteOffset(s, r.End)], r
}

func (c *passInputClient) Selection() ui.TextInputSelection {
	s := string(c.p.bytes)
	a := ui.UTF16Len(s[:min(c.p.anchor, len(s))])
	b := ui.UTF16Len(s[:min(c.p.caret, len(s))])
	if a <= b {
		return ui.TextInputSelection{Range: ui.TextInputRange{Start: a, End: b}}
	}
	return ui.TextInputSelection{Range: ui.TextInputRange{Start: b, End: a}, Reversed: true}
}

func (c *passInputClient) MarkedRange() (ui.TextInputRange, bool) {
	return ui.TextInputRange{}, false
}

func (c *passInputClient) ReplaceText(r *ui.TextInputRange, text string) {
	if r != nil {
		s := string(c.p.bytes)
		c.p.anchor = ui.UTF16ByteOffset(s, r.Start)
		c.p.caret = ui.UTF16ByteOffset(s, r.End)
	}
	c.p.replace(text)
	c.touch()
}

func (c *passInputClient) touch() {
	if c.repaint != nil {
		c.repaint()
	}
}

func (c *passInputClient) SetMarkedText(r *ui.TextInputRange, text string, _ ui.TextInputRange) {
	c.ReplaceText(r, text)
}

func (c *passInputClient) UnmarkText() {}

func (c *passInputClient) BoundsForRange(r ui.TextInputRange) (ui.Rect, ui.TextInputRange, bool) {
	s := string(c.p.bytes)
	off := ui.UTF16ByteOffset(s, r.Start)
	runes := utf8.RuneCountInString(s[:off])
	return ui.Rect{X: 9 + 8*float32(runes), Y: 9, W: 1, H: 18}, ui.TextInputRange{Start: r.Start, End: r.Start}, true
}

func (c *passInputClient) IndexForPoint(pt ui.Point) (int, bool) {
	s := string(c.p.bytes)
	n := utf8.RuneCountInString(s)
	pos := min(n, max(0, int((pt.X-9+4)/8)))
	off := 0
	for range pos {
		_, size := utf8.DecodeRune(c.p.bytes[off:])
		off += size
	}
	return ui.UTF16Len(s[:off]), true
}

func (c *passInputClient) Command(name string, run bool) bool {
	switch name {
	case "selectAll":
		if run {
			c.p.selectAll()
			c.touch()
		}
		return true
	case "paste", "pasteAndMatchStyle":
		if run && c.clip != nil {
			c.p.replace(c.clip())
			c.touch()
		}
		return true
	case "delete":
		if run {
			c.p.replace("")
			c.touch()
		}
		return true
	case "copy", "cut", "undo", "redo":
		return true
	default:
		return false
	}
}

func placePassCaret(p *mailPassphraseInput, x float32, clicks int, mods ui.Modifiers, width, room, step, edge float32) {
	n := utf8.RuneCount(p.bytes)
	if clicks > 1 {
		p.selectAll()
		return
	}
	caret := utf8.RuneCount(p.bytes[:min(p.caret, len(p.bytes))])
	visible := max(1, int((min(room, width-80)-2*edge)/step))
	start := max(0, caret-visible+1)
	pos := min(n, start+max(0, int((x-edge+step/2)/step)))
	off := 0
	for range pos {
		_, size := utf8.DecodeRune(p.bytes[off:])
		off += size
	}
	p.move(off, mods&ui.Shift != 0)
}

func paintPassBuffer(paint *ui.Painter, r ui.Rect, p *mailPassphraseInput, width, room, step, edge float32, placeholder string, masked, focused bool) {
	n := utf8.RuneCount(p.bytes)
	if n == 0 {
		paint.Text(ui.ShapeText(placeholder, style.Attr{}, 0), r.X+edge, r.Y+9, style.Palette.TextMuted)
		return
	}
	caret := utf8.RuneCount(p.bytes[:min(p.caret, len(p.bytes))])
	selectedFrom := utf8.RuneCount(p.bytes[:min(p.caret, p.anchor)])
	selectedTo := utf8.RuneCount(p.bytes[:max(p.caret, p.anchor)])
	visible := max(1, int((min(room, width-80)-2*edge)/step))
	start := max(0, caret-visible+1)
	visibleCount := min(n-start, visible)
	runes := []rune(string(p.bytes))
	for i := range visibleCount {
		x := r.X + edge + step*float32(i)
		if focused && i+start >= selectedFrom && i+start < selectedTo {
			paint.Fill(ui.Rect{X: x, Y: r.Y + 8, W: step, H: 20}, style.Palette.SurfacePressed, 0)
		}
		if masked {
			paint.Fill(ui.Rect{X: x + 2, Y: r.Y + 16, W: 4, H: 4}, style.Palette.Text, 2)
			continue
		}
		if i+start < len(runes) {
			paint.Text(ui.ShapeText(string(runes[i+start]), style.Attr{}, 0), x, r.Y+9, style.Palette.Text)
		}
	}
	if focused {
		x := r.X + edge + step*float32(caret-start)
		paint.Fill(ui.Rect{X: x, Y: r.Y + 9, W: 1, H: 18}, style.Palette.Accent, 0)
	}
}

func (s *uiState) viewMailPassphraseField(prompt *mailPassphrase) {
	c := ui.Current()
	p := &s.mail.pass
	placeholder := s.tr("placeholder.unlock_pass")
	const step, edge float32 = 8, 9
	focused := false
	var box ui.Element
	client := &passInputClient{p: p, clip: func() string { return c.Clipboard().Text() }, repaint: func() {
		if box.Valid() {
			box.Repaint()
		}
	}}
	box = ui.Box().Style(
		style.Width(style.Fill), style.Height(36), style.Radius(6),
		style.Background(style.Palette.Surface), style.BorderWidth(1), style.BorderColor(style.Palette.Border),
		style.Overflow(style.Clip), style.Cursor(style.CursorText),
		style.Focused(style.BorderColor(style.Palette.Accent)),
	).Focusable().AutoFocus().Role(ui.RoleTextField).Label(s.mailText("pass_title")).
		Value(func() string { return strings.Repeat("•", min(utf8.RuneCount(p.bytes), 256)) }).
		TextInputClient(client)
	box.OnFocus(func(in bool) {
		focused = in
		box.Repaint()
	})
	box.Draw(func(paint *ui.Painter, r ui.Rect) {
		paintPassBuffer(paint, r, p, c.Size().Peek().Width, 500, step, edge, placeholder, true, focused)
	})
	box.OnPointer(func(ev ui.PointerEvent) {
		if ev.Kind != ui.PointerPress || ev.Button != 0 || s.mail.prompt != prompt {
			return
		}
		placePassCaret(p, ev.X, ev.Clicks, ev.Mods, c.Size().Get().Width, 500, step, edge)
		box.Repaint()
	})
	box.OnKey(func(ev ui.KeyEvent) bool {
		if s.mail.prompt != prompt || ev.Mods&(ui.Ctrl|ui.Super) != 0 {
			return false
		}
		took := p.input(ui.InputEvent{Kind: ui.InputKeyDown, Key: ev.Key, Mods: ev.Mods}, nil, func() {
			s.submitMailPassphrase(prompt)
		})
		if took {
			box.Repaint()
		}
		return took
	})
}

// viewWipePass edits a passphrase in its own buffer. It does not use
// TextInput, so the secret is not copied into a Go string the widget keeps.
func (s *uiState) viewWipePass(p *mailPassphraseInput, placeholder string, shown *bool, focus *string, focusValue string) {
	c := ui.Current()
	const step, edge float32 = 8, 9
	var showSig *ui.Signal[bool]
	if shown != nil {
		showSig = s.bindBool(shown)
	}
	focused := false
	var box ui.Element
	if s.passRev == nil {
		s.passRev = ui.NewSignal(0)
	}
	rev := s.passRev
	client := &passInputClient{p: p, clip: func() string { return c.Clipboard().Text() }, repaint: func() {
		if box.Valid() {
			box.Repaint()
		}
		rev.Set(rev.Peek() + 1)
	}}
	ui.Row().Style(style.Gap(6), style.Align(style.Center)).Children(func() {
		box = ui.Box().Style(
			style.Grow(1), style.Height(36), style.Radius(6),
			style.Background(style.Palette.Surface), style.BorderWidth(1), style.BorderColor(style.Palette.Border),
			style.Overflow(style.Clip), style.Cursor(style.CursorText),
			style.Focused(style.BorderColor(style.Palette.Accent)),
		).Focusable().Role(ui.RoleTextField).Label(placeholder).
			Value(func() string {
				n := utf8.RuneCount(p.bytes)
				if showSig != nil && showSig.Peek() {
					return string(p.bytes)
				}
				return strings.Repeat("•", min(n, 256))
			}).TextInputClient(client)
		if focus != nil {
			s.armFocus(box, s.bindStr(focus), focusValue, func(in bool) {
				focused = in
				box.Repaint()
			})
		} else {
			box.OnFocus(func(in bool) {
				focused = in
				box.Repaint()
			})
		}
		box.Draw(func(paint *ui.Painter, r ui.Rect) {
			masked := showSig == nil || !showSig.Peek()
			paintPassBuffer(paint, r, p, c.Size().Peek().Width, 420, step, edge, placeholder, masked, focused)
		})
		box.OnPointer(func(ev ui.PointerEvent) {
			if ev.Kind != ui.PointerPress || ev.Button != 0 {
				return
			}
			placePassCaret(p, ev.X, ev.Clicks, ev.Mods, c.Size().Get().Width, 420, step, edge)
			box.Repaint()
		})
		box.OnKey(func(ev ui.KeyEvent) bool {
			if ev.Mods&(ui.Ctrl|ui.Super) != 0 {
				return false
			}
			took := p.input(ui.InputEvent{Kind: ui.InputKeyDown, Key: ev.Key, Mods: ev.Mods}, nil, nil)
			if took {
				box.Repaint()
			}
			return took
		})
		if showSig != nil {
			ui.Watch(func() bool { return showSig.Get() }, func(bool, bool) { box.Repaint() })
			rnpPassEye(showSig, s.tr("tip.show_passphrase"), s.tr("tip.hide_passphrase"))
		}
	})
}

func (s *uiState) submitMailPassphrase(prompt *mailPassphrase) {
	if s.mail.prompt == prompt {
		prompt.answer(s.mail.pass.take(), nil)
		s.closeMailPrompt(nil)
		s.invalidateAll()
	}
}
