package main

import (
	"strings"
	"unicode/utf8"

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
			submit()
		default:
			return false
		}
		return true
	}
	return false
}

func (s *uiState) viewMailPassphraseField(c *ui.Context, prompt *mailPassphrase) {
	p := &s.mail.pass
	t := c.Theme()
	svc := c.Services()
	placeholder := s.tr("placeholder.unlock_pass")
	selectedFrom := utf8.RuneCount(p.bytes[:min(p.caret, p.anchor)])
	selectedTo := utf8.RuneCount(p.bytes[:max(p.caret, p.anchor)])
	caret := utf8.RuneCount(p.bytes[:p.caret])
	n := utf8.RuneCount(p.bytes)
	width, _ := c.Size()
	const step, edge float32 = 8, 9
	visible := max(1, int((min(500, width-80)-2*edge)/step))
	start := max(0, caret-visible+1)
	visibleCount := min(n-start, visible)
	box := ui.Box(c).FillWidth().Height(36).Radius(6).Background(t.Surface).
		Border(1, t.Border).Clip().Cursor(ui.CursorText).
		Focusable().AutoFocus().Role(ui.RoleTextField).Label(s.mailText("pass_title")).
		Value(strings.Repeat("•", min(n, 256))).
		TextCaret(ui.Rect{X: edge + step*float32(caret-start), Y: 9, W: 1, H: 18})
	if box.Focused() {
		box.Border(1, t.Accent)
	}
	focused := box.Focused()
	box.Draw(func(paint *ui.Painter, r ui.Rect) {
		if n == 0 {
			paint.Text(r.X+edge, r.Y+9, placeholder, 13, t.TextMuted)
		}
		for i := range visibleCount {
			x := r.X + edge + step*float32(i)
			if focused && i+start >= selectedFrom && i+start < selectedTo {
				paint.Fill(ui.Rect{X: x, Y: r.Y + 8, W: step, H: 20}, t.SurfacePressed, 0)
			}
			paint.Fill(ui.Rect{X: x + 2, Y: r.Y + 16, W: 4, H: 4}, t.Text, 2)
		}
		if focused {
			x := r.X + edge + step*float32(caret-start)
			paint.Fill(ui.Rect{X: x, Y: r.Y + 9, W: 1, H: 18}, t.Accent, 0)
		}
	})
	box.HandleInput(func(ev ui.InputEvent) bool {
		if s.mail.prompt != prompt {
			return false
		}
		if ev.Kind == ui.InputPointerDown && ev.Button == 0 {
			if ev.Clicks > 1 {
				p.selectAll()
			} else {
				pos := min(n, start+max(0, int((ev.X-edge+step/2)/step)))
				offset := 0
				for range pos {
					_, size := utf8.DecodeRune(p.bytes[offset:])
					offset += size
				}
				p.move(offset, ev.Mods&ui.Shift != 0)
			}
			// Let MyGo give the field keyboard focus.
			return false
		}
		return p.input(ev, svc.ReadClipboard, func() { s.submitMailPassphrase(prompt) })
	})
}

// viewWipePass edits a passphrase in its own buffer. It does not use
// TextInput, so the secret is not copied into a Go string the widget keeps.
func (s *uiState) viewWipePass(c *ui.Context, p *mailPassphraseInput, placeholder string, shown *bool, focus *string, focusValue string) {
	t := c.Theme()
	svc := c.Services()
	masked := shown == nil || !*shown
	selectedFrom := utf8.RuneCount(p.bytes[:min(p.caret, p.anchor)])
	selectedTo := utf8.RuneCount(p.bytes[:max(p.caret, p.anchor)])
	caret := utf8.RuneCount(p.bytes[:p.caret])
	n := utf8.RuneCount(p.bytes)
	width, _ := c.Size()
	const step, edge float32 = 8, 9
	visible := max(1, int((min(420, width-80)-2*edge)/step))
	start := max(0, caret-visible+1)
	visibleCount := min(n-start, visible)
	ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
		box := ui.Box(c).Grow(1).Height(36).Radius(6).Background(t.Surface).
			Border(1, t.Border).Clip().Cursor(ui.CursorText).
			Focusable().Role(ui.RoleTextField).Label(placeholder).
			Value(strings.Repeat("•", min(n, 256))).
			TextCaret(ui.Rect{X: edge + step*float32(caret-start), Y: 9, W: 1, H: 18})
		if focus != nil {
			box.FocusBind(focus, focusValue)
		}
		if box.Focused() {
			box.Border(1, t.Accent)
		}
		focused := box.Focused()
		box.Draw(func(paint *ui.Painter, r ui.Rect) {
			if n == 0 {
				paint.Text(r.X+edge, r.Y+9, placeholder, 13, t.TextMuted)
				return
			}
			runes := []rune(string(p.bytes))
			for i := range visibleCount {
				x := r.X + edge + step*float32(i)
				if focused && i+start >= selectedFrom && i+start < selectedTo {
					paint.Fill(ui.Rect{X: x, Y: r.Y + 8, W: step, H: 20}, t.SurfacePressed, 0)
				}
				if masked {
					paint.Fill(ui.Rect{X: x + 2, Y: r.Y + 16, W: 4, H: 4}, t.Text, 2)
					continue
				}
				if i+start < len(runes) {
					paint.Text(x, r.Y+9, string(runes[i+start]), 13, t.Text)
				}
			}
			if focused {
				x := r.X + edge + step*float32(caret-start)
				paint.Fill(ui.Rect{X: x, Y: r.Y + 9, W: 1, H: 18}, t.Accent, 0)
			}
		})
		box.HandleInput(func(ev ui.InputEvent) bool {
			if ev.Kind == ui.InputPointerDown && ev.Button == 0 {
				if ev.Clicks > 1 {
					p.selectAll()
				} else {
					pos := min(n, start+max(0, int((ev.X-edge+step/2)/step)))
					offset := 0
					for range pos {
						_, size := utf8.DecodeRune(p.bytes[offset:])
						offset += size
					}
					p.move(offset, ev.Mods&ui.Shift != 0)
				}
				return false
			}
			return p.input(ev, svc.ReadClipboard, nil)
		})
		rnpPassEye(c, shown, s.tr("tip.show_passphrase"), s.tr("tip.hide_passphrase"))
	})
}

func (s *uiState) submitMailPassphrase(prompt *mailPassphrase) {
	if s.mail.prompt == prompt {
		prompt.answer(s.mail.pass.take(), nil)
		s.closeMailPrompt(nil)
		s.invalidateAll()
	}
}
