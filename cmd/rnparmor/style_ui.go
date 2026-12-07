package main

import (
	"runtime"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/glass"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

const (
	rnpBtnSecondary = "secondary"
	rnpBtnPrimary   = "primary"
	rnpBtnDanger    = "danger"
)

// passEyeIcon and passEyeOffIcon are 24px strokes in currentColor so they
// stay sharp on a high-DPI display and follow the button text color.
var (
	passEyeIcon    = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>`))
	passEyeOffIcon = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18"/><path d="M10.58 10.58A3 3 0 0 0 13.42 13.42"/><path d="M9.88 5.09A10.9 10.9 0 0 1 12 5c6.5 0 10 7 10 7a18.4 18.4 0 0 1-3.17 4.15"/><path d="M6.11 6.11C3.6 7.86 2 12 2 12s3.5 7 10 7a11 11 0 0 0 4.13-.78"/></svg>`))
)

// rnpFace is the painted look of one restrained raised button.
type rnpFace struct {
	From, To        style.Color
	Border, Text    style.Color
	Shadow          style.Color
	ShadowY         float32
	ShadowBlur      float32
	Highlight, Fold style.Color
}

// useIntegratedMenuBar reports whether the window draws the File,
// Workspace, Language and Help menus itself. macOS keeps the system
// menu bar. Windows 11 Mica has no native menu bar, and Linux keeps
// the window manager's title buttons, so both draw this bar.
func useIntegratedMenuBar(goos string) bool {
	return goos != "darwin"
}

// mainWindowOptions is the main window chrome for goos.
// Windows hides the title bar and uses Mica. Linux and macOS keep the
// ordinary title bar so window buttons stay with the window manager.
func mainWindowOptions(goos string) mygo.WindowOptions {
	opts := mygo.WindowOptions{
		Title:         "RnpArmor",
		Width:         1120,
		Height:        780,
		TitleBarStyle: mygo.TitleBarDefault,
	}
	if goos == "windows" {
		opts.TitleBarStyle = mygo.TitleBarHidden
		opts.TitleBarHeight = 40
		opts.Vibrancy = mygo.VibrancyMica
	}
	return opts
}

// canvasColor is the cool gray behind cards when the window has no Mica.
func canvasColor() style.Color { return style.Hex("#edf1f7") }

// rnpLightTheme is the only appearance: a light theme that still follows
// high contrast, text size and an accent the desktop actually set.
func rnpLightTheme(p ui.Preferences) *ui.Theme {
	t := ui.LightTheme()
	t.Background = canvasColor()
	t.Surface = style.Hex("#ffffff")
	t.SurfaceHover = style.Hex("#f3f6fb")
	t.SurfacePressed = style.Hex("#e7edf5")
	t.Border = style.Hex("#d8dfe9")
	t.Radius = 8
	t.Dark = false
	return t.WithPreferences(p)
}

// prepareSurface applies the light theme, drawn menus, and the canvas.
// A Mica window stays transparent so the material shows through.
func prepareSurface() {
	c := ui.Current()
	c.SetMenuPresentation(ui.PopoverMenus)
	c.SetTheme(rnpLightTheme(c.Preferences()))
	ui.Dynamic(func() {
		if c.Vibrancy().Get() {
			c.Root().Style(style.Background(style.Transparent))
			return
		}
		c.Root().Style(style.Background(canvasColor()))
	})
}

// rnpCard is a white raised panel on the canvas.
func rnpCard() ui.Element {
	return ui.Column().Style(style.Radius(10), style.BorderWidth(1), style.BorderColor(style.Hex("#d8dfe9")), style.Background(style.Hex("#ffffff")), style.Shadow(style.BoxShadow{X: 0, Y: 2, Blur: 8, Spread: 0, Color: style.RGBA(15, 23, 42, 0.07)}))
}

func rnpButton(label string) ui.Element {
	return paintRnpButton(label, rnpBtnSecondary, false)
}

// rnpDensePad is the padding of a button on a row that has to fit the
// 800-wide keys page. MyGo 1.0 faces are wider than 0.10, and the old
// 6,14 padding pushed the last detail action below the card.
func rnpDensePad(el ui.Element) ui.Element {
	return el.Style(style.Padding(4, 8))
}

// rnpPassEye is the show/hide control beside a passphrase field.
// shown false draws the open eye (Show). shown true draws the slashed eye (Hide).
func rnpPassEye(shown *ui.Signal[bool], showLabel, hideLabel string) ui.Element {
	b := ui.ButtonBase().Style(rnpButtonAttrs(rnpBtnSecondary, 4, 6, false)...)
	label := func() string {
		if shown != nil && shown.Get() {
			return hideLabel
		}
		return showLabel
	}
	b.Tooltip(label).Label(label)
	b.Children(func() {
		ui.Dynamic(func() {
			icon := passEyeIcon
			if shown != nil && shown.Get() {
				icon = passEyeOffIcon
			}
			ui.Icon(icon).Style(style.FontSize(16))
		})
	})
	b.OnClick(func() {
		if shown == nil {
			return
		}
		shown.Set(!shown.Peek())
	})
	return b
}

// flipPassVisible toggles a passphrase show flag. A nil pointer is a no-op.
func flipPassVisible(shown *bool) {
	if shown == nil {
		return
	}
	*shown = !*shown
}

func rnpPrimaryButton(label string) ui.Element {
	return paintRnpButton(label, rnpBtnPrimary, false)
}

func rnpDangerButton(label string) ui.Element {
	return paintRnpButton(label, rnpBtnDanger, false)
}

// rnpWrapButton is a full-width button whose label wraps on a narrow window.
func rnpWrapButton(label string, primary bool) ui.Element {
	kind := rnpBtnSecondary
	if primary {
		kind = rnpBtnPrimary
	}
	return paintRnpButton(label, kind, true)
}

func faceShadow(face rnpFace) style.BoxShadow {
	return style.BoxShadow{X: 0, Y: face.ShadowY, Blur: face.ShadowBlur, Spread: 0, Color: face.Shadow}
}

func rnpButtonAttrs(kind string, padY, padX float32, wrap bool) []style.Attr {
	rest := rnpButtonFace(kind, false, false)
	hover := rnpButtonFace(kind, true, false)
	pressed := rnpButtonFace(kind, false, true)
	attrs := []style.Attr{
		style.Padding(padY, padX),
		style.Gap(6),
		style.Radius(7),
		style.Cursor(style.CursorPointer),
		style.Background(rest.To),
		style.BorderWidth(1),
		style.BorderColor(rest.Border),
		style.TextColor(rest.Text),
		style.Shadow(faceShadow(rest)),
		style.Hover(
			style.Background(hover.To),
			style.BorderColor(hover.Border),
			style.TextColor(hover.Text),
			style.Shadow(faceShadow(hover)),
		),
		style.Pressed(
			style.Background(pressed.To),
			style.BorderColor(pressed.Border),
			style.TextColor(pressed.Text),
			style.Shadow(faceShadow(pressed)),
			style.Translate(0, 1),
		),
	}
	if wrap {
		attrs = append(attrs, style.MinWidth(0))
	}
	return attrs
}

func paintRnpButton(label, kind string, wrap bool) ui.Element {
	rest := rnpButtonFace(kind, false, false)
	b := ui.ButtonBase().Style(rnpButtonAttrs(kind, 6, 14, wrap)...)
	b.DrawOver(func(p *ui.Painter, r ui.Rect) {
		if r.W < 4 || r.H < 4 {
			return
		}
		p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + 1, W: r.W - 2, H: 1}, rest.Highlight, 0)
		p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + r.H - 2, W: r.W - 2, H: 1}, rest.Fold, 0)
	})
	if label != "" {
		b.Children(func() {
			text := ui.Text(label)
			if wrap {
				text.Style(style.Width(style.Fill), style.MinWidth(0))
			} else {
				text.Style(style.SingleLine(true))
			}
		})
	}
	return b
}

// rnpButtonFace is the vertical gradient, hairline and shadow for kind.
// Hover lifts the color and the shadow. Press darkens and the caller
// shifts the button down by one DIP.
func rnpButtonFace(kind string, hovered, pressed bool) rnpFace {
	switch kind {
	case rnpBtnPrimary:
		return primaryFace(hovered, pressed)
	case rnpBtnDanger:
		return dangerFace(hovered, pressed)
	default:
		return secondaryFace(hovered, pressed)
	}
}

func secondaryFace(hovered, pressed bool) rnpFace {
	face := rnpFace{
		From: style.Hex("#ffffff"), To: style.Hex("#f3f6fb"),
		Border: style.Hex("#d5dde8"), Text: style.Hex("#1e293b"),
		Shadow: style.RGBA(15, 23, 42, 0.10), ShadowY: 1, ShadowBlur: 3,
		Highlight: style.RGBA(255, 255, 255, 0.85), Fold: style.RGBA(15, 23, 42, 0.08),
	}
	if pressed {
		face.From, face.To = style.Hex("#e8eef6"), style.Hex("#dde5f0")
		face.Shadow = style.RGBA(15, 23, 42, 0.08)
		face.ShadowY, face.ShadowBlur = 1, 2
		return face
	}
	if hovered {
		face.From, face.To = style.Hex("#ffffff"), style.Hex("#f8fafc")
		face.Shadow = style.RGBA(15, 23, 42, 0.16)
		face.ShadowY, face.ShadowBlur = 2, 6
	}
	return face
}

func primaryFace(hovered, pressed bool) rnpFace {
	face := rnpFace{
		From: style.Hex("#3b82f6"), To: style.Hex("#1d4ed8"),
		Border: style.Hex("#1e3a8a"), Text: style.Hex("#ffffff"),
		Shadow: style.RGBA(37, 99, 235, 0.28), ShadowY: 2, ShadowBlur: 6,
		Highlight: style.RGBA(255, 255, 255, 0.35), Fold: style.RGBA(15, 23, 42, 0.22),
	}
	if pressed {
		face.From, face.To = style.Hex("#1d4ed8"), style.Hex("#1e3a8a")
		face.ShadowY, face.ShadowBlur = 1, 3
		return face
	}
	if hovered {
		face.From, face.To = style.Hex("#60a5fa"), style.Hex("#2563eb")
		face.Shadow = style.RGBA(37, 99, 235, 0.36)
		face.ShadowY, face.ShadowBlur = 3, 10
	}
	return face
}

func dangerFace(hovered, pressed bool) rnpFace {
	face := rnpFace{
		From: style.Hex("#fff8f8"), To: style.Hex("#ffe8ea"),
		Border: style.Hex("#fecdd3"), Text: style.Hex("#9f1239"),
		Shadow: style.RGBA(159, 18, 57, 0.12), ShadowY: 1, ShadowBlur: 3,
		Highlight: style.RGBA(255, 255, 255, 0.80), Fold: style.RGBA(159, 18, 57, 0.12),
	}
	if pressed {
		face.From, face.To = style.Hex("#ffe4e6"), style.Hex("#fecdd3")
		face.ShadowY, face.ShadowBlur = 1, 2
		return face
	}
	if hovered {
		face.From, face.To = style.Hex("#ffffff"), style.Hex("#fff1f2")
		face.Shadow = style.RGBA(159, 18, 57, 0.18)
		face.ShadowY, face.ShadowBlur = 2, 6
	}
	return face
}

func menuGlass() glass.Glass {
	return glass.Glass{
		Style:   glass.Regular,
		Tint:    style.RGBA(255, 255, 255, 0.72),
		Clarity: 0.25,
	}
}

func menuPopoverOptions() ui.PopoverMenuButtonOptions {
	return ui.PopoverMenuButtonOptions{
		Panel: style.Of(
			style.Radius(10),
			style.BorderWidth(1),
			style.BorderColor(style.RGBA(15, 23, 42, 0.12)),
			style.Background(style.RGBA(255, 255, 255, 0.92)),
			style.Shadow(style.BoxShadow{X: 0, Y: 10, Blur: 28, Spread: 0, Color: style.RGBA(15, 23, 42, 0.20)}),
		),
		Item: style.Radius(6),
	}
}

func (s *uiState) viewIntegratedMenuBar() {
	c := ui.Current()
	if !useIntegratedMenuBar(runtime.GOOS) {
		return
	}
	ui.Dynamic(func() {
		bar := c.TitleBar().Get()
		h := float32(40)
		if bar.Height > h {
			h = bar.Height
		}
		ui.Row().Style(style.NoShrink(true), style.Height(h), style.Padding(0, bar.Right, 0, bar.Left), style.Gap(2), style.Align(style.Center), style.Background(style.RGBA(255, 255, 255, 0.62)), style.BorderColor(style.Hex("#d8dfe9")), style.BorderWidth(0, 0, 1, 0)).
			Children(func() {
				ui.Row().Style(style.NoShrink(true), style.Gap(8), style.Align(style.Center), style.Padding(0, 10)).DragWindow().Children(func() {
					ui.Text(s.tr("title.app")).Style(style.FontWeight(style.Bold), style.SingleLine(true))
				})
				s.menuBarButton(s.tr("menu.file"), s.menuFile)
				s.menuBarButton(s.tr("menu.workspace"), s.menuWorkspace)
				s.menuBarButton(s.tr("menu.language"), s.menuLanguage)
				s.menuBarButton(s.tr("menu.help"), s.menuHelp)
				ui.Box().Style(style.Grow(1), style.Height(h)).DragWindow()
			})
	})
}

func (s *uiState) menuBarButton(label string, build func(*ui.Menu)) {
	b := ui.PopoverMenuButton(label, build, menuPopoverOptions())
	b.Style(
		style.Background(style.RGBA(255, 255, 255, 0.35)),
		style.Padding(4, 10),
		style.Radius(6),
		style.Cursor(style.CursorPointer),
		style.BorderWidth(1),
		style.BorderColor(style.RGBA(15, 23, 42, 0.08)),
		style.Hover(style.Background(style.RGBA(255, 255, 255, 0.88))),
		style.Pressed(style.Background(style.RGBA(226, 232, 240, 0.92))),
	)
}

func (s *uiState) menuFile(m *ui.Menu) {
	m.Item(s.tr("btn.choose_folder")).OnClick(s.chooseWorkspace)
	m.Item(s.tr("btn.open_session")).OnClick(func() { s.run("action.open_session", s.openSession) })
	m.Item(s.tr("btn.load_keyring")).OnClick(func() { s.run("action.load_keyring", s.loadKeyring) })
	m.Item(s.tr("btn.save_keyring")).OnClick(func() { s.run("action.save_keyring", s.saveKeyring) })
	m.Separator()
	m.Item(s.tr("menu.file.quit")).OnClick(s.requestQuit)
}

func (s *uiState) menuWorkspace(m *ui.Menu) {
	items := []struct {
		key string
		tab int
	}{
		{key: "menu.workspace.keys", tab: 0},
		{key: "menu.workspace.text", tab: 1},
		{key: "menu.workspace.file", tab: 2},
		{key: "menu.workspace.packet", tab: 3},
		{key: "menu.workspace.portable", tab: 4},
	}
	for _, item := range items {
		tab := item.tab
		m.Item(s.tr(item.key)).Radio(s.tab == tab).OnClick(func() { s.selectTab(tab) })
	}
}

func (s *uiState) menuLanguage(m *ui.Menu) {
	m.Item("English").Radio(s.lang() == LangEN).OnClick(func() { s.setLang(LangEN) })
	m.Item("中文").Radio(s.lang() == LangZH).OnClick(func() { s.setLang(LangZH) })
	m.Item("日本語").Radio(s.lang() == LangJA).OnClick(func() { s.setLang(LangJA) })
}

func (s *uiState) menuHelp(m *ui.Menu) {
	m.Item(s.tr("menu.help.user_guide")).OnClick(func() { s.openUserGuide("") })
	m.Item(s.tr("menu.help.about")).OnClick(s.openAboutWindow)
}

// toastGlass is the frosted card for a success, error or info toast.
// Text stays dark so it reads on the light tint.
func toastGlass(kind string) (glass.Glass, style.Color, style.Color) {
	switch kind {
	case "error":
		return glass.Glass{Style: glass.Regular, Tint: style.RGBA(220, 38, 38, 0.22), Clarity: 0.40},
			style.Hex("#7f1d1d"), style.RGBA(220, 38, 38, 0.45)
	case "info":
		return glass.Glass{Style: glass.Regular, Tint: style.RGBA(37, 99, 235, 0.20), Clarity: 0.40},
			style.Hex("#1e3a8a"), style.RGBA(37, 99, 235, 0.40)
	default:
		return glass.Glass{Style: glass.Regular, Tint: style.RGBA(22, 163, 74, 0.20), Clarity: 0.40},
			style.Hex("#14532d"), style.RGBA(22, 163, 74, 0.40)
	}
}
