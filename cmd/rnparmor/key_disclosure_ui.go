package main

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// keySearchFold contains overrides for one normalized query. The manual
// fold map belongs to the session and is never changed by a search.
type keySearchFold struct {
	query     string
	overrides map[string]bool
}

func (s *uiState) effectiveKeyFolds(primaries []rnp.KeySummary) map[string]bool {
	query := normalizeKeyQuery(s.keySearch)
	if query != s.keySearchFold.query {
		s.keySearchFold = keySearchFold{query: query}
	}
	if query == "" {
		return s.collapsedKeys
	}

	collapsed := make(map[string]bool, len(s.collapsedKeys)+len(s.keySearchFold.overrides))
	maps.Copy(collapsed, s.collapsedKeys)
	for _, primary := range primaries {
		if keyCollapsed(collapsed, primary.Fingerprint) && keySubkeyMatchesQuery(primary, query) {
			delete(collapsed, primary.Fingerprint)
		}
	}
	for fp, fold := range s.keySearchFold.overrides {
		if fold {
			collapsed[fp] = true
		} else {
			delete(collapsed, fp)
		}
	}
	return collapsed
}

func (s *uiState) ensureFoldSignal() *ui.Signal[int] {
	if s.foldSig == nil {
		s.foldSig = ui.NewSignal(0)
	}
	return s.foldSig
}

// noteKeyFold rebuilds the key list and returns the keyboard to the
// disclosure that just toggled. The list key reads foldSig, so this does
// not rebuild the tabs.
func (s *uiState) noteKeyFold(fp string) {
	s.keyFoldFocus = fp
	sig := s.ensureFoldSignal()
	sig.Set(sig.Peek() + 1)
}

func (s *uiState) setKeyGroupCollapsed(fp string, collapsed bool) {
	if strings.TrimSpace(fp) == "" {
		return
	}
	if s.keySearchFold.query != "" {
		if s.keySearchFold.overrides == nil {
			s.keySearchFold.overrides = make(map[string]bool)
		}
		s.keySearchFold.overrides[fp] = collapsed
		s.noteKeyFold(fp)
		return
	}
	if !collapsed {
		delete(s.collapsedKeys, fp)
		s.noteKeyFold(fp)
		return
	}
	if s.collapsedKeys == nil {
		s.collapsedKeys = make(map[string]bool)
	}
	s.collapsedKeys[fp] = true
	s.noteKeyFold(fp)
}

func (s *uiState) viewKeyDisclosure(primary rnp.KeySummary, expanded bool) {
	c := ui.Current()
	count := len(primary.Subkeys)
	visibleCount := strconv.Itoa(count)
	if count > 99 {
		visibleCount = "99+"
	}
	countKey := "key_group.count"
	if count == 1 {
		countKey = "key_group.count_one"
	}
	countLabel := fmt.Sprintf(s.tr(countKey), count)
	name := strings.TrimSpace(primary.PrimaryUID)
	if name == "" {
		name = keyIDText(primary.Fingerprint, primary.KeyID, keyIDModeShort)
	}
	mark, action, state := "▸", "key_group.expand", "key_group.collapsed"
	if expanded {
		mark, action, state = "▾", "key_group.collapse", "key_group.expanded"
	}
	label := fmt.Sprintf(s.tr(action), countLabel, name)
	preferences := c.Preferences()
	width := float32(44) + max(0, preferences.TextScale-1)*36
	// The rebuilt control takes the keyboard. A tip opens at once for that
	// focus, and its shadow tints the group fill under the control. Hover
	// still shows the count on every later mount.
	tip := countLabel
	if s.keyFoldFocus == primary.Fingerprint {
		tip = ""
	}
	// Keep the focus ring inside the button, clear of the row outline
	// and of the group-fill sample along the control's top edge.
	focusInset := float32(-6)
	if preferences.HighContrast {
		focusInset = -8
	}
	button := ui.ButtonBase().Key("subkeys:"+primary.Fingerprint).Label(label).
		Tooltip(tip).Description(s.tr(state)).Expanded(expanded).
		Style(
			style.Width(width), style.Height(30),
			style.Radius(5), style.Gap(3), style.Align(style.Center), style.Justify(style.Center),
			style.Cursor(style.CursorPointer),
			style.Hover(style.BorderWidth(1), style.BorderColor(style.Palette.Border)),
		).
		FocusRingColor(style.Palette.Text).FocusRingOffset(focusInset)
	button.Children(func() {
		ui.Text(mark).Style(style.SingleLine(true), style.FontSize(13))
		ui.Text(visibleCount).Style(style.SingleLine(true), style.FontWeight(600))
	})

	// Claim these keys while the disclosure button is focused so the
	// table does not move the selection out from under it.
	toggle := func() { s.setKeyGroupCollapsed(primary.Fingerprint, expanded) }
	button.OnKey(func(ev ui.KeyEvent) bool {
		switch ev.Key {
		case ui.KeyEnter:
			toggle()
			return true
		case ui.KeyLeft, ui.KeyRight, ui.KeyUp, ui.KeyDown:
			return true
		default:
			// Space falls through so ButtonBase activates OnClick once.
			return false
		}
	})
	button.OnClick(toggle)
	// The toggle rebuilds this button. Focus the replacement once.
	if s.keyFoldFocus == primary.Fingerprint {
		button.AutoFocus()
		s.keyFoldFocus = ""
	}
}
