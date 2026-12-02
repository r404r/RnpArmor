package main

import (
	"fmt"
	"maps"
	"strconv"
	"strings"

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

func (s *uiState) setKeyGroupCollapsed(fp string, collapsed bool) {
	if strings.TrimSpace(fp) == "" {
		return
	}
	if s.keySearchFold.query != "" {
		if s.keySearchFold.overrides == nil {
			s.keySearchFold.overrides = make(map[string]bool)
		}
		s.keySearchFold.overrides[fp] = collapsed
		return
	}
	if !collapsed {
		delete(s.collapsedKeys, fp)
		return
	}
	if s.collapsedKeys == nil {
		s.collapsedKeys = make(map[string]bool)
	}
	s.collapsedKeys[fp] = true
}

func (s *uiState) viewKeyDisclosure(c *ui.Context, primary rnp.KeySummary, expanded bool) {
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
	// Keep the focus ring inside the button and clear of the row outline.
	focusInset := float32(-3)
	if preferences.HighContrast {
		focusInset = -6
	}
	button := ui.ButtonBase(c).Key("subkeys:"+primary.Fingerprint).Label(label).
		Tooltip(countLabel).Description(s.tr(state)).Expanded(expanded).
		Size(width, 30).Radius(5).Gap(3).Center().Cursor(ui.CursorPointer).
		FocusRingColor(c.Theme().Text).FocusRingOffset(focusInset)
	if button.Hovered() {
		button.Border(1, c.Theme().Border)
	}
	button.Children(func() {
		ui.Text(c, mark).SingleLine().FontSize(13)
		ui.Text(c, visibleCount).SingleLine().FontWeight(600)
	})

	// MyGo routes shortcuts to the innermost focused control. Claim these
	// keys here so the Table only handles them while it owns the focus.
	enter := button.Shortcut(0, ui.KeyEnter)
	for _, key := range [...]ui.Key{ui.KeyLeft, ui.KeyRight, ui.KeyUp, ui.KeyDown} {
		button.Shortcut(0, key)
	}
	if button.Clicked() || enter {
		s.setKeyGroupCollapsed(primary.Fingerprint, expanded)
	}
}
