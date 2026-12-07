package main

import (
	"reflect"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestKeysToolbarAdaptsToAvailableHeight(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := scrollingKeysFixture(lang)
			tt := ui.NewTester(s.view, 680, 570)
			setTesterPreferences(tt, ui.Preferences{TextScale: 1.25})
			assertKeyToolbar(t, tt, s, false)
		})
	}

	s := scrollingKeysFixture(LangJA)
	const width = 680
	low, high := 420, 1300
	tt := ui.NewTester(s.view, width, float32(high))
	setTesterPreferences(tt, ui.Preferences{TextScale: 2, HighContrast: true})
	assertKeyToolbar(t, tt, s, false)

	// The installed fonts determine how many rows the full toolbar wraps to.
	// Find the first height with the full toolbar, then use the tallest
	// compact height to check that the controls and a full table row fit.
	tt.Resize(float32(width), float32(low))
	if !s.keyToolbarCompact {
		t.Fatalf("expected the toolbar to be compact at %d DIPs", low)
	}
	for high-low > 1 {
		mid := (low + high) / 2
		tt.Resize(float32(width), float32(mid))
		if s.keyToolbarCompact {
			low = mid
		} else {
			high = mid
		}
	}
	tt.Resize(float32(width), float32(low))
	assertKeyToolbar(t, tt, s, true)
	newKey := requireKeyScrollBounds(t, tt, ui.RoleButton, s.tr("btn.new_key"))
	more := requireKeyScrollBounds(t, tt, ui.RoleMenuButton, s.tr("btn.more_key_actions"))
	if more.X < newKey.X+newKey.W || more.Y >= newKey.Y+newKey.H || more.Y+more.H <= newKey.Y {
		t.Fatalf("compact toolbar split into two rows: new %+v, more %+v", newKey, more)
	}
	table := requireKeyScrollBounds(t, tt, ui.RoleTable, "")
	header := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type"))
	status := requireKeyScrollBounds(t, tt, ui.RoleStatus, "")
	if table.Y+table.H < header.Y+header.H+1+s.keyTable.RowHeight || table.Y+table.H > status.Y {
		t.Fatalf("table cannot fit a row and its header: table %+v, header %+v, status %+v", table, header, status)
	}
	if err := tt.Click(s.tr("btn.more_key_actions")); err != nil {
		t.Fatal(err)
	}
	if got := requireKeyScrollBounds(t, tt, ui.RoleTable, ""); got != table {
		t.Fatalf("opening the menu moved the table: %v -> %v", table, got)
	}
	for _, action := range s.keyToolbarActions() {
		requireKeyScrollBounds(t, tt, ui.RoleMenuItem, action.label)
	}
	tt.Key(0, ui.KeyEscape)
	if !tt.Focused(s.tr("btn.more_key_actions")) {
		t.Fatal("Escape did not restore focus to More actions")
	}
	assertKeyToolbar(t, tt, s, true)

	// Resize both ways at that boundary without changing any preferences.
	for _, height := range []int{low, high, low, high + 1, high} {
		tt.Resize(float32(width), float32(height))
		assertKeyToolbar(t, tt, s, height < high)
		for range 3 {
			tt.Frame()
			if s.keyToolbarCompact != (height < high) {
				t.Fatalf("toolbar oscillated at %d DIPs, breakpoint %d", height, high)
			}
		}
	}
}

func assertKeyToolbar(t *testing.T, tt *ui.Tester, s *uiState, compact bool) {
	t.Helper()
	// MyGo 1.0 runs one frame per Resize. The compact switch is posted
	// from that frame and applied on the next one.
	tt.Frame()
	if s.keyToolbarCompact != compact {
		t.Fatalf("compact = %v, want %v", s.keyToolbarCompact, compact)
	}
	var buttons []string
	command := map[string]bool{s.tr("btn.new_key"): true}
	for _, action := range s.keyToolbarActions() {
		command[action.label] = true
	}
	for _, item := range tt.AccessAll() {
		if item.Role == ui.RoleButton && command[item.Name] {
			buttons = append(buttons, item.Name)
		}
		if item.Role == ui.RoleMenuItem && command[item.Name] {
			t.Errorf("closed menu exposed %q in the main surface", item.Name)
		}
	}
	expected := []string{s.tr("btn.new_key")}
	if !compact {
		for _, action := range s.keyToolbarActions() {
			expected = append(expected, action.label)
		}
	}
	if !reflect.DeepEqual(buttons, expected) {
		t.Fatalf("command buttons %q, want %q", buttons, expected)
	}
	if _, more := tt.AccessByRole(ui.RoleMenuButton, s.tr("btn.more_key_actions")); more != compact {
		t.Fatalf("More actions accessibility node is present = %v, compact = %v", more, compact)
	}
	requireKeyScrollBounds(t, tt, ui.RoleButton, s.tr("btn.choose_folder"))
	for _, label := range []string{"seg.all", "seg.mine", "seg.public", "seg.id16", "seg.fp40"} {
		requireKeyScrollBounds(t, tt, ui.RoleRadio, s.tr(label))
	}
	for _, item := range tt.AccessAll() {
		if item.Search && !item.Offscreen && item.Bounds.H > 0 {
			return
		}
	}
	t.Fatal("search field is outside the viewport")
}

func TestKeyToolbarMenuRunsEachCommandByKeyboard(t *testing.T) {
	s := &uiState{langIdx: LangIndex(LangEN)}
	actions := s.keyToolbarActions()
	var chosen []string
	for i := range actions {
		label := actions[i].label
		actions[i].run = func() { chosen = append(chosen, label) }
	}
	more := s.tr("btn.more_key_actions")
	tt := ui.NewTester(func() {
		prepareSurface()
		s.menuBarButton(more, func(m *ui.Menu) { keyToolbarMenu(m, actions) })
	}, 680, 500)
	tt.Key(0, ui.KeyTab)
	if !tt.Focused(more) {
		t.Fatal("More actions is not keyboard focusable")
	}
	for i, action := range actions {
		tt.Key(0, ui.KeyEnter)
		for range i {
			tt.Key(0, ui.KeyDown)
		}
		if !tt.Focused(action.label) {
			t.Fatalf("command %q is out of order", action.label)
		}
		tt.Key(0, ui.KeyEnter)
		if !tt.Focused(more) || len(chosen) != i+1 || chosen[i] != action.label {
			t.Fatalf("command %q did not run once and return focus, ran %v", action.label, chosen)
		}
	}
}
