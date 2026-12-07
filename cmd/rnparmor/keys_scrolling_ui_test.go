package main

import (
	"fmt"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func scrollingKeysFixture(lang Lang) *uiState {
	s := secretKeyTableFixture(lang)
	s.keyFilter = keyFilterAll
	for i := range 35 {
		s.keys = append(s.keys, rnp.KeySummary{
			PrimaryUID:  fmt.Sprintf("Demo key %02d", i),
			Fingerprint: fmt.Sprintf("%040X", i+1),
			KeyID:       fmt.Sprintf("%016X", i+1),
			IsPrimary:   true,
		})
	}
	return s
}

func requireKeyScrollBounds(t *testing.T, tt *ui.Tester, role ui.AccessRole, name string) ui.Rect {
	t.Helper()
	item, ok := tt.AccessByRole(role, name)
	if !ok || item.Offscreen || item.Bounds.W <= 0 || item.Bounds.H <= 0 {
		t.Fatalf("missing visible %v %q: %+v", role, name, item)
	}
	return item.Bounds
}

func TestKeysPaneScrolling(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := scrollingKeysFixture(lang)
			tt := ui.NewTester(s.view, 680, 680)
			setTesterPreferences(tt, ui.Preferences{TextScale: 1.25})
			toolbar := requireKeyScrollBounds(t, tt, ui.RoleButton, s.tr("btn.new_key"))
			table := requireKeyScrollBounds(t, tt, ui.RoleTable, "")
			header := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type"))
			status := requireKeyScrollBounds(t, tt, ui.RoleStatus, "")

			tt.Resize(float32(680), float32(560))
			short := requireKeyScrollBounds(t, tt, ui.RoleTable, "")
			shortStatus := requireKeyScrollBounds(t, tt, ui.RoleStatus, "")
			if short.Y != table.Y || table.H-short.H != status.Y-shortStatus.Y {
				t.Fatalf("table should grow and shrink with the viewport: tall %+v short %+v", table, short)
			}
			if short.Y+short.H < header.Y+header.H+1+s.keyTable.RowHeight {
				t.Fatal("short table does not fit its header and one full row")
			}
			shortBottom := short.Y + short.H
			leftX, leftY := short.X+50, short.Y+short.H/2
			detailLabel := groupFingerprint(s.keys[1].Fingerprint)
			detail := requireKeyScrollBounds(t, tt, ui.RoleText, detailLabel)
			rightX, rightY := detail.X+12, leftY
			tt.Scroll(ui.Point{X: leftX, Y: leftY}, 0, 10000)
			tt.Scroll(ui.Point{X: leftX, Y: leftY}, 0, 10000)
			if !s.keyTable.AtEnd() {
				t.Fatal("left pane did not reach its end")
			}
			if got := requireKeyScrollBounds(t, tt, ui.RoleText, detailLabel); got != detail {
				t.Fatalf("scrolling the list moved its detail: %+v -> %+v", detail, got)
			}
			tt.Scroll(ui.Point{X: rightX, Y: rightY}, 0, 10000)
			tt.Scroll(ui.Point{X: rightX, Y: rightY}, 0, 10000)
			if !s.keyTable.AtEnd() {
				t.Fatal("scrolling detail moved the list from its end")
			}
			raw := requireKeyScrollBounds(t, tt, ui.RoleDisclosure, s.tr("label.raw_json"))
			if raw.Y+raw.H > shortBottom+keyListPanePadding || raw.Y < short.Y {
				t.Fatalf("last detail control lies outside the viewport: %+v", raw)
			}
			if got := requireKeyScrollBounds(t, tt, ui.RoleButton, s.tr("btn.new_key")); got != toolbar {
				t.Fatalf("scrolling moved the toolbar: %+v -> %+v", toolbar, got)
			}
			if got := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type")); got != header {
				t.Fatalf("scrolling moved the column header: %+v -> %+v", header, got)
			}
			tt.Scroll(ui.Point{X: leftX, Y: leftY}, 0, -10000)
			if first, _ := s.keyTable.Visible(); first != 0 {
				t.Fatal("left pane did not return to its start")
			}
			if got := requireKeyScrollBounds(t, tt, ui.RoleDisclosure, s.tr("label.raw_json")); got != raw {
				t.Fatalf("scrolling the list moved the detail at its end: %+v -> %+v", raw, got)
			}
		})
	}
}

func TestKeysPaneEmptyStatesAndKeyboard(t *testing.T) {
	s := scrollingKeysFixture(LangEN)
	tt := ui.NewTester(s.view, 680, 560)
	setTesterPreferences(tt, ui.Preferences{TextScale: 1.25})
	requireKeyScrollBounds(t, tt, ui.RoleButton, s.tr("btn.new_key"))
	var reachedToolbar, reachedTable bool
	for range 45 {
		tt.Key(0, ui.KeyTab)
		reachedToolbar = reachedToolbar || tt.Focused(s.tr("btn.new_key"))
		for _, item := range tt.AccessAll() {
			if reachedToolbar && item.Focused && (item.Role == ui.RoleTable || item.Role == ui.RoleRow) {
				reachedTable = true
			}
		}
		if tt.Focused(s.tr("btn.delete_key_ellipsis")) {
			break
		}
	}
	if !reachedTable || !tt.Focused(s.tr("btn.delete_key_ellipsis")) {
		t.Fatal("Tab did not move from the toolbar through the table to Delete Key")
	}
	table := requireKeyScrollBounds(t, tt, ui.RoleTable, "")
	deleteKey := requireKeyScrollBounds(t, tt, ui.RoleButton, s.tr("btn.delete_key_ellipsis"))
	if deleteKey.Y < table.Y || deleteKey.Y+deleteKey.H > table.Y+table.H+keyListPanePadding {
		t.Fatalf("focused Delete Key is clipped: button %+v, table %+v", deleteKey, table)
	}

	s.keySearch = "no such demo key"
	tt.Frame()
	noResults := requireKeyScrollBounds(t, tt, ui.RoleText, s.tr("empty.search"))
	noSelection := requireKeyScrollBounds(t, tt, ui.RoleText, s.tr("empty.select"))
	tt.Scroll(ui.Point{X: noResults.X + 10, Y: noResults.Y + 25}, 0, 10000)
	tt.Scroll(ui.Point{X: noSelection.X + 10, Y: noSelection.Y + 25}, 0, 10000)
	if got := requireKeyScrollBounds(t, tt, ui.RoleText, s.tr("empty.search")); got != noResults {
		t.Fatal("empty list scrolled")
	}
	if got := requireKeyScrollBounds(t, tt, ui.RoleText, s.tr("empty.select")); got != noSelection {
		t.Fatal("unselected detail scrolled")
	}
	s.keySearch, s.keys = "", nil
	tt.Frame()
	requireKeyScrollBounds(t, tt, ui.RoleText, s.tr("empty.keys"))
}

func TestPacketAndPortableKeepWorkspaceScrolling(t *testing.T) {
	s := &uiState{tab: 3, features: "Synthetic feature output"}
	tt := ui.NewTester(s.view, 680, 310)
	status := requireKeyScrollBounds(t, tt, ui.RoleStatus, "")
	tt.Scroll(ui.Point{X: 620, Y: status.Y - 30}, 0, 10000)
	var reachedOutput bool
	for _, item := range tt.AccessAll() {
		if item.Role == ui.RoleTextField && item.Value == s.features {
			reachedOutput = !item.Offscreen && item.Bounds.Y+item.Bounds.H <= status.Y
		}
	}
	if !reachedOutput {
		t.Fatal("last Packet output is not reachable by scrolling the workspace")
	}

	s.tab = 4
	tt.Resize(float32(680), float32(220))
	status = requireKeyScrollBounds(t, tt, ui.RoleStatus, "")
	tt.Scroll(ui.Point{X: 620, Y: status.Y - 20}, 0, 10000)
	note := requireKeyScrollBounds(t, tt, ui.RoleText, s.tr("note.portable_pass"))
	if note.Y+note.H > status.Y {
		t.Fatalf("last Portable note is clipped: %+v", note)
	}
}

func TestKeysPanesDoNotScrollWhenContentFits(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	s.keys = s.keys[2:3]
	s.selected = s.keys[0].Fingerprint
	tt := ui.NewTester(s.view, 1120, 1000)
	key := requireKeyScrollBounds(t, tt, ui.RoleText, s.keys[0].KeyID)
	raw := requireKeyScrollBounds(t, tt, ui.RoleDisclosure, s.tr("label.raw_json"))
	tt.Scroll(ui.Point{X: key.X + 10, Y: key.Y + 10}, 0, 10000)
	tt.Scroll(ui.Point{X: raw.X + 10, Y: raw.Y - 15}, 0, 10000)
	if requireKeyScrollBounds(t, tt, ui.RoleText, s.keys[0].KeyID) != key ||
		requireKeyScrollBounds(t, tt, ui.RoleDisclosure, s.tr("label.raw_json")) != raw {
		t.Fatal("content that fits the panes should stay put")
	}
}
