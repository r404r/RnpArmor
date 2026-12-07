package main

import (
	"image"
	"image/color"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestSecretKeyRowStyle(t *testing.T) {
	now := time.Unix(100, 0)
	group := rnp.KeySummary{HasSecret: true, IsProtected: true, IsLocked: true, Subkeys: []rnp.KeySummary{{}}}
	revoked := group
	revoked.IsRevoked, revoked.ExpiresUnix = true, 99
	publicGroup := rnp.KeySummary{Subkeys: []rnp.KeySummary{{}}}
	revokedPublic := publicGroup
	revokedPublic.IsRevoked = true
	for _, tc := range []struct {
		name        string
		row         keyTableRow
		groupSecret bool
		selected    bool
		want        keyRowAppearance
	}{
		{"locked grouped primary", keyTableRow{Key: group}, true, false, keyRowAppearance{grouped: true}},
		{"revoked primary selected", keyTableRow{Key: revoked}, true, true, keyRowAppearance{grouped: true, invalid: true, selected: true}},
		{"expired secret subkey", keyTableRow{Key: rnp.KeySummary{HasSecret: true, ExpiresUnix: 100}, Sub: true}, true, false, keyRowAppearance{invalid: true}},
		{"valid secret subkey", keyTableRow{Key: rnp.KeySummary{HasSecret: true, ExpiresUnix: 101}, Sub: true}, true, false, keyRowAppearance{}},
		{"expired public placeholder", keyTableRow{Key: rnp.KeySummary{ExpiresUnix: 99}, Sub: true}, true, false, keyRowAppearance{}},
		{"selected public placeholder", keyTableRow{Key: rnp.KeySummary{IsRevoked: true}, Sub: true}, true, true, keyRowAppearance{selected: true}},
		{"valid standalone primary", keyTableRow{Key: rnp.KeySummary{HasSecret: true}}, true, false, keyRowAppearance{}},
		{"selected standalone primary", keyTableRow{Key: rnp.KeySummary{HasSecret: true}}, true, true, keyRowAppearance{selected: true}},
		{"expired standalone selected", keyTableRow{Key: rnp.KeySummary{HasSecret: true, ExpiresUnix: 99}}, true, true, keyRowAppearance{invalid: true, selected: true}},
		{"valid public primary", keyTableRow{Key: publicGroup}, false, false, keyRowAppearance{grouped: true}},
		{"revoked grouped public primary", keyTableRow{Key: revokedPublic}, false, false, keyRowAppearance{grouped: true, invalid: true}},
		{"revoked public primary selected", keyTableRow{Key: rnp.KeySummary{IsRevoked: true}}, false, true, keyRowAppearance{invalid: true, selected: true}},
		{"expired public subkey", keyTableRow{Key: rnp.KeySummary{ExpiresUnix: 100}, Sub: true}, false, false, keyRowAppearance{invalid: true}},
		{"valid public subkey selected", keyTableRow{Key: rnp.KeySummary{ExpiresUnix: 101}, Sub: true}, false, true, keyRowAppearance{selected: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyRowStyle(tc.row, tc.groupSecret, keyStatusCode(tc.row.Key, now), tc.selected); got != tc.want {
				t.Fatalf("style %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestKeyGroupHasSecret(t *testing.T) {
	secret := rnp.KeySummary{Fingerprint: "SEC", HasSecret: true, Subkeys: []rnp.KeySummary{{Fingerprint: "HOLD"}}}
	public := rnp.KeySummary{Fingerprint: "PUB", Subkeys: []rnp.KeySummary{{Fingerprint: "PSUB", ExpiresUnix: 1}}}
	rows := buildKeyTableRows([]rnp.KeySummary{secret, public}, nil)
	if !keyGroupHasSecret(rows, rows[0]) || !keyGroupHasSecret(rows, rows[1]) {
		t.Fatal("secret group was not recognized for its primary and placeholder subkey")
	}
	if keyGroupHasSecret(rows, rows[2]) || keyGroupHasSecret(rows, rows[3]) {
		t.Fatal("public group was treated as a secret group")
	}
}

func TestSecretKeyTableRendering(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := secretKeyTableFixture(lang)
			tt := ui.NewTester(s.view, 1380, 780)
			for _, key := range []string{"badge.secret", "badge.valid", "badge.revoked", "badge.expired", "table.subkey"} {
				if !tt.HasText(s.tr(key)) {
					t.Fatalf("missing original localized label %q", key)
				}
			}
			status, ok := tt.Find(s.tr("col.status"))
			if !ok {
				t.Fatal("missing status column")
			}
			end := int(math.Round(float64(status.X + status.W)))
			check := func() {
				t.Helper()
				x, top := keyTableImageOrigin(t, tt, s)
				frame := tt.Image()
				for _, row := range []struct {
					i    int
					fill color.RGBA
				}{
					{0, rgbaKeyColor(keyRowGroupFill)},
					{1, color.RGBA{255, 255, 255, 255}},
					{2, rgbaKeyColor(keyRowInvalidFill)},
					{3, rgbaKeyColor(keyRowInvalidFill)},
					{4, rgbaKeyColor(keyRowInvalidFill)},
					{5, color.RGBA{255, 255, 255, 255}},
					{6, rgbaKeyColor(keyRowInvalidFill)},
					{7, color.RGBA{255, 255, 255, 255}},
				} {
					// At the top of the row, the text and primary marker
					// leave room to sample through all five column joins.
					assertKeyRowPixels(t, frame, x+4, end-6, top+34*row.i+5, row.fill)
				}
				if got := frame.RGBAAt(x+6, top+3*34+17); got != rgbaKeyColor(keyRowGroupMark) {
					t.Fatalf("selected invalid primary lost its short marker: %v", got)
				}
				assertKeyRowPixels(t, frame, x+2, end-3, top+3*34+2, rgbaKeyColor(keyRowSelection))
				if got := frame.RGBAAt(end-2, top+3*34+16); got != rgbaKeyColor(keyRowSelection) {
					t.Fatalf("selected row has no closed right edge: %v", got)
				}
			}
			check()
			setTesterPreferences(tt, ui.Preferences{HighContrast: true})
			x, top := keyTableImageOrigin(t, tt, s)
			frame := tt.Image()
			text := rgbaKeyColor(rnpLightTheme(ui.Preferences{HighContrast: true}).Text)
			white := color.RGBA{255, 255, 255, 255}
			assertKeyRowPixels(t, frame, x+2, end-3, top+2*34+1, text)
			assertKeyRowPixels(t, frame, x+2, end-3, top+3*34+1, text)
			assertKeyRowPixels(t, frame, x+4, end-6, top+3*34+3, white)
			assertKeyRowPixels(t, frame, x+2, end-3, top+3*34+5, text)
			assertKeyRowPixels(t, frame, x+4, end-6, top+7*34+1, white)
		})
	}
}

func TestSecretKeyTableInteractionsAndHorizontalScroll(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	tt := ui.NewTester(s.view, 1360, 780)
	x, top := keyTableImageOrigin(t, tt, s)
	tt.ClickAt(ui.Point{X: float32(x + 16), Y: float32(top + 17)})
	if !keyCollapsed(s.collapsedKeys, s.keys[0].Fingerprint) || tt.HasText(s.keys[0].Subkeys[0].KeyID) {
		t.Fatal("disclosure did not collapse the original primary's subkeys")
	}
	tt.MoveTo(ui.Point{X: float32(x + 125), Y: float32(top - 10)})
	assertKeyRowPixels(t, tt.Image(), x+6, x+100, top+5, rgbaKeyColor(keyRowGroupFill))
	tt.ClickAt(ui.Point{X: float32(x + 16), Y: float32(top + 17)})
	if keyCollapsed(s.collapsedKeys, s.keys[0].Fingerprint) || !tt.HasText(s.keys[0].Subkeys[0].KeyID) {
		t.Fatal("disclosure did not expand the original primary's subkeys")
	}
	if err := tt.Click(s.tr("col.name")); err != nil {
		t.Fatal(err)
	}
	if s.keySort.Column != "name" {
		t.Fatal("native header did not sort")
	}
	// Focus the native table by clicking a row, then navigate with the
	// keyboard. The accessible row keeps MyGo's real selection state.
	revoked, ok := tt.Find(s.keys[1].PrimaryUID)
	if !ok {
		t.Fatal("revoked primary disappeared during sorting")
	}
	tt.ClickAt(ui.Point{X: revoked.X + 18, Y: revoked.Y + revoked.H/2})
	tt.Key(0, ui.KeyDown)
	if got := s.selectedSubkey; got != s.keys[1].Subkeys[0].Fingerprint {
		t.Fatalf("Down did not choose the original subkey: %s", got)
	}
	selected := 0
	for _, element := range tt.AccessAll() {
		if element.Role == ui.RoleRow && element.Selectable && element.Selected {
			selected++
		}
	}
	if selected != 1 {
		t.Fatalf("accessibility tree has %d selected table rows", selected)
	}

	// A narrow viewport can hide the status column, while its row's
	// high-contrast rule still paints through every visible cell.
	s = secretKeyTableFixture(LangZH)
	s.keyIDMode = keyIDModeFull
	tt = ui.NewTester(s.view, 680, 780)
	setTesterPreferences(tt, ui.Preferences{HighContrast: true})
	x, top = keyTableImageOrigin(t, tt, s)
	before, _ := tt.Find(s.tr("col.name"))
	tt.Scroll(ui.Point{X: float32(x + 120), Y: float32(top + 40)}, 145, 0)
	after, _ := tt.Find(s.tr("col.name"))
	if after.X >= before.X {
		t.Fatal("horizontal scrolling did not move the table columns")
	}
	assertKeyRowPixels(t, tt.Image(), x+4, x+300, top+2*34+1, rgbaKeyColor(rnpLightTheme(ui.Preferences{}).Text))
	if err := tt.Click(s.tr("seg.all")); err != nil {
		t.Fatal(err)
	}
	if s.keyFilter != keyFilterAll || !tt.HasText(s.keys[4].PrimaryUID) {
		t.Fatal("All filter did not restore public rows")
	}
}

func TestSharedKeyRowColors(t *testing.T) {
	white := color.RGBA{255, 255, 255, 255}
	purple := rgbaKeyColor(keyRowGroupFill)
	gray := rgbaKeyColor(keyRowInvalidFill)
	blue := rgbaKeyColor(keyRowSelection)
	mark := rgbaKeyColor(keyRowGroupMark)
	base := secretKeyTableFixture(LangEN)
	coast := base.keys[1].Fingerprint
	lone := base.keys[2].Fingerprint
	public := base.keys[4].Fingerprint
	harbor := base.keys[5]
	render := func(filter int, selected, sub string) (*ui.Tester, *uiState, int, int, int) {
		t.Helper()
		s := secretKeyTableFixture(LangEN)
		s.keyFilter = filter
		s.selected = selected
		s.selectedSubkey = sub
		tt := ui.NewTester(s.view, 1380, 900)
		status, ok := tt.Find(s.tr("col.status"))
		if !ok {
			t.Fatal("missing status column")
		}
		x, top := keyTableImageOrigin(t, tt, s)
		return tt, s, x, int(math.Round(float64(status.X + status.W))), top
	}
	check := func(tt *ui.Tester, x, end, top int, fills []color.RGBA) {
		t.Helper()
		frame := tt.Image()
		for i, fill := range fills {
			assertKeyRowPixels(t, frame, x+4, end-6, top+34*i+5, fill)
		}
	}

	tt, s, x, end, top := render(keyFilterAll, coast, "")
	check(tt, x, end, top, []color.RGBA{purple, white, gray, gray, gray, white, gray, white, gray, purple, white, gray})
	frame := tt.Image()
	if got := frame.RGBAAt(x+6, top+3*34+17); got != mark {
		t.Fatalf("All filter lost the revoked primary marker: %v", got)
	}
	assertKeyRowPixels(t, frame, x+2, end-3, top+3*34+2, blue)
	if tt.HasText(s.tr("btn.certify_uids")) {
		t.Fatal("secret selection shows a public-only action")
	}
	if !tt.HasText(s.tr("btn.copy_secret")) {
		t.Fatal("secret selection lost its detail action")
	}

	tt, s, x, end, top = render(keyFilterAll, harbor.Fingerprint, "")
	frame = tt.Image()
	assertKeyRowPixels(t, frame, x+4, end-6, top+9*34+5, purple)
	if got := frame.RGBAAt(x+6, top+9*34+17); got != mark {
		t.Fatalf("valid public primary lost its marker: %v", got)
	}
	assertKeyRowPixels(t, frame, x+2, end-3, top+9*34+2, blue)
	if !tt.HasText(s.tr("btn.certify_uids")) || tt.HasText(s.tr("btn.copy_secret")) {
		t.Fatal("public primary detail does not follow the selection")
	}

	tt, _, x, end, top = render(keyFilterAll, lone, "")
	assertKeyRowPixels(t, tt.Image(), x+2, end-3, top+5*34+2, blue)
	assertKeyRowPixels(t, tt.Image(), x+4, end-6, top+5*34+5, white)

	tt, _, x, end, top = render(keyFilterPublic, public, "")
	check(tt, x, end, top, []color.RGBA{gray, purple, white, gray})
	frame = tt.Image()
	if got := frame.RGBAAt(x+6, top+17); got == mark {
		t.Fatal("revoked standalone public key drew a group marker")
	}
	assertKeyRowPixels(t, frame, x+2, end-3, top+2, blue)

	tt, _, x, end, top = render(keyFilterPublic, harbor.Fingerprint, "")
	frame = tt.Image()
	assertKeyRowPixels(t, frame, x+4, end-6, top+34+5, purple)
	if got := frame.RGBAAt(x+6, top+34+17); got != mark {
		t.Fatalf("Public filter lost the valid primary marker: %v", got)
	}
	assertKeyRowPixels(t, frame, x+2, end-3, top+34+2, blue)

	tt, s, x, end, top = render(keyFilterPublic, harbor.Fingerprint, harbor.Subkeys[0].Fingerprint)
	assertKeyRowPixels(t, tt.Image(), x+2, end-3, top+2*34+2, blue)
	assertKeyRowPixels(t, tt.Image(), x+4, end-6, top+2*34+5, white)
	if s.selectedSubkey != harbor.Subkeys[0].Fingerprint {
		t.Fatal("public subkey selection did not stay on that subkey")
	}
}

func TestSharedKeyTableHighContrastScroll(t *testing.T) {
	white := color.RGBA{255, 255, 255, 255}
	rule := rgbaKeyColor(rnpLightTheme(ui.Preferences{}).Text)
	for _, filter := range []int{keyFilterAll, keyFilterPublic} {
		s := secretKeyTableFixture(LangZH)
		s.keyFilter = filter
		s.keyIDMode = keyIDModeFull
		if filter == keyFilterPublic {
			s.selected = s.keys[4].Fingerprint
		}
		tt := ui.NewTester(s.view, 680, 780)
		setTesterPreferences(tt, ui.Preferences{HighContrast: true})
		x, top := keyTableImageOrigin(t, tt, s)
		before, ok := tt.Find(s.tr("col.name"))
		if !ok {
			t.Fatal("missing name column")
		}
		tt.Scroll(ui.Point{X: float32(x + 120), Y: float32(top + 40)}, 145, 0)
		after, _ := tt.Find(s.tr("col.name"))
		if after.X >= before.X {
			t.Fatalf("filter %d did not scroll horizontally", filter)
		}
		y := top + 1
		if filter == keyFilterAll {
			y = top + 2*34 + 1
			assertKeyRowPixels(t, tt.Image(), x+4, x+300, top+7*34+1, white)
		}
		assertKeyRowPixels(t, tt.Image(), x+4, x+300, y, rule)
	}
}

func TestSharedKeyTableKeepsNamesInsideRowsAtLargeText(t *testing.T) {
	for _, tc := range []struct {
		name        string
		width       float32
		customWidth float32
	}{
		{name: "default", width: 170},
		{name: "manually narrowed", width: 120, customWidth: 120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := secretKeyTableFixture(LangEN)
			s.keyFilter = keyFilterAll
			s.keySplitPct = 0
			s.selected = s.keys[0].Fingerprint
			if tc.customWidth > 0 {
				s.keyTable.Columns.Widths = map[string]float32{"name": tc.customWidth}
			}
			tt := ui.NewTester(s.view, 680, 769)
			setTesterPreferences(tt, ui.Preferences{TextScale: 1.25})
			_, top := keyTableImageOrigin(t, tt, s)
			nameHeader, foundName := tt.Find(s.tr("col.name"))
			idHeader, foundID := tt.Find(s.tr("col.key_id"))
			if !foundName || !foundID {
				t.Fatal("missing name or ID column")
			}
			if width := idHeader.X - nameHeader.X; math.Abs(float64(width-tc.width)) > 1 {
				t.Errorf("name column width = %.1f, want %.1f", width, tc.width)
			}
			name, ok := tt.Find(s.keys[0].PrimaryUID)
			if !ok || name.Y < float32(top) || name.Y+name.H > float32(top+34) || name.H > 30 {
				t.Fatalf("table name box %+v is not a single line inside row at y=%d", name, top)
			}
		})
	}
}

func TestSecretKeyTableDefaultSplitShowsEntireSelection(t *testing.T) {
	cases := []struct {
		name   string
		filter int
		row    int
		mark   bool
	}{
		{name: "mine", filter: keyFilterMine, row: 3, mark: true},
		{name: "all", filter: keyFilterAll, row: 3, mark: true},
		{name: "public", filter: keyFilterPublic, row: 0, mark: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, lang := range []Lang{LangEN, LangZH, LangJA} {
				t.Run(string(lang), func(t *testing.T) {
					capture := func(width int) (*image.RGBA, int, int, int) {
						s := secretKeyTableFixture(lang)
						s.keyFilter = tc.filter
						s.keySplitPct = 0 // Use the same initial split as the app.
						if tc.filter == keyFilterPublic {
							s.selected = s.keys[4].Fingerprint
						}
						tt := ui.NewTester(s.view, float32(width), 769)
						status, ok := tt.Find(s.tr("col.status"))
						if !ok {
							t.Fatal("missing status column")
						}
						if !tt.HasText(s.tr("badge.revoked")) {
							t.Fatal("missing localized revoked status")
						}
						x, top := keyTableImageOrigin(t, tt, s)
						return tt.Image(), x, top + tc.row*34, int(math.Round(float64(status.X)))
					}

					wide, _, wideRow, wideStatus := capture(1380)
					frame, left, row, status := capture(1120)
					blue := rgbaKeyColor(keyRowSelection)
					gotMark := frame.RGBAAt(left+6, row+16)
					if tc.mark && gotMark != rgbaKeyColor(keyRowGroupMark) {
						t.Fatalf("selected revoked primary lost its short marker: %v", gotMark)
					}
					if !tc.mark && gotMark == rgbaKeyColor(keyRowGroupMark) {
						t.Fatal("standalone public row drew a group marker")
					}
					right := status
					for right < frame.Bounds().Max.X && frame.RGBAAt(right, row+2) == blue {
						right++
					}
					if right == status || frame.RGBAAt(right-1, row+16) != blue {
						t.Fatal("selected revoked primary lost its right outline at the default split")
					}
					assertKeyRowPixels(t, frame, left+1, right-1, row+2, blue)
					assertKeyRowPixels(t, frame, left+1, right-1, row+32, blue)
					if frame.RGBAAt(left+1, row+16) != blue {
						t.Fatal("selected revoked primary lost its left outline")
					}
					// Compare the end of the glyphs with the wide reference. Moving
					// the cell changes antialiasing on some platforms, so compare
					// dark strokes and allow one pixel of rasterization variance.
					inkEnd := func(img *image.RGBA, start, top int) int {
						for dx := right - status - 3; dx >= 0; dx-- {
							for dy := 5; dy < 29; dy++ {
								p := img.RGBAAt(start+dx, top+dy)
								if int(p.R)+int(p.G)+int(p.B) < 3*150 {
									return dx
								}
							}
						}
						return -1
					}
					got, want := inkEnd(frame, status, row), inkEnd(wide, wideStatus, wideRow)
					// A headless runner can lack glyphs for a locale. In that case
					// both views still have to pass the label and outline checks.
					if got == -1 && want == -1 && lang != LangEN {
						return
					}
					if got < 0 || want < 0 || got < want-1 || got > want+1 {
						t.Fatalf("status text ends at pixel %d at the default split, wide reference ends at %d", got, want)
					}
				})
			}
		})
	}
}

func TestKeyTableNameUsesLeftoverWidth(t *testing.T) {
	for _, mode := range []int{keyIDModeShort, keyIDModeFull} {
		for _, filter := range []int{keyFilterMine, keyFilterAll, keyFilterPublic} {
			for _, scale := range []float32{1, 1.25} {
				s := secretKeyTableFixture(LangEN)
				s.keyFilter = filter
				s.keyIDMode = mode
				s.keySplitPct = 72
				tt := ui.NewTester(s.view, 1380, 780)
				setTesterPreferences(tt, ui.Preferences{TextScale: scale})
				nameW, listRight, splitX := keyTableEdge(t, tt, s)
				gap := splitX - listRight
				if gap < 4 || gap > 12 {
					t.Errorf("mode %d filter %d scale %.2f gap = %.1f, want the card padding", mode, filter, scale, gap)
				}
				// The old columns stopped at 170 DIP and left the rest blank.
				if nameW < 250 {
					t.Errorf("mode %d filter %d scale %.2f name width = %.1f, want the leftover", mode, filter, scale, nameW)
				}
			}
		}
	}
}

func TestKeyTableFollowsSplitAfterNameResize(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		for _, mode := range []int{keyIDModeShort, keyIDModeFull} {
			for _, filter := range []int{keyFilterMine, keyFilterAll, keyFilterPublic} {
				for _, scale := range []float32{1, 1.25} {
					s := secretKeyTableFixture(lang)
					s.keyFilter = filter
					s.keyIDMode = mode
					s.selected = s.keys[0].Fingerprint
					if filter == keyFilterPublic {
						s.selected = s.keys[4].Fingerprint
					}
					s.keyTable.Columns.Widths = map[string]float32{"name": 212}
					tt := ui.NewTester(s.view, 1380, 780)
					setTesterPreferences(tt, ui.Preferences{TextScale: scale})
					split, ok := keyTableSplitter(tt)
					if !ok {
						t.Fatal("missing splitter")
					}
					y := split.Y + split.H/2
					tt.Press(ui.Point{X: split.X, Y: y}, 0)
					tt.MoveTo(ui.Point{X: split.X + 120, Y: y})
					tt.Release(ui.Point{X: split.X + 120, Y: y})
					nameW, statusRight, splitX := keyTableEdge(t, tt, s)
					if moved := splitX - split.X; moved < 100 {
						t.Errorf("%s mode %d filter %d scale %.2f split moved only %.1f", lang, mode, filter, scale, moved)
					}
					if math.Abs(float64(nameW-212)) > 1 {
						t.Errorf("%s mode %d filter %d scale %.2f name width = %.1f, want 212", lang, mode, filter, scale, nameW)
					}
					right := splitX - 7
					// MyGo's 16-DIP column minimum leaves a small remainder
					// when the chosen widths almost fill the pane on their own.
					if right-statusRight < 16 {
						right = statusRight
					}
					assertKeyOutlineReaches(t, tt, s, right)
					if got := s.keyTable.Columns.Widths["name"]; got != 212 {
						t.Errorf("%s mode %d filter %d scale %.2f stored name width = %.1f, want 212", lang, mode, filter, scale, got)
					}
				}
			}
		}
	}
}

func TestKeyTableOtherColumnDragKeepsStoredName(t *testing.T) {
	// 1380 DIP, My Keys, short key IDs. The name column is already stored
	// at 212 even when the pane has room left. Dragging another
	// header's right edge must record that column only.
	drag := func(t *testing.T, title string, dx float32) map[string]float32 {
		t.Helper()
		s := secretKeyTableFixture(LangEN)
		s.keyFilter = keyFilterMine
		s.keyTable.Columns.Widths = map[string]float32{"name": 212}
		tt := ui.NewTester(s.view, 1380, 780)
		header, ok := tt.Find(s.tr(title))
		if !ok || header.W < 40 {
			t.Fatalf("missing %s header: %+v", title, header)
		}
		dragHeaderEdge(tt, header, dx)
		return s.keyTable.Columns.Widths
	}
	t.Run("type", func(t *testing.T) {
		got := drag(t, "col.type", 24)
		if got["name"] != 212 {
			t.Fatalf("stored widths = %v, want name kept at 212", got)
		}
		if math.Abs(float64(got["type"]-144)) > 1 {
			t.Fatalf("stored type width = %.1f, want 144", got["type"])
		}
	})
	t.Run("key id", func(t *testing.T) {
		got := drag(t, "col.key_id", 24)
		if got["name"] != 212 {
			t.Fatalf("stored widths = %v, want name kept at 212", got)
		}
		if math.Abs(float64(got["id"]-174)) > 1 {
			t.Fatalf("stored id width = %.1f, want 174", got["id"])
		}
	})
}

func TestKeyTableStoredNameCanShrink(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	s.keyFilter = keyFilterMine
	s.keyTable.Columns.Widths = map[string]float32{"name": 212}
	tt := ui.NewTester(s.view, 1120, 780)
	name, ok := tt.Find(s.tr("col.name"))
	if !ok {
		t.Fatal("missing name column")
	}
	if math.Abs(float64(name.W-212)) > 1 {
		t.Fatalf("name shows %.1f, want the stored 212", name.W)
	}
	dragHeaderEdge(tt, name, -42)
	got := s.keyTable.Columns.Widths["name"]
	if math.Abs(float64(got-170)) > 1 {
		t.Fatalf("stored name width = %.1f, want 170", got)
	}
	name, ok = tt.Find(s.tr("col.name"))
	if !ok || math.Abs(float64(name.W-170)) > 1 {
		t.Fatalf("name shows %+v after shrinking, want 170", name)
	}
}

func TestKeyTableHeadingFitRecordsThatColumn(t *testing.T) {
	fit := func(t *testing.T, title string) (map[string]float32, *ui.Tester) {
		t.Helper()
		s := secretKeyTableFixture(LangEN)
		s.keyFilter = keyFilterMine
		s.keyTable.Columns.Widths = map[string]float32{"name": 212}
		tt := ui.NewTester(s.view, 1380, 780)
		header, ok := tt.Find(s.tr(title))
		if !ok || header.W < 40 {
			t.Fatalf("missing %s header: %+v", title, header)
		}
		edge := header.X + header.W - 2
		y := header.Y + header.H/2
		// MyGo 1.0 counts a double click from the event's click count.
		// Two ClickAt calls are two single clicks and do not fit the column.
		tt.ClickCount(ui.Point{X: edge, Y: y}, 2)
		return s.keyTable.Columns.Widths, tt
	}
	t.Run("name", func(t *testing.T) {
		got, tt := fit(t, "col.name")
		name := got["name"]
		if name <= 0 || name >= 211 {
			t.Fatalf("fitted name width = %.1f, want the cells rather than 212 or the pane", name)
		}
		if len(got) != 1 {
			t.Fatalf("fitting name stored %v", got)
		}
		// MyGo records the measured width, which depends on the system font.
		// At a width with no room to grow, the displayed column still uses
		// its configured minimum if that measurement is smaller.
		tt.Resize(float32(820), float32(780))
		header := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, Tr(LangEN, "col.name"))
		if want := max(name, 120); math.Abs(float64(header.W-want)) > 1 {
			t.Fatalf("name column displays %.1f, want %.1f after fitting", header.W, want)
		}
	})
	t.Run("type", func(t *testing.T) {
		got, _ := fit(t, "col.type")
		if got["name"] != 212 {
			t.Fatalf("fitting type stored %v, want name kept at 212", got)
		}
		if got["type"] <= 0 {
			t.Fatalf("fitting type stored %v, want a type width", got)
		}
	})
}

func TestKeyTableNameResizeDragSetsWidth(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	s.keyFilter = keyFilterMine
	tt := ui.NewTester(s.view, 1380, 780)
	name, ok := tt.Find(s.tr("col.name"))
	if !ok {
		t.Fatal("missing name column")
	}
	before := name.W
	edge := name.X + name.W - 2
	y := name.Y + name.H/2
	tt.Press(ui.Point{X: edge, Y: y}, 0)
	tt.MoveTo(ui.Point{X: edge + 42, Y: y})
	tt.Release(ui.Point{X: edge + 42, Y: y})
	got := s.keyTable.Columns.Widths["name"]
	if math.Abs(float64(got-(before+42))) > 1 {
		t.Fatalf("stored name width = %.1f, want %.1f", got, before+42)
	}
	_, listRight, splitX := keyTableEdge(t, tt, s)
	if gap := splitX - listRight; gap < 4 || gap > 12 {
		t.Fatalf("gap after widening the name column = %.1f", gap)
	}
}

func dragHeaderEdge(tt *ui.Tester, header ui.Rect, dx float32) {
	edge := header.X + header.W - 2
	y := header.Y + header.H/2
	tt.Press(ui.Point{X: edge, Y: y}, 0)
	tt.MoveTo(ui.Point{X: edge + dx, Y: y})
	tt.Release(ui.Point{X: edge + dx, Y: y})
}

func TestKeyTableFitsAfterShrinkingWindowAtRightSplitLimit(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := secretKeyTableFixture(lang)
			tt := ui.NewTester(s.view, 1380, 780)
			split := requireKeyScrollBounds(t, tt, ui.RoleSplitter, "")
			y := split.Y + split.H/2
			tt.Press(ui.Point{X: split.X, Y: y}, 0)
			tt.MoveTo(ui.Point{X: 1370, Y: y})
			tt.Release(ui.Point{X: 1370, Y: y})
			if s.keySplitPct < 95 {
				t.Fatalf("split did not reach its right limit: %.1f%%", s.keySplitPct)
			}
			for _, width := range []int{1120, 820} {
				tt.Resize(float32(width), float32(780))
				nameW, right, splitX := keyTableEdge(t, tt, s)
				if gap := splitX - right; gap < 6 || gap > 8 {
					t.Errorf("%d DIP: space between the last column and split = %.1f, want the card inset", width, gap)
				}
				kind := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type"))
				table := requireKeyScrollBounds(t, tt, ui.RoleTable, "")
				tt.Scroll(ui.Point{X: table.X + 100, Y: table.Y + 70}, 1000, 0)
				after := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.type"))
				if after != kind {
					t.Errorf("%d DIP: a %.1f DIP name column forces horizontal scrolling: before %+v, after %+v", width, nameW, kind, after)
				}
			}
		})
	}
}

func keyTableEdge(t *testing.T, tt *ui.Tester, s *uiState) (nameW, listRight, splitX float32) {
	t.Helper()
	name, ok := tt.Find(s.tr("col.name"))
	title := "col.key_id"
	if s.keyIDMode == keyIDModeFull {
		title = "col.fingerprint"
	}
	id, okID := tt.Find(s.tr(title))
	status, okStatus := tt.Find(s.tr("col.status"))
	split, okSplit := keyTableSplitter(tt)
	if !ok || !okID || !okStatus || !okSplit || status.W < 40 {
		t.Fatalf("columns name=%v id=%v status=%v split=%v", name, id, status, split)
	}
	return id.X - name.X, status.X + status.W, split.X
}

func keyTableSplitter(tt *ui.Tester) (ui.Rect, bool) {
	for _, el := range tt.AccessAll() {
		if el.Role == ui.RoleSplitter {
			b := el.Bounds
			// The 1.0 splitter reports its drag handle, centered on the
			// 1 DIP line and wider than that line. Measure the line.
			if b.W > 1 {
				b.X += (b.W - 1) / 2
				b.W = 1
			}
			return b, true
		}
	}
	return ui.Rect{}, false
}

func keyTableImageOrigin(t *testing.T, tt *ui.Tester, s *uiState) (int, int) {
	t.Helper()
	r, ok := tt.Find(s.tr("col.type"))
	if !ok || r.H == 0 {
		t.Fatalf("missing type column: %+v", r)
	}
	return int(math.Round(float64(r.X))), int(math.Round(float64(r.Y+r.H))) + 1
}

func assertKeyRowPixels(t *testing.T, img *image.RGBA, left, right, y int, want color.RGBA) {
	t.Helper()
	for x := left; x <= right; x++ {
		if got := img.RGBAAt(x, y); got != want {
			t.Fatalf("pixel (%d, %d) = %v, want %v", x, y, got, want)
		}
	}
}

func rgbaKeyColor(c style.Color) color.RGBA { return color.RGBA{R: c.R, G: c.G, B: c.B, A: c.A} }

func secretKeyTableFixture(lang Lang) *uiState {
	key := func(name, alg, digits string, sub, secret bool) rnp.KeySummary {
		return rnp.KeySummary{
			PrimaryUID: name, Fingerprint: strings.Repeat(digits, 20), KeyID: strings.Repeat(digits, 8),
			Algorithm: alg, IsPrimary: !sub, IsSub: sub, HasSecret: secret, IsProtected: secret, CreatedUnix: 1735689600,
		}
	}
	studio := key("Aurora Studio", "EDDSA", "A1", false, true)
	encryption := key("", "ECDH", "E2", true, true)
	encryption.CanEncrypt = true
	expired := key("", "EDDSA", "E3", true, true)
	expired.CanSign, expired.ExpiresUnix = true, 1767139200
	studio.Subkeys = []rnp.KeySummary{encryption, expired}
	revoked := key("Coast Studio", "EDDSA", "B1", false, true)
	revoked.IsRevoked = true
	revokedSub := key("", "ECDH", "B2", true, true)
	revokedSub.IsRevoked, revokedSub.CanEncrypt = true, true
	revoked.Subkeys = []rnp.KeySummary{revokedSub}
	lone := key("Local Signer", "RSA", "C1", false, true)
	lone.CanSign = true
	old := key("Old Signer", "RSA", "D1", false, true)
	old.ExpiresUnix = 1767139200
	placeholder := key("", "ECDH", "D2", true, false)
	placeholder.CanEncrypt, placeholder.ExpiresUnix = true, old.ExpiresUnix
	old.Subkeys = []rnp.KeySummary{placeholder}
	public := key("Public Demo", "RSA", "F1", false, false)
	public.IsRevoked = true
	harbor := key("Harbor Archive", "EDDSA", "91", false, false)
	harborSign := key("", "EDDSA", "92", true, false)
	harborSign.CanSign = true
	harborEnc := key("", "ECDH", "93", true, false)
	harborEnc.CanEncrypt, harborEnc.ExpiresUnix = true, old.ExpiresUnix
	harbor.Subkeys = []rnp.KeySummary{harborSign, harborEnc}
	return &uiState{
		langIdx: LangIndex(lang), keyFilter: keyFilterMine, keySplitPct: 58,
		selected: revoked.Fingerprint, workspace: "/demo/RnpArmor", version: "0.18.1", statusKey: "status.ready",
		keys: []rnp.KeySummary{studio, revoked, lone, old, public, harbor},
	}
}

func TestKeyTableWidthCommitsOnRelease(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	s.keyFilter, s.keySplitPct = keyFilterAll, 71
	s.selected = s.keys[0].Fingerprint
	tt := ui.NewTester(s.view, 1470, 820)
	header := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.name"))
	before := s.keyTable.Columns.Widths["name"]
	edge := header.X + header.W - 2
	y := header.Y + header.H/2
	const dx float32 = -100
	tt.Press(ui.Point{X: edge, Y: y}, 0)
	tt.MoveTo(ui.Point{X: edge + dx, Y: y})
	tt.Frame()
	live := requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr("col.name"))
	if math.Abs(float64(live.W-(header.W+dx))) > 1 {
		t.Fatalf("live name width %.1f, want %.1f", live.W, header.W+dx)
	}
	if got := s.keyTable.Columns.Widths["name"]; got != before {
		t.Fatalf("width committed during the drag: %.1f, was %.1f", got, before)
	}
	tt.Release(ui.Point{X: edge + dx, Y: y})
	tt.Frame()
	if got := s.keyTable.Columns.Widths["name"]; math.Abs(float64(got-live.W)) > 1 {
		t.Fatalf("release stored %.1f, live width was %.1f", got, live.W)
	}
}

func TestWideKeyTableNameDragShrinksOnScreen(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := secretKeyTableFixture(lang)
			s.keyFilter, s.keySplitPct = keyFilterAll, 71
			s.selected = s.keys[0].Fingerprint
			tt := ui.NewTester(s.view, 1470, 820)
			header := func(key string) ui.Rect {
				return requireKeyScrollBounds(t, tt, ui.RoleColumnHeader, s.tr(key))
			}
			original := header("col.name")
			id := header("col.key_id")
			dragHeaderEdge(tt, original, -100)
			want := original.W - 100
			if got := s.keyTable.Columns.Widths["name"]; math.Abs(float64(got-want)) > 1 {
				t.Fatalf("drag saved %.1f, want %.1f", got, want)
			}
			tt.Frame()
			if got := header("col.name").W; math.Abs(float64(got-want)) > 1 {
				t.Fatalf("name shows %.1f after drag and redraw, want %.1f", got, want)
			}
			split, _ := keyTableSplitter(tt)
			assertKeyOutlineReaches(t, tt, s, split.X-7)
			if got := header("col.key_id").W; math.Abs(float64(got-id.W)) > 1 {
				t.Fatalf("ID width changed to %.1f, want %.1f", got, id.W)
			}
			dragHeaderEdge(tt, header("col.name"), -want+60)
			if got := header("col.name").W; math.Abs(float64(got-120)) > 1 {
				t.Fatalf("name shows %.1f at its minimum, want 120", got)
			}
		})
	}
}

func assertKeyOutlineReaches(t *testing.T, tt *ui.Tester, s *uiState, right float32) {
	t.Helper()
	if s.keySel < 0 {
		t.Fatal("no selected row")
	}
	left, top := keyTableImageOrigin(t, tt, s)
	rowMid := top + int((float32(s.keySel)+0.5)*s.keyTable.RowHeight)
	frame, blue := tt.Image(), rgbaKeyColor(keyRowSelection)
	if frame.RGBAAt(left+1, rowMid) != blue {
		t.Fatal("selected row lost the left outline")
	}
	for x := int(right) - 4; x <= int(right); x++ {
		if frame.RGBAAt(x, rowMid) == blue {
			return
		}
	}
	t.Fatalf("selected row outline does not reach %.1f, row %d, mode %d, filter %d", right, s.keySel, s.keyIDMode, s.keyFilter)
}
