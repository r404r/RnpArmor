package main

import (
	"image"
	"image/color"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestSecretKeyRowStyle(t *testing.T) {
	now := time.Unix(100, 0)
	group := rnp.KeySummary{HasSecret: true, IsProtected: true, IsLocked: true, Subkeys: []rnp.KeySummary{{}}}
	revoked := group
	revoked.IsRevoked, revoked.ExpiresUnix = true, 99
	for _, tc := range []struct {
		name     string
		filter   int
		row      keyTableRow
		selected bool
		want     keyRowAppearance
	}{
		{"locked grouped primary", keyFilterMine, keyTableRow{Key: group}, false, keyRowAppearance{grouped: true}},
		{"revoked primary selected", keyFilterMine, keyTableRow{Key: revoked}, true, keyRowAppearance{grouped: true, invalid: true, selected: true}},
		{"expired secret subkey", keyFilterMine, keyTableRow{Key: rnp.KeySummary{HasSecret: true, ExpiresUnix: 100}, Sub: true}, false, keyRowAppearance{invalid: true}},
		{"valid secret subkey", keyFilterMine, keyTableRow{Key: rnp.KeySummary{HasSecret: true, ExpiresUnix: 101}, Sub: true}, false, keyRowAppearance{}},
		{"expired public placeholder", keyFilterMine, keyTableRow{Key: rnp.KeySummary{ExpiresUnix: 99}, Sub: true}, false, keyRowAppearance{}},
		{"valid standalone primary", keyFilterMine, keyTableRow{Key: rnp.KeySummary{HasSecret: true}}, false, keyRowAppearance{}},
		{"expired standalone selected", keyFilterMine, keyTableRow{Key: rnp.KeySummary{HasSecret: true, ExpiresUnix: 99}}, true, keyRowAppearance{invalid: true, selected: true}},
		{"show all", keyFilterAll, keyTableRow{Key: revoked}, true, keyRowAppearance{}},
		{"public view", keyFilterPublic, keyTableRow{Key: rnp.KeySummary{IsRevoked: true}}, true, keyRowAppearance{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyRowStyle(tc.filter, tc.row, keyStatusCode(tc.row.Key, now), tc.selected); got != tc.want {
				t.Fatalf("style %+v, want %+v", got, tc.want)
			}
		})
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
			tt.SetPreferences(ui.Preferences{HighContrast: true})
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
	tt.ClickAt(float32(x+16), float32(top+17))
	if !keyCollapsed(s.collapsedKeys, s.keys[0].Fingerprint) || tt.HasText(s.keys[0].Subkeys[0].KeyID) {
		t.Fatal("disclosure did not collapse the original primary's subkeys")
	}
	tt.Move(float32(x+125), float32(top-10))
	assertKeyRowPixels(t, tt.Image(), x+6, x+100, top+5, rgbaKeyColor(keyRowGroupFill))
	tt.ClickAt(float32(x+16), float32(top+17))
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
	tt.ClickAt(revoked.X+18, revoked.Y+revoked.H/2)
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
	tt.SetPreferences(ui.Preferences{HighContrast: true})
	x, top = keyTableImageOrigin(t, tt, s)
	before, _ := tt.Find(s.tr("col.name"))
	tt.Scroll(float32(x+120), float32(top+40), 145, 0)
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

func TestSecretKeyTableDefaultSplitShowsEntireSelection(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			capture := func(width int) (*image.RGBA, int, int, int) {
				s := secretKeyTableFixture(lang)
				s.keySplitPct = 0 // Use the same initial split as the app.
				tt := ui.NewTester(s.view, width, 769)
				status, ok := tt.Find(s.tr("col.status"))
				if !ok {
					t.Fatal("missing status column")
				}
				if !tt.HasText(s.tr("badge.revoked")) {
					t.Fatal("missing localized revoked status")
				}
				x, top := keyTableImageOrigin(t, tt, s)
				return tt.Image(), x, top + 3*34, int(math.Round(float64(status.X)))
			}

			wide, _, wideRow, wideStatus := capture(1380)
			frame, left, row, status := capture(1120)
			blue := rgbaKeyColor(keyRowSelection)
			if got := frame.RGBAAt(left+6, row+16); got != rgbaKeyColor(keyRowGroupMark) {
				t.Fatalf("selected revoked primary lost its short marker: %v", got)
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

func rgbaKeyColor(c ui.Color) color.RGBA { return color.RGBA{R: c.R, G: c.G, B: c.B, A: c.A} }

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
	return &uiState{
		langIdx: LangIndex(lang), keyFilter: keyFilterMine, keySplitPct: 58,
		selected: revoked.Fingerprint, workspace: "/demo/RnpArmor", version: "0.18.1", statusKey: "status.ready",
		keys: []rnp.KeySummary{studio, revoked, lone, old, public},
	}
}
