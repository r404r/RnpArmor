package main

import (
	"fmt"
	"testing"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func TestWorkspaceNavigationFitsAndKeepsSelectionSemantics(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		for _, scale := range []float32{1, 1.25} {
			t.Run(fmt.Sprintf("%s/%g", lang, scale), func(t *testing.T) {
				prefs := ui.Preferences{TextScale: scale}
				wide := ui.NewTester(secretKeyTableFixture(lang).view, 1120, 769)
				setTesterPreferences(wide, prefs)
				wideWidths := map[string]float32{}
				for _, item := range wide.AccessAll() {
					if item.Role == ui.RoleTab || item.Role == ui.RoleRadio {
						wideWidths[item.Name] = item.Bounds.W
					}
				}

				s := secretKeyTableFixture(lang)
				tt := ui.NewTester(s.view, 680, 769)
				setTesterPreferences(tt, prefs)
				var tabs, selected, filters, checked int
				var scope bool
				for _, item := range tt.AccessAll() {
					switch {
					case item.Role == ui.RoleRadioGroup && item.Name == s.tr("label.key_scope"):
						scope = true
					case item.Role == ui.RoleTab:
						tabs++
						if item.Selected || item.Checked {
							selected++
						}
					case item.Role == ui.RoleRadio && (item.Name == s.tr("seg.all") ||
						item.Name == s.tr("seg.mine") || item.Name == s.tr("seg.public")):
						filters++
						if item.Checked {
							checked++
						}
					default:
						continue
					}
					bounds := item.Bounds
					if bounds.X < 0 || bounds.X+bounds.W > 680 || bounds.W+0.1 < wideWidths[item.Name] {
						t.Fatalf("navigation element %q is clipped: %+v", item.Name, bounds)
					}
				}
				if !scope || tabs != 5 || selected != 1 || filters != 3 || checked != 1 {
					t.Fatalf("wrong navigation roles or selection: scope=%v, tabs=%d/%d, filters=%d/%d",
						scope, selected, tabs, checked, filters)
				}
				clickKeyControl(t, tt, s.tr("tab.portable"))
				if s.tab != 4 {
					t.Fatal("fifth workspace was unreachable")
				}
				clickKeyControl(t, tt, s.tr("tab.keys"))
				for i, key := range []string{"tab.text", "tab.file", "tab.packet", "tab.portable"} {
					tt.Key(0, ui.KeyRight)
					if s.tab != i+1 || !tt.Focused(s.tr(key)) {
						t.Fatalf("workspace arrow did not select and focus %s", key)
					}
				}
				tt.Key(0, ui.KeyHome)
				tt.Key(0, ui.KeyEnd)
				if s.tab != 4 {
					t.Fatal("End did not choose the last workspace")
				}
				tt.Key(0, ui.KeyHome)
				if s.tab != 0 || !tt.Focused(s.tr("tab.keys")) {
					t.Fatal("Home did not restore selection and focus to the first workspace")
				}
				clickKeyControl(t, tt, s.tr("seg.mine"))
				tt.Key(0, ui.KeyRight)
				if s.keyFilter != keyFilterPublic || !tt.Focused(s.tr("seg.public")) {
					t.Fatal("scope arrow did not select and focus the next filter")
				}
			})
		}
	}
}

// setTesterPreferences applies desktop settings and paints one frame.
// MyGo 1.0 SetPreferences no longer settles the way v0.10 did, so a check
// of layout or pixels has to run after that frame.
func setTesterPreferences(tt *ui.Tester, p ui.Preferences) {
	tt.SetPreferences(p)
	tt.Frame()
}

func TestWorkspaceNavigationSelectedColors(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	tt := ui.NewTester(s.view, 1120, 769)
	checkFill := func(label string, want style.Color) {
		t.Helper()
		r, ok := tt.Find(label)
		if !ok {
			t.Fatalf("missing %q", label)
		}
		got := tt.Image().RGBAAt(int(r.X+r.W/2), int(r.Y+4))
		if got != rgbaKeyColor(want) {
			t.Fatalf("%q fill %v, want %v", label, got, want)
		}
	}
	checkFill(s.tr("tab.keys"), navBlue)
	checkFill(s.tr("seg.mine"), navFilterFill)
	prefs := ui.Preferences{HighContrast: true}
	setTesterPreferences(tt, prefs)
	theme := rnpLightTheme(prefs)
	checkFill(s.tr("tab.keys"), theme.Surface)
	checkFill(s.tr("seg.mine"), theme.Surface)
}
