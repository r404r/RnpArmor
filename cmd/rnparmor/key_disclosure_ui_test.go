package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestKeyDisclosureSearchRestoresSelection(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	aurora, coast := s.keys[0], s.keys[1]
	s.keyTable.Columns.Widths = map[string]float32{"id": 168}
	tt := ui.NewTester(s.view, 1120, 769)
	for _, primary := range []rnp.KeySummary{aurora, coast} {
		if !keyDisclosureAccess(t, tt, primary.PrimaryUID).Expanded {
			t.Fatalf("%s did not start expanded", primary.PrimaryUID)
		}
	}
	clickKeyControl(t, tt, aurora.Subkeys[1].KeyID)
	clickKeyControl(t, tt, keyDisclosureAccess(t, tt, aurora.PrimaryUID).Name)
	if s.selected != aurora.Fingerprint || s.selectedSubkey != "" {
		t.Fatal("collapsing a selected child did not select its primary")
	}
	clickKeyControl(t, tt, s.tr("seg.all"))
	clickKeyControl(t, tt, s.tr("col.name"))
	clickKeyControl(t, tt, s.tr("seg.mine"))
	if keyDisclosureAccess(t, tt, aurora.PrimaryUID).Expanded {
		t.Fatal("sort or filter discarded the manual fold")
	}

	setSearch := func(query string) {
		t.Helper()
		for _, item := range tt.AccessAll() {
			if item.Search {
				tt.ClickAt(ui.Point{X: item.Bounds.X + 45, Y: item.Bounds.Y + item.Bounds.H/2})
				tt.Key(ui.Cmd, ui.KeyA)
				if query == "" {
					tt.Key(0, ui.KeyBackspace)
				} else {
					tt.Type(query)
				}
				return
			}
		}
		t.Fatal("missing search field")
	}
	child := aurora.Subkeys[1]
	setSearch("e3")
	if !keyDisclosureAccess(t, tt, aurora.PrimaryUID).Expanded {
		t.Fatal("a matching child did not temporarily open the folded group")
	}
	clickKeyControl(t, tt, keyDisclosureAccess(t, tt, aurora.PrimaryUID).Name)
	if keyDisclosureAccess(t, tt, aurora.PrimaryUID).Expanded {
		t.Fatal("the current query did not allow an explicit temporary fold")
	}
	s.keySearch = " E3 "
	tt.Frame()
	if keyDisclosureAccess(t, tt, aurora.PrimaryUID).Expanded {
		t.Fatal("equivalent query lost its explicit fold")
	}
	setSearch("e3e3")
	if !keyDisclosureAccess(t, tt, aurora.PrimaryUID).Expanded {
		t.Fatal("a new query reused the old query's fold override")
	}
	clickKeyControl(t, tt, child.KeyID)
	if s.selected != aurora.Fingerprint || s.selectedSubkey != child.Fingerprint ||
		!tt.HasText("EdDSA   "+child.KeyID) {
		t.Fatal("search selection did not identify the matching subkey and its inspector card")
	}
	setSearch("")
	if s.selected != aurora.Fingerprint || s.selectedSubkey != "" ||
		keyDisclosureAccess(t, tt, aurora.PrimaryUID).Expanded ||
		!keyDisclosureAccess(t, tt, coast.PrimaryUID).Expanded {
		t.Fatal("clearing search did not restore the fold and primary selection")
	}
	if got := s.keyTable.Columns.Widths["id"]; got != 168 {
		t.Fatalf("existing manual column width changed to %g", got)
	}
}

func TestKeyDisclosureKeepsKeyboardFocusSeparateFromTable(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	aurora, coast := s.keys[0], s.keys[1]
	tt := ui.NewTester(s.view, 1120, 769)
	control := func() ui.AccessInfo { return keyDisclosureAccess(t, tt, aurora.PrimaryUID) }
	clickKeyControl(t, tt, control().Name)
	if s.selected != coast.Fingerprint || control().Expanded || !control().Focused {
		t.Fatal("pointer activation did not focus the folded group independently of row choice")
	}
	for _, key := range []ui.Key{ui.KeyDown, ui.KeyUp, ui.KeyLeft, ui.KeyRight} {
		tt.Key(0, key)
		if s.selected != coast.Fingerprint || s.selectedSubkey != "" || control().Expanded || !control().Focused {
			t.Fatalf("direction key %v on disclosure changed the table or focus", key)
		}
	}
	tt.Key(0, ui.KeySpace)
	if !control().Expanded || !control().Focused {
		t.Fatal("Space did not open the focused group")
	}
	tt.Key(0, ui.KeyEnter)
	if control().Expanded || !control().Focused {
		t.Fatal("Enter did not close the focused group")
	}
	x, top := keyTableImageOrigin(t, tt, s)
	tt.ClickAt(ui.Point{X: float32(x + 155), Y: float32(top + 34 + 17)}) // Coast is the second row with Aurora folded.
	tt.Key(0, ui.KeyDown)
	tt.Key(0, ui.KeyEnter)
	if s.selectedSubkey != coast.Subkeys[0].Fingerprint || control().Focused ||
		!keyDisclosureAccess(t, tt, coast.PrimaryUID).Expanded {
		t.Fatal("table-level Down/Enter lost selection or toggled a group")
	}
}

func TestKeyDisclosureAccessibleCounts(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := secretKeyTableFixture(lang)
			s.keys[0].Subkeys = nil
			for i := 0; i < 100; i++ {
				id := fmt.Sprintf("%016X", i)
				s.keys[0].Subkeys = append(s.keys[0].Subkeys, rnp.KeySummary{
					KeyID: id, Fingerprint: strings.Repeat("92", 12) + id, IsSub: true, HasSecret: true,
				})
			}
			// Put the large group last so all three disclosure cases are visible.
			large := s.keys[0]
			s.keys = []rnp.KeySummary{s.keys[1], s.keys[2], large}
			tt := ui.NewTester(s.view, 680, 769)
			setTesterPreferences(tt, ui.Preferences{TextScale: 1.25})
			one := keyDisclosureAccess(t, tt, s.keys[0].PrimaryUID)
			oneCount := fmt.Sprintf(s.tr("key_group.count_one"), 1)
			if !one.Expanded || !strings.Contains(one.Name, oneCount) {
				t.Fatalf("one-child disclosure has wrong name or state: %+v", one)
			}
			for _, e := range tt.AccessAll() {
				if e.Role == ui.RoleButton && strings.Contains(e.Name, s.keys[1].PrimaryUID) {
					t.Fatal("key without subkeys gained a disclosure")
				}
			}
			button := keyDisclosureAccess(t, tt, large.PrimaryUID)
			total := fmt.Sprintf(s.tr("key_group.count"), len(large.Subkeys))
			if !button.Expanded || !strings.Contains(button.Name, total) ||
				!strings.Contains(button.Description, s.tr("key_group.expanded")) ||
				button.Bounds.W < 44 || button.Bounds.H < 30 || !tt.HasText("99+") {
				t.Fatalf("large disclosure has wrong count, state or target: %+v", button)
			}
			tt.MoveTo(ui.Point{X: button.Bounds.X + button.Bounds.W/2, Y: button.Bounds.Y + button.Bounds.H/2})
			tt.Advance(time.Second)
			if !tt.HasText(total) {
				t.Fatalf("tooltip does not reveal %q", total)
			}
		})
	}
}

func keyDisclosureAccess(t *testing.T, tt *ui.Tester, primary string) ui.AccessInfo {
	t.Helper()
	for _, e := range tt.AccessAll() {
		if e.Role == ui.RoleButton && strings.Contains(e.Name, primary) {
			return e
		}
	}
	t.Fatalf("missing disclosure for %s", primary)
	return ui.AccessInfo{}
}

func clickKeyControl(t *testing.T, tt *ui.Tester, label string) {
	t.Helper()
	if err := tt.Click(label); err != nil {
		t.Fatal(err)
	}
}
