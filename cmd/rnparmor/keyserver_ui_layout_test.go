package main

import (
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestKeyserverSearchLayoutBeforeSearch(t *testing.T) {
	const width, height = 640, 520
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := &uiState{langIdx: LangIndex(lang)}
			tt := ui.NewTester(func(c *ui.Context) { s.viewKeyserverSearch(c) }, width, height)

			titleText := s.tr("title.ks_results")
			title, ok := tt.Find(titleText)
			if !ok {
				t.Fatalf("results title %q missing; texts=%v", titleText, tt.Texts())
			}
			if tt.HasText("没有找到") || tt.HasText(s.tr("empty.ks_hits")) {
				t.Fatalf("empty result shown before search: %v", tt.Texts())
			}

			search, ok := tt.AccessByRole(ui.RoleButton, s.tr("btn.ks_search"))
			if !ok {
				t.Fatalf("search button missing; texts=%v", tt.Texts())
			}
			if search.Bounds.Y+search.Bounds.H > title.Y {
				t.Fatalf("search button is not above the results title: button=%v title=%v", search.Bounds, title)
			}
			if search.Bounds.W >= float32(width)/2 {
				t.Fatalf("search button is stretched across the window: %v", search.Bounds)
			}

			closeBtn, ok := tt.AccessByRole(ui.RoleButton, s.tr("btn.close"))
			if !ok {
				t.Fatalf("close button missing; texts=%v", tt.Texts())
			}
			if closeBtn.Bounds.X <= search.Bounds.X {
				t.Fatalf("close is not to the right of search: close=%v search=%v", closeBtn.Bounds, search.Bounds)
			}
			if closeBtn.Bounds.Y+closeBtn.Bounds.H < float32(height)-80 {
				t.Fatalf("close is not near the window bottom: %v height=%d", closeBtn.Bounds, height)
			}

			field, ok := tt.AccessByRole(ui.RoleTextField, "")
			if !ok {
				t.Fatalf("query field missing")
			}
			if field.Bounds.H < 60 || field.Bounds.H > 96 {
				t.Fatalf("query height %.1f is not about three lines", field.Bounds.H)
			}
			if field.Bounds.H >= float32(height)/2 {
				t.Fatalf("query height %.1f is not clearly under half the window", field.Bounds.H)
			}
		})
	}
}

func TestKeyserverSearchEmptyHitsBelowTitle(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			s := &uiState{langIdx: LangIndex(lang), ksSearched: true}
			tt := ui.NewTester(func(c *ui.Context) { s.viewKeyserverSearch(c) }, 640, 520)
			title, ok := tt.Find(s.tr("title.ks_results"))
			if !ok {
				t.Fatalf("results title missing; texts=%v", tt.Texts())
			}
			empty, ok := tt.Find(s.tr("empty.ks_hits"))
			if !ok {
				t.Fatalf("empty result missing; texts=%v", tt.Texts())
			}
			if empty.Y <= title.Y {
				t.Fatalf("empty result is not below the title: empty=%v title=%v", empty, title)
			}
		})
	}
}

func TestKeyserverSearchWindowIsModal(t *testing.T) {
	s := &uiState{langIdx: LangIndex(LangEN)}
	search := s.searchWindowOptions()
	if !search.Modal {
		t.Fatal("search window Modal is false")
	}
	if search.Width != 640 || search.Height != 520 {
		t.Fatalf("search window size = %dx%d", search.Width, search.Height)
	}
	child := s.childWindowOptions("child", 320, 240, func(*ui.Context) {})
	if child.Modal {
		t.Fatal("shared openChild Modal is true")
	}
}
