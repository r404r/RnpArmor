package main

import "github.com/egoist/mygo/ui"

var (
	navBlue         = ui.Hex("#1D4ED8")
	navHoverFill    = ui.Hex("#E2EAF5")
	navFilterFill   = ui.Hex("#E5EEFF")
	navFilterText   = ui.Hex("#1E3A8A")
	navFilterBorder = ui.Hex("#5070BE")
)

func (s *uiState) viewWorkspaceTabs(c *ui.Context) {
	keys := [...]string{"tab.keys", "tab.text", "tab.file", "tab.packet", "tab.portable"}
	tabs := ui.TabsBase(c, &s.tab, len(keys))
	tabs.List.Value("workspaces").Wrap().Gap(8).Padding(4, 5).Children(func() {
		for i, key := range keys {
			tab := tabs.Tab(i).Padding(6, 10).Radius(6).MinHeight(32).AlignItems(ui.Center)
			viewNavigationChoice(c, tab, s.tr(key), i == s.tab, true)
		}
	})
}

func (s *uiState) viewKeyScope(c *ui.Context) {
	keys := [...]string{"seg.all", "seg.mine", "seg.public"}
	filters := ui.SegmentedBase(c, &s.keyFilter, len(keys))
	track := filters.Track.Label(s.tr("label.key_scope")).Gap(6).Padding(4, 5).
		Radius(8).Border(1, c.Theme().Border).Background(c.Theme().Surface)
	track.Children(func() {
		for i, key := range keys {
			segment := filters.Segment(i).Radius(5).Padding(4, 8).MinHeight(26).Shrink(0)
			viewNavigationChoice(c, segment, s.tr(key), i == s.keyFilter, false)
		}
	})
}

func viewNavigationChoice(c *ui.Context, item ui.Element, label string, selected, solid bool) {
	theme, highContrast := c.Theme(), c.Preferences().HighContrast
	item.Label(label).TextColor(theme.Text).Border(1, ui.Transparent).
		FocusRingColor(theme.Text).FocusRingOffset(2)
	switch {
	case highContrast && selected:
		item.Background(theme.Surface).Border(2, theme.Text)
	case selected && solid:
		item.Background(navBlue).Border(1, navBlue).TextColor(ui.Hex("#FFFFFF"))
	case selected:
		item.Background(navFilterFill).Border(1, navFilterBorder).TextColor(navFilterText)
	case item.Hovered() && highContrast:
		item.Background(theme.SurfaceHover).Border(1, theme.Text)
	case item.Hovered():
		item.Background(navHoverFill)
	}
	item.Children(func() {
		text := ui.Text(c, label).SingleLine()
		if selected {
			text.Bold()
			if highContrast {
				text.Underline()
			}
		}
	})
}
