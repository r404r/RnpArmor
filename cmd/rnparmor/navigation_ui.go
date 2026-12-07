package main

import (
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

var (
	navBlue         = style.Hex("#1D4ED8")
	navHoverFill    = style.Hex("#E2EAF5")
	navFilterFill   = style.Hex("#E5EEFF")
	navFilterText   = style.Hex("#1E3A8A")
	navFilterBorder = style.Hex("#5070BE")
	navChoiceHC     = style.Of(
		style.Hover(style.Background(style.Palette.SurfaceHover), style.BorderWidth(1), style.BorderColor(style.Palette.Text)),
		style.Checked(style.Background(style.Palette.Surface), style.BorderWidth(2), style.BorderColor(style.Palette.Text)),
	)
	navChoiceSolid = style.Of(
		style.Hover(style.Background(navHoverFill)),
		style.Checked(style.Background(navBlue), style.BorderWidth(1), style.BorderColor(navBlue), style.TextColor(style.Hex("#FFFFFF"))),
	)
	navChoiceFilter = style.Of(
		style.Hover(style.Background(navHoverFill)),
		style.Checked(
			style.Background(navFilterFill),
			style.BorderWidth(1),
			style.BorderColor(navFilterBorder),
			style.TextColor(navFilterText),
		),
	)
)

func (s *uiState) viewWorkspaceTabs() {
	keys := [...]string{"tab.keys", "tab.text", "tab.file", "tab.packet", "tab.portable"}
	tabSig := s.bindInt(&s.tab)
	tabs := ui.TabsBase(tabSig)
	tabs.List.Value("workspaces").Style(style.Wrap(true), style.Gap(8), style.Padding(4, 5)).Children(func() {
		for i, key := range keys {
			i := i
			label := s.tr(key)
			tab := tabs.Tab().Style(style.Padding(6, 10), style.Radius(6), style.MinHeight(32), style.Align(style.Center))
			viewNavigationChoice(tab, label, func() bool { return tabSig.Get() == i }, true)
		}
	})
	tabs.List.OnChange(func() { s.selectTab(tabSig.Get()) })
}

func (s *uiState) viewKeyScope() {
	keys := [...]string{"seg.all", "seg.mine", "seg.public"}
	filter := s.bindInt(&s.keyFilter)
	filters := ui.SegmentedBase(filter)
	filters.Group.Label(s.tr("label.key_scope")).Style(
		style.Gap(6),
		style.Padding(4, 5),
		style.Radius(8),
		style.BorderWidth(1),
		style.BorderColor(style.Palette.Border),
		style.Background(style.Palette.Surface),
	).Children(func() {
		for i, key := range keys {
			i := i
			label := s.tr(key)
			segment := filters.Segment().Style(style.Radius(5), style.Padding(4, 8), style.MinHeight(26), style.Shrink(0))
			viewNavigationChoice(segment, label, func() bool { return filter.Get() == i }, false)
		}
	})
}

func viewNavigationChoice(item ui.Element, label string, selected func() bool, solid bool) {
	c := ui.Current()
	item.Label(label).Style(
		style.TextColor(style.Palette.Text),
		style.BorderWidth(1),
		style.BorderColor(style.Transparent),
		style.Dynamic(func() style.Attr {
			if c.Preferences().HighContrast {
				return navChoiceHC
			}
			if solid {
				return navChoiceSolid
			}
			return navChoiceFilter
		}),
	).FocusRingColor(style.Palette.Text).FocusRingOffset(2)
	item.Children(func() {
		ui.Text(label).Style(style.SingleLine(true), style.Dynamic(func() style.Attr {
			if !selected() {
				return style.Attr{}
			}
			if c.Preferences().HighContrast {
				return style.Of(style.FontWeight(style.Bold), style.Underline(true))
			}
			return style.FontWeight(style.Bold)
		}))
	})
}
