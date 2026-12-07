package main

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	// renderOwnCertificationBadge marks an active certification issued by a key
	// whose secret part is in this workspace.
)

func renderOwnCertificationBadge(label string) {
	c := ui.Current()
	background := s.Hex("#E7F6EC")
	foreground := s.Hex("#14532D")
	border := s.Hex("#15803D")
	borderWidth := float32(1)
	if c.Preferences().HighContrast {
		background = s.Palette.Surface
		foreground = s.Palette.Text
		border = s.Palette.Text
		borderWidth = 2
	}

	ui.Row().Style(s.AlignSelf(s.Start), s.MaxWidth(s.Percent(100)), s.NoShrink(true), s.Padding(3, 8), s.Radius(6), s.Background(background), s.BorderWidth(borderWidth), s.BorderColor(border)).
		Children(func() {
			ui.Text("✓ "+label).Style(s.Shrink(1), s.FontSize(12), s.TextColor(foreground))
		})
}
