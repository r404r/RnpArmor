package main

import "github.com/egoist/mygo/ui"

// renderOwnCertificationBadge marks an active certification issued by a key
// whose secret part is in this workspace.
func renderOwnCertificationBadge(c *ui.Context, label string) {
	background := ui.Hex("#E7F6EC")
	foreground := ui.Hex("#14532D")
	border := ui.Hex("#15803D")
	borderWidth := float32(1)
	if c.Preferences().HighContrast {
		theme := c.Theme()
		background = theme.Surface
		foreground = theme.Text
		border = theme.Text
		borderWidth = 2
	}

	ui.Row(c).AlignSelf(ui.Start).MaxWidthPercent(100).Shrink(0).
		Padding(3, 8).Radius(6).Background(background).Border(borderWidth, border).
		Children(func() {
			ui.Text(c, "✓ "+label).Shrink(1).FontSize(12).TextColor(foreground)
		})
}
