package main

import (
	"slices"
	"time"

	"github.com/egoist/mygo/ui"
)

var (
	keyRowGroupFill   = ui.Hex("#EEE9FA")
	keyRowInvalidFill = ui.Hex("#D1D5DB")
	keyRowGroupMark   = ui.Hex("#594682")
	keyRowSelection   = ui.Hex("#1D4ED8")
)

type keyRowAppearance struct {
	grouped  bool
	invalid  bool
	selected bool
}

func keyRowStyle(filter int, item keyTableRow, status string, selected bool) keyRowAppearance {
	if filter != keyFilterMine {
		return keyRowAppearance{}
	}
	return keyRowAppearance{
		grouped:  item.Key.HasSecret && !item.Sub && len(item.Key.Subkeys) > 0,
		invalid:  item.Key.HasSecret && (status == "revoked" || status == "expired"),
		selected: selected,
	}
}

func (s *uiState) viewKeyTable(c *ui.Context, cols []ui.TableColumn, rows []keyTableRow) {
	mine := s.keyFilter == keyFilterMine
	var width float32
	var first, last int
	if mine {
		width, first, last = keyTableRowExtent(cols, s.keyTable.Columns)
		if s.keyIDMode == keyIDModeShort {
			// Let the name use the room left by fixed columns. Compute
			// the cap first so it keeps its original width on wide panes.
			cols[1].Width = 0
		}
	}
	now := time.Now().UTC()
	table := ui.Table(c, &s.keyTable, cols, len(rows), func(row, col int) {
		if row < 0 || row >= len(rows) {
			return
		}
		item := rows[row]
		status := keyStatusCode(item.Key, now)
		style := keyRowStyle(s.keyFilter, item, status, row == s.keySel)
		if style == (keyRowAppearance{}) {
			s.viewKeyTableCell(c, item, col, status, style)
			return
		}
		cell := keyTablePaintedCell(c, style, col == first, col == last, cols[col].ID == "type")
		cell.Children(func() {
			s.viewKeyTableCell(c, item, col, status, style)
		})
	}).Height(500)
	// The native cells cover the complete table even when the split pane
	// is wider than the columns. The split pane itself keeps its width.
	if mine {
		table.MaxWidth(width)
	}
}

func keyTableRowExtent(cols []ui.TableColumn, layout ui.TableLayout) (width float32, first, last int) {
	// MyGo orders these movable columns by ID, followed by the remaining
	// columns in their declared order. It clamps resized widths to minima.
	firstRank, lastRank := len(layout.Order)+len(cols), -1
	for i, col := range cols {
		w := col.Width
		if resized, ok := layout.Widths[col.ID]; ok {
			w = resized
		}
		width += max(w, col.MinWidth)
		rank := slices.Index(layout.Order, col.ID)
		if rank == -1 {
			rank = len(layout.Order) + i
		}
		if rank < firstRank {
			firstRank, first = rank, i
		}
		if rank > lastRank {
			lastRank, last = rank, i
		}
	}
	return width, first, last
}

func keyTablePaintedCell(c *ui.Context, style keyRowAppearance, first, last, typeCol bool) ui.Element {
	theme := c.Theme()
	highContrast := c.Preferences().HighContrast
	fill, groupMark, selection := theme.Surface, keyRowGroupMark, keyRowSelection
	if highContrast {
		groupMark, selection = theme.Text, theme.Text
	} else if style.invalid {
		fill = keyRowInvalidFill
	} else if style.grouped {
		fill = keyRowGroupFill
	}

	// Fixed-height MyGo v0.10.0 table cells use Space(2.5) inline padding.
	// Extend the paint to the cell edges, then restore its text inset.
	padding := theme.Space(2.5)
	cell := ui.Row(c).Margin(0, -padding).Padding(0, padding).
		Grow(1).MinWidth(0).FillHeight().AlignItems(ui.Center).
		Background(fill).TextColor(theme.Text)

	return cell.DrawOver(func(p *ui.Painter, r ui.Rect) {
		inset := float32(1)
		if highContrast && style.invalid {
			p.Fill(ui.Rect{X: r.X, Y: r.Y, W: r.W, H: 2}, theme.Text, 0)
			inset = 4 // Leave a gap between the status rule and selection.
		}
		if typeCol && style.grouped {
			p.Fill(ui.Rect{X: r.X + 5, Y: r.Y + 7, W: 3, H: r.H - 14}, groupMark, 1)
		}
		if style.selected {
			paintKeyRowSelection(p, r, selection, inset, first, last)
		}
	})
}

func paintKeyRowSelection(p *ui.Painter, r ui.Rect, color ui.Color, inset float32, first, last bool) {
	const thickness = 2
	left, right := r.X, r.X+r.W
	if first {
		left++
	}
	if last {
		right--
	}
	top, bottom := r.Y+inset, r.Y+r.H-1
	p.Fill(ui.Rect{X: left, Y: top, W: right - left, H: thickness}, color, 0)
	p.Fill(ui.Rect{X: left, Y: bottom - thickness, W: right - left, H: thickness}, color, 0)
	if first {
		p.Fill(ui.Rect{X: left, Y: top, W: thickness, H: bottom - top}, color, 0)
	}
	if last {
		p.Fill(ui.Rect{X: right - thickness, Y: top, W: thickness, H: bottom - top}, color, 0)
	}
}

func (s *uiState) viewKeyTableCell(c *ui.Context, item keyTableRow, col int, status string, style keyRowAppearance) {
	k := item.Key
	switch col {
	case 0:
		if item.Sub {
			ui.Text(c, subkeyTypeText(s.lang()))
			return
		}
		ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
			if len(k.Subkeys) > 0 {
				mark := "▾"
				if keyCollapsed(s.collapsedKeys, k.Fingerprint) {
					mark = "▸"
				}
				if rnpDisclosure(c, mark).Clicked() {
					s.toggleCollapsed(k.Fingerprint)
				}
			}
			badge := "badge.public"
			if k.HasSecret {
				badge = "badge.secret"
			}
			label := ui.Text(c, s.tr(badge))
			if style.grouped {
				label.Bold()
			}
		})
	case 1:
		if item.Sub {
			ui.Text(c, subkeyUsageText(s.lang(), k))
			return
		}
		ui.Text(c, k.PrimaryUID)
	case 2:
		ui.Text(c, keyIDText(k.Fingerprint, k.KeyID, s.keyIDMode))
	case 3:
		ui.Text(c, k.Algorithm)
	default:
		label := ui.Text(c, s.tr("badge."+status))
		if style.invalid {
			label.Bold()
		}
	}
}
