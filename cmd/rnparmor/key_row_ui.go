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

// keyRowStyle is the same in All, My Keys, and Public. A public subkey
// that has no secret material keeps the original fill when its primary
// key does. groupSecret is that primary key's HasSecret.
func keyRowStyle(item keyTableRow, groupSecret bool, status string, selected bool) keyRowAppearance {
	if item.Sub && !item.Key.HasSecret && groupSecret {
		return keyRowAppearance{selected: selected}
	}
	return keyRowAppearance{
		grouped:  !item.Sub && len(item.Key.Subkeys) > 0,
		invalid:  status == "revoked" || status == "expired",
		selected: selected,
	}
}

func keyGroupHasSecret(rows []keyTableRow, item keyTableRow) bool {
	if !item.Sub {
		return item.Key.HasSecret
	}
	for _, row := range rows {
		if !row.Sub && row.PrimaryFP == item.PrimaryFP {
			return row.Key.HasSecret
		}
	}
	return false
}

func (s *uiState) viewKeyTable(c *ui.Context, cols []ui.TableColumn, rows []keyTableRow, collapsed map[string]bool) {
	cols = s.sizeKeyTableColumns(c, cols)
	s.keyTable.HeaderCell = func(header ui.Element, col int) {
		if cols[col].Fixed {
			header.Role(ui.RoleNone)
		}
	}
	first, last := keyTableOutlineColumns(cols, s.keyTable.Columns.Order)
	now := time.Now().UTC()
	ui.Table(c, &s.keyTable, cols, len(rows), func(row, col int) {
		if row < 0 || row >= len(rows) {
			return
		}
		item := rows[row]
		status := keyStatusCode(item.Key, now)
		style := keyRowStyle(item, keyGroupHasSecret(rows, item), status, row == s.keySel)
		if style == (keyRowAppearance{}) {
			s.viewKeyTableCell(c, item, col, status, style, collapsed)
			return
		}
		cell := keyTablePaintedCell(c, style, col == first, col == last, cols[col].ID == "type")
		cell.Children(func() {
			s.viewKeyTableCell(c, item, col, status, style, collapsed)
		})
	}).Grow(1).MinHeight(0).FillWidth()
}

// sizeKeyTableColumns lets Name / Email fill the pane until the user
// chooses a width. Afterward, unoccupied space belongs to the row, so
// the selected outline still reaches the divider.
func (s *uiState) sizeKeyTableColumns(c *ui.Context, cols []ui.TableColumn) []ui.TableColumn {
	name := keyNameColumn(cols)
	if name == nil {
		return cols
	}
	widths := s.keyTable.Columns.Widths
	room, known := keyNameRoom(c, cols, widths, s.keySplitPct)
	if !known {
		return cols
	}
	if widths["name"] > 0 {
		spare := room - keyColumnDIP(*name, widths)
		// MyGo clamps a table column to at least 16 DIPs. A narrower
		// gap stays inside the table instead of adding horizontal overflow.
		if spare >= 16 {
			cols = append(cols, ui.TableColumn{ID: "filler", Width: spare, Fixed: true})
		}
		return cols
	}

	// Short IDs at normal size can use the minimum to show Status and
	// the selection outline. Larger text and full fingerprints can scroll.
	preferred := name.MinWidth
	if s.keyIDMode != keyIDModeShort || c.Preferences().TextScale > 1 {
		preferred = name.Width
	}
	name.Width = max(preferred, room)
	return cols
}

// keyNameRoom is the width left for Name / Email inside the list card.
// known is false when the pane cannot be measured. The first pane takes
// its share after the one-DIP divider, bounded by both panes' minima.
// The result is negative when the other columns already fill the card.
func keyNameRoom(c *ui.Context, cols []ui.TableColumn, widths map[string]float32, splitPct float32) (room float32, known bool) {
	viewW, _ := c.Size()
	splitW := viewW - 2*windowContentPadding
	if splitW <= 1 || splitPct <= 0 {
		return 0, false
	}
	// MyGo SplitPercent keeps its stored ratio when a window resize
	// reaches a pane's minimum, so use the displayed width rather than
	// giving the table space that belongs to the detail pane.
	shared := splitW - 1
	minPane := c.Theme().Space(10)
	pane := max(minPane, min(splitPct/100*shared, shared-minPane))
	inner := pane - 2*(keyListPanePadding+1)
	var others float32
	for i := range cols {
		if cols[i].ID == "name" {
			continue
		}
		others += keyColumnDIP(cols[i], widths)
	}
	return inner - others, true
}

// keyColumnDIP is the width MyGo will give a column that has one: a width
// the user stored, otherwise the column's own, clamped to its minimum.
func keyColumnDIP(col ui.TableColumn, widths map[string]float32) float32 {
	w := col.Width
	if v, ok := widths[col.ID]; ok && !col.Fixed && v > 0 {
		w = v
	}
	if w <= 0 {
		w = col.MinWidth
	}
	if col.MaxWidth > 0 {
		w = min(w, col.MaxWidth)
	}
	return max(w, col.MinWidth, 16)
}

func keyNameColumn(cols []ui.TableColumn) *ui.TableColumn {
	for i := range cols {
		if cols[i].ID == "name" {
			return &cols[i]
		}
	}
	return nil
}

func keyTableOutlineColumns(cols []ui.TableColumn, order []string) (first, last int) {
	// MyGo orders the movable headers by ID and keeps the fixed
	// filler in its declared position at the end.
	firstRank, lastRank := len(order)+len(cols), -1
	for i, col := range cols {
		if col.Fixed {
			lastRank, last = len(order)+len(cols), i
			continue
		}
		rank := slices.Index(order, col.ID)
		if rank == -1 {
			rank = len(order) + i
		}
		if rank < firstRank {
			firstRank, first = rank, i
		}
		if rank > lastRank {
			lastRank, last = rank, i
		}
	}
	return first, last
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

func (s *uiState) viewKeyTableCell(c *ui.Context, item keyTableRow, col int, status string, style keyRowAppearance, collapsed map[string]bool) {
	k := item.Key
	switch col {
	case 0:
		if item.Sub {
			keyTableLabel(c, subkeyTypeText(s.lang()))
			return
		}
		ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
			if len(k.Subkeys) > 0 {
				s.viewKeyDisclosure(c, k, !keyCollapsed(collapsed, k.Fingerprint))
			}
			badge := "badge.public"
			if k.HasSecret {
				badge = "badge.secret"
			}
			label := keyTableLabel(c, s.tr(badge))
			if style.grouped {
				label.Bold()
			}
		})
	case 1:
		if item.Sub {
			keyTableLabel(c, subkeyUsageText(s.lang(), k))
			return
		}
		ui.Text(c, k.PrimaryUID).SingleLine()
	case 2:
		keyTableLabel(c, keyIDText(k.Fingerprint, k.KeyID, s.keyIDMode))
	case 3:
		ui.Text(c, s.keyAlgorithmText(k)).MinWidth(0)
	case 4:
		label := keyTableLabel(c, s.tr("badge."+status))
		if style.invalid {
			label.Bold()
		}
	}
}

func keyTableLabel(c *ui.Context, text string) ui.Element {
	label := ui.Text(c, text)
	if c.Preferences().TextScale > 1.25 {
		label.SingleLine()
	}
	return label
}
