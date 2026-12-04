package main

import (
	"maps"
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
	// Name / Email takes the width the other columns leave, so the rows
	// meet the split. A width the user stored is remembered and shown,
	// and it still grows when the pane is wider. It is not handed to MyGo
	// as the column's minimum: that clamp would refuse a later drag that
	// records a narrower width.
	saved := s.sizeKeyNameColumn(c, cols)
	_, first, last := keyTableRowExtent(cols, s.keyTable.Columns)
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
	// MyGo writes the width map while the headers are built, before the
	// table lays out. A heading fit writes during that layout and must
	// still see a remembered name width, so put it back before returning.
	s.restoreKeyNameWidth(saved)
}

// sizeKeyNameColumn sets the name column's width for this frame.
// saved is the width map as the user left it. When that map remembers a
// name width, this frame's map has the name key removed so the width set
// here is what the table shows, and a drag of another column cannot freeze
// the on-screen width into the map.
func (s *uiState) sizeKeyNameColumn(c *ui.Context, cols []ui.TableColumn) (saved map[string]float32) {
	name := keyNameColumn(cols)
	if name == nil {
		return nil
	}
	declaredMin := name.MinWidth
	// Short key IDs at the normal size may use the declared minimum, so
	// the status outline stays inside the default 1120 DIP split. A
	// fingerprint, or larger text, keeps the declared width and scrolls.
	floor := declaredMin
	if s.keyIDMode != keyIDModeShort || c.Preferences().TextScale > 1 {
		floor = max(declaredMin, name.Width)
	}
	saved = s.keyTable.Columns.Widths
	stored, remembered := saved["name"]
	remembered = remembered && stored > 0
	room, known := keyNameRoom(c, cols, saved, s.keySplitPct)
	if !known {
		// Share whatever width is left. A stored width can only be a
		// minimum here, because the pane itself was not measured.
		name.Width = 0
		name.MinWidth = floor
		if remembered {
			name.MinWidth = stored
		}
		return saved
	}
	// A stored width replaces the declared floor, including one the user
	// dragged below that floor. Extra room still widens the column.
	show := floor
	if remembered {
		show = stored
	}
	if room > show {
		show = room
	}
	name.Width = show
	// The declared minimum is the only clamp. The width shown above is
	// not a minimum that a later drag is forbidden to cross.
	name.MinWidth = declaredMin
	if remembered {
		stripped := maps.Clone(saved)
		delete(stripped, "name")
		s.keyTable.Columns.Widths = stripped
	}
	return saved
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

// restoreKeyNameWidth keeps a remembered name width when this frame's map
// changed for some other column. MyGo clones the map for every resize and,
// before writing the dragged column, freezes each flexible column in front
// of it at the width on screen. That freeze, and a map that simply dropped
// the name key, are not the user resizing Name / Email. A change of the
// name key alone is.
func (s *uiState) restoreKeyNameWidth(saved map[string]float32) {
	const nameID = "name"
	remembered, keep := float32(0), false
	before := saved
	if w, ok := saved[nameID]; ok && w > 0 {
		keep, remembered = true, w
		before = maps.Clone(saved)
		delete(before, nameID)
	}
	after := s.keyTable.Columns.Widths
	nameChanged := keyWidthChanged(before, after, nameID)
	otherChanged := keyOtherWidthsChanged(before, after, nameID)
	if !keep {
		// Nothing was stored. A flexible name frozen in front of another
		// column's drag is still not a width the user chose.
		if nameChanged && otherChanged {
			merged := maps.Clone(after)
			delete(merged, nameID)
			s.keyTable.Columns.Widths = keyWidthsOrNil(merged)
		}
		return
	}
	if !nameChanged && !otherChanged {
		s.keyTable.Columns.Widths = saved
		return
	}
	if otherChanged {
		merged := maps.Clone(after)
		if merged == nil {
			merged = map[string]float32{}
		}
		merged[nameID] = remembered
		s.keyTable.Columns.Widths = merged
	}
}

func keyWidthChanged(before, after map[string]float32, id string) bool {
	bw, bok := before[id]
	aw, aok := after[id]
	if bok != aok {
		return true
	}
	return bok && bw != aw
}

func keyOtherWidthsChanged(before, after map[string]float32, id string) bool {
	seen := map[string]struct{}{}
	for k := range before {
		seen[k] = struct{}{}
	}
	for k := range after {
		seen[k] = struct{}{}
	}
	for k := range seen {
		if k != id && keyWidthChanged(before, after, k) {
			return true
		}
	}
	return false
}

func keyWidthsOrNil(widths map[string]float32) map[string]float32 {
	if len(widths) == 0 {
		return nil
	}
	return widths
}

func keyNameColumn(cols []ui.TableColumn) *ui.TableColumn {
	for i := range cols {
		if cols[i].ID == "name" {
			return &cols[i]
		}
	}
	return nil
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
	default:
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
