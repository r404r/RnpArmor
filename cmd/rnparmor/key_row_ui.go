package main

import (
	"maps"
	"slices"
	"time"

	mygostyle "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

var (
	keyRowGroupFill   = mygostyle.Hex("#EEE9FA")
	keyRowInvalidFill = mygostyle.Hex("#D1D5DB")
	keyRowGroupMark   = mygostyle.Hex("#594682")
	keyRowSelection   = mygostyle.Hex("#1D4ED8")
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

func (s *uiState) viewKeyTable(cols []ui.TableColumn, rows []keyTableRow, collapsed map[string]bool) {
	ui.Dynamic(func() {
		// Window width and the split both change how much Name can take.
		// Reading them here rebuilds the columns when either changes.
		_ = ui.Current().Size().Get().Width
		_ = s.bindF32(&s.keySplitPct).Get()
		s.mountKeyTable(cols, rows, collapsed)
	})
}

func (s *uiState) mountKeyTable(cols []ui.TableColumn, rows []keyTableRow, collapsed map[string]bool) {
	cols = s.sizeKeyTableColumns(cols)
	s.keyTable.HeaderCell = func(header ui.Element, col int) {
		if col >= 0 && col < len(cols) && cols[col].Fixed {
			header.Role(ui.RoleNone)
		}
	}
	first, last := keyTableOutlineColumns(cols, s.keyTable.Columns.Order)
	now := time.Now().UTC()
	items := rows
	if items == nil {
		items = []keyTableRow{}
	}
	layout := ui.NewSignalFunc(ui.TableLayout{
		Order:  append([]string(nil), s.keyTable.Columns.Order...),
		Widths: cloneWidths(s.keyTable.Columns.Widths),
	}, ui.TableLayout.Equal)
	ui.Effect(func() {
		got := layout.Get()
		prevOrder := append([]string(nil), s.keyTable.Columns.Order...)
		prevWidths := cloneWidths(s.keyTable.Columns.Widths)
		s.keyTable.Columns.Order = append([]string(nil), got.Order...)
		s.keyTable.Columns.Widths = cloneWidths(got.Widths)
		// A new stored width changes which column fills the card. Rebuild
		// once so the filler is measured with that width.
		if !slices.Equal(prevOrder, s.keyTable.Columns.Order) || !maps.Equal(prevWidths, s.keyTable.Columns.Widths) {
			s.bumpUI()
		}
	})
	s.ensureKeySortSignal()
	want := keyRowIDAt(items, s.keySel)
	if s.keyRowSig == nil {
		s.keyRowSig = ui.NewSignal(want)
	} else if s.keyRowSig.Peek() != want {
		// A Dynamic may only read. This watch runs once and pushes a
		// selection made outside the table, such as a restored search hit.
		held, sel := items, s.keySel
		tick := ui.NewSignal(0)
		ui.Watch(func() int { return tick.Get() }, func(int, int) {
			next := keyRowIDAt(held, sel)
			if s.keyRowSig.Peek() != next {
				s.keyRowSig.Set(next)
			}
		})
	}
	tb := ui.Table(items, keyRowID, cols, func(item keyTableRow, col int) {
		status := keyStatusCode(item.Key, now)
		id := keyRowID(item)
		selected := func() bool { return s.keyRowSig.Get() == id }
		appearance := keyRowStyle(item, keyGroupHasSecret(items, item), status, false)
		cell := keyTablePaintedCell(appearance, col == first, col == last, cols[col].ID == "type", selected)
		cell.Children(func() {
			s.viewKeyTableCell(item, col, status, appearance, collapsed)
		})
	}).Style(mygostyle.Grow(1), mygostyle.MinHeight(0), mygostyle.Width(mygostyle.Fill)).
		Columns(layout).
		RowHeight(s.keyTable.RowHeight).
		Sort(s.keySortSig).
		Select(s.keyRowSig)
	if s.keyTable.HeaderCell != nil {
		tb.HeaderCell(s.keyTable.HeaderCell)
	}
	tb.OnChange(func() { s.applyTableSelection(items, s.keyRowSig.Get()) })
	s.keyTable.rows = tb.Rows
}

func keyRowIDAt(rows []keyTableRow, idx int) string {
	if idx < 0 || idx >= len(rows) {
		return ""
	}
	return keyRowID(rows[idx])
}

func (s *uiState) ensureKeySortSignal() {
	if s.keySortSig == nil {
		initial := ui.SortOrder{}
		if s.keyTable.Sort != nil {
			initial = *s.keyTable.Sort
		}
		s.keySortSig = ui.NewSignal(initial)
	}
	s.armKeySortSignal()
}

// armKeySortSignal copies a header sort into the model. The keys list
// rebuilds from the signal, so this watch does not bump the root view.
// Call it on every mount: a Dynamic that owns the previous watch drops it.
func (s *uiState) armKeySortSignal() {
	if s.keySortSig == nil {
		return
	}
	ui.Watch(func() ui.SortOrder { return s.keySortSig.Get() }, func(v, _ ui.SortOrder) {
		s.keySort = v
		if s.keyTable.Sort != nil {
			*s.keyTable.Sort = v
		}
	})
}

func (s *uiState) applyTableSelection(rows []keyTableRow, id string) {
	idx := -1
	for i := range rows {
		if keyRowID(rows[i]) == id {
			idx = i
			break
		}
	}
	s.keySel = idx
	if s.keyTable.Selected != nil {
		*s.keyTable.Selected = idx
	}
	if idx < 0 {
		return
	}
	primary, sub := selectionForTableRow(rows[idx])
	if primary == s.selected && sub == s.selectedSubkey {
		return
	}
	s.selected = primary
	s.selectedSubkey = sub
}

// sizeKeyTableColumns lets Name / Email fill the pane until the user
// chooses a width. Afterward, unoccupied space belongs to the row, so
// the selected outline still reaches the divider.
func (s *uiState) sizeKeyTableColumns(cols []ui.TableColumn) []ui.TableColumn {
	c := ui.Current()
	name := keyNameColumn(cols)
	if name == nil {
		return cols
	}
	widths := s.keyTable.Columns.Widths
	room, known := keyNameRoom(cols, widths, s.bindF32(&s.keySplitPct).Peek())
	if !known {
		return cols
	}
	if widths["name"] > 0 {
		stored := keyColumnDIP(*name, widths)
		spare := room - stored
		if spare >= 16 {
			// Fixed, so it stays at the end and the outline is drawn on it.
			// A flexible column cannot be narrower than 60, which would
			// push the row past the card when the spare is smaller.
			cols = append(cols, ui.TableColumn{ID: "filler", Width: spare, Fixed: true})
		} else if spare < 0 {
			// The stored name is wider than this pane. Later columns give
			// back what they can so the row still ends at the divider.
			shrinkKeyColumns(cols, -spare)
		}
		return cols
	}

	// Short IDs at normal size can use the minimum to show Status and
	// the selection outline. Larger text and full fingerprints can scroll.
	preferred := name.MinWidth
	if s.keyIDMode != keyIDModeShort || c.Preferences().TextScale > 1 {
		preferred = name.Width
	}
	if room > preferred {
		// Width 0 shares the pane. An explicit width would be fixed, so a
		// later drag could not give the extra space back to the row.
		name.Width = 0
		if preferred > name.MinWidth {
			name.MinWidth = preferred
		}
		return cols
	}
	name.Width = preferred
	return cols
}

// shrinkKeyColumns takes need DIPs from columns other than Name, starting
// at the right, and stops at each column's minimum. Name keeps the width
// the user stored.
func shrinkKeyColumns(cols []ui.TableColumn, need float32) {
	for i := len(cols) - 1; i >= 0 && need > 0; i-- {
		col := &cols[i]
		if col.ID == "name" || col.Fixed {
			continue
		}
		floor := col.MinWidth
		if floor < 16 {
			floor = 16
		}
		if col.Width <= floor {
			continue
		}
		give := min(need, col.Width-floor)
		col.Width -= give
		need -= give
	}
}

// keyNameRoom is the width left for Name / Email inside the list card.
// known is false when the pane cannot be measured. The first pane takes
// its share after the one-DIP divider, bounded by both panes' minima.
// The result is negative when the other columns already fill the card.
func keyNameRoom(cols []ui.TableColumn, widths map[string]float32, splitPct float32) (room float32, known bool) {
	c := ui.Current()
	// TODO(mygo 1.0): c.Size() returns a ui.Reader[ui.Size] (.Get().Width, .Get().Height) in 1.0: read it with Get in a binding to follow it
	viewW := c.Size().Get().Width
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

func keyTablePaintedCell(style keyRowAppearance, first, last, typeCol bool, selected func() bool) ui.Element {
	c := ui.Current()
	theme := c.Theme()
	highContrast := c.Preferences().HighContrast
	fill, groupMark, selection := mygostyle.Palette.Surface, keyRowGroupMark, keyRowSelection
	if highContrast {
		groupMark, selection = mygostyle.Palette.Text, mygostyle.Palette.Text
	} else if style.invalid {
		fill = keyRowInvalidFill
	} else if style.grouped {
		fill = keyRowGroupFill
	}

	// Fixed-height MyGo v0.10.0 table cells use Space(2.5) inline padding.
	// Extend the paint to the cell edges, then restore its text inset.
	padding := theme.Space(2.5)
	// TODO(mygo 1.0): .Margin(-padding) became an attribute of a style made once, as the view runs once: if it changes, give the attribute a signal or a function reading signals, s.Margin(func() … {…}), or the style s.Dynamic(func() s.Attr {…})
	// TODO(mygo 1.0): .Padding(padding) became an attribute of a style made once, as the view runs once: if it changes, give the attribute a signal or a function reading signals, s.Padding(func() … {…}), or the style s.Dynamic(func() s.Attr {…})
	cell := ui.Row().Style(mygostyle.Margin(0, -padding), mygostyle.Padding(0, padding), mygostyle.Grow(1), mygostyle.MinWidth(0), mygostyle.Height(mygostyle.Fill), mygostyle.Align(mygostyle.Center), mygostyle.Background(fill), mygostyle.TextColor(mygostyle.Palette.
		Text))

	ui.Effect(func() {
		if selected != nil {
			selected()
		}
		cell.Repaint()
	})
	return cell.DrawOver(func(p *ui.Painter, r ui.Rect) {
		// Read contrast while painting. The cell is built once, and a
		// desktop change repaints without building it again.
		highContrast := p.Preferences().HighContrast
		mark, ink := groupMark, selection
		if highContrast {
			mark, ink = mygostyle.Palette.Text, mygostyle.Palette.Text
		}
		inset := float32(1)
		if highContrast && style.invalid {
			p.Fill(ui.Rect{X: r.X, Y: r.Y, W: r.W, H: 2}, mygostyle.Palette.Text, 0)
			inset = 4 // Leave a gap between the status rule and selection.
		}
		if typeCol && style.grouped {
			p.Fill(ui.Rect{X: r.X + 5, Y: r.Y + 7, W: 3, H: r.H - 14}, mark, 1)
		}
		on := false
		if selected != nil {
			on = ui.Untrack(selected)
		}
		if on {
			paintKeyRowSelection(p, r, ink, inset, first, last)
		}
	})
}

func paintKeyRowSelection(p *ui.Painter, r ui.Rect, color mygostyle.Color, inset float32, first, last bool) {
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

func (s *uiState) viewKeyTableCell(item keyTableRow, col int, status string, style keyRowAppearance, collapsed map[string]bool) {
	k := item.Key
	switch col {
	case 0:
		if item.Sub {
			keyTableLabel(subkeyTypeText(s.lang()))
			return
		}
		ui.Row().Style(mygostyle.Gap(4), mygostyle.Align(mygostyle.Center)).Children(func() {
			if len(k.Subkeys) > 0 {
				s.viewKeyDisclosure(k, !keyCollapsed(collapsed, k.Fingerprint))
			}
			badge := "badge.public"
			if k.HasSecret {
				badge = "badge.secret"
			}
			label := keyTableLabel(s.tr(badge))
			if style.grouped {
				label.Style(mygostyle.FontWeight(mygostyle.Bold))
			}
		})
	case 1:
		if item.Sub {
			keyTableLabel(subkeyUsageText(s.lang(), k))
			return
		}
		ui.Text(k.PrimaryUID).Style(mygostyle.SingleLine(true))
	case 2:
		keyTableLabel(keyIDText(k.Fingerprint, k.KeyID, s.keyIDMode))
	case 3:
		// The table cell is NoWrap when the row has a fixed height. Set the
		// opposite on this text so a narrow algorithm column wraps inside
		// the width it was given instead of clipping the curve and size.
		ui.Text(s.keyAlgorithmText(k)).Style(mygostyle.Width(mygostyle.Fill), mygostyle.MinWidth(0), mygostyle.NoWrap(false))
	case 4:
		label := keyTableLabel(s.tr("badge." + status))
		if style.invalid {
			label.Style(mygostyle.FontWeight(mygostyle.Bold))
		}
	}
}

func keyTableLabel(text string) ui.Element {
	c := ui.Current()
	label := ui.Text(text)
	if c.Preferences().TextScale > 1.25 {
		label.Style(mygostyle.SingleLine(true))
	}
	return label
}
