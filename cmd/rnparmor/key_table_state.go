package main

import (
	"maps"

	"github.com/egoist/mygo/ui"
)

// keyTableModel is the Keys table state tests and the view share.
// MyGo 1.0 dropped ListState. Widths and Order stay on Columns so a test
// can set a manual Name / Email width and read it back after a drag.
// rows is the live list, set while the table is mounted.
type keyTableModel struct {
	Columns struct {
		Widths map[string]float32
		Order  []string
	}
	RowHeight  float32
	Sort       *ui.SortOrder
	Selected   *int
	HeaderCell func(ui.Element, int)
	Key        func(i int) any
	rows       *ui.ListElement[keyTableRow, string]
}

func (k *keyTableModel) AtEnd() bool {
	if k == nil || k.rows == nil || !k.rows.Valid() {
		return false
	}
	return k.rows.AtEnd()
}

func (k *keyTableModel) Visible() (first, last int) {
	if k == nil || k.rows == nil || !k.rows.Valid() {
		return 0, 0
	}
	return k.rows.Visible()
}

func cloneWidths(in map[string]float32) map[string]float32 {
	if in == nil {
		return map[string]float32{}
	}
	return maps.Clone(in)
}

func keyRowID(item keyTableRow) string {
	if item.Sub {
		return "s:" + item.Key.Fingerprint
	}
	return "p:" + item.Key.Fingerprint
}
