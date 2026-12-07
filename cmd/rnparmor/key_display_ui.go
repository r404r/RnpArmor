package main

import (
	"math"
	"strconv"
	"strings"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/r404r/RnpArmor/internal/rnp"
)

func (s *uiState) keyAlgorithmText(key rnp.KeySummary) string {
	algorithm := key.Algorithm
	if strings.EqualFold(algorithm, "EdDSA") {
		algorithm = "EdDSA"
	}
	details := s.keyDisplay[key.Fingerprint]
	if details.Curve != "" {
		algorithm += " · " + details.Curve
	}
	if details.Bits != 0 {
		algorithm += " · " + strconv.FormatUint(uint64(details.Bits), 10)
	}
	return algorithm
}

// sizeKeyAlgorithmColumn keeps the ordinary table compact and wraps longer
// labels in their own cell. The row height also follows manual column resizing.
func (s *uiState) sizeKeyAlgorithmColumn(rows []keyTableRow) ui.TableColumn {
	// Keep the full short-ID row in the default 1120 DIP split.
	c := ui.Current()
	const maxDefaultWidth = 140
	col := ui.TableColumn{Title: s.tr("col.algorithm"), ID: "alg", Width: 110, MinWidth: 96, Sortable: true}
	inset := 2 * c.Theme().Space(2.5)
	labels := make(map[string]bool)
	for _, row := range rows {
		label := s.keyAlgorithmText(row.Key)
		if labels[label] {
			continue
		}
		labels[label] = true
		textWidth := ui.ShapeText(label, style.Attr{}, 0).Width
		col.Width = max(col.Width, min(textWidth+inset+2, maxDefaultWidth))
	}

	lineWidth := max(1, keyColumnDIP(col, s.keyTable.Columns.Widths)-inset)
	for label := range labels {
		height := ui.ShapeText(label, style.Attr{}, lineWidth).Height
		s.keyTable.RowHeight = max(s.keyTable.RowHeight, float32(math.Ceil(float64(height)))+4)
	}
	return col
}
