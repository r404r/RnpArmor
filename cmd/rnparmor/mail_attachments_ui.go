package main

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"
)

func (s *uiState) viewMailAttachments(c *ui.Context) {
	m := &s.mail
	t := c.Theme()
	items := m.attachments.items
	canSave := m.save == nil && !m.picking && !m.warnOpen
	rnpCard(c).Padding(14).Gap(7).Children(func() {
		ui.Text(c, s.mailText("attachments")).FontSize(16).Bold()
		if m.platform != nil {
			ui.Text(c, s.mailText("drag_hint")).FontSize(12).TextColor(t.TextMuted)
		}
		if m.dragProblem != "" {
			ui.Text(c, s.mailText(m.dragProblem)).TextColor(t.Danger)
		}
		if len(items) > 1 {
			s.viewMailAttachmentActions(c, canSave)
		}
		for i, item := range items {
			row := ui.Row(c).Key(i).Gap(8).AlignItems(ui.Center).Border(1, t.Border).Radius(6).Padding(7)
			if m.platform != nil && canSave {
				m.platform.BindAttachmentDrag(s.mainWin, row, s.makeMailDragSource(i, item))
			}
			row.Children(func() {
				if len(items) > 1 {
					ui.Checkbox(c, &m.checked[i], "").Label(fmt.Sprintf(s.mailText("select_attachment"), item.Name))
				}
				ui.Column(c).Gap(2).Grow(1).MinWidth(0).Children(func() {
					ui.Text(c, item.Name).Bold()
					kind := item.MediaType
					if kind == "" {
						kind = s.mailText("unknown")
					}
					ui.Text(c, mailByteSize(len(item.Bytes))+" · "+kind).FontSize(12).TextColor(t.TextMuted)
					if m.dragArmed == i+1 {
						ui.Text(c, s.mailText("drag_again")).FontSize(12)
					}
				})
				if rnpButton(c, s.mailText("save")).Disabled(!canSave).Label(fmt.Sprintf(s.mailText("save_attachment"), item.Name)).Clicked() && canSave {
					s.chooseMailSaveDirectory([]int{i})
				}
			})
		}
		s.viewMailSaveStatus(c)
	})
}

func (s *uiState) viewMailAttachmentActions(c *ui.Context, canSave bool) {
	m := &s.mail
	ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
		selected := make([]int, 0, len(m.checked))
		all := make([]int, len(m.checked))
		for i, checked := range m.checked {
			all[i] = i
			if checked {
				selected = append(selected, i)
			}
		}
		allSelected := len(selected) == len(all)
		toggle := allSelected
		if ui.Checkbox(c, &toggle, s.mailText("select_all")).Changed() {
			selected = selected[:0]
			for i := range m.checked {
				m.checked[i] = toggle
				if toggle {
					selected = append(selected, i)
				}
			}
		}
		if rnpButton(c, s.mailText("save_selected")).Disabled(!canSave || len(selected) == 0).Clicked() && canSave && len(selected) > 0 {
			s.chooseMailSaveDirectory(selected)
		}
		if rnpButton(c, s.mailText("save_all")).Disabled(!canSave).Clicked() && canSave {
			s.chooseMailSaveDirectory(all)
		}
	})
}

func (s *uiState) viewMailSaveStatus(c *ui.Context) {
	m := &s.mail
	t := c.Theme()
	if job := m.save; job != nil {
		c.After(200 * time.Millisecond)
		done := job.completed()
		label := fmt.Sprintf(s.mailText("save_progress"), done, job.total)
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, label).Grow(1)
			if rnpButton(c, s.tr("btn.cancel")).Clicked() {
				job.cancel()
			}
		})
		ui.Progress(c, float64(done)/float64(job.total)).Label(label).FillWidth()
		return
	}
	report := m.saveReport
	if report == nil {
		return
	}
	saved, failed := 0, 0
	for _, entry := range report.entries {
		if entry.problem == "" {
			saved++
		} else {
			failed++
		}
	}
	ui.Text(c, fmt.Sprintf(s.mailText("save_summary"), saved, failed)).Bold()
	if report.canceled {
		ui.Text(c, fmt.Sprintf(s.mailText("save_canceled"), max(0, report.total-len(report.entries)))).Bold()
	}
	for _, entry := range report.entries {
		if entry.problem == "" {
			ui.Text(c, "✓ "+entry.name).Selectable()
			continue
		}
		text := s.mailText(entry.problem)
		if entry.name != "" {
			text = entry.name + " · " + text
		}
		ui.Text(c, "✕ "+text).TextColor(t.Danger).Selectable()
	}
}

func mailByteSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
