package main

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (s *uiState) viewMailAttachments() {
	m := &s.mail

	items := m.attachments.items
	canSave := m.save == nil && !m.picking && !m.warnOpen
	armed := m.dragArmedSignal()
	rnpCard().Style(style.Padding(14), style.Gap(7)).Children(func() {
		ui.Text(s.mailText("attachments")).Style(style.FontSize(16), style.FontWeight(style.Bold))
		if m.platform != nil {
			ui.Text(s.mailText("drag_hint")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		}
		ui.Show(func() bool { return m.dragProblem != "" }, func() {
			ui.Text(func() string { return s.mailText(m.dragProblem) }).Style(style.TextColor(style.Palette.Danger))
		})
		if len(items) > 1 {
			s.viewMailAttachmentActions(canSave)
		}
		for i, item := range items {
			i, item := i, item
			row := ui.Row().Key(i).Style(style.Gap(8), style.Align(style.Center), style.BorderWidth(1), style.BorderColor(style.Palette.Border), style.Radius(6), style.Padding(7))
			if m.platform != nil && canSave {
				m.platform.BindAttachmentDrag(s.mainWin, row, s.makeMailDragSource(i, item))
			}
			row.Children(func() {
				if len(items) > 1 {
					ui.Checkbox(s.bindBool(&m.checked[i]), fmt.Sprintf(s.mailText("select_attachment"), item.Name))
				}
				ui.Column().Style(style.Gap(2), style.Grow(1), style.MinWidth(0)).Children(func() {
					ui.Text(item.Name).Style(style.FontWeight(style.Bold))
					kind := item.MediaType
					if kind == "" {
						kind = s.mailText("unknown")
					}
					ui.Text(mailByteSize(len(item.Bytes))+" · "+kind).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
					ui.Show(func() bool { return armed.Get() == i+1 }, func() {
						ui.Text(s.mailText("drag_again")).Style(style.FontSize(12))
					})
				})
				rnpButton(s.mailText("save")).Disabled(!canSave).Label(fmt.Sprintf(s.mailText("save_attachment"), item.Name)).OnClick(func() {
					if canSave {
						s.chooseMailSaveDirectory([]int{i})
					}
				})
			})
		}
		s.viewMailSaveStatus()
	})
}

func (s *uiState) viewMailAttachmentActions(canSave bool) {
	m := &s.mail
	ui.Row().Style(style.Gap(8), style.Wrap(true), style.Align(style.Center)).Children(func() {
		selected := make([]int, 0, len(m.checked))
		all := make([]int, len(m.checked))
		for i, checked := range m.checked {
			all[i] = i
			if checked {
				selected = append(selected, i)
			}
		}
		allSelected := len(selected) == len(all)
		toggle := ui.NewSignal(allSelected)
		ui.Checkbox(toggle, s.mailText("select_all")).OnChange(func() {
			v := toggle.Peek()
			for i := range m.checked {
				m.checked[i] = v
			}
			s.bumpUI()
		})
		rnpButton(s.mailText("save_selected")).Disabled(!canSave || len(selected) == 0).OnClick(func() {
			if canSave && len(selected) > 0 {
				s.chooseMailSaveDirectory(selected)
			}
		})
		rnpButton(s.mailText("save_all")).Disabled(!canSave).OnClick(func() {
			if canSave {
				s.chooseMailSaveDirectory(all)
			}
		})
	})
}

func (s *uiState) viewMailSaveStatus() {
	c := ui.Current()
	m := &s.mail

	if job := m.save; job != nil {
		stop := c.After(200*time.Millisecond, func() { s.bumpUI() })
		ui.OnCleanup(stop)
		done := job.completed()
		label := fmt.Sprintf(s.mailText("save_progress"), done, job.total)
		ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
			ui.Text(label).Style(style.Grow(1))
			rnpButton(s.tr("btn.cancel")).OnClick(func() {
				job.cancel()
			})
		})
		ui.ProgressBar(float64(done) / float64(job.total)).Label(label).Style(style.Width(style.Fill))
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
	ui.Textf(s.mailText("save_summary"), saved, failed).Style(style.FontWeight(style.Bold))
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if report.canceled {
		ui.Textf(s.mailText("save_canceled"), max(0, report.total-len(report.entries))).Style(style.FontWeight(style.Bold))
	}
	// TODO(mygo 1.0): this loop runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	for _, entry := range report.entries {
		if entry.problem == "" {
			ui.Text("✓ " + entry.name).Selectable()
			continue
		}
		text := s.mailText(entry.problem)
		if entry.name != "" {
			text = entry.name + " · " + text
		}
		ui.Text("✕ " + text).Style(style.TextColor(style.Palette.Danger)).Selectable()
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
