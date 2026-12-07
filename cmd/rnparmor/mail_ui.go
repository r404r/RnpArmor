package main

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func (s *uiState) mailText(key string) string { return s.tr("mail." + key) }

func (s *uiState) pickMailPath(directory bool, apply func(string)) {
	m := &s.mail
	if m.picking {
		return
	}
	m.picking = true
	epoch := m.epoch
	opts := mygo.OpenDialogOptions{Parent: s.mainWin, Title: s.mailText("choose"),
		Directory: directory, DefaultPath: s.workspace}
	if directory {
		opts.Title = s.mailText("save_folder")
		opts.ButtonLabel = s.mailText("folder_select")
		opts.CreateDirectories = true
	} else {
		opts.Filters = []mygo.FileFilter{{Name: s.mailText("formats"), Extensions: []string{"eml", "msg"}}}
	}
	go func() {
		paths, err := mygo.Dialog.Open(opts)
		s.mailOnMain(func() {
			if s.mail.epoch != epoch {
				return
			}
			s.mail.picking = false
			switch {
			case err != nil:
				if directory {
					s.mail.saveReport = &mailSaveReport{entries: []mailSaveEntry{{problem: "save_directory"}}}
				} else {
					s.resetMail()
					s.mail.problem = "open_error"
				}
			case len(paths) > 0 && paths[0] != "":
				apply(paths[0])
			}
			s.invalidateAll()
		})
	}()
}

func (s *uiState) viewMailWorkbench() {
	c := ui.Current()
	m := &s.mail
	ui.ScrollView().Style(style.Grow(1), style.MinHeight(0)).TrackScroll(ensureScroll(&m.scroll)).Children(func() {
		ui.Column().Style(style.Gap(12), style.Padding(4, 4, 8, 4), style.NoShrink(true), style.Width(style.Fill), style.MinWidth(0)).Children(func() {
			rnpCard().Style(style.Padding(14), style.Gap(9)).Children(func() {
				ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
					ui.Text(s.mailText("heading")).Style(style.FontSize(20), style.FontWeight(style.Bold), style.Grow(1))
					if m.job == nil && m.save == nil && !m.picking && !m.warnOpen &&
						(m.req.Path != "" || m.problem != "") {
						rnpButton(s.mailText("clear")).OnClick(func() { s.resetMail() })
					}
				})
				ui.Dynamic(func() {
					width := c.Size().Get().Width
					if width >= 800 && m.processor != nil {
						ui.Row().Style(style.Gap(14), style.Align(style.Center)).Children(func() {
							ui.Column().Style(style.Grow(1), style.MinWidth(0)).Children(func() { s.viewMailInput() })
							ui.Column().Style(style.Width(style.Percent(42)), style.Gap(4)).Children(func() { s.viewMailDefault() })
						})
						return
					}
					s.viewMailInput()
					if m.processor != nil {
						s.viewMailDefault()
					}
				})
				s.viewMailProgress()
			})
			if m.job == nil && (m.problem != "" || m.resultReady) {
				s.viewMailResult()
			}
			if m.attachments != nil && len(m.attachments.items) > 0 {
				s.viewMailAttachments()
			}
		})
	})
}

func (s *uiState) viewMailInput() {
	m := &s.mail

	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if m.processor == nil {
		ui.Text(s.mailText("unavailable")).Style(style.TextColor(style.Palette.TextMuted))
		return
	}
	busy := m.job != nil || m.picking || m.save != nil || m.warnOpen
	zone := ui.ButtonBase().Style(style.Width(style.Fill), style.Padding(14), style.Gap(3), style.Radius(8), style.Background(style.Palette.
		SurfaceHover), style.BorderWidth(1), style.BorderColor(style.Palette.
		Border)).Disabled(busy)
	title, hint := s.mailText("choose"), s.mailText("drop_hint")
	if m.req.Path != "" {
		hint = filepath.Base(m.req.Path)
	}
	// Names arrive after the hover starts. An empty hint stays neutral.
	// The drop checks that drop's paths again.
	over := ui.NewSignal(false)
	hover := ui.NewSignal("")
	shown := ui.NewSignal("")
	if !busy {
		zone.Style(
			style.Cursor(style.CursorPointer),
			style.Hover(style.BorderWidth(1), style.BorderColor(style.Palette.Accent)),
			style.Focused(style.BorderWidth(1), style.BorderColor(style.Palette.Accent)),
			style.Dynamic(func() style.Attr {
				if !over.Get() {
					return style.Attr{}
				}
				return style.Of(style.BorderWidth(2), style.BorderColor(style.Palette.Accent))
			}),
		)
		zone.OnFileDragOver(func(v bool) {
			over.Set(v)
			if !v {
				hover.Set("")
				shown.Set("")
			}
		})
		zone.OnFileDragPaths(func(paths []string) {
			switch mailHoverHint(paths) {
			case "ready":
				hover.Set("ready")
				shown.Set(filepath.Base(paths[0]))
			case "invalid":
				hover.Set("invalid")
				shown.Set("")
			default:
				hover.Set("")
				shown.Set("")
			}
		})
		zone.OnFileDrop(func(paths []string) {
			if len(paths) > 0 {
				s.openMail(paths)
			}
		})
		zone.OnClick(func() {
			s.pickMailPath(false, func(path string) { s.openMail([]string{path}) })
		})
	}
	zone.Label(title).Children(func() {
		ui.Column().Style(style.Gap(3), style.Align(style.Center)).Children(func() {
			ui.Text(func() string {
				if !over.Get() {
					return title
				}
				switch hover.Get() {
				case "ready":
					return s.mailText("drop_ready")
				case "invalid":
					return s.mailText("drop_invalid")
				default:
					return s.mailText("drop_unknown")
				}
			}).Style(style.FontWeight(style.Bold))
			ui.Text(func() string {
				if !over.Get() {
					return hint
				}
				if hover.Get() == "ready" {
					return shown.Get()
				}
				return s.mailText("formats")
			}).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		})
	})
}

func (s *uiState) viewMailDefault() {
	labels := []string{s.mailText("auto")}
	values := []string{""}
	current := labels[0]
	for _, k := range s.mailKeys {
		if k.IsSub {
			continue
		}
		fp := mailFingerprint(k.Fingerprint)
		eligible := k.HasSecret && k.CanEncrypt
		for _, sub := range k.Subkeys {
			eligible = eligible || (sub.HasSecret && sub.CanEncrypt)
		}
		if fp == "" || !eligible {
			continue
		}
		label := mailKeyLabel(k.PrimaryUID, fp)
		labels, values = append(labels, label), append(values, fp)
		if fp == s.mailDefaultFP {
			current = label
		}
	}
	if s.mailDefaultFP != "" && current == labels[0] {
		current = s.mailText("default_unavailable")
		labels, values = append(labels, current), append(values, s.mailDefaultFP)
	}
	picked := ui.NewSignal(current)
	ui.Field(s.mailText("default_key"), func() {
		ui.Select(picked, labels).Style(style.Grow(1)).OnChange(func() {
			label := picked.Peek()
			for i, item := range labels {
				if item == label {
					s.mailDefaultFP = values[i]
					s.savePreferences()
					break
				}
			}
		})
	})
	ui.Text(s.mailText("default_hint")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
}

func (s *uiState) viewMailProgress() {
	c := ui.Current()
	m := &s.mail
	if m.job == nil {
		return
	}
	stop := c.After(250*time.Millisecond, func() {
		if s.mail.job != nil {
			s.bumpUI()
		}
	})
	ui.OnCleanup(stop)
	p := m.job.currentProgress()
	stage := s.mailText("stage." + string(p.Stage))
	if strings.HasPrefix(stage, "mail.") {
		stage = s.mailText("stage.parse")
	}
	elapsed := m.job.elapsed().Truncate(time.Second)
	ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
		ui.Textf(s.mailText("progress"), stage, elapsed/time.Second).Style(style.Grow(1))
		rnpButton(s.tr("btn.cancel")).OnClick(func() {
			s.resetMail()
		})
	})
	if m.job == nil || m.prompt != nil || elapsed < time.Second {
		return
	}
	value := -1.0
	if p.Total > 0 {
		value = float64(max(0, min(p.Done, p.Total))) / float64(p.Total)
	}
	ui.ProgressBar(value).Style(style.Width(style.Fill)).Label(stage)
}

func mailKeyLabel(uid, fp string) string {
	uid = strings.Join(strings.Fields(uid), " ")
	if uid == "" {
		return fp
	}
	uid = trimMailUTF8(uid, 160)
	if fp == "" {
		return uid
	}
	return uid + " · " + fp
}

func mailRecipientLabel(key mailpgp.Key) string {
	if key.PrimaryKeyID == "" || key.PrimaryKeyID == key.PacketID {
		return key.PacketID
	}
	return key.PacketID + " / " + key.PrimaryKeyID
}

func (s *uiState) viewMailBody() {
	m := &s.mail

	ui.Text(s.mailText("body")).Style(style.FontSize(16), style.FontWeight(style.Bold))
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if mailSignatureWarning(m.result) {
		ui.Column().Style(style.Width(style.Fill), style.Padding(8), style.BorderWidth(2), style.BorderColor(style.Palette.Warning), style.Radius(6)).Children(func() {
			ui.Text("⚠ "+s.mailText("body_warning")).Style(style.FontWeight(style.Bold), style.TextColor(style.Palette.Text))
		})
	}
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if m.body.htmlError {
		ui.Text(s.mailText("html_error")).Style(style.TextColor(style.Palette.Danger))
	}
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if len(m.body.plain) > 0 && len(m.body.formatted) > 0 {
		// TODO(mygo 1.0): ui.Segmented takes a signal in 1.0, not a pointer: keep m.bodyMode in a *ui.Signal and pass it
		// TODO(mygo 1.0): Changed() is gone: .OnChange(fn) runs after the user changes the widget's value; ui.Watch or ui.Effect on its signal follow the app's writes too
		ui.Segmented(s.bindInt(&m.bodyMode), s.mailText("plain_text"), s.mailText("safe_html")).OnChange(func() {
			m.bodyPage = 0
			s.bumpUI()
		})
	} else if m.bodyMode == 1 {
		ui.Text(s.mailText("safe_html")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	}
	pages := len(m.body.plain)
	if m.bodyMode == 1 {
		pages = len(m.body.formatted)
	}
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if pages == 0 {
		ui.Text(s.mailText("empty_body")).Style(style.TextColor(style.Palette.TextMuted))
		return
	}
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if pages > 1 {
		ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
			rnpButton(s.mailText("previous")).Disabled(m.bodyPage == 0).OnClick(func() {
				if m.bodyPage == 0 {
					return
				}
				m.bodyPage--
				s.bumpUI()
			})
			ui.Textf(s.mailText("page"), m.bodyPage+1, pages)
			rnpButton(s.mailText("next")).Disabled(m.bodyPage == pages-1).OnClick(func() {
				if m.bodyPage >= pages-1 {
					return
				}
				m.bodyPage++
				s.bumpUI()
			})
		})
	}
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if m.bodyMode == 0 {
		ui.Text(string(m.body.plain[m.bodyPage])).Style(style.Width(style.Fill)).Selectable()
		return
	}
	bodyPage := m.body.formatted[m.bodyPage]
	spans := make([]ui.Span, 0, len(bodyPage))
	for _, run := range bodyPage {
		look := style.Italic(run.italic)
		if run.bold || run.heading {
			look = style.Of(look, style.FontWeight(style.Bold))
		}
		if run.heading {
			look = style.Of(look, style.FontSize(18))
		}
		span := ui.Span{Text: string(run.text), Style: look}
		spans = append(spans, span)
	}
	ui.Spans(spans).Style(style.Width(style.Fill)).Selectable()
}

func (s *uiState) viewMailDialogs() {
	c := ui.Current()
	m := &s.mail
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if prompt := m.prompt; prompt != nil {
		open := ui.NewSignal(true)
		ui.Watch(func() bool { return open.Get() }, func(v, prev bool) {
			if prev && !v && s.mail.prompt == prompt {
				s.resetMail()
			}
		})
		ui.Dialog(open, func(ui.Element) {
			ui.Column().Style(style.Width(500), style.Dynamic(func() style.Attr {
				return style.MaxWidth(c.Size().Get().Width - 80)
			}), style.Gap(10)).Children(func() {
				ui.Text(s.mailText("pass_title")).Style(style.FontSize(18), style.FontWeight(style.Bold))
				ui.Text(mailKeyLabel(prompt.key.UserID, mailKeyFingerprint(prompt.key))).Selectable()
				ui.Field(s.mailText("pass_title"), func() {
					s.viewMailPassphraseField(prompt)
				})
				ui.Row().Style(style.Gap(8)).Children(func() {
					rnpButton(s.tr("btn.cancel")).OnClick(func() { open.Set(false) })
					rnpPrimaryButton(s.mailText("unlock")).OnClick(func() {
						s.submitMailPassphrase(prompt)
					})
				})
			})
		})
		return
	}
	if m.warnOpen {
		open := s.bindBool(&m.warnOpen)
		ui.Watch(func() bool { return open.Get() }, func(v, prev bool) {
			// Escape closes the alert without a button. Continue sets
			// warnAccepted before this watch can see the close, so this
			// branch is only the cancel path. The attachment rows were
			// built while the alert was open and must be built again.
			if prev && !v && !s.mail.warnAccepted {
				s.mail.afterWarning = nil
				s.mail.warnOpen = false
				s.bumpUI()
			}
		})
		ui.AlertDialog(open, s.mailText("plaintext"), s.mailText("plaintext_warning"),
			ui.AlertButton{Label: s.tr("btn.cancel"), OnClick: func() {
				m.afterWarning = nil
				m.warnOpen = false
				s.bumpUI()
			}},
			ui.AlertButton{Label: s.mailText("continue"), OnClick: func() {
				m.warnAccepted = true
				m.warnOpen = false
				after := m.afterWarning
				m.afterWarning = nil
				if after != nil {
					after()
				}
				s.bumpUI()
			}},
		)
		return
	}
	s.viewMailKeyDialog()
}
