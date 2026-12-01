package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"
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
					s.mail.problem = "open_error"
				}
			case len(paths) > 0 && paths[0] != "":
				apply(paths[0])
			}
			s.invalidateAll()
		})
	}()
}

func (s *uiState) viewMailWorkbench(c *ui.Context) {
	m := &s.mail
	ui.Scroll(c).Grow(1).MinHeight(0).Children(func() {
		ui.Column(c).Gap(12).Padding(0, 0, 6, 0).Children(func() {
			rnpCard(c).Padding(14).Gap(9).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, s.mailText("heading")).FontSize(20).Bold().Grow(1)
					if m.job == nil && m.save == nil && !m.picking && !m.warnOpen &&
						(m.req.Path != "" || m.problem != "") &&
						rnpButton(c, s.mailText("clear")).Clicked() {
						s.resetMail()
					}
				})
				width, _ := c.Size()
				if width >= 800 && m.processor != nil {
					ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
						ui.Column(c).Grow(1).MinWidth(0).Children(func() { s.viewMailInput(c) })
						ui.Column(c).WidthPercent(42).Gap(4).Children(func() { s.viewMailDefault(c) })
					})
				} else {
					s.viewMailInput(c)
					if m.processor != nil {
						s.viewMailDefault(c)
					}
				}
				s.viewMailProgress(c)
			})
			if m.problem != "" || m.resultReady || len(m.result.Layers) > 0 {
				s.viewMailResult(c)
			}
			if m.attachments != nil && len(m.attachments.items) > 0 {
				s.viewMailAttachments(c)
			}
		})
	})
}

func (s *uiState) viewMailInput(c *ui.Context) {
	m := &s.mail
	t := c.Theme()
	if m.processor == nil {
		ui.Text(c, s.mailText("unavailable")).TextColor(t.TextMuted)
		return
	}
	busy := m.job != nil || m.picking || m.save != nil || m.warnOpen
	zone := ui.ButtonBase(c).FillWidth().Padding(14).Gap(3).Radius(8).
		Background(t.SurfaceHover).Border(1, t.Border).Disabled(busy)
	title, hint := s.mailText("choose"), s.mailText("drop_hint")
	if m.req.Path != "" {
		hint = filepath.Base(m.req.Path)
	}
	if !busy {
		zone.Cursor(ui.CursorPointer)
		if zone.Hovered() || zone.Focused() {
			zone.Border(1, t.Accent)
		}
		if zone.FileDragOver() {
			title, hint = s.mailText("drop_unknown"), s.mailText("formats")
			border := t.Accent
			var paths []string
			var known bool
			if hover, ok := any(zone).(interface{ FileDragPaths() ([]string, bool) }); ok {
				paths, known = hover.FileDragPaths()
			}
			if !known && m.platform != nil {
				paths, known = m.platform.HoverFiles(zone)
			}
			if known {
				if validMailSelection(paths) {
					title = s.mailText("drop_ready")
				} else {
					title, border = s.mailText("drop_invalid"), t.Danger
				}
			}
			zone.Border(2, border)
		}
		if paths := zone.DroppedFiles(); len(paths) > 0 {
			s.openMail(paths)
		}
		if zone.Clicked() {
			s.pickMailPath(false, func(path string) { s.openMail([]string{path}) })
		}
	}
	zone.Label(title).Children(func() {
		ui.Column(c).Gap(3).AlignItems(ui.Center).Children(func() {
			ui.Text(c, title).Bold()
			ui.Text(c, hint).FontSize(12).TextColor(t.TextMuted)
		})
	})
}

func (s *uiState) viewMailDefault(c *ui.Context) {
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
	ui.Field(c, s.mailText("default_key"), func() {
		if ui.Select(c, &current, labels).Grow(1).Changed() {
			for i, label := range labels {
				if label == current {
					s.mailDefaultFP = values[i]
					s.savePreferences()
					break
				}
			}
		}
	})
	ui.Text(c, s.mailText("default_hint")).FontSize(12).TextColor(c.Theme().TextMuted)
}

func (s *uiState) viewMailProgress(c *ui.Context) {
	m := &s.mail
	if m.job == nil {
		return
	}
	c.After(250 * time.Millisecond)
	p := m.job.currentProgress()
	stage := s.mailText("stage." + string(p.Stage))
	if strings.HasPrefix(stage, "mail.") {
		stage = s.mailText("stage.parse")
	}
	elapsed := m.job.elapsed().Truncate(time.Second)
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, fmt.Sprintf(s.mailText("progress"), stage, elapsed/time.Second)).Grow(1)
		if rnpButton(c, s.tr("btn.cancel")).Clicked() {
			s.resetMail()
		}
	})
	if m.job == nil || m.prompt != nil || elapsed < time.Second {
		return
	}
	value := -1.0
	if p.Total > 0 {
		value = float64(max(0, min(p.Done, p.Total))) / float64(p.Total)
	}
	ui.Progress(c, value).FillWidth().Label(stage)
}

func (s *uiState) viewMailResult(c *ui.Context) {
	m := &s.mail
	r := &m.result
	rnpCard(c).Padding(14).Gap(8).Children(func() {
		if m.problem != "" {
			color := c.Theme().Danger
			if m.problem == "choose_layer" {
				color = c.Theme().Text
			}
			ui.Text(c, s.mailText(m.problem)).Bold().TextColor(color)
		}
		for _, key := range r.Recipients {
			if m.problem == "missing_secret" {
				s.mailDetail(c, "recipient", mailRecipientLabel(key))
			}
		}
		if r.UsedKey != nil {
			s.mailDetail(c, "used_key", mailKeyLabel(r.UsedKey.UserID, mailKeyFingerprint(*r.UsedKey)))
		}
		s.viewMailLayerChoice(c)
		hasChoices := s.viewMailCandidateChoice(c)
		if m.problem == "bad_passphrase" && !hasChoices {
			if rnpButton(c, s.mailText("retry")).Clicked() {
				req := m.req
				req.DefaultFingerprint = s.mailDefaultFP
				s.startMail(req)
			}
		}
		if !m.resultReady {
			return
		}
		width, _ := c.Size()
		if width >= 900 {
			ui.Row(c).Gap(14).AlignItems(ui.Start).Children(func() {
				ui.Column(c).Grow(1).MinWidth(0).Gap(6).Children(func() { s.viewMailSignatures(c) })
				ui.Column(c).WidthPercent(43).Gap(5).Children(func() { s.viewMailHeaders(c, r.Header) })
			})
		} else {
			s.viewMailSignatures(c)
			ui.Divider(c)
			s.viewMailHeaders(c, r.Header)
		}
		ui.Divider(c)
		s.viewMailBody(c)
	})
}

func (s *uiState) viewMailHeaders(c *ui.Context, header mailpgp.Header) {
	ui.Text(c, s.mailText("details")).FontSize(16).Bold()
	s.mailDetail(c, "subject", header.Subject)
	s.mailDetail(c, "from", header.From)
	s.mailDetail(c, "to", header.To)
	s.mailDetail(c, "date", header.Date)
}

func (s *uiState) mailDetail(c *ui.Context, key, value string) {
	if value == "" {
		value = s.mailText("unknown")
	}
	ui.Row(c).Gap(8).AlignItems(ui.Start).Children(func() {
		ui.Text(c, s.mailText(key)).MinWidth(100).Bold()
		ui.Text(c, value).Grow(1).MinWidth(0).Selectable()
	})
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

func (s *uiState) viewMailCandidateChoice(c *ui.Context) bool {
	m := &s.mail
	if !m.resultReady && m.problem != "missing_secret" && m.problem != "bad_passphrase" && m.problem != "decrypt_retry" {
		return false
	}
	labels := []string{s.mailText("auto")}
	values := []string{""}
	selected := labels[0]
	seen := map[string]bool{}
	for _, key := range m.result.Candidates {
		fp := mailKeyFingerprint(key)
		if fp == "" || seen[fp] {
			continue
		}
		seen[fp] = true
		label := mailKeyLabel(key.UserID, fp)
		labels, values = append(labels, label), append(values, fp)
		if fp == m.candidate {
			selected = label
		}
	}
	if len(values) == 1 {
		return false
	}
	ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
		ui.Text(c, s.mailText("candidate")).Bold()
		ui.Select(c, &selected, labels).Grow(1).MinWidth(180)
		disabled := m.save != nil || m.picking || m.warnOpen
		if rnpButton(c, s.mailText("retry")).Disabled(disabled).Clicked() && !disabled {
			req := m.req
			req.DefaultFingerprint = s.mailDefaultFP
			for i, label := range labels {
				if label == selected {
					req.SelectedFingerprint = values[i]
					break
				}
			}
			s.startMail(req)
			return
		}
		for i, label := range labels {
			if label == selected {
				m.candidate = values[i]
				break
			}
		}
	})
	return true
}

func (s *uiState) viewMailLayerChoice(c *ui.Context) {
	m := &s.mail
	layers := m.result.Layers
	if len(layers) == 0 {
		return
	}
	labels := []string{s.mailText("layer_choose")}
	paths := [][]int{nil}
	selected := labels[0]
	for i, layer := range layers {
		subject := trimMailUTF8(strings.Join(strings.Fields(layer.Subject), " "), 180)
		if subject == "" {
			subject = s.mailText("unknown")
		}
		label := fmt.Sprintf("%d. %s", i+1, subject)
		labels, paths = append(labels, label), append(paths, layer.Path)
		if m.layer == strconv.Itoa(i+1) {
			selected = label
		}
	}
	ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
		ui.Text(c, s.mailText("layer")).Bold()
		ui.Select(c, &selected, labels).Grow(1).MinWidth(180)
		index := 0
		for i, label := range labels {
			if selected == label {
				index = i
				break
			}
		}
		m.layer = strconv.Itoa(index)
		disabled := index == 0 || m.save != nil || m.picking || m.warnOpen
		if rnpButton(c, s.mailText("layer_open")).Disabled(disabled).Clicked() && !disabled {
			req := m.req
			req.Layer = append([]int{}, paths[index]...)
			req.DefaultFingerprint = s.mailDefaultFP
			req.SelectedFingerprint = ""
			s.startMail(req)
		}
	})
}

func (s *uiState) viewMailSignatures(c *ui.Context) {
	r := &s.mail.result
	t := c.Theme()
	ui.Text(c, s.mailText("signature")).FontSize(16).Bold()
	if r.Protection == mailpgp.ProtectionPlain && len(r.Signatures) == 0 {
		ui.Text(c, s.mailText("plain_mail")).Bold()
		return
	}
	if len(r.Signatures) == 0 {
		msg := "no_signature"
		if mailSignatureWarning(*r) {
			msg = "sig.unchecked"
		}
		ui.Text(c, s.mailText(msg)).Bold()
		return
	}
	for _, sig := range r.Signatures {
		color := t.Text
		prefix := "✓ "
		key := "sig." + string(sig.Status)
		switch sig.Status {
		case mailpgp.SignatureValid:
			if sig.SignatureExpiry {
				key, prefix, color = "sig.expired", "⚠ ", t.Warning
			}
		case mailpgp.SignatureInvalid:
			prefix, color = "✕ ", t.Danger
		case mailpgp.SignatureMissingKey, mailpgp.SignatureExpiredKey, mailpgp.SignatureRevokedKey, mailpgp.SignatureNotYetValid:
			prefix, color = "⚠ ", t.Warning
		default:
			key, prefix, color = "sig.unchecked", "⚠ ", t.Warning
		}
		ui.Column(c).Gap(3).Padding(8).Radius(6).Border(1, t.Border).Children(func() {
			ui.Text(c, prefix+s.mailText(key)).Bold().TextColor(color)
			s.mailDetail(c, "signer", sig.Signer.UserID)
			fp := sig.Signer.Fingerprint
			if fp == "" {
				fp = sig.Signer.PrimaryFingerprint
			}
			s.mailDetail(c, "fingerprint", fp)
			if sig.Signer.PacketID != "" && fp == "" {
				s.mailDetail(c, "key_id", sig.Signer.PacketID)
			}
			created := ""
			if sig.CreatedUnix > 0 && sig.CreatedUnix <= 253402300799 {
				created = time.Unix(int64(sig.CreatedUnix), 0).UTC().Format("2006-01-02 15:04:05 UTC")
			}
			s.mailDetail(c, "signed_at", created)
			s.mailDetail(c, "algorithm", sig.Algorithm)
		})
	}
}

func (s *uiState) viewMailBody(c *ui.Context) {
	m := &s.mail
	t := c.Theme()
	ui.Text(c, s.mailText("body")).FontSize(16).Bold()
	if mailSignatureWarning(m.result) {
		ui.Column(c).FillWidth().Padding(8).Border(2, t.Warning).Radius(6).Children(func() {
			ui.Text(c, "⚠ "+s.mailText("body_warning")).Bold().TextColor(t.Text)
		})
	}
	if m.body.htmlError {
		ui.Text(c, s.mailText("html_error")).TextColor(t.Danger)
	}
	if len(m.body.plain) > 0 && len(m.body.formatted) > 0 {
		if ui.Segmented(c, &m.bodyMode, s.mailText("plain_text"), s.mailText("safe_html")).Changed() {
			m.bodyPage = 0
		}
	} else if m.bodyMode == 1 {
		ui.Text(c, s.mailText("safe_html")).FontSize(12).TextColor(t.TextMuted)
	}
	pages := len(m.body.plain)
	if m.bodyMode == 1 {
		pages = len(m.body.formatted)
	}
	if pages == 0 {
		ui.Text(c, s.mailText("empty_body")).TextColor(t.TextMuted)
		return
	}
	if pages > 1 {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			disabled := m.bodyPage == 0
			if rnpButton(c, s.mailText("previous")).Disabled(disabled).Clicked() && !disabled {
				m.bodyPage--
			}
			ui.Text(c, fmt.Sprintf(s.mailText("page"), m.bodyPage+1, pages))
			disabled = m.bodyPage == pages-1
			if rnpButton(c, s.mailText("next")).Disabled(disabled).Clicked() && !disabled {
				m.bodyPage++
			}
		})
	}
	if m.bodyMode == 0 {
		ui.Text(c, string(m.body.plain[m.bodyPage])).FillWidth().Selectable()
		return
	}
	bodyPage := m.body.formatted[m.bodyPage]
	spans := make([]ui.Span, 0, len(bodyPage))
	for _, run := range bodyPage {
		span := ui.Span{Text: string(run.text), Italic: run.italic}
		if run.bold || run.heading {
			span.Weight = 700
		}
		if run.heading {
			span.Size = 18
		}
		spans = append(spans, span)
	}
	ui.RichText(c, spans...).FillWidth().Selectable()
}

func (s *uiState) viewMailDialogs(c *ui.Context) {
	m := &s.mail
	if prompt := m.prompt; prompt != nil {
		open := true
		width, _ := c.Size()
		ui.Modal(c, &open, func() {
			ui.Column(c).Width(500).MaxWidth(width - 80).Gap(10).Children(func() {
				ui.Text(c, s.mailText("pass_title")).FontSize(18).Bold()
				ui.Text(c, mailKeyLabel(prompt.key.UserID, mailKeyFingerprint(prompt.key))).Selectable()
				ui.Field(c, s.mailText("pass_title"), func() {
					s.viewMailPassphraseField(c, prompt)
				})
				ui.Row(c).Gap(8).Children(func() {
					if rnpButton(c, s.tr("btn.cancel")).Clicked() {
						open = false
					}
					if rnpPrimaryButton(c, s.mailText("unlock")).Clicked() {
						s.submitMailPassphrase(prompt)
					}
				})
			})
		})
		if !open && m.prompt == prompt {
			s.resetMail()
		}
		return
	}
	if !m.warnOpen {
		return
	}
	answer := ui.AlertDialog(c, &m.warnOpen, s.mailText("plaintext"), s.mailText("plaintext_warning"),
		s.tr("btn.cancel"), s.mailText("continue"))
	if answer == 1 {
		m.warnAccepted = true
		after := m.afterWarning
		m.afterWarning = nil
		if after != nil {
			after()
		}
	} else if !m.warnOpen {
		m.afterWarning = nil
	}
}
