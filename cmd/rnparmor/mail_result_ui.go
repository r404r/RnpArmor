package main

import (
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func (s *uiState) viewMailResult() {
	m := &s.mail
	r := &m.result
	rnpCard().Style(style.Padding(14), style.Gap(10)).Children(func() {
		// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
		if m.keyNotice != "" {
			ui.Text(s.mailText(m.keyNotice)).Style(style.Width(style.Fill), style.MinWidth(0))
		}
		// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
		if m.keyProblem != "" {
			ui.Text(s.mailText(m.keyProblem)).Style(style.Width(style.Fill), style.MinWidth(0), style.TextColor(style.Palette.Danger))
		}
		s.viewMailResultSummary()
		// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
		if m.problem != "" {
			color := style.Palette.Danger
			if m.problem == "choose_layer" {
				color = style.Palette.Text
			}
			ui.Text(s.mailText(m.problem)).Style(style.FontWeight(style.Bold), style.TextColor(color))
		}
		s.viewMailLayerChoice()
		// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
		if mailCanRetry(m.problem) {
			if m.problem == "missing_secret" {
				for _, key := range r.Recipients {
					s.mailDetail("recipient", mailRecipientLabel(key))
				}
			}
			s.viewMailRetry()
		} else if m.resultReady && mailDecrypted(m) && len(r.Candidates) > 0 {
			// TODO(mygo 1.0): ui.Collapsible takes a signal in 1.0, not a pointer: keep m.retryOpen in a *ui.Signal and pass it
			ui.Collapsible(s.mailText("retry_options"), s.bindBool(&m.retryOpen), func() {
				s.viewMailRetry()
			})
		}
		// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
		if m.resultReady {
			s.viewMailHeaders(r.Header)
			if len(r.Signatures) > 0 {
				s.viewMailSignatures()
			}
			ui.Divider()
			s.viewMailBody()
		}
	})
}

func mailDecrypted(m *mailWorkbench) bool {
	if !m.resultReady && m.problem != "choose_layer" {
		return false
	}
	return m.result.Protection == mailpgp.ProtectionEncrypted ||
		m.result.Protection == mailpgp.ProtectionEncryptedSigned
}

func mailCanRetry(problem string) bool {
	switch problem {
	case "missing_secret", "bad_passphrase", "decrypt_error", "decrypt_retry":
		return true
	default:
		return false
	}
}

type mailStatus struct {
	key, mark string
}

func mailDecryptStatus(m *mailWorkbench) mailStatus {
	switch {
	case mailDecrypted(m):
		return mailStatus{"decrypt_done", "✓"}
	case m.problem == "missing_secret":
		return mailStatus{"decrypt_missing", "⚠"}
	case mailCanRetry(m.problem):
		return mailStatus{"decrypt_failed", "✕"}
	case m.resultReady:
		return mailStatus{"decrypt_unneeded", "—"}
	default:
		return mailStatus{"decrypt_unchecked", "—"}
	}
}

func mailVerifySummary(m *mailWorkbench) []mailStatus {
	if !m.resultReady {
		return []mailStatus{{"verify_pending", "—"}}
	}
	if len(m.result.Signatures) == 0 {
		if mailSignatureWarning(m.result) {
			return []mailStatus{{"verify_unchecked", "⚠"}}
		}
		return []mailStatus{{"no_signature", "—"}}
	}
	// List each distinct outcome, with actionable warnings and failures
	// ahead of successes. A valid signature must not hide a second failure.
	outcomes := [5]bool{}
	for _, sig := range m.result.Signatures {
		switch sig.Status {
		case mailpgp.SignatureInvalid:
			outcomes[0] = true
		case mailpgp.SignatureMissingKey:
			outcomes[1] = true
		case mailpgp.SignatureValid:
			if sig.SignatureExpiry {
				outcomes[2] = true
			} else {
				outcomes[4] = true
			}
		case mailpgp.SignatureExpiredKey, mailpgp.SignatureRevokedKey, mailpgp.SignatureNotYetValid:
			outcomes[2] = true
		default:
			outcomes[3] = true
		}
	}
	statuses := [...]mailStatus{{"verify_failed", "✕"}, {"verify_missing", "⚠"},
		{"verify_warning", "⚠"}, {"verify_unchecked", "⚠"}, {"sig.valid", "✓"}}
	var active []mailStatus
	for i, found := range outcomes {
		if found {
			active = append(active, statuses[i])
		}
	}
	return active
}

func (s *uiState) viewMailResultSummary() {
	c := ui.Current()
	m := &s.mail
	decrypt := func() ui.Element {
		return s.mailStatusPanel("decryption", func() {
			s.viewMailStatus(mailDecryptStatus(m))
			if mailDecrypted(m) && m.result.UsedKey != nil {
				key := m.result.UsedKey
				ui.Text(s.mailText("used_key")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
				if key.UserID != "" {
					ui.Text(key.UserID).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
				}
				if fp := mailKeyFingerprint(*key); fp != "" {
					label := "fingerprint"
					if mailFingerprint(key.PrimaryFingerprint) != "" {
						label = "primary_fingerprint"
					}
					s.viewMailFingerprint(label, fp)
				}
			}
		})
	}
	verify := func() ui.Element {
		return s.mailStatusPanel("signature", func() {
			for _, status := range mailVerifySummary(m) {
				s.viewMailStatus(status)
				if status.key == "verify_missing" {
					ui.Text(s.mailText("verify_missing_hint")).Style(style.Width(style.Fill), style.MinWidth(0), style.TextColor(style.Palette.TextMuted))
					s.viewMailKeyActions()
				}
			}
		})
	}
	ui.Dynamic(func() {
		width := c.Size().Get().Width
		if width >= 740*max(float32(1), c.Preferences().TextScale) {
			ui.Row().Style(style.Gap(10), style.Align(style.Stretch)).Children(func() {
				decrypt().Style(style.Basis(0), style.Grow(1), style.MinWidth(0))
				verify().Style(style.Basis(0), style.Grow(1), style.MinWidth(0))
			})
			return
		}
		decrypt()
		verify()
	})
}

func (s *uiState) mailStatusPanel(title string, show func()) ui.Element {
	return ui.Column().Style(style.Width(style.Fill), style.Gap(4), style.Padding(10), style.Radius(7), style.BorderWidth(1), style.BorderColor(style.Palette.Border), style.Background(style.Palette.
		SurfaceHover)).Children(func() {
		ui.Text(s.mailText(title)).Style(style.FontWeight(style.Bold))
		show()
	})
}

func (s *uiState) viewMailStatus(status mailStatus) {
	c := ui.Current()
	color := style.Palette.Text
	if !c.Preferences().HighContrast {
		switch status.mark {
		case "✕":
			color = style.Hex("#a32020")
		case "⚠":
			color = style.Hex("#854d0e")
		}
	}
	ui.Text(status.mark+" "+s.mailText(status.key)).Style(style.FontWeight(style.Bold), style.TextColor(color))
}

func (s *uiState) viewMailHeaders(header mailpgp.Header) {
	c := ui.Current()
	ui.Text(s.mailText("details")).Style(style.FontSize(16), style.FontWeight(style.Bold))
	s.viewMailHeaderField("subject", mailDisplayField(header.Subject, header.Fields.Subject), true)
	from := mailDisplayField(header.From, header.Fields.From)
	fromLabel := "from"
	if from.Origin == mailpgp.HeaderOriginSender {
		fromLabel = "actual_sender"
	}
	type fieldRow struct {
		label string
		field mailpgp.HeaderField
	}
	fields := []fieldRow{
		{fromLabel, from},
		{"to", mailDisplayField(header.To, header.Fields.To)},
		{"date", mailDisplayField(header.Date, header.Fields.Date)},
	}
	var covered, other []fieldRow
	for _, row := range fields {
		if row.field.Value != "" && mailHeaderSource(row.field) == "header.covered" {
			covered = append(covered, row)
		} else {
			other = append(other, row)
		}
	}
	show := func(rows []fieldRow, showSource bool) {
		for _, row := range rows {
			s.viewMailHeaderField(row.label, row.field, showSource)
		}
	}
	if len(covered) == 0 {
		ui.Dynamic(func() {
			width := c.Size().Get().Width
			if width >= 900*max(float32(1), c.Preferences().TextScale) {
				ui.Row().Style(style.Gap(14), style.Align(style.Start)).Children(func() {
					for _, row := range other {
						ui.Column().Style(style.Basis(0), style.Grow(1), style.MinWidth(0)).Children(func() {
							s.viewMailHeaderField(row.label, row.field, true)
						})
					}
				})
			} else {
				show(other, true)
			}
		})
		return
	}
	s.mailStatusPanel("header.covered", func() { show(covered, false) })
	if len(other) > 0 {
		s.mailStatusPanel("header.outside", func() { show(other, true) })
	}
}

func mailDisplayField(value string, field mailpgp.HeaderField) mailpgp.HeaderField {
	if field == (mailpgp.HeaderField{}) {
		field.Value = value // older results carry display strings alone
	}
	field.Value = strings.TrimSpace(field.Value)
	return field
}

func mailHeaderSource(field mailpgp.HeaderField) string {
	switch field.Origin {
	case mailpgp.HeaderOriginOuter:
		return "header.outer"
	case mailpgp.HeaderOriginOutlook, mailpgp.HeaderOriginSender:
		return "header.outlook"
	}
	if field.Covered {
		return "header.covered"
	}
	if field.Origin == mailpgp.HeaderOriginMessage {
		return "header.message"
	}
	return ""
}

func (s *uiState) viewMailHeaderField(label string, field mailpgp.HeaderField, showSource bool) {
	value := field.Value
	quality := ""
	switch {
	case value == "":
		value = s.mailText("unknown")
		if label == "date" {
			value = s.mailText("date_missing")
		}
	case field.Damaged:
		quality = "header.damaged"
	case label == "date":
		date, ok := mailDateUTC(value)
		if ok {
			value = date
		} else {
			quality = "header.date_unresolved"
		}
	}
	ui.Column().Style(style.Gap(3), style.Width(style.Fill)).Children(func() {
		ui.Row().Style(style.Gap(6), style.Wrap(true), style.Align(style.Center)).Children(func() {
			ui.Text(s.mailText(label)).Style(style.FontWeight(style.Bold))
			// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
			if key := mailHeaderSource(field); showSource && field.Value != "" && key != "" {
				ui.Badge(s.mailText(key))
			}
			if quality != "" {
				ui.Badge(s.mailText(quality))
			}
		})
		text := ui.Text(value).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
		if label == "subject" {
			text.Style(style.FontSize(18), style.FontWeight(style.Bold))
		}
	})
}

const mailTimeLayout = "2006-01-02 15:04:05 UTC"

func mailDateUTC(raw string) (string, bool) {
	// The MSG fallback has already converted MAPI FILETIME to UTC.
	for _, layout := range []string{mailTimeLayout, "2006-01-02 15:04 UTC", time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().Format(mailTimeLayout), true
		}
	}
	// Replace known obsolete RFC 5322 zones with fixed offsets before
	// parsing. Go may otherwise give an unknown abbreviation a zero offset.
	date, _, _ := strings.Cut(raw, "(")
	date = strings.TrimSpace(date)
	parts := strings.Fields(date)
	if len(parts) == 0 {
		return "", false
	}
	zone := parts[len(parts)-1]
	switch zone {
	case "UTC", "UT", "GMT":
		date = strings.TrimSuffix(date, zone) + "+0000"
	case "EST", "EDT", "CST", "CDT", "MST", "MDT", "PST", "PDT":
		offset := map[string]string{"EST": "-0500", "EDT": "-0400", "CST": "-0600", "CDT": "-0500",
			"MST": "-0700", "MDT": "-0600", "PST": "-0800", "PDT": "-0700"}[zone]
		date = strings.TrimSuffix(date, zone) + offset
	default:
		if len(zone) != 5 || (zone[0] != '+' && zone[0] != '-') {
			return "", false
		}
	}
	t, err := mail.ParseDate(date)
	if err != nil {
		return "", false
	}
	return t.UTC().Format(mailTimeLayout), true
}

func (s *uiState) mailDetail(key, value string) {
	if value == "" {
		value = s.mailText("unknown")
	}
	ui.Row().Style(style.Gap(8), style.Align(style.Start)).Children(func() {
		ui.Text(s.mailText(key)).Style(style.MinWidth(100), style.FontWeight(style.Bold))
		ui.Text(value).Style(style.Grow(1), style.MinWidth(0)).Selectable()
	})
}

func (s *uiState) viewMailRetry() {
	m := &s.mail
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
	ui.Row().Style(style.Gap(8), style.Wrap(true), style.Align(style.Center)).Children(func() {
		if len(values) > 1 {
			ui.Text(s.mailText("candidate")).Style(style.FontWeight(style.Bold))
			picked := ui.NewSignal(selected)
			ui.Select(picked, labels).Style(style.Grow(1), style.MinWidth(0)).OnChange(func() {
				label := picked.Peek()
				for i, item := range labels {
					if item == label {
						m.candidate = values[i]
						break
					}
				}
			})
		}
		disabled := m.savingOrPicking()
		rnpButton(s.mailText("retry")).Disabled(disabled).OnClick(func() {
			if m.savingOrPicking() {
				return
			}
			req := m.req
			req.DefaultFingerprint = s.mailDefaultFP
			req.SelectedFingerprint = m.candidate
			s.startMail(req)
		})
	})
}

func (s *uiState) viewMailLayerChoice() {
	m := &s.mail
	layers := m.result.Layers
	if len(layers) == 0 {
		return
	}
	labels := make([]string, 1, len(layers)+1)
	labels[0] = s.mailText("layer_choose")
	for i, layer := range layers {
		labels = append(labels, s.mailLayerLabel(layer, i+1))
	}
	selected := labels[m.layer]
	ui.Column().Style(style.Gap(6), style.Width(style.Fill)).Children(func() {
		ui.Text(s.mailText("layer")).Style(style.FontWeight(style.Bold))
		ui.Row().Style(style.Gap(8), style.Wrap(true), style.Align(style.Center)).Children(func() {
			picked := ui.NewSignal(selected)
			ui.Select(picked, labels).Style(style.Grow(1), style.MinWidth(0)).OnChange(func() {
				label := picked.Peek()
				for i, item := range labels {
					if item == label {
						m.layer = i
						s.bumpUI()
						break
					}
				}
			})
			disabled := m.layer == 0 || m.savingOrPicking() ||
				(m.resultReady && m.req.Layer != nil && slices.Equal(m.req.Layer, layers[m.layer-1].Path))
			rnpButton(s.mailText("layer_open")).Disabled(disabled).OnClick(func() {
				if m.layer == 0 || m.savingOrPicking() {
					return
				}
				req := m.req
				req.Layer = append([]int{}, layers[m.layer-1].Path...)
				req.DefaultFingerprint = s.mailDefaultFP
				req.SelectedFingerprint = ""
				s.startMail(req)
			})
		})
	})
}

func (m *mailWorkbench) savingOrPicking() bool {
	return m.save != nil || m.picking || m.warnOpen
}

func (s *uiState) mailLayerLabel(layer mailpgp.Layer, number int) string {
	subject := trimMailUTF8(strings.Join(strings.Fields(layer.Subject), " "), 180)
	if subject == "" {
		subject = s.mailText("unknown")
	}
	kind := "layer.plain"
	switch layer.Protection {
	case mailpgp.ProtectionEncrypted:
		kind = "layer.encrypted"
	case mailpgp.ProtectionSigned:
		kind = "layer.signed"
	case mailpgp.ProtectionEncryptedSigned:
		kind = "layer.encrypted_signed"
	}
	return fmt.Sprintf(s.mailText("layer_label"), number, s.mailText(kind), subject)
}

func (s *uiState) viewMailSignatures() {
	r := &s.mail.result

	ui.Text(s.mailText("signature_details")).Style(style.FontSize(16), style.FontWeight(style.Bold))
	// TODO(mygo 1.0): this loop runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	for _, sig := range r.Signatures {
		status := mailStatus{"sig." + string(sig.Status), "⚠"}
		switch sig.Status {
		case mailpgp.SignatureValid:
			status.mark = "✓"
			if sig.SignatureExpiry {
				status = mailStatus{"sig.expired", "⚠"}
			}
		case mailpgp.SignatureInvalid:
			status.mark = "✕"
		case mailpgp.SignatureMissingKey, mailpgp.SignatureExpiredKey, mailpgp.SignatureRevokedKey, mailpgp.SignatureNotYetValid:
		default:
			status.key = "sig.unchecked"
		}
		ui.Column().Style(style.Gap(4), style.Padding(8), style.Radius(6), style.BorderWidth(1), style.BorderColor(style.Palette.Border)).Children(func() {
			s.viewMailStatus(status)
			s.mailDetail("signer", sig.Signer.UserID)
			fp := mailFingerprint(sig.Signer.Fingerprint)
			if fp != "" {
				s.viewMailFingerprint("fingerprint", fp)
			} else if sig.Signer.PacketID != "" {
				s.mailDetail("key_id", sig.Signer.PacketID)
			}
			if primary := mailFingerprint(sig.Signer.PrimaryFingerprint); primary != "" && primary != fp {
				s.viewMailFingerprint("primary_fingerprint", primary)
			}
			created := ""
			if sig.CreatedUnix > 0 && sig.CreatedUnix <= 253402300799 {
				created = time.Unix(int64(sig.CreatedUnix), 0).UTC().Format(mailTimeLayout)
			}
			s.mailDetail("signed_at", created)
			s.mailDetail("algorithm", sig.Algorithm)
		})
	}
}

func (s *uiState) viewMailFingerprint(label, fp string) {
	c := ui.Current()
	ui.Column().Style(style.Gap(2)).Children(func() {
		ui.Row().Style(style.Gap(8), style.Wrap(true), style.Align(style.Center)).Children(func() {
			ui.Text(s.mailText(label)).Style(style.FontWeight(style.Bold))
			copyLabel := s.tr("btn.copy_fingerprint")
			if label == "primary_fingerprint" {
				copyLabel = s.mailText("copy_primary_fingerprint")
			}
			rnpButton(copyLabel).OnClick(func() {
				c.WriteClipboardThen(fp, func(err error) {
					if err != nil {
						s.reportAsyncErr(err)
						return
					}
					s.enqueueToast(s.tr("toast.fingerprint_copied"), "", "success")
					s.invalidateAll()
				})
			})
		})
		ui.Text(groupFingerprint(fp)).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
	})
}
