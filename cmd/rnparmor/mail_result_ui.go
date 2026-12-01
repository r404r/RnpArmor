package main

import (
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func (s *uiState) viewMailResult(c *ui.Context) {
	m := &s.mail
	r := &m.result
	rnpCard(c).Padding(14).Gap(10).Children(func() {
		if m.keyNotice != "" {
			ui.Text(c, s.mailText(m.keyNotice)).FillWidth().MinWidth(0)
		}
		if m.keyProblem != "" {
			ui.Text(c, s.mailText(m.keyProblem)).FillWidth().MinWidth(0).TextColor(c.Theme().Danger)
		}
		s.viewMailResultSummary(c)
		if m.problem != "" {
			color := c.Theme().Danger
			if m.problem == "choose_layer" {
				color = c.Theme().Text
			}
			ui.Text(c, s.mailText(m.problem)).Bold().TextColor(color)
		}
		s.viewMailLayerChoice(c)
		if mailCanRetry(m.problem) {
			if m.problem == "missing_secret" {
				for _, key := range r.Recipients {
					s.mailDetail(c, "recipient", mailRecipientLabel(key))
				}
			}
			s.viewMailRetry(c)
		} else if m.resultReady && mailDecrypted(m) && len(r.Candidates) > 0 {
			ui.Collapsible(c, s.mailText("retry_options"), &m.retryOpen, func() {
				s.viewMailRetry(c)
			})
		}
		if m.resultReady {
			s.viewMailHeaders(c, r.Header)
			if len(r.Signatures) > 0 {
				s.viewMailSignatures(c)
			}
			ui.Divider(c)
			s.viewMailBody(c)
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

func (s *uiState) viewMailResultSummary(c *ui.Context) {
	m := &s.mail
	decrypt := func() ui.Element {
		return s.mailStatusPanel(c, "decryption", func() {
			s.viewMailStatus(c, mailDecryptStatus(m))
			if mailDecrypted(m) && m.result.UsedKey != nil {
				key := m.result.UsedKey
				ui.Text(c, s.mailText("used_key")).FontSize(12).TextColor(c.Theme().TextMuted)
				if key.UserID != "" {
					ui.Text(c, key.UserID).FillWidth().MinWidth(0).Selectable()
				}
				if fp := mailKeyFingerprint(*key); fp != "" {
					label := "fingerprint"
					if mailFingerprint(key.PrimaryFingerprint) != "" {
						label = "primary_fingerprint"
					}
					s.viewMailFingerprint(c, label, fp)
				}
			}
		})
	}
	verify := func() ui.Element {
		return s.mailStatusPanel(c, "signature", func() {
			for _, status := range mailVerifySummary(m) {
				s.viewMailStatus(c, status)
				if status.key == "verify_missing" {
					ui.Text(c, s.mailText("verify_missing_hint")).FillWidth().MinWidth(0).TextColor(c.Theme().TextMuted)
					s.viewMailKeyActions(c)
				}
			}
		})
	}
	width, _ := c.Size()
	if width >= 740*max(1, c.Preferences().TextScale) {
		ui.Row(c).Gap(10).AlignItems(ui.Stretch).Children(func() {
			decrypt().Basis(0).Grow(1).MinWidth(0)
			verify().Basis(0).Grow(1).MinWidth(0)
		})
	} else {
		decrypt()
		verify()
	}
}

func (s *uiState) mailStatusPanel(c *ui.Context, title string, show func()) ui.Element {
	t := c.Theme()
	return ui.Column(c).FillWidth().Gap(4).Padding(10).Radius(7).Border(1, t.Border).
		Background(t.SurfaceHover).Children(func() {
		ui.Text(c, s.mailText(title)).Bold()
		show()
	})
}

func (s *uiState) viewMailStatus(c *ui.Context, status mailStatus) {
	t := c.Theme()
	color := t.Text
	if !c.Preferences().HighContrast {
		switch status.mark {
		case "✕":
			color = ui.Hex("#a32020")
		case "⚠":
			color = ui.Hex("#854d0e")
		}
	}
	ui.Text(c, status.mark+" "+s.mailText(status.key)).Bold().TextColor(color)
}

func (s *uiState) viewMailHeaders(c *ui.Context, header mailpgp.Header) {
	ui.Text(c, s.mailText("details")).FontSize(16).Bold()
	s.viewMailHeaderField(c, "subject", mailDisplayField(header.Subject, header.Fields.Subject), true)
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
			s.viewMailHeaderField(c, row.label, row.field, showSource)
		}
	}
	if len(covered) == 0 {
		width, _ := c.Size()
		if width >= 900*max(1, c.Preferences().TextScale) {
			ui.Row(c).Gap(14).AlignItems(ui.Start).Children(func() {
				for _, row := range other {
					ui.Column(c).Basis(0).Grow(1).MinWidth(0).Children(func() {
						s.viewMailHeaderField(c, row.label, row.field, true)
					})
				}
			})
		} else {
			show(other, true)
		}
		return
	}
	s.mailStatusPanel(c, "header.covered", func() { show(covered, false) })
	if len(other) > 0 {
		s.mailStatusPanel(c, "header.outside", func() { show(other, true) })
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

func (s *uiState) viewMailHeaderField(c *ui.Context, label string, field mailpgp.HeaderField, showSource bool) {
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
	ui.Column(c).Gap(3).FillWidth().Children(func() {
		ui.Row(c).Gap(6).Wrap().AlignItems(ui.Center).Children(func() {
			ui.Text(c, s.mailText(label)).Bold()
			if key := mailHeaderSource(field); showSource && field.Value != "" && key != "" {
				ui.Badge(c, s.mailText(key))
			}
			if quality != "" {
				ui.Badge(c, s.mailText(quality))
			}
		})
		text := ui.Text(c, value).FillWidth().MinWidth(0).Selectable()
		if label == "subject" {
			text.FontSize(18).Bold()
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

func (s *uiState) mailDetail(c *ui.Context, key, value string) {
	if value == "" {
		value = s.mailText("unknown")
	}
	ui.Row(c).Gap(8).AlignItems(ui.Start).Children(func() {
		ui.Text(c, s.mailText(key)).MinWidth(100).Bold()
		ui.Text(c, value).Grow(1).MinWidth(0).Selectable()
	})
}

func (s *uiState) viewMailRetry(c *ui.Context) {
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
	ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
		if len(values) > 1 {
			ui.Text(c, s.mailText("candidate")).Bold()
			ui.Select(c, &selected, labels).Grow(1).MinWidth(0)
			for i, label := range labels {
				if label == selected {
					m.candidate = values[i]
					break
				}
			}
		}
		disabled := m.savingOrPicking()
		if rnpButton(c, s.mailText("retry")).Disabled(disabled).Clicked() && !disabled {
			req := m.req
			req.DefaultFingerprint = s.mailDefaultFP
			req.SelectedFingerprint = m.candidate
			s.startMail(req)
		}
	})
}

func (s *uiState) viewMailLayerChoice(c *ui.Context) {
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
	ui.Column(c).Gap(6).FillWidth().Children(func() {
		ui.Text(c, s.mailText("layer")).Bold()
		ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
			ui.Select(c, &selected, labels).Grow(1).MinWidth(0)
			for i, label := range labels {
				if selected == label {
					m.layer = i
					break
				}
			}
			disabled := m.layer == 0 || m.savingOrPicking() ||
				(m.resultReady && m.req.Layer != nil && slices.Equal(m.req.Layer, layers[m.layer-1].Path))
			if rnpButton(c, s.mailText("layer_open")).Disabled(disabled).Clicked() && !disabled {
				req := m.req
				req.Layer = append([]int{}, layers[m.layer-1].Path...)
				req.DefaultFingerprint = s.mailDefaultFP
				req.SelectedFingerprint = ""
				s.startMail(req)
			}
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

func (s *uiState) viewMailSignatures(c *ui.Context) {
	r := &s.mail.result
	t := c.Theme()
	ui.Text(c, s.mailText("signature_details")).FontSize(16).Bold()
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
		ui.Column(c).Gap(4).Padding(8).Radius(6).Border(1, t.Border).Children(func() {
			s.viewMailStatus(c, status)
			s.mailDetail(c, "signer", sig.Signer.UserID)
			fp := mailFingerprint(sig.Signer.Fingerprint)
			if fp != "" {
				s.viewMailFingerprint(c, "fingerprint", fp)
			} else if sig.Signer.PacketID != "" {
				s.mailDetail(c, "key_id", sig.Signer.PacketID)
			}
			if primary := mailFingerprint(sig.Signer.PrimaryFingerprint); primary != "" && primary != fp {
				s.viewMailFingerprint(c, "primary_fingerprint", primary)
			}
			created := ""
			if sig.CreatedUnix > 0 && sig.CreatedUnix <= 253402300799 {
				created = time.Unix(int64(sig.CreatedUnix), 0).UTC().Format(mailTimeLayout)
			}
			s.mailDetail(c, "signed_at", created)
			s.mailDetail(c, "algorithm", sig.Algorithm)
		})
	}
}

func (s *uiState) viewMailFingerprint(c *ui.Context, label, fp string) {
	ui.Column(c).Gap(2).Children(func() {
		ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
			ui.Text(c, s.mailText(label)).Bold()
			copyLabel := s.tr("btn.copy_fingerprint")
			if label == "primary_fingerprint" {
				copyLabel = s.mailText("copy_primary_fingerprint")
			}
			if rnpButton(c, copyLabel).Clicked() {
				c.WriteClipboardThen(fp, func(err error) {
					if err != nil {
						s.reportAsyncErr(err)
						return
					}
					s.enqueueToast(s.tr("toast.fingerprint_copied"), "", "success")
					s.invalidateAll()
				})
			}
		})
		ui.Text(c, groupFingerprint(fp)).FillWidth().MinWidth(0).Selectable()
	})
}
