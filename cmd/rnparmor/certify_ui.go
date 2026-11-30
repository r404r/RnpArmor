package main

import (
	"context"
	"encoding/hex"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func certPassPlaceholder(s *uiState, signerProtected bool) string {
	if !signerProtected {
		return s.tr("placeholder.pass_optional_unprotected")
	}
	return s.tr("placeholder.cert_pass_required")
}

func certLevelIDs() []string {
	return []string{rnp.CertGeneric, rnp.CertPositive, rnp.CertPersona, rnp.CertCasual}
}

func certLevelLabelKey(id string) string {
	switch id {
	case rnp.CertPositive:
		return "cert.level.positive"
	case rnp.CertPersona:
		return "cert.level.persona"
	case rnp.CertCasual:
		return "cert.level.casual"
	default:
		return "cert.level.generic"
	}
}

func (s *uiState) openCertifyWindow(k rnp.KeySummary) {
	if !isPrimaryRow(k) || k.HasSecret {
		return
	}
	already := s.certWin != nil && !s.certWin.IsDestroyed()
	if !already {
		s.certWinEpoch++
		s.clearCertDelivery()
		s.certTarget = k.Fingerprint
		s.certUIDs = append([]string(nil), k.UserIDs...)
		s.certPick = make([]bool, len(s.certUIDs))
		for i := range s.certPick {
			s.certPick[i] = true
		}
		s.certSigner = s.defaultCertSigner(k.Fingerprint)
		s.certLevel = 0
		s.certStep = 0
		s.certChecked = false
		s.certPass = ""
	}
	s.resetCertPassUI()
	s.openChild(s.tr("title.certify_uids"), 640, 720, s.viewCertify, &s.certWin)
	if !already && s.certWin != nil && !s.certWin.IsDestroyed() {
		s.certWin.OnClosed(func() {
			s.certWinEpoch++
			s.resetCertPassUI()
			s.certPass = ""
			s.certChecked = false
			s.certStep = 0
			s.clearCertDelivery()
		})
	}
}

func (s *uiState) closeCertifyWindow() {
	s.resetCertPassUI()
	s.certPass = ""
	s.certChecked = false
	s.certStep = 0
	s.clearCertDelivery()
	if s.certWin != nil && !s.certWin.IsDestroyed() {
		s.certWin.Close()
	}
}

func (s *uiState) resetCertPassUI() {
	s.certShowPass = false
	s.certErr = ""
}

func (s *uiState) defaultCertSigner(target string) string {
	for _, k := range s.keys {
		if !isPrimaryRow(k) || !k.HasSecret || !k.CanCertify {
			continue
		}
		if fpEqualText(k.Fingerprint, target) {
			continue
		}
		return k.Fingerprint
	}
	return ""
}

func (s *uiState) signerProtected(fp string) bool {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return true
	}
	for _, k := range s.keys {
		if !fpEqualText(k.Fingerprint, fp) || !isPrimaryRow(k) {
			continue
		}
		return !(k.HasSecret && !k.IsProtected)
	}
	return true
}

func (s *uiState) certSignerChoices(target string) (ids, labels []string) {
	for _, k := range s.keys {
		if !isPrimaryRow(k) || !k.HasSecret || !k.CanCertify {
			continue
		}
		if fpEqualText(k.Fingerprint, target) {
			continue
		}
		name := strings.TrimSpace(k.PrimaryUID)
		if name == "" {
			name = s.tr("label.cert_signer")
		}
		short := keyIDText(k.Fingerprint, k.KeyID, keyIDModeShort)
		ids = append(ids, k.Fingerprint)
		labels = append(labels, name+" · "+short)
	}
	return ids, labels
}

func (s *uiState) viewCertifications(c *ui.Context, k rnp.KeySummary) {
	t := c.Theme()
	ui.Text(c, s.tr("label.certifications")).Bold()
	if len(k.Certifications) == 0 {
		ui.Text(c, s.tr("empty.certifications")).FontSize(12).TextColor(t.TextMuted)
		return
	}
	order := append([]string(nil), k.UserIDs...)
	seen := map[string]bool{}
	now := c.Now()
	if now.IsZero() {
		now = time.Now()
	}
	if delay, ok := s.badgeFrameDelay(k, now); ok {
		c.After(delay)
	}
	for _, uid := range order {
		seen[uid] = true
	}
	for _, cert := range k.Certifications {
		raw := cert.RawUserID()
		if seen[raw] {
			continue
		}
		order = append(order, raw)
		seen[raw] = true
	}
	for _, uid := range order {
		ui.Text(c, s.certUIDLabel(uid, order))
		any := false
		for _, cert := range k.Certifications {
			if cert.RawUserID() != uid {
				continue
			}
			any = true
			s.viewOneCert(c, cert, s.ownActiveCertification(k, cert, now), now)
		}
		if !any {
			ui.Text(c, s.tr("empty.cert_for_uid")).FontSize(12).TextColor(t.TextMuted)
		}
	}
}

func (s *uiState) certUIDLabel(raw string, group []string) string {
	visible := strings.TrimRight(raw, "\x00")
	collides := false
	for _, other := range group {
		if other == raw {
			continue
		}
		if strings.TrimRight(other, "\x00") == visible {
			collides = true
			break
		}
	}
	if !collides {
		if visible == "" {
			return "—"
		}
		return visible
	}
	note := s.tr("label.cert_uid_raw") + " " + hex.EncodeToString([]byte(raw))
	if visible == "" {
		return note
	}
	return visible + " · " + note
}

func (s *uiState) ownActiveCertification(target rnp.KeySummary, cert rnp.UserIDCertification, now time.Time) bool {
	if s.badgesSuspended {
		return false
	}
	if !cert.CertificationBadgeGreen(now) || !target.KeyMaterialValid || !target.KeyValidAt(now) || target.IsRevoked ||
		fpEqualText(target.Fingerprint, cert.VerifiedFingerprint) {
		return false
	}
	for _, signer := range s.keys {
		if isPrimaryRow(signer) && signer.UsableSecret() && signer.KeyValidAt(now) && fpEqualText(signer.Fingerprint, cert.VerifiedFingerprint) {
			return true
		}
	}
	return false
}

func (s *uiState) certEffectLine(cert rnp.UserIDCertification, now time.Time) string {
	if cert.SignatureFuture {
		return s.tr("cert.effect.future")
	}
	if cert.SignatureTimeUnknown {
		return s.tr("cert.effect.time_unknown")
	}
	if cert.SignatureExpired || cert.CertificationExpired(now) {
		return s.tr("cert.effect.expired")
	}
	if !cert.ExpireKnown {
		return s.tr("cert.effect.unknown")
	}
	if cert.ExpireSeconds == 0 {
		return s.tr("cert.effect.none")
	}
	end := uint64(cert.CreatedUnix) + uint64(cert.ExpireSeconds)
	when := time.Unix(int64(end), 0).UTC().Format("2006-01-02")
	return s.tr("cert.effect.until") + " " + when
}

func (s *uiState) viewOneCert(c *ui.Context, cert rnp.UserIDCertification, ownActive bool, now time.Time) {
	t := c.Theme()
	kind := s.tr(certLevelLabelKey(cert.Level))
	if cert.SigKind == rnp.CertSigRevocation {
		kind = s.tr("cert.kind.revocation")
	}
	when := "—"
	if cert.CreatedUnix != 0 {
		when = formatKeyDate(uint64(cert.CreatedUnix), "—")
	}
	var state string
	switch {
	case cert.SignerMissing:
		state = s.tr("cert.signer_missing")
	case cert.Valid:
		state = s.tr("cert.valid")
	default:
		state = s.tr("cert.invalid")
	}
	ui.Text(c, s.tr("label.cert_verified_fp")).FontSize(12).TextColor(t.TextMuted)
	ui.Text(c, displayCertFingerprint(cert.VerifiedFingerprint)).FontSize(12).TextColor(t.TextMuted)
	if !fpEqualText(cert.VerifiedFingerprint, cert.SignerFingerprint) {
		ui.Text(c, displayCertFingerprint(cert.SignerFingerprint)).FontSize(12).TextColor(t.TextMuted)
	}
	ui.Textf(c, "%s · %s · %s", kind, when, state).FontSize(12).TextColor(t.TextMuted)
	ui.Text(c, s.certEffectLine(cert, now)).FontSize(12).TextColor(t.TextMuted)
	if cert.Standing != "" {
		ui.Text(c, s.tr(certStandingKey(cert.Standing))).FontSize(12).TextColor(t.TextMuted)
	}
	if ownActive {
		renderOwnCertificationBadge(c, s.tr("cert.badge.own_active"))
	}
}

func displayCertFingerprint(fp string) string {
	grouped := groupFingerprint(fp)
	if grouped == "" {
		return "—"
	}
	return grouped
}

func certStandingKey(standing string) string {
	switch standing {
	case rnp.CertStandingActive:
		return "cert.standing.active"
	case rnp.CertStandingRevoked:
		return "cert.standing.revoked"
	case rnp.CertStandingOrderUnknown:
		return "cert.standing.order_unknown"
	case rnp.CertStandingNotRevocable:
		return "cert.standing.not_revocable"
	case rnp.CertStandingSignerMissing:
		return "cert.standing.signer_missing"
	case rnp.CertStandingTargetUnverified:
		return "cert.standing.target_unverified"
	case rnp.CertStandingWithdrawalUncertain:
		return "cert.standing.withdrawal_uncertain"
	case rnp.CertStandingOutsider:
		return "cert.standing.outsider"
	case rnp.CertStandingOtherUID:
		return "cert.standing.other_uid"
	case rnp.CertStandingNoMatch:
		return "cert.standing.no_match"
	case rnp.CertStandingDelegated:
		return "cert.standing.delegated"
	case rnp.CertStandingApplies:
		return "cert.standing.applies"
	default:
		return "cert.standing.invalid"
	}
}

func (s *uiState) viewCertify(c *ui.Context) {
	prepareSurface(c)
	t := c.Theme()
	if len(s.certPick) != len(s.certUIDs) {
		next := make([]bool, len(s.certUIDs))
		for i := range next {
			next[i] = true
		}
		s.certPick = next
	}
	if s.certStep != 1 && s.certStep != 2 {
		s.certStep = 0
	}
	if s.certStep == 2 && !s.certDelivery.ready {
		s.certStep = 0
	}
	ids := certLevelIDs()
	if s.certLevel < 0 || s.certLevel >= len(ids) {
		s.certLevel = 0
	}
	ui.Column(c).Fill().Padding(12).Children(func() {
		rnpCard(c).Fill().Children(func() {
			ui.Scroll(c).Fill().Children(func() {
				ui.Column(c).Padding(16).Gap(8).Children(func() {
					ui.Text(c, s.tr("title.certify_uids")).FontSize(18).Bold()
					if s.certStep == 2 {
						s.viewCertifyDone(c)
					} else if s.certStep == 0 {
						s.viewCertifyPick(c, ids)
					} else {
						s.viewCertifyConfirm(c, ids)
					}
					if s.certErr != "" {
						ui.Text(c, s.certErr).TextColor(t.Danger)
					}
				})
			})
		})
	})
}

func (s *uiState) viewCertifyPick(c *ui.Context, levelIDs []string) {
	signerIDs, signerLabels := s.certSignerChoices(s.certTarget)
	ui.Text(c, s.tr("label.cert_uids")).Bold()
	if len(s.certUIDs) == 0 {
		ui.Text(c, s.tr("empty.cert_for_uid")).FontSize(12).TextColor(c.Theme().TextMuted)
	}
	for i := range s.certUIDs {
		ui.Checkbox(c, &s.certPick[i], s.certUIDLabel(s.certUIDs[i], s.certUIDs))
	}
	ui.Text(c, s.tr("label.cert_signer")).Bold()
	if len(signerIDs) == 0 {
		ui.Text(c, s.tr("err.cert_no_signer")).FontSize(12).TextColor(c.Theme().TextMuted)
		s.certSigner = ""
	} else {
		idx := 0
		for i, id := range signerIDs {
			if fpEqualText(id, s.certSigner) {
				idx = i
			}
		}
		s.certSigner = signerIDs[idx]
		cur := signerLabels[idx]
		ui.Select(c, &cur, signerLabels)
		for i, label := range signerLabels {
			if cur == label {
				s.certSigner = signerIDs[i]
			}
		}
	}
	ui.Text(c, s.tr("label.cert_level")).Bold()
	levelLabels := make([]string, len(levelIDs))
	for i, id := range levelIDs {
		levelLabels[i] = s.tr(certLevelLabelKey(id))
	}
	curLevel := levelLabels[s.certLevel]
	ui.Select(c, &curLevel, levelLabels)
	for i, label := range levelLabels {
		if curLevel == label {
			s.certLevel = i
		}
	}
	ui.Text(c, s.tr("hint.cert_not_trust")).FontSize(12).TextColor(c.Theme().TextMuted)
	if s.certSigner != "" {
		protected := s.signerProtected(s.certSigner)
		ui.Text(c, s.tr("label.session_pass")).Bold()
		s.passphraseRow(c, &s.certPass, &s.certShowPass, certPassPlaceholder(s, protected))
	}
	ui.Row(c).Gap(8).Wrap().Children(func() {
		if rnpPrimaryButton(c, s.tr("btn.cert_review")).Clicked() {
			s.reviewCertify()
		}
		if rnpButton(c, s.tr("btn.close")).Clicked() {
			s.closeCertifyWindow()
		}
	})
}

func (s *uiState) viewCertifyConfirm(c *ui.Context, levelIDs []string) {
	selected, _ := validateCertifyDraft(s.certUIDs, s.certPick, s.certSigner, false, "x", false, false)
	level := s.tr(certLevelLabelKey(levelIDs[s.certLevel]))
	ui.Row(c).Gap(16).Children(func() {
		ui.Column(c).Grow(1).Gap(4).Children(func() {
			ui.Text(c, s.tr("label.cert_signer_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
			s.viewFingerprintBlock(c, s.certSigner)
		})
		ui.Column(c).Grow(1).Gap(4).Children(func() {
			ui.Text(c, s.tr("label.cert_target_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
			s.viewFingerprintBlock(c, s.certTarget)
		})
	})
	ui.Text(c, s.tr("label.cert_selected_uids")).Bold()
	for _, uid := range selected {
		ui.Text(c, s.certUIDLabel(uid, s.certUIDs))
	}
	ui.Textf(c, "%s: %s", s.tr("label.cert_level"), level)
	ui.Text(c, s.tr("hint.cert_not_trust")).FontSize(12).TextColor(c.Theme().TextMuted)
	ui.Checkbox(c, &s.certChecked, s.tr("check.cert_compared"))
	ui.Row(c).Gap(8).Wrap().Children(func() {
		if rnpPrimaryButton(c, s.tr("btn.cert_sign")).Clicked() {
			s.submitCertify()
		}
		if rnpButton(c, s.tr("btn.cert_back")).Clicked() {
			s.certStep = 0
			s.certChecked = false
			s.certErr = ""
		}
		if rnpButton(c, s.tr("btn.close")).Clicked() {
			s.closeCertifyWindow()
		}
	})
}

func (s *uiState) viewFingerprintBlock(c *ui.Context, fp string) {
	top, bottom := fingerprintLines(fp)
	if top == "" {
		ui.Text(c, "—")
		return
	}
	ui.Text(c, top)
	if bottom != "" {
		ui.Text(c, bottom)
	}
}

func (s *uiState) reviewCertify() {
	protected := s.signerProtected(s.certSigner)
	_, errKey := validateCertifyDraft(s.certUIDs, s.certPick, s.certSigner, protected, s.certPass, false, false)
	if errKey != "" {
		s.certErr = s.tr(errKey)
		return
	}
	s.certErr = ""
	s.certChecked = false
	s.certStep = 1
}

func (s *uiState) submitCertify() {
	protected := s.signerProtected(s.certSigner)
	selected, errKey := validateCertifyDraft(s.certUIDs, s.certPick, s.certSigner, protected, s.certPass, true, s.certChecked)
	if errKey != "" {
		s.certErr = s.tr(errKey)
		if errKey != "err.cert_need_check" {
			s.certStep = 0
			s.certChecked = false
		}
		return
	}
	level := rnp.CertGeneric
	ids := certLevelIDs()
	if s.certLevel >= 0 && s.certLevel < len(ids) {
		level = ids[s.certLevel]
	}
	typed := s.certPass
	s.pendingOpPass = typed
	s.certPass = ""
	s.certShowPass = false
	s.certErr = ""
	s.certReq = rnp.CertifyRequest{
		SignerFingerprint: s.certSigner,
		TargetFingerprint: s.certTarget,
		UserIDs:           append([]string(nil), selected...),
		Level:             level,
	}
	s.run("action.certify_uids", s.certifyUserIDs)
}

// loadCertIDs names the signatures a successful certification added.
// Tests may replace it. A failure does not undo the certification.
var loadCertIDs = func(sess *rnp.Session, ctx context.Context, before []byte, signer, target string, uids []string) ([]string, error) {
	return sess.CertificationIDs(ctx, before, signer, target, uids)
}

func (s *uiState) certifyUserIDs(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	before, beforeErr := sess.ExportKeyBinary(ctx, in.certReq.TargetFingerprint)
	defer func() {
		for i := range before {
			before[i] = 0
		}
	}()
	if err := sess.CertifyUserIDs(ctx, in.certReq); err != nil {
		return actionResult{}, err
	}
	var ids []string
	noExport := true
	if beforeErr == nil {
		got, err := loadCertIDs(sess, ctx, before, in.certReq.SignerFingerprint, in.certReq.TargetFingerprint, in.certReq.UserIDs)
		if err == nil && len(got) > 0 {
			ids = got
			noExport = false
		}
	}
	return actionResult{
		persist:      persistUpdate,
		certSigner:   in.certReq.SignerFingerprint,
		certTarget:   in.certReq.TargetFingerprint,
		certUIDs:     append([]string(nil), in.certReq.UserIDs...),
		certSigIDs:   ids,
		certNoExport: noExport,
	}, nil
}

func validateCertifyDraft(uids []string, picks []bool, signer string, protected bool, typed string, confirm, checked bool) ([]string, string) {
	selected := make([]string, 0, len(uids))
	seen := map[string]bool{}
	for i, uid := range uids {
		if uid == "" || seen[uid] {
			continue
		}
		if i < len(picks) && picks[i] {
			seen[uid] = true
			selected = append(selected, uid)
		}
	}
	if len(selected) == 0 {
		return nil, "err.cert_no_uid"
	}
	if strings.TrimSpace(signer) == "" {
		return nil, "err.cert_no_signer"
	}
	if protected && typed == "" {
		return nil, "err.cert_pass"
	}
	if confirm && !checked {
		return nil, "err.cert_need_check"
	}
	return selected, ""
}

func fingerprintLines(fp string) (string, string) {
	parts := strings.Fields(groupFingerprint(fp))
	if len(parts) == 0 {
		return "", ""
	}
	if len(parts) <= 5 {
		return strings.Join(parts, " "), ""
	}
	return strings.Join(parts[:5], " "), strings.Join(parts[5:], " ")
}

func fpEqualText(a, b string) bool {
	return strings.EqualFold(stripID(a), stripID(b))
}

const maxBadgeUnix = uint64(1<<63 - 1)

// nextBadgeDeadline is the soonest future end among visible pale badges:
// the certification lifetime and the finite 64-bit end of the target or
// signing primary. Unlimited ends and badges that are already off are omitted.
func (s *uiState) nextBadgeDeadline(target rnp.KeySummary, now time.Time) (time.Time, bool) {
	var soonest time.Time
	found := false
	consider := func(at time.Time) {
		if !at.After(now) {
			return
		}
		if !found || at.Before(soonest) {
			soonest = at
			found = true
		}
	}
	considerTill := func(k rnp.KeySummary) {
		if !k.ValidTillKnown || k.ValidTillUnix == 0 || k.ValidTillUnix == ^uint64(0) || k.ValidTillUnix > maxBadgeUnix {
			return
		}
		consider(time.Unix(int64(k.ValidTillUnix), 0))
	}
	for _, cert := range target.Certifications {
		if !s.ownActiveCertification(target, cert, now) {
			continue
		}
		if cert.ExpireKnown && cert.ExpireSeconds != 0 {
			end := uint64(cert.CreatedUnix) + uint64(cert.ExpireSeconds)
			if end <= maxBadgeUnix {
				consider(time.Unix(int64(end), 0))
			}
		}
		considerTill(target)
		for _, signer := range s.keys {
			if isPrimaryRow(signer) && fpEqualText(signer.Fingerprint, cert.VerifiedFingerprint) {
				considerTill(signer)
			}
		}
	}
	return soonest, found
}

// badgeFrameDelay is how long the visible key detail waits before the
// nearest badge end. It uses only the clock that drew the badges, so a
// deadline between two clock reads cannot stay green without a later frame.
// The certification view passes the key it is actually rendering.
func (s *uiState) badgeFrameDelay(target rnp.KeySummary, now time.Time) (time.Duration, bool) {
	when, ok := s.nextBadgeDeadline(target, now)
	if !ok {
		return 0, false
	}
	delay := when.Sub(now)
	if delay <= 0 {
		return 0, false
	}
	return delay, true
}
