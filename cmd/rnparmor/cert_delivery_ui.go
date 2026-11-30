package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// certDelivery is the signing result that stays on the completion page.
// Export uses these fingerprints and this workspace, not the current selection.
type certDelivery struct {
	ready             bool
	canExport         bool
	rereadFailed      bool
	exportUnavailable bool
	workspace         string
	signerFP          string
	targetFP          string
	uids              []string
	sigIDs            []string
	wsGen             uint64
	winEpoch          uint64
}

func (s *uiState) noteCertWritten(ws string, listed bool, signer, target string, uids, sigs []string, noExport bool) {
	ws = strings.TrimSpace(ws)
	signer = strings.TrimSpace(signer)
	target = strings.TrimSpace(target)
	if signer == "" || target == "" {
		return
	}
	s.certDelivery = certDelivery{
		ready:             true,
		canExport:         listed && ws != "" && len(sigs) > 0 && !noExport,
		rereadFailed:      !listed,
		exportUnavailable: listed && noExport,
		workspace:         ws,
		signerFP:          signer,
		targetFP:          target,
		uids:              append([]string(nil), uids...),
		sigIDs:            append([]string(nil), sigs...),
		wsGen:             s.wsGen,
		winEpoch:          s.certWinEpoch,
	}
	s.certStep = 2
	s.certExportNote = ""
	s.certErr = ""
}

func (s *uiState) clearCertDelivery() {
	s.certDelivery = certDelivery{}
	s.certExportFP = ""
	s.certExportWS = ""
	s.certExportNote = ""
}

// boundCertExportOK reports whether an export still belongs to the workspace
// and target captured when the certification was saved. The current key
// selection is not an input: choosing another key must not redirect it.
func boundCertExportOK(currentWS, boundWS, boundFP string, ready, canExport bool) bool {
	if !ready || !canExport || strings.TrimSpace(boundFP) == "" {
		return false
	}
	return sameWorkspace(currentWS, boundWS)
}

func (s *uiState) viewCertifyDone(c *ui.Context) {
	d := s.certDelivery
	if d.rereadFailed {
		ui.Text(c, s.tr("hint.cert_saved_reread"))
	} else {
		ui.Text(c, s.tr("hint.cert_saved"))
		if d.exportUnavailable {
			ui.Text(c, s.tr("hint.cert_saved_no_export"))
		}
	}
	ui.Text(c, s.tr("title.cert_saved")).Bold()
	ui.Row(c).Gap(16).Children(func() {
		ui.Column(c).Grow(1).Gap(4).Children(func() {
			ui.Text(c, s.tr("label.cert_signer_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
			s.viewFingerprintBlock(c, d.signerFP)
		})
		ui.Column(c).Grow(1).Gap(4).Children(func() {
			ui.Text(c, s.tr("label.cert_target_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
			s.viewFingerprintBlock(c, d.targetFP)
		})
	})
	ui.Text(c, s.tr("label.cert_selected_uids")).Bold()
	if len(d.uids) == 0 {
		ui.Text(c, "—")
	}
	for _, uid := range d.uids {
		ui.Text(c, s.certUIDLabel(uid, d.uids))
	}
	ui.Text(c, s.tr("hint.cert_export_whole")).FontSize(12).TextColor(c.Theme().TextMuted)
	if s.certExportNote != "" {
		ui.Text(c, s.certExportNote).FontSize(12)
	}
	ui.Row(c).Gap(8).Wrap().Children(func() {
		if d.canExport {
			if rnpPrimaryButton(c, s.tr("btn.export_certified")).Clicked() {
				s.exportCertifiedPublic()
			}
		}
		if rnpButton(c, s.tr("btn.close")).Clicked() {
			s.closeCertifyWindow()
		}
	})
}

func (s *uiState) exportCertifiedPublic() {
	d := s.certDelivery
	if !boundCertExportOK(s.workspace, d.workspace, d.targetFP, d.ready, d.canExport) {
		s.certErr = s.tr("err.cert_export_workspace")
		return
	}
	parent := s.certWin
	if parent == nil || parent.IsDestroyed() {
		parent = s.mainWin
	}
	boundWS := d.workspace
	boundFP := d.targetFP
	boundGen := d.wsGen
	boundEpoch := d.winEpoch
	title := s.tr("dlg.export_certified")
	base := stripID(boundFP)
	if len(base) > 16 {
		base = base[len(base)-16:]
	}
	def := filepath.Join(boundWS, base+".asc")
	go func() {
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:      parent,
			Title:       title,
			DefaultPath: def,
			Filters:     []mygo.FileFilter{{Name: "ASCII Armor", Extensions: []string{"asc"}}},
		})
		if err != nil {
			s.reportCertExportErr(err)
			return
		}
		if strings.TrimSpace(path) == "" {
			return
		}
		mygo.RunOnMain(func() {
			if !boundCertExportOK(s.workspace, boundWS, boundFP, s.certDelivery.ready, s.certDelivery.canExport) ||
				!fpEqualText(s.certDelivery.targetFP, boundFP) ||
				s.wsGen != boundGen || s.certDelivery.winEpoch != boundEpoch || s.certWinEpoch != boundEpoch {
				s.certErr = s.tr("err.cert_export_workspace")
				s.invalidateCert()
				return
			}
			s.certExportFP = boundFP
			s.certExportWS = boundWS
			s.exportPath = path
			s.certErr = ""
			s.run("action.export_certified_public", s.exportCertifiedPublicFile)
		})
	}()
}

func (s *uiState) reportCertExportErr(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	mygo.RunOnMain(func() {
		s.certErr = s.tr("action.export_certified_public") + ": " + s.safeNotice(msg)
		s.invalidateCert()
	})
}

func (s *uiState) invalidateCert() {
	if s.certWin != nil && !s.certWin.IsDestroyed() {
		s.certWin.Invalidate()
	}
}

func (s *uiState) exportCertifiedPublicFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if !boundCertExportOK(in.workspace, in.certExportWS, in.certExportFP, true, true) {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.cert_export_workspace"))
	}
	v, err := sess.ExportKey(ctx, in.certExportFP, false)
	if err != nil {
		return actionResult{}, err
	}
	if strings.Contains(v, "PRIVATE KEY") || strings.Contains(v, "SECRET KEY") {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.cert_export_secret"))
	}
	if err := rnp.TransferHasSigIDs([]byte(v), in.certSigIDs); err != nil {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.cert_export_mismatch"))
	}
	path := strings.TrimSpace(in.exportPath)
	base := strings.ToLower(filepath.Base(path))
	if path == "" || base == "pubring.gpg" || base == "secring.gpg" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.cert_export_exists"))
	}
	if err := rnp.PublishExclusive(path, []byte(v), 0o644); err != nil {
		if errors.Is(err, rnp.ErrExists) {
			return actionResult{}, fmt.Errorf("%s", in.tr("err.cert_export_exists"))
		}
		return actionResult{}, err
	}
	return actionResult{}, nil
}

func (s *uiState) chooseCertFile() {
	if s.busy || s.certMerging {
		return
	}
	s.pickEpoch++
	epoch := s.pickEpoch
	gen := s.wsGen
	ws := s.workspace
	parent := s.mainWin
	title := s.tr("dlg.merge_certs")
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent: parent,
			Title:  title,
			Filters: []mygo.FileFilter{{
				Name:       "OpenPGP",
				Extensions: []string{"asc", "pgp", "gpg", "key"},
			}},
		})
		if err != nil {
			s.reportAsyncErr(err)
			return
		}
		if len(paths) == 0 || strings.TrimSpace(paths[0]) == "" {
			return
		}
		b, err := rnp.ReadRegularLimited(paths[0])
		if err != nil {
			s.reportCertFileErr(err)
			return
		}
		mygo.RunOnMain(func() {
			if s.mainClosed || s.wsGen != gen || s.pickEpoch != epoch || !sameWorkspace(s.workspace, ws) {
				wipeBytes(b)
				return
			}
			s.wipeCertFile()
			s.certFile = b
			s.certMergeErr = ""
			s.certMergeBlocked = false
			s.run("action.preview_certs", s.previewIncomingCerts)
		})
	}()
}

func (s *uiState) reportCertFileErr(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if errors.Is(err, rnp.ErrCertRing) {
		msg = s.tr("err.cert_file_ring")
	} else if errors.Is(err, rnp.ErrTooLarge) {
		msg = s.tr("err.cert_file_limit")
	}
	s.reportAsyncErr(fmt.Errorf("%s", msg))
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *uiState) wipeCertBytes() {
	wipeBytes(s.certFile)
	s.certFile = nil
}

func (s *uiState) wipeCertFile() {
	s.wipeCertBytes()
	s.certPreview = rnp.CertPreview{}
	s.certMergeErr = ""
	s.certMerging = false
	s.certMergeBlocked = false
}

func (s *uiState) previewIncomingCerts(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	_ = sess
	ws, err := normalizeWorkspace(in.workspace)
	if err != nil {
		if strings.TrimSpace(in.workspace) == "" {
			return actionResult{}, fmt.Errorf("%s", in.tr("err.workspace_empty"))
		}
		return actionResult{}, err
	}
	pub, err := rnp.ReadRegularFile(filepath.Join(ws, "pubring.gpg"))
	if err != nil {
		return actionResult{}, incomingCertError(in.tr, err)
	}
	defer func() {
		for i := range pub {
			pub[i] = 0
		}
	}()
	preview, err := rnp.PreviewIncomingCerts(ctx, in.libPath, pub, in.certFile)
	if err != nil {
		return actionResult{}, incomingCertError(in.tr, err)
	}
	preview, err = rnp.BindCertPreview(ws, preview)
	if err != nil {
		return actionResult{}, incomingCertError(in.tr, err)
	}
	return actionResult{hasCertPreview: true, certPreview: preview}, nil
}

func (s *uiState) mergeIncomingCerts(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	_ = sess
	if !sameWorkspace(in.workspace, in.certPreview.Dir) {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.cert_preview_stale"))
	}
	if err := rnp.ApplyIncomingCerts(ctx, in.libPath, in.certPreview.Dir, in.certFile, in.certPreview); err != nil {
		return actionResult{}, incomingCertError(in.tr, err)
	}
	return actionResult{saved: true, reloadKeyring: true}, nil
}

func incomingCertError(tr func(string) string, err error) error {
	if err == nil {
		return nil
	}
	key := ""
	switch {
	case errors.Is(err, rnp.ErrCertSecret):
		key = "err.cert_file_secret"
	case errors.Is(err, rnp.ErrCertPrimary):
		key = "err.cert_file_primary"
	case errors.Is(err, rnp.ErrCertAbsent):
		key = "err.cert_file_absent"
	case errors.Is(err, rnp.ErrCertNone):
		key = "err.cert_file_none"
	case errors.Is(err, rnp.ErrCertOpaque):
		key = "err.cert_file_opaque"
	case errors.Is(err, rnp.ErrCertStale):
		key = "err.cert_preview_stale"
	case errors.Is(err, rnp.ErrCertRing):
		key = "err.cert_file_ring"
	case errors.Is(err, rnp.ErrTooLarge):
		key = "err.cert_file_limit"
	}
	if key == "" {
		return err
	}
	return fmt.Errorf("%s", tr(key))
}

func (s *uiState) openMergeWindow() {
	if strings.TrimSpace(s.certPreview.TargetFingerprint) == "" {
		return
	}
	already := s.mergeWin != nil && !s.mergeWin.IsDestroyed()
	s.openChild(s.tr("title.merge_certs"), 680, 720, s.viewMergeCerts, &s.mergeWin)
	if already || s.mergeWin == nil || s.mergeWin.IsDestroyed() {
		return
	}
	win := s.mergeWin
	win.OnClosed(func() {
		s.wipeCertFile()
		if s.mergeWin == win {
			s.mergeWin = nil
		}
		s.invalidateAll()
	})
}

func (s *uiState) closeMergeWindow() {
	s.wipeCertFile()
	if s.mergeWin != nil && !s.mergeWin.IsDestroyed() {
		s.mergeWin.Close()
	}
}

func (s *uiState) submitMergeCerts() {
	if s.certMerging || s.certMergeBlocked || s.busy {
		return
	}
	if strings.TrimSpace(s.certPreview.TargetFingerprint) == "" {
		return
	}
	if !sameWorkspace(s.workspace, s.certPreview.Dir) || s.wsGen != s.certBoundGen {
		s.certMergeErr = s.tr("err.cert_preview_stale")
		s.certMergeBlocked = true
		s.wipeCertBytes()
		return
	}
	s.certMergeErr = ""
	s.certMerging = true
	s.run("action.merge_certs", s.mergeIncomingCerts)
}

func (s *uiState) viewMergeCerts(c *ui.Context) {
	p := s.certPreview
	ui.Column(c).Fill().Padding(12).Children(func() {
		rnpCard(c).Fill().Children(func() {
			ui.Scroll(c).Fill().Children(func() {
				ui.Column(c).Padding(16).Gap(8).Children(func() {
					ui.Text(c, s.tr("title.merge_certs")).FontSize(18).Bold()
					ui.Text(c, s.tr("hint.cert_file_scope")).FontSize(12).TextColor(c.Theme().TextMuted)
					ui.Text(c, s.tr("hint.cert_no_server")).FontSize(12).TextColor(c.Theme().TextMuted)
					ui.Text(c, s.tr("label.cert_target_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
					s.viewFingerprintBlock(c, p.TargetFingerprint)
					ui.Text(c, s.tr("label.cert_new")).Bold()
					s.viewIncomingCerts(c, p.NewCerts)
					ui.Text(c, s.tr("label.cert_changes")).Bold()
					if len(p.Changes) == 0 {
						ui.Text(c, s.tr("label.cert_no_changes")).FontSize(12).TextColor(c.Theme().TextMuted)
					}
					for _, ch := range p.Changes {
						ui.Text(c, s.certChangeLine(ch))
					}
					if s.certMerging {
						ui.Text(c, s.tr("hint.cert_merging")).FontSize(12)
					}
					if s.certMergeErr != "" {
						ui.Text(c, s.certMergeErr).TextColor(c.Theme().Danger)
					}
					ui.Row(c).Gap(8).Wrap().Children(func() {
						if s.mergeConfirmVisible() {
							if rnpPrimaryButton(c, s.tr("btn.merge_certs_confirm")).Clicked() {
								s.submitMergeCerts()
							}
						}
						if !s.certMerging {
							if rnpButton(c, s.tr("btn.cancel")).Clicked() {
								s.closeMergeWindow()
							}
						}
					})
				})
			})
		})
	})
}

// mergeConfirmVisible is true only while this workspace still has the
// preview that the confirm button would write. A cleared or stale preview
// does not offer the button.
func (s *uiState) mergeConfirmVisible() bool {
	if s.certMerging || s.certMergeBlocked {
		return false
	}
	if strings.TrimSpace(s.certPreview.TargetFingerprint) == "" || len(s.certFile) == 0 {
		return false
	}
	return sameWorkspace(s.workspace, s.certPreview.Dir) && s.wsGen == s.certBoundGen
}

func (s *uiState) viewIncomingCerts(c *ui.Context, certs []rnp.IncomingCert) {
	for _, group := range rnp.GroupIncomingCerts(certs) {
		ui.Text(c, s.certUIDLabel(group.UserID, userIDsOf(certs))).Bold()
		for _, cert := range group.Certs {
			kind := s.tr(certLevelLabelKey(cert.Level))
			if cert.Kind == rnp.CertSigRevocation {
				kind = s.tr("cert.kind.revocation")
			}
			ui.Textf(c, "%s · %s", kind, formatKeyDate(uint64(cert.CreatedUnix), s.tr("label.never")))
			switch {
			case cert.Check == rnp.CertCheckVerified && !cert.SignerMissing && cert.VerifiedFingerprint != "":
				ui.Text(c, s.tr("label.cert_verified_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
				s.viewFingerprintBlock(c, cert.VerifiedFingerprint)
			case cert.Check == rnp.CertCheckInvalid:
				ui.Text(c, s.tr("cert.check.invalid")).FontSize(12).TextColor(c.Theme().TextMuted)
				if cert.SignerPacket != "" {
					s.viewFingerprintBlock(c, cert.SignerPacket)
				}
			default:
				ui.Text(c, s.tr("cert.check.unchecked")).FontSize(12).TextColor(c.Theme().TextMuted)
				if cert.SignerPacket != "" {
					s.viewFingerprintBlock(c, cert.SignerPacket)
				}
			}
		}
	}
}

func userIDsOf(certs []rnp.IncomingCert) []string {
	out := make([]string, 0, len(certs))
	seen := map[string]bool{}
	for _, cert := range certs {
		if cert.UserID == "" || seen[cert.UserID] {
			continue
		}
		seen[cert.UserID] = true
		out = append(out, cert.UserID)
	}
	return out
}

func fingerprintSuffix(fp string) string {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return ""
	}
	return " " + fp
}

func (s *uiState) certChangeLine(ch rnp.CertChange) string {
	switch ch.Kind {
	case rnp.CertChangeUID:
		return s.tr("cert.change.uid") + ": " + s.certUIDLabel(ch.UserID, []string{ch.UserID})
	case rnp.CertChangeSubkey:
		return s.tr("cert.change.subkey") + ": " + ch.Fingerprint
	case rnp.CertChangeExpiry:
		return s.tr("cert.change.expiry") + ": " + formatKeyDate(ch.BeforeUnix, s.tr("label.never")) + " → " + formatKeyDate(ch.AfterUnix, s.tr("label.never")) + fingerprintSuffix(ch.Fingerprint)
	case rnp.CertChangeRevoked:
		return s.tr("cert.change.revoked") + fingerprintSuffix(ch.Fingerprint)
	case rnp.CertChangeUnrevoked:
		return s.tr("cert.change.unrevoked") + fingerprintSuffix(ch.Fingerprint)
	default:
		return s.tr("err.cert_file_opaque")
	}
}
