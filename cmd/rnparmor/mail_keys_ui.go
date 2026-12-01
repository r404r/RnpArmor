package main

import (
	"context"
	"errors"
	"slices"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// viewMailKeyActions offers the current layer's public keys and a file import.
// Both stay inside the missing-key status. Address, key id, and file name
// stay clues until the user confirms a write.
func (s *uiState) viewMailKeyActions(c *ui.Context) {
	m := &s.mail
	disabled := m.keyBusy || m.job != nil || m.picking
	inner := mailKeyControlWidth(c)
	ui.Column(c).Width(inner).Gap(8).Children(func() {
		view := rnpWrapButton(c, s.mailText("view_attached_keys"), false).Width(inner).Disabled(disabled)
		if view.Clicked() && !disabled {
			s.requestMailKeys("mail", "")
		}
		importFile := rnpWrapButton(c, s.mailText("import_key_file"), false).Width(inner).Disabled(disabled)
		if importFile.Clicked() && !disabled {
			s.pickMailKeyFile()
		}
	})
}

// mailKeyControlWidth is a definite width so a wrapping label stays inside a
// narrow window. A percentage of an auto-sized card collapses to nothing.
func mailKeyControlWidth(c *ui.Context) float32 {
	width, _ := c.Size()
	inner := width - 128
	if inner > 440 {
		inner = 440
	}
	if inner < 88 {
		inner = 88
	}
	return inner
}

func (s *uiState) viewMailKeyDialog(c *ui.Context) {
	m := &s.mail
	hold := m.keyHold
	if hold == nil || !s.mailKeyPageActive() {
		return
	}
	open := true
	width, height := c.Size()
	// MyGo's modal takes ten spacing units for its outer margins and ten
	// more for padding. Measure wrapping at the actual content width.
	insets := c.Theme().Space(20)
	contentWidth := max(1, min(520, width-insets))
	ui.Modal(c, &open, func() {
		usable := usableKeyIndexes(hold.preview)
		ui.Column(c).Width(contentWidth).MaxHeight(max(1, height-insets)).Gap(8).Children(func() {
			ui.Text(c, s.mailText("key_preview_title")).FontSize(18).Bold().FillWidth().MinWidth(0).Shrink(0)
			ui.Scroll(c).Width(contentWidth).MinHeight(0).Clip().Focusable().
				Label(s.mailText("key_preview_title")).TrackScroll(&hold.scroll).Children(func() {
				// The scrollbar is painted over the viewport. Reserve room for it.
				ui.Column(c).Width(max(1, contentWidth-12)).Gap(12).Children(func() {
					ui.Text(c, s.mailText("key_hint_not_trust")).FillWidth().MinWidth(0)
					for i, candidate := range hold.preview.Candidates {
						ui.Column(c).FillWidth().Gap(6).Children(func() {
							s.viewMailKeyCandidate(c, candidate)
							if len(usable) > 1 && keyIndexUsable(usable, i) {
								label := s.mailText("key_select")
								if hold.pickedSet && hold.picked == i {
									label = s.mailText("key_selected")
								}
								if rnpWrapButton(c, label, false).FillWidth().Clicked() {
									hold.picked = i
									hold.pickedSet = true
								}
							}
						})
					}
					for _, trial := range hold.preview.Trials {
						ui.Column(c).FillWidth().Gap(6).Children(func() { s.viewMailKeyTrial(c, trial) })
					}
				})
			})
			_, picked := s.mailKeyPick(hold)
			can := s.mailKeyCurrent() && picked && !m.keyBusy
			ui.Column(c).Width(contentWidth).Gap(8).Shrink(0).Children(func() {
				if rnpWrapButton(c, s.tr("btn.cancel"), false).FillWidth().Clicked() {
					open = false
				}
				if rnpWrapButton(c, s.mailText("key_confirm"), true).FillWidth().Disabled(!can).Clicked() && can {
					s.confirmMailKeys()
					open = false
				}
			})
		})
	})
	if !open && m.keyHold != nil {
		s.cancelMailKeys()
	}
}

func (s *uiState) viewMailKeyCandidate(c *ui.Context, cand mailpgp.KeyCandidate) {
	if label := s.mailKeySource(cand.Source); label != "" {
		ui.Text(c, label).Bold().FillWidth().MinWidth(0)
	}
	for _, clue := range cand.Clues {
		if clue.Text == "" {
			continue
		}
		ui.Text(c, s.mailText("key_clue")+": "+clue.Text).FillWidth().MinWidth(0).Selectable()
	}
	for _, uid := range cand.UIDs {
		if uid == "" {
			continue
		}
		ui.Text(c, s.mailText("key_uid")+": "+uid).FillWidth().MinWidth(0).Selectable()
	}
	s.viewMailKeyFingerprint(c, "key_primary", cand.PrimaryFingerprint)
	for _, sub := range cand.Subkeys {
		s.viewMailKeyFingerprint(c, "key_subkey", sub)
	}
}

func (s *uiState) viewMailKeyFingerprint(c *ui.Context, label, fp string) {
	grouped := groupFingerprint(fp)
	if grouped == "" {
		return
	}
	ui.Text(c, s.mailText(label)).Bold().FillWidth().MinWidth(0)
	ui.Text(c, grouped).FillWidth().MinWidth(0).Selectable()
}

func (s *uiState) viewMailKeyTrial(c *ui.Context, trial mailpgp.SigTrial) {
	ui.Text(c, s.mailText(mailTrialTextKey(trial.Outcome))).FillWidth().MinWidth(0)
	s.viewMailKeyFingerprint(c, "key_signing", trial.SigningFingerprint)
	s.viewMailKeyFingerprint(c, "key_primary", trial.PrimaryFingerprint)
	if trial.PacketID != "" {
		ui.Text(c, s.mailText("key_packet_id")+": "+trial.PacketID).FillWidth().MinWidth(0).Selectable()
	}
}

func (s *uiState) mailKeySource(source string) string {
	switch source {
	case mailpgp.KeySourceAutocrypt:
		return s.mailText("key_source_autocrypt")
	case mailpgp.KeySourceMIME:
		return s.mailText("key_source_mime")
	case mailpgp.KeySourceAttachment:
		return s.mailText("key_source_attachment")
	case mailpgp.KeySourceFile:
		return s.mailText("key_source_file")
	default:
		return ""
	}
}

func mailTrialTextKey(outcome string) string {
	switch outcome {
	case mailpgp.TrialReverify:
		return "key_trial_reverify"
	case mailpgp.TrialMissing:
		return "key_trial_missing"
	case mailpgp.TrialMismatch:
		return "key_trial_mismatch"
	case mailpgp.TrialBad:
		return "key_trial_bad"
	case mailpgp.TrialSealed:
		return "key_sealed"
	default:
		return "key_trial_unchecked"
	}
}

func usableKeyIndexes(preview mailpgp.KeyPreview) []int {
	var out []int
	for i := range preview.Candidates {
		if candidateUsable(preview, i) {
			out = append(out, i)
		}
	}
	return out
}

func keyIndexUsable(usable []int, index int) bool {
	for _, item := range usable {
		if item == index {
			return true
		}
	}
	return false
}

func candidateUsable(preview mailpgp.KeyPreview, index int) bool {
	if index < 0 || index >= len(preview.Candidates) || len(preview.Candidates[index].Packets) == 0 {
		return false
	}
	saw := false
	for _, trial := range preview.Trials {
		if trial.Candidate != index {
			continue
		}
		if trial.Outcome != mailpgp.TrialReverify {
			return false
		}
		saw = true
	}
	return saw
}

func (s *uiState) mailKeyPick(hold *mailKeyHold) (int, bool) {
	if hold == nil {
		return 0, false
	}
	usable := usableKeyIndexes(hold.preview)
	if len(usable) == 1 {
		return usable[0], true
	}
	if hold.pickedSet && keyIndexUsable(usable, hold.picked) {
		return hold.picked, true
	}
	return 0, false
}

func (s *uiState) requestMailKeys(origin, filePath string) {
	m := &s.mail
	if m.keyPreview == nil || m.keyBusy || m.job != nil || m.picking {
		return
	}
	if m.keyHold != nil {
		m.keyHold.preview.Clear()
		m.keyHold = nil
	}
	m.keyNotice = ""
	m.keyProblem = ""
	m.keyKeep = false
	preview := m.keyPreview
	inspect := mailpgp.KeyInspect{Request: m.req, Origin: origin, FilePath: filePath}
	inspect.Layer = append([]int(nil), m.req.Layer...)
	epoch := m.epoch
	path := m.req.Path
	layer := append([]int(nil), m.req.Layer...)
	workspace := m.req.Workspace
	if m.keyCancel != nil {
		m.keyCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.keyCancel = cancel
	m.keyBusy = true
	go func() {
		result, err := preview(ctx, inspect)
		s.mailOnMain(func() {
			defer result.Clear()
			if !s.mailKeyGeneration(epoch, path, layer, workspace) {
				if s.mail.epoch == epoch {
					s.mail.keyBusy = false
				}
				return
			}
			s.mail.keyBusy = false
			if !s.mailKeyPageActive() {
				return
			}
			defer s.invalidateAll()
			if err != nil {
				s.mail.keyProblem = mailKeyProblem(err)
				return
			}
			if len(result.Candidates) == 0 {
				s.mail.keyNotice = "key_empty"
				return
			}
			packets := append([]byte(nil), result.Packets...)
			result.Packets = nil
			kept := result
			kept.Packets = packets
			s.mail.keyHold = &mailKeyHold{
				preview:   kept,
				epoch:     epoch,
				path:      path,
				layer:     layer,
				workspace: workspace,
			}
		})
	}()
}

func (s *uiState) pickMailKeyFile() {
	m := &s.mail
	if m.keyPreview == nil || m.keyBusy || m.job != nil || m.picking {
		return
	}
	if m.keyPick != nil {
		m.keyPick(func(path string) {
			if path == "" {
				return
			}
			s.requestMailKeys(mailpgp.KeySourceFile, path)
		})
		return
	}
	m.picking = true
	epoch := m.epoch
	path, workspace := m.req.Path, m.req.Workspace
	layer := slices.Clone(m.req.Layer)
	opts := mygo.OpenDialogOptions{Parent: s.mainWin, Title: s.mailText("import_key_file"), DefaultPath: s.workspace}
	go func() {
		paths, err := mygo.Dialog.Open(opts)
		s.mailOnMain(func() {
			if !s.mailKeyGeneration(epoch, path, layer, workspace) {
				return
			}
			s.mail.picking = false
			if !s.mailKeyPageActive() {
				return
			}
			defer s.invalidateAll()
			if err != nil {
				s.mail.keyProblem = "open_error"
				return
			}
			if len(paths) > 0 && paths[0] != "" {
				s.requestMailKeys(mailpgp.KeySourceFile, paths[0])
			}
		})
	}()
}

func (s *uiState) confirmMailKeys() {
	m := &s.mail
	hold := m.keyHold
	picked, ok := s.mailKeyPick(hold)
	if hold == nil || m.keyBusy || !s.mailKeyCurrent() || !ok {
		return
	}
	cand := hold.preview.Candidates[picked]
	packets := append([]byte(nil), cand.Packets...)
	selected := cand.PrimaryFingerprint
	binding := hold.preview.Binding
	binding.Layer = append([]int(nil), binding.Layer...)
	req := m.req
	req.Layer = append([]int(nil), m.req.Layer...)
	epoch := m.epoch
	path := hold.path
	layer := append([]int(nil), hold.layer...)
	workspace := hold.workspace
	hold.preview.Clear()
	m.keyHold = nil
	m.keyNotice = ""
	m.keyProblem = ""
	m.keyKeep = false
	apply := m.keyApply
	if apply == nil {
		clear(packets)
		m.keyProblem = "key_write_failed"
		return
	}
	if m.keyCancel != nil {
		m.keyCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.keyCancel = cancel
	m.keyBusy = true
	go func() {
		result, err := apply(ctx, mailpgp.KeyApply{Request: req, Binding: binding, Packets: packets, Selected: selected})
		clear(packets)
		s.mailOnMain(func() {
			if !s.mailKeyGeneration(epoch, path, layer, workspace) {
				if s.mail.epoch == epoch {
					s.mail.keyBusy = false
				}
				return
			}
			if s.mailKeyPageActive() {
				defer s.invalidateAll()
			}
			s.mail.keyBusy = false
			if result.Pending && !result.Written {
				s.mail.keyNotice = "key_write_pending"
				return
			}
			if err != nil || !result.Written {
				if err == nil {
					err = errors.New("not written")
				}
				s.mail.keyProblem = mailKeyProblem(err)
				return
			}
			s.mail.keyNotice = "key_written"
			s.mail.keyKeep = true
			if s.mail.keyReload != nil {
				s.mail.keyReload()
			} else {
				s.runSilent("action.load_keyring", s.loadKeyring)
			}
			s.startMail(req)
		})
	}()
}

func (s *uiState) cancelMailKeys() {
	m := &s.mail
	if m.keyHold != nil {
		m.keyHold.preview.Clear()
		m.keyHold = nil
	}
	m.keyNotice = "key_canceled"
	m.keyKeep = false
	m.keyProblem = ""
}

func (s *uiState) mailKeyCurrent() bool {
	hold := s.mail.keyHold
	if hold == nil {
		return false
	}
	return s.mailKeyGeneration(hold.epoch, hold.path, hold.layer, hold.workspace)
}

func (s *uiState) mailKeyPageActive() bool {
	return s.tab == 2 && s.fileOp == studioOpMail
}

func (s *uiState) mailKeyGeneration(epoch uint64, path string, layer []int, workspace string) bool {
	return s.mail.epoch == epoch &&
		s.mail.req.Path == path &&
		s.mail.req.Workspace == workspace &&
		s.workspace == workspace &&
		slices.Equal(s.mail.req.Layer, layer)
}

func mailKeyProblem(err error) string {
	switch {
	case err == nil:
		return "key_write_failed"
	case errors.Is(err, mailpgp.ErrNoPublicKey):
		return "key_no_key"
	case errors.Is(err, mailpgp.ErrKeyMaterial):
		return "key_rejected"
	case errors.Is(err, mailpgp.ErrKeyStale):
		return "key_stale"
	case errors.Is(err, mailpgp.ErrSourceChanged):
		return "key_reopen"
	case errors.Is(err, mailpgp.ErrMissingSecret):
		return "missing_secret"
	case errors.Is(err, mailpgp.ErrBadPassphrase):
		return "bad_passphrase"
	case errors.Is(err, mailpgp.ErrDecrypt):
		return "decrypt_error"
	case errors.Is(err, context.Canceled):
		return "key_canceled"
	default:
		return "key_write_failed"
	}
}
