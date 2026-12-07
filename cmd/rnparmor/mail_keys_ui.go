package main

import (
	"context"
	"errors"
	"slices"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// viewMailKeyActions offers the current layer's public keys and a file import.
// Both stay inside the missing-key status. Address, key id, and file name
// stay clues until the user confirms a write.
func (s *uiState) viewMailKeyActions() {
	m := &s.mail
	ui.Dynamic(func() {
		disabled := m.keyBusy || m.job != nil || m.picking
		inner := mailKeyControlWidth()
		ui.Column().Style(style.Width(inner), style.Gap(8)).Children(func() {
			rnpWrapButton(s.mailText("view_attached_keys"), false).Style(style.Width(inner)).Disabled(disabled).OnClick(func() {
				if m.keyBusy || m.job != nil || m.picking {
					return
				}
				s.requestMailKeys("mail", "")
			})
			rnpWrapButton(s.mailText("import_key_file"), false).Style(style.Width(inner)).Disabled(disabled).OnClick(func() {
				if m.keyBusy || m.job != nil || m.picking {
					return
				}
				s.pickMailKeyFile()
			})
		})
	})
}

// mailKeyControlWidth is a definite width so a wrapping label stays inside a
// narrow window. A percentage of an auto-sized card collapses to nothing.
func mailKeyControlWidth() float32 {
	c := ui.Current()
	width := c.Size().Get().Width
	inner := width - 128
	if inner > 440 {
		inner = 440
	}
	if inner < 88 {
		inner = 88
	}
	return inner
}

func (s *uiState) viewMailKeyDialog() {
	m := &s.mail
	hold := m.keyHold
	if hold == nil || !s.mailKeyPageActive() {
		return
	}
	open := ui.NewSignal(true)
	ui.Watch(func() bool { return open.Get() }, func(v, prev bool) {
		if prev && !v && s.mail.keyHold != nil {
			s.cancelMailKeys()
		}
	})
	// MyGo's modal takes ten spacing units for its outer margins and ten
	// more for padding. Measure wrapping at the actual content width.
	// Size is content DIPs and changes with zoom, so read it inside Dynamic.
	ui.Dialog(open, func(ui.Element) {
		ui.Dynamic(func() {
			here := ui.Current()
			insets := here.Theme().Space(20)
			sz := here.Size().Get()
			contentWidth := max(float32(1), min(float32(520), sz.Width-insets))
			contentHeight := max(float32(1), sz.Height-insets)
			usable := usableKeyIndexes(hold.preview)
			ui.Column().Style(style.Width(contentWidth), style.MaxHeight(contentHeight), style.Gap(8)).Children(func() {
				ui.Text(s.mailText("key_preview_title")).Style(style.FontSize(18), style.FontWeight(style.Bold), style.Width(style.Fill), style.MinWidth(0), style.NoShrink(true))
				ui.ScrollView().Style(style.Width(style.Fill), style.Grow(1), style.MinHeight(0)).Focusable().
					Label(s.mailText("key_preview_title")).TrackScroll(ensureScroll(&hold.scroll)).Children(func() {
					// The scrollbar is painted over the viewport. Reserve room for it.
					ui.Column().Style(style.Width(style.Fill), style.MinWidth(0), style.Padding(0, 12, 0, 0), style.Gap(12), style.NoShrink(true)).Children(func() {
						ui.Text(s.mailText("key_hint_not_trust")).Style(style.Width(style.Fill), style.MinWidth(0))
						// TODO(mygo 1.0): this loop runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
						for i, candidate := range hold.preview.Candidates {
							ui.Column().Style(style.Width(style.Fill), style.Gap(6)).Children(func() {
								s.viewMailKeyCandidate(candidate)
								if len(usable) > 1 && keyIndexUsable(usable, i) {
									label := s.mailText("key_select")
									if hold.pickedSet && hold.picked == i {
										label = s.mailText("key_selected")
									}
									// TODO(mygo 1.0): this handler changes hold.picked, hold.pickedSet, which the view now reads once: keep it in a signal (ui.NewSignal) and give the elements showing it the signal or a function
									picked := i
									rnpWrapButton(label, false).Style(style.Width(style.Fill)).OnClick(func() {
										hold.picked = picked
										hold.pickedSet = true
										s.bumpUI()
									})
								}
							})
						}
						// TODO(mygo 1.0): this loop runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
						for _, trial := range hold.preview.Trials {
							ui.Column().Style(style.Width(style.Fill), style.Gap(6)).Children(func() { s.viewMailKeyTrial(trial) })
						}
					})
				})
				_, picked := s.mailKeyPick(hold)
				can := s.mailKeyCurrent() && picked && !m.keyBusy
				ui.Column().Style(style.Width(style.Fill), style.Gap(8), style.NoShrink(true)).Children(func() {
					// TODO(mygo 1.0): this handler changes open, which the view now reads once: keep it in a signal (ui.NewSignal) and give the elements showing it the signal or a function
					rnpWrapButton(s.tr("btn.cancel"), false).Style(style.Width(style.Fill)).OnClick(func() {
						open.Set(false)
					})
					rnpWrapButton(s.mailText("key_confirm"), true).Style(style.Width(style.Fill)).Disabled(!can).OnClick(func() {
						if m.keyBusy || !s.mailKeyCurrent() {
							return
						}
						s.confirmMailKeys()
						open.Set(false)
					})
				})
			})
		})
	})
}

func (s *uiState) viewMailKeyCandidate(cand mailpgp.KeyCandidate) {
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if label := s.mailKeySource(cand.Source); label != "" {
		ui.Text(label).Style(style.FontWeight(style.Bold), style.Width(style.Fill), style.MinWidth(0))
	}
	for _, clue := range cand.Clues {
		if clue.Text == "" {
			continue
		}
		ui.Text(s.mailText("key_clue")+": "+clue.Text).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
	}
	for _, uid := range cand.UIDs {
		if uid == "" {
			continue
		}
		ui.Text(s.mailText("key_uid")+": "+uid).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
	}
	s.viewMailKeyFingerprint("key_primary", cand.PrimaryFingerprint)
	for _, sub := range cand.Subkeys {
		s.viewMailKeyFingerprint("key_subkey", sub)
	}
}

func (s *uiState) viewMailKeyFingerprint(label, fp string) {
	grouped := groupFingerprint(fp)
	if grouped == "" {
		return
	}
	ui.Text(s.mailText(label)).Style(style.FontWeight(style.Bold), style.Width(style.Fill), style.MinWidth(0))
	ui.Text(grouped).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
}

func (s *uiState) viewMailKeyTrial(trial mailpgp.SigTrial) {
	ui.Text(s.mailText(mailTrialTextKey(trial.Outcome))).Style(style.Width(style.Fill), style.MinWidth(0))
	s.viewMailKeyFingerprint("key_signing", trial.SigningFingerprint)
	s.viewMailKeyFingerprint("key_primary", trial.PrimaryFingerprint)
	if trial.PacketID != "" {
		ui.Text(s.mailText("key_packet_id")+": "+trial.PacketID).Style(style.Width(style.Fill), style.MinWidth(0)).Selectable()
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
			s.mail.keyHold = &mailKeyHold{
				preview:   result,
				epoch:     epoch,
				path:      path,
				layer:     layer,
				workspace: workspace,
			}
			// The dialog now owns the packet buffers and clears them on discard.
			result = mailpgp.KeyPreview{}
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
