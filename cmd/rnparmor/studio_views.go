package main

import (
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func (s *uiState) viewTextStudio() {
	s.ensureStudioSplit()
	if s.textOp < studioOpEncrypt || s.textOp > studioOpVerify {
		s.textOp = studioOpEncrypt
	}
	op := s.bindInt(&s.textOp)
	textOps := ui.Segmented(op,
		s.tr("op.encrypt"), s.tr("op.decrypt"), s.tr("op.sign"), s.tr("op.verify"),
	).FillEqually()
	textOps.OnChange(func() {
		// The control updates its signal before this runs. Copy that value
		// before cleanup and the rebuild, or the rebuild writes the old
		// operation back over the control.
		syncSegment(op, &s.textOp)
		s.noteTextOpChanged()
		s.studioFocus = studioFocusTextOp
		s.bumpUI()
	})
	s.restoreStudioFocus(textOps, s.textOp, studioFocusTextOp)
	ui.SplitPercent(s.bindF32(&s.textSplitPct), func() {
		ui.ScrollView().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			rnpCard().Style(style.Padding(12), style.Gap(8)).Children(func() {
				s.viewTextLeft()
			})
		})
	}, func() {
		rnpCard().Style(style.Padding(12), style.Gap(8), style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			s.viewTextRight()
		})
	}).Style(style.Grow(1), style.MinHeight(0))
}

const studioOpMail = studioOpVerify + 1

func (s *uiState) viewFileWorkbench() {
	s.ensureStudioSplit()
	if s.fileOp < studioOpEncrypt || s.fileOp > studioOpMail {
		s.fileOp = studioOpEncrypt
	}
	op := s.bindInt(&s.fileOp)
	fileOps := ui.Segmented(op,
		s.tr("op.encrypt"), s.tr("op.decrypt"), s.tr("op.sign"), s.tr("op.verify"), s.mailText("tab"),
	).FillEqually()
	fileOps.OnChange(func() {
		syncSegment(op, &s.fileOp)
		s.noteFileOpChanged()
		s.studioFocus = studioFocusFileOp
		s.bumpUI()
	})
	s.restoreStudioFocus(fileOps, s.fileOp, studioFocusFileOp)
	if s.fileOp == studioOpMail {
		s.viewMailWorkbench()
		return
	}
	ui.SplitPercent(s.bindF32(&s.fileSplitPct), func() {
		ui.ScrollView().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			rnpCard().Style(style.Padding(12), style.Gap(8)).Children(func() {
				s.viewFileLeft()
			})
		})
	}, func() {
		rnpCard().Style(style.Padding(12), style.Gap(8), style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			s.viewFileRight()
		})
	}).Style(style.Grow(1), style.MinHeight(0))
}

const (
	studioFocusNone = iota
	studioFocusTextOp
	studioFocusFileOp
	studioFocusEncMode
)

// syncSegment copies a segmented control into the field it edits. OnChange
// runs before the field watch, and the next build treats a stale field as
// the source of truth.
func syncSegment(sig *ui.Signal[int], dst *int) {
	if sig == nil || dst == nil {
		return
	}
	if got := sig.Peek(); *dst != got {
		*dst = got
	}
}

// restoreStudioFocus puts the keyboard back on the choice the user just
// made. The page rebuild that follows OnChange otherwise drops it.
func (s *uiState) restoreStudioFocus(seg *ui.ChoiceElement, index, which int) {
	if s.studioFocus != which || seg == nil {
		return
	}
	s.studioFocus = studioFocusNone
	choice := seg.Choice(index)
	if choice.Valid() {
		choice.Focus()
	}
}

func (s *uiState) viewTextLeft() {
	switch s.textOp {
	case studioOpDecrypt:
		s.labeledTools("label.openpgp_input", &s.textDecryptInput)
		area := ui.TextArea(s.bindStr(&s.textDecryptInput))
		area.Style(style.Dynamic(func() style.Attr {
			return style.Height(decryptInputHeight(ui.Current().Size().Get().Width))
		}))
		s.armFocus(area.Element, s.bindStr(&s.decryptFocus), "text-input", nil)
		s.viewTextDecrypt()
	case studioOpSign:
		s.labeledTools("label.sign_input", &s.textInput)
		ui.TextArea(s.bindStr(&s.textInput)).Style(style.Height(140))
		s.signModePicker()
		ui.Field(s.tr("label.signer_fingerprint"), func() { s.signerPicker() })
		s.optionalPassField("label.sign_pass", "hint.decrypt_pass", &s.textSignPass, &s.showTextSignPass)
		s.formError(s.textFormErr)
		rnpPrimaryButton(s.tr("btn.sign_text")).OnClick(func() {
			s.submitTextSign()
		})
	case studioOpVerify:
		s.labeledTools("label.verify_input", &s.textVerifyInput)
		s.pgpBadge(s.textVerifyInput)
		area := ui.TextArea(s.bindStr(&s.textVerifyInput)).Style(style.Height(120))
		s.armFocus(area, s.bindStr(&s.decryptFocus), "verify-original", nil)
		ui.Field(s.tr("label.detached_sig"), func() {
			ui.TextArea(s.bindStr(&s.textVerifyDetached)).Style(style.Height(80))
		})
		ui.Text(s.tr("hint.detached_only")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		s.formError(s.textFormErr)
		rnpPrimaryButton(s.tr("btn.verify_text")).OnClick(func() {
			s.textFormErr = ""
			s.bumpUI()
			s.run("action.verify_text", s.verifyText)
		})
	default:
		s.labeledTools("label.encrypt_input", &s.textInput)
		ui.TextArea(s.bindStr(&s.textInput)).Style(style.Height(140))
		s.encryptModeBlock(false)
		s.advancedEncrypt(false)
		s.formError(s.textFormErr)
		mode := effectiveEncryptMode(s.textEncMode, s.textEncModeTouched, s.keys)
		rnpPrimaryButton(s.tr(encryptActionKey(mode, s.textEncHybrid, false))).OnClick(func() {
			s.submitTextEncrypt()
		})
	}
}

func (s *uiState) viewTextRight() {
	switch s.textOp {
	case studioOpDecrypt:
		s.viewDecryptTextResult()
	case studioOpSign:
		ui.Text(s.tr("label.sign_result")).Style(style.FontWeight(style.Bold))
		s.copyClearRow(&s.textOutput, "btn.copy_result", func() {
			rnpButton(s.tr("btn.send_verify")).OnClick(func() {
				s.sendTextToVerify()
			})
		})
		ui.TextArea(s.bindStr(&s.textOutput)).Placeholder(s.tr("placeholder.result_output")).Style(style.Grow(1), style.MinHeight(160))
	case studioOpVerify:
		ui.Text(s.tr("label.verify_result")).Style(style.FontWeight(style.Bold))
		s.copyClearRow(&s.textOutput, "btn.copy_report", nil)
		ui.Text(s.tr("hint.verify_badge")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		ui.TextArea(s.bindStr(&s.textOutput)).Placeholder(s.tr("placeholder.result_output")).Style(style.Grow(1), style.MinHeight(160))
	default:
		ui.Text(s.tr("label.result")).Style(style.FontWeight(style.Bold))
		s.copyClearRow(&s.textOutput, "btn.copy_result", func() {
			rnpButton(s.tr("btn.send_decrypt")).OnClick(func() {
				s.sendTextToDecrypt()
			})
		})
		ui.TextArea(s.bindStr(&s.textOutput)).Placeholder(s.tr("placeholder.result_output")).Style(style.Grow(1), style.MinHeight(160))
		ui.Text(s.textEncryptSummary()).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	}
}

func (s *uiState) viewFileLeft() {
	switch s.fileOp {
	case studioOpDecrypt:
		s.viewFileDecrypt()
	case studioOpSign:
		ui.Field(s.tr("label.source"), func() {
			s.filePathEditors(&s.fileSrc, "dlg.browse_source", "", "")
		})
		ui.Field(s.tr("label.signature_path"), func() {
			s.filePathEditors(&s.fileSig, "", "dlg.save_signature", s.fileSrc)
		})
		s.signModePicker()
		ui.Field(s.tr("label.signer_fingerprint"), func() { s.signerPicker() })
		s.optionalPassField("label.sign_pass", "hint.decrypt_pass", &s.fileSignPass, &s.showFileSignPass)
		s.formError(s.fileFormErr)
		rnpPrimaryButton(s.tr("btn.sign_file")).OnClick(func() {
			s.submitFileSign()
		})
	case studioOpVerify:
		ui.Field(s.tr("label.source"), func() {
			s.filePathEditors(&s.fileSrc, "dlg.browse_source", "", "")
		})
		ui.Field(s.tr("label.signature_path"), func() {
			s.filePathEditors(&s.fileSig, "dlg.browse_signature", "", s.fileSrc)
		})
		s.labeledSwitch(&s.fileDetached, "toggle.detached_verify")
		s.formError(s.fileFormErr)
		rnpPrimaryButton(s.tr("btn.verify_file")).OnClick(func() {
			s.fileFormErr = ""
			s.bumpUI()
			s.run("action.verify_file", s.verifyFile)
		})
	default:
		ui.Field(s.tr("label.source"), func() {
			s.filePathEditors(&s.fileSrc, "dlg.browse_source", "", "")
		})
		ui.Field(s.tr("label.destination"), func() {
			s.filePathEditors(&s.fileDst, "", "dlg.save_destination", s.fileSrc)
		})
		ui.Text(s.tr("hint.armor_asc")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		s.encryptModeBlock(true)
		s.advancedEncrypt(true)
		s.formError(s.fileFormErr)
		mode := effectiveEncryptMode(s.fileEncMode, s.fileEncModeTouched, s.keys)
		rnpPrimaryButton(s.tr(encryptActionKey(mode, s.fileEncHybrid, true))).OnClick(func() {
			s.submitFileEncrypt()
		})
	}
}

func (s *uiState) viewFileRight() {
	if s.fileOp == studioOpDecrypt {
		s.viewDecryptFileResult()
		return
	}

	ui.Text(s.tr("label.file_summary")).Style(style.FontWeight(style.Bold))
	ui.Text(s.fileTaskSummary()).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	copyKey := "btn.copy_result"
	if s.fileOp == studioOpVerify {
		copyKey = "btn.copy_report"
	}
	s.copyClearRow(&s.fileOutput, copyKey, nil)
	ui.TextArea(s.bindStr(&s.fileOutput)).Placeholder(s.tr("placeholder.result_output")).Style(style.Grow(1), style.MinHeight(160))
}

func (s *uiState) labeledTools(labelKey string, dst *string) {
	ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
		ui.Text(s.tr(labelKey)).Style(style.FontWeight(style.Bold), style.Grow(1))
		rnpButton(s.tr("btn.paste")).OnClick(func() {
			if dst == nil {
				return
			}
			*dst = mygo.Clipboard.ReadText()
			s.bumpUI()
		})
		rnpButton(s.tr("btn.clear")).OnClick(func() {
			if dst == nil {
				return
			}
			*dst = ""
			s.bumpUI()
		})
	})
}

func (s *uiState) copyClearRow(text *string, copyKey string, extra func()) {
	ui.Row().Style(style.Gap(8)).Children(func() {
		rnpButton(s.tr(copyKey)).OnClick(func() {
			if text == nil {
				return
			}
			s.copyTextAndToast(*text, s.tr("toast.copied"))
		})
		rnpButton(s.tr("btn.clear")).OnClick(func() {
			if text == nil {
				return
			}
			*text = ""
			s.bumpUI()
		})
		if extra != nil {
			extra()
		}
	})
}

func (s *uiState) formError(msg string) {
	if strings.TrimSpace(msg) == "" {
		return
	}
	ui.Text(msg).Style(style.TextColor(style.Palette.Danger))
}

func (s *uiState) pgpBadge(body string) {
	key := ""
	switch {
	case strings.Contains(body, "-----BEGIN PGP MESSAGE-----"):
		key = "badge.pgp_message"
	case strings.Contains(body, "-----BEGIN PGP SIGNED MESSAGE-----"), strings.Contains(body, "-----BEGIN PGP SIGNATURE-----"):
		key = "badge.pgp_signed"
	case strings.TrimSpace(body) != "":
		key = "badge.not_pgp"
	}
	if key == "" {
		return
	}
	ui.Badge(s.tr(key))
}

func (s *uiState) labeledSwitch(on *bool, key string) ui.Element {
	return ui.Switch(s.bindBool(on), s.tr(key))
}

func (s *uiState) optionalPassField(labelKey, hintKey string, value *string, shown *bool) {
	ui.Field(s.tr(labelKey), func() {
		s.passphraseRow(value, shown, s.tr("placeholder.unlock_pass"))
	})
	ui.Text(s.tr(hintKey)).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
}

func (s *uiState) passwordPair(file bool) {
	pass, pass2 := &s.encPassword, &s.encPassword2
	show, show2 := &s.showTextEncPass, &s.showTextEncPass2
	if file {
		pass, pass2 = &s.fileEncPassword, &s.fileEncPassword2
		show, show2 = &s.showFileEncPass, &s.showFileEncPass2
	}
	passSig := s.bindStr(pass)
	pass2Sig := s.bindStr(pass2)
	ui.Field(s.tr("label.enc_password"), func() {
		s.passphraseRow(pass, show, s.tr("placeholder.symm_pass"))
	})
	ui.Field(s.tr("label.enc_password2"), func() {
		s.passphraseRow(pass2, show2, s.tr("placeholder.enc_password2"))
	})
	ui.Show(func() bool { return passConfirmMismatch(passSig.Get(), pass2Sig.Get()) }, func() {
		ui.Text(s.tr("hint.pass_mismatch_live")).Style(style.TextColor(style.Palette.Danger))
	})
}

func (s *uiState) encryptModeBlock(file bool) {
	hybrid := s.textEncHybrid
	mode := effectiveEncryptMode(s.textEncMode, s.textEncModeTouched, s.keys)
	if file {
		hybrid = s.fileEncHybrid
		mode = effectiveEncryptMode(s.fileEncMode, s.fileEncModeTouched, s.keys)
	}
	ui.Text(s.tr("label.encrypt_mode")).Style(style.FontWeight(style.Bold))
	if hybrid {
		ui.Text(s.tr("hint.hybrid_on")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		s.recipientPicker()
		s.passwordPair(file)
		return
	}
	cur := ui.NewSignal(mode)
	modes := ui.Segmented(cur, s.tr("mode.password"), s.tr("mode.pubkey")).FillEqually()
	modes.OnChange(func() {
		// Read the control, then store it, then rebuild. The mode is not a
		// watched field, so the rebuild must not run ahead of this write.
		s.noteEncryptMode(file, cur.Peek())
		s.studioFocus = studioFocusEncMode
		s.bumpUI()
	})
	s.restoreStudioFocus(modes, mode, studioFocusEncMode)
	if mode == encModePubKey {
		ui.Text(s.tr("hint.mode_pubkey")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		s.recipientPicker()
		return
	}
	ui.Text(s.tr("hint.mode_password")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	s.passwordPair(file)
}

func (s *uiState) advancedEncrypt(file bool) {
	open := &s.textAdvOpen
	signPass := &s.textSignPass
	showSign := &s.showTextSignPass
	hybrid := &s.textEncHybrid
	if file {
		open = &s.fileAdvOpen
		signPass = &s.fileSignPass
		showSign = &s.showFileSignPass
		hybrid = &s.fileEncHybrid
	}
	ui.Collapsible(s.tr("label.studio_advanced"), s.bindBool(open), func() {
		ui.Field(s.tr("label.cipher"), func() {
			ui.Select(s.bindStr(&s.encCipher), []string{"AES256", "AES192", "AES128", "Camellia256"}).Style(style.Width(180))
		})
		ui.Field(s.tr("label.compression"), func() {
			ui.Select(s.bindStr(&s.encCompress), []string{"zlib", "bzip2", "zip", "uncompressed"}).Style(style.Width(180))
		})
		s.labeledSwitch(&s.encSign, "toggle.encrypt_sign").OnChange(func() { s.bumpUI() })
		if s.encSign {
			ui.Field(s.tr("label.signer_fingerprint"), func() { s.signerPicker() })
			ui.Field(s.tr("label.sign_pass"), func() {
				s.passphraseRow(signPass, showSign, s.tr("placeholder.unlock_pass"))
			})
		}
		s.labeledSwitch(hybrid, "toggle.hybrid").OnChange(func() {
			if file {
				s.showFileEncPass = false
				s.showFileEncPass2 = false
				s.fileFormErr = ""
			} else {
				s.showTextEncPass = false
				s.showTextEncPass2 = false
				s.textFormErr = ""
			}
			s.bumpUI()
		})
		ui.Text(s.tr("hint.hybrid_on")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	})
}

func (s *uiState) signModePicker() {
	labels := []string{s.tr("signmode.cleartext"), s.tr("signmode.detached"), s.tr("signmode.inline")}
	values := []string{
		string(rnp.SignModeCleartext),
		string(rnp.SignModeDetached),
		string(rnp.SignModeInline),
	}
	idx := 1
	for i, v := range values {
		if s.textMode == v {
			idx = i
			break
		}
	}
	picked := ui.NewSignal(labels[idx])
	ui.Field(s.tr("label.sign_mode"), func() {
		ui.Select(picked, labels).Style(style.Grow(1)).OnChange(func() {
			label := picked.Peek()
			for i, item := range labels {
				if item == label {
					s.textMode = values[i]
					break
				}
			}
			s.bumpUI()
		})
	})
	ui.Text(s.tr("hint.sign_modes")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
}

func (s *uiState) textEncryptSummary() string {
	return s.encryptSummary(false)
}

func (s *uiState) encryptSummary(file bool) string {
	hybrid := s.textEncHybrid
	mode := effectiveEncryptMode(s.textEncMode, s.textEncModeTouched, s.keys)
	if file {
		hybrid = s.fileEncHybrid
		mode = effectiveEncryptMode(s.fileEncMode, s.fileEncModeTouched, s.keys)
	}
	name := s.tr("mode.password")
	if hybrid {
		name = s.tr("toggle.hybrid")
	} else if mode == encModePubKey {
		name = s.tr("mode.pubkey")
	}
	cipher := s.encCipher
	if cipher == "" {
		cipher = "AES256"
	}
	comp := s.encCompress
	if comp == "" {
		comp = "zlib"
	}
	return name + " · " + cipher + " / " + comp
}

func (s *uiState) fileTaskSummary() string {
	switch s.fileOp {
	case studioOpDecrypt:
		return s.tr("op.decrypt") + "\n" + s.fileSrc + " → " + s.fileDst
	case studioOpSign:
		return s.tr("op.sign") + " · " + s.textMode + "\n" + s.fileSrc + " → " + s.fileSig
	case studioOpVerify:
		return s.tr("op.verify") + "\n" + s.fileSrc
	default:
		return s.encryptSummary(true) + "\n" + s.fileSrc + " → " + s.fileDst
	}
}
