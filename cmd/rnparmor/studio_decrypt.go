package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	decMethodPrivate = 0
	decMethodMessage = 1
	decModeAuto      = 0
	decModeSpecify   = 1

	decActDecrypt = 0
	decActVerify  = 1
)

// decryptPane is one studio's decrypt form. Text and file do not share it.
// Selection is the full primary fingerprint. Passphrases stay on the
// operation and are wiped when it ends.
type decryptPane struct {
	method     int
	mode       int
	chosenFP   string
	inputID    string
	insp       rnp.Inspection
	ready      bool
	checking   bool
	readErr    string
	mismatch   bool
	epoch      uint64
	canceled   bool
	result     decryptResult
	picker     bool
	pickerSel  string
	pickerQ    string
	pickerAll  bool
	unlock     bool
	unlockFP   string
	unlockSub  bool
	unlockPass string
	unlockBad  bool
	unlockOK   bool
}

type decryptResult struct {
	kind    string
	name    string
	primary string
	sub     string
	hasSub  bool
	verify  rnp.VerifyResult
	hasVer  bool
	report  string
	extract bool
}

type decryptJob struct {
	file     bool
	act      int
	epoch    uint64
	wsGen    uint64
	ws       string
	lib      string
	lang     int
	inputID  string
	data     []byte
	insp     rnp.Inspection
	method   int
	chosenFP string
	pass     []byte
	unlockFP string
	retry    bool
	dest     string
	srcPath  string
	srcSize  int64
	srcMod   int64
}

type decryptDone struct {
	err        error
	needUnlock bool
	unlockFP   string
	unlockSub  bool
	badPass    bool
	plain      []byte
	usedID     string
	usedSym    bool
	verify     rnp.VerifyResult
	sigs       int
	name       string
	primaryFP  string
	subFP      string
	hasSub     bool
	published  string
	extract    bool
}

func (s *uiState) decryptPane(file bool) *decryptPane {
	if file {
		return &s.fileDec
	}
	return &s.textDec
}

func (s *uiState) bumpDecrypt(p *decryptPane) {
	s.mu.Lock()
	p.epoch++
	cancel := s.decryptCancel
	s.decryptCancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *uiState) clearDecryptSecret(p *decryptPane, file bool) {
	if file {
		s.fileDecryptPass = ""
		s.showFileDecPass = false
	} else {
		s.textDecryptPass = ""
		s.showTextDecPass = false
	}
	wipeString(&p.unlockPass)
	s.showDecryptUnlock = false
	p.unlock = false
	p.unlockBad = false
	p.unlockFP = ""
}

func wipeString(v *string) {
	if v == nil || *v == "" {
		return
	}
	b := []byte(*v)
	for i := range b {
		b[i] = 0
	}
	*v = ""
}

func (s *uiState) invalidateDecrypt(file bool) {
	p := s.decryptPane(file)
	s.bumpDecrypt(p)
	p.chosenFP = ""
	p.mismatch = false
	p.canceled = false
	p.result = decryptResult{}
	p.picker = false
	p.pickerSel = ""
	p.pickerQ = ""
	p.ready = false
	p.checking = false
	p.readErr = ""
	s.clearDecryptSecret(p, file)
	if file {
		s.fileOutput = ""
	} else {
		s.textOutput = ""
	}
	if file {
		s.fileFormErr = ""
	} else {
		s.textFormErr = ""
	}
}

func decryptInputKey(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func (s *uiState) syncTextDecrypt() {
	key := decryptInputKey(s.textDecryptInput)
	if s.textDec.ready && s.textDec.inputID == key {
		return
	}
	s.invalidateDecrypt(false)
	s.textDec.inputID = key
	s.textDec.insp = rnp.Inspect([]byte(s.textDecryptInput))
	s.textDec.ready = true
	s.textDec.applyClassDefaults()
}

func (s *uiState) syncFileDecrypt() {
	if s.fileDec.inputID == s.fileSrc && (s.fileDec.ready || s.fileDec.checking) {
		return
	}
	path := s.fileSrc
	s.invalidateDecrypt(true)
	s.fileDec.inputID = path
	if strings.TrimSpace(path) == "" {
		s.fileDec.ready = true
		s.fileDec.insp = rnp.Inspection{Class: rnp.ClassEmpty}
		return
	}
	s.fileDec.checking = true
	epoch := s.fileDec.epoch
	go func() {
		data, err := rnp.ReadRegularLimited(path)
		var insp rnp.Inspection
		readErr := ""
		if err != nil {
			readErr = err.Error()
			insp = rnp.Inspection{Class: rnp.ClassPending, Reason: rnp.ReasonTruncated}
		} else {
			insp = rnp.Inspect(data)
			for i := range data {
				data[i] = 0
			}
		}
		s.applyUI(func() {
			if s.fileDec.epoch != epoch || s.fileSrc != path {
				return
			}
			s.fileDec.insp = insp
			s.fileDec.readErr = readErr
			s.fileDec.checking = false
			s.fileDec.ready = true
			s.fileDec.applyClassDefaults()
		})
	}()
}

func (p *decryptPane) applyClassDefaults() {
	in := p.insp
	if in.Class != rnp.ClassEncrypted {
		return
	}
	named := len(in.NamedKeyIDs)+len(in.NamedFPs) > 0
	if in.SKESK > 0 && !named && in.Anonymous == 0 {
		p.method = decMethodMessage
		p.mode = decModeAuto
		return
	}
	p.method = decMethodPrivate
	if !named && in.Anonymous > 0 {
		p.mode = decModeSpecify
		return
	}
	p.mode = decModeAuto
}

func (s *uiState) decryptGroups() []rnp.DecryptGroup {
	return rnp.DecryptGroups(s.keys)
}

func (s *uiState) decryptMatches(p *decryptPane) []rnp.DecryptGroup {
	in := p.insp
	if in.Class != rnp.ClassEncrypted {
		return nil
	}
	return rnp.MatchGroups(s.decryptGroups(), in.NamedKeyIDs, in.NamedFPs)
}

func (s *uiState) noteDecryptMethod(file bool, prev int) {
	p := s.decryptPane(file)
	if p.method == prev {
		return
	}
	s.bumpDecrypt(p)
	p.mismatch = false
	p.result = decryptResult{}
	p.canceled = false
	if file {
		s.fileOutput = ""
		s.fileFormErr = ""
	} else {
		s.textOutput = ""
		s.textFormErr = ""
	}
	if p.method == decMethodMessage {
		wipeString(&p.unlockPass)
		p.unlock = false
	} else if file {
		s.fileDecryptPass = ""
	} else {
		s.textDecryptPass = ""
	}
}

func (s *uiState) noteDecryptMode(file bool, prev int) {
	p := s.decryptPane(file)
	if p.mode == prev {
		return
	}
	s.bumpDecrypt(p)
	p.chosenFP = ""
	p.mismatch = false
	p.result = decryptResult{}
	p.canceled = false
	wipeString(&p.unlockPass)
	p.unlock = false
	if file {
		s.fileOutput = ""
	} else {
		s.textOutput = ""
	}
}

func (s *uiState) decryptMessage(file bool) string {
	if file {
		return s.fileDecryptPass
	}
	return s.textDecryptPass
}

func (s *uiState) setDecryptFormErr(file bool, msg string) {
	if file {
		s.fileFormErr = msg
	} else {
		s.textFormErr = msg
	}
}

func decryptInputHeight(width float32) float32 {
	if width > 0 && width <= 680 {
		return 104
	}
	return 140
}

func (s *uiState) viewTextDecrypt(c *ui.Context) {
	s.syncTextDecrypt()
	s.viewDecryptForm(c, false)
}

func (s *uiState) viewFileDecrypt(c *ui.Context) {
	s.syncFileDecrypt()
	prev := s.fileDst
	ui.Field(c, s.tr("label.source"), func() {
		s.filePathEditors(c, &s.fileSrc, "dlg.browse_source", "", "")
	})
	if s.fileDecryptShowsDest() {
		ui.Field(c, s.tr("label.destination"), func() {
			s.filePathEditors(c, &s.fileDst, "", "dlg.save_destination", s.fileSrc)
		})
	}
	if s.fileDst != prev {
		s.bumpDecrypt(&s.fileDec)
		s.fileDec.result = decryptResult{}
		s.fileOutput = ""
	}
	s.viewDecryptForm(c, true)
}

func (s *uiState) fileDecryptShowsDest() bool {
	switch s.fileDec.insp.Class {
	case rnp.ClassClearSigned, rnp.ClassInlineSigned, rnp.ClassDetached:
		return false
	default:
		return true
	}
}

func (s *uiState) viewDecryptForm(c *ui.Context, file bool) {
	p := s.decryptPane(file)
	in := p.insp
	if p.checking || !p.ready {
		ui.Text(c, s.tr("status.decrypt_checking")).TextColor(c.Theme().TextMuted)
		return
	}
	if strings.TrimSpace(p.readErr) != "" {
		s.formError(c, s.safeNotice(p.readErr))
		return
	}
	switch in.Class {
	case rnp.ClassEmpty:
		ui.Text(c, s.tr("note.decrypt_empty")).TextColor(c.Theme().TextMuted)
		return
	case rnp.ClassNotPGP:
		ui.Badge(c, s.tr("badge.not_pgp"))
		return
	case rnp.ClassPending:
		ui.Text(c, s.tr("note.type_unknown")).TextColor(c.Theme().TextMuted)
		return
	case rnp.ClassOther:
		ui.Text(c, s.tr(otherKindKey(in.Other))).TextColor(c.Theme().TextMuted)
		return
	case rnp.ClassClearSigned, rnp.ClassInlineSigned:
		s.viewSignedDecrypt(c, file)
		return
	case rnp.ClassDetached:
		s.viewDetachedDecrypt(c, file)
		return
	}
	if in.Class != rnp.ClassEncrypted {
		ui.Text(c, s.tr("note.type_unknown")).TextColor(c.Theme().TextMuted)
		return
	}
	s.viewEncryptedDecrypt(c, file)
}

func otherKindKey(k rnp.OtherKind) string {
	switch k {
	case rnp.OtherPublic:
		return "note.other_public"
	case rnp.OtherSecret:
		return "note.other_secret"
	case rnp.OtherLiteral:
		return "note.other_literal"
	case rnp.OtherCompressed:
		return "note.other_compressed"
	default:
		return "note.type_unknown"
	}
}

func (s *uiState) viewSignedDecrypt(c *ui.Context, file bool) {
	if file {
		ui.Text(c, s.tr("note.signed_file"))
		if rnpPrimaryButton(c, s.tr("btn.goto_verify")).Clicked() {
			s.fileOp = studioOpVerify
			s.fileDetached = false
			s.noteFileOpChanged()
		}
		return
	}
	ui.Text(c, s.tr("note.signed_text"))
	s.formError(c, s.textFormErr)
	if rnpPrimaryButton(c, s.tr("btn.verify_text")).Clicked() {
		s.submitDecrypt(false, decActVerify)
	}
}

func (s *uiState) viewDetachedDecrypt(c *ui.Context, file bool) {
	ui.Text(c, s.tr("note.detached"))
	if file {
		ui.Text(c, s.tr("note.detached_file")).TextColor(c.Theme().TextMuted)
	} else {
		ui.Text(c, s.tr("note.detached_text")).TextColor(c.Theme().TextMuted)
	}
	if rnpPrimaryButton(c, s.tr("btn.goto_verify")).Clicked() {
		s.routeDetachedVerify(file)
	}
}

func (s *uiState) routeDetachedVerify(file bool) {
	if file {
		s.fileSig = s.fileSrc
		s.fileSrc = ""
		s.fileDetached = true
		s.fileOp = studioOpVerify
		s.noteFileOpChanged()
		s.decryptFocus = "file-source"
		return
	}
	s.textVerifyDetached = s.textDecryptInput
	s.textVerifyInput = ""
	s.textOp = studioOpVerify
	s.noteTextOpChanged()
	s.decryptFocus = "verify-original"
}

func (s *uiState) viewEncryptedDecrypt(c *ui.Context, file bool) {
	p := s.decryptPane(file)
	passwordOnly := p.insp.SKESK > 0 && len(p.insp.NamedKeyIDs) == 0 && len(p.insp.NamedFPs) == 0 && p.insp.Anonymous == 0
	ui.Text(c, s.tr("label.decrypt_with")).Bold()
	if passwordOnly {
		p.method = decMethodMessage
		s.viewMessagePass(c, file)
	} else {
		prev := p.method
		ui.RadioGroup(c, func() {
			ui.Radio(c, &p.method, decMethodPrivate, s.tr("mode.decrypt_private"))
			if p.insp.SKESK > 0 {
				ui.Radio(c, &p.method, decMethodMessage, s.tr("mode.decrypt_message"))
			}
		}).Label(s.tr("label.decrypt_with"))
		s.noteDecryptMethod(file, prev)
		if p.method == decMethodMessage && p.insp.SKESK > 0 {
			s.viewMessagePass(c, file)
		} else {
			p.method = decMethodPrivate
			s.viewPrivateDecrypt(c, file)
		}
	}
	s.formError(c, map[bool]string{true: s.fileFormErr, false: s.textFormErr}[file])
	if s.busy {
		if rnpButton(c, s.tr("btn.cancel")).FocusBind(&s.decryptFocus, "decrypt-go").Clicked() {
			s.cancelDecrypt(file)
		}
		return
	}
	label := s.tr("btn.decrypt_text")
	if file {
		label = s.tr("btn.decrypt_file")
	}
	can := s.decryptCanRun(file)
	if rnpPrimaryButton(c, label).Disabled(!can).FocusBind(&s.decryptFocus, "decrypt-go").Clicked() && can {
		s.submitDecrypt(file, decActDecrypt)
	}
}

func (s *uiState) viewMessagePass(c *ui.Context, file bool) {
	pass := &s.textDecryptPass
	show := &s.showTextDecPass
	if file {
		pass = &s.fileDecryptPass
		show = &s.showFileDecPass
	}
	s.optionalPassField(c, "label.decrypt_message", "hint.decrypt_message", pass, show)
}

func (s *uiState) viewPrivateDecrypt(c *ui.Context, file bool) {
	p := s.decryptPane(file)
	prev := p.mode
	ui.RadioGroup(c, func() {
		ui.Radio(c, &p.mode, decModeAuto, s.tr("label.decrypt_auto"))
		ui.Radio(c, &p.mode, decModeSpecify, s.tr("label.decrypt_specify"))
	}).Label(s.tr("label.decrypt_with"))
	s.noteDecryptMode(file, prev)
	matches := s.decryptMatches(p)
	if p.mode == decModeAuto && len(matches) == 1 && !p.mismatch {
		p.chosenFP = matches[0].PrimaryFP
	}
	// A wrong key shows the reselect action before the full fingerprint,
	// so a narrow pane does not hide the retry under the wrapped print.
	if p.mismatch {
		ui.Text(c, s.tr("note.decrypt_mismatch")).TextColor(c.Theme().Danger)
		s.viewDecryptKeyButton(c, file, matches)
		s.viewDecryptKeyLine(c, file, matches)
		return
	}
	s.viewDecryptKeyLine(c, file, matches)
	s.viewDecryptKeyButton(c, file, matches)
}

func (s *uiState) viewDecryptKeyButton(c *ui.Context, file bool, matches []rnp.DecryptGroup) {
	p := s.decryptPane(file)
	keyLabel := s.tr("btn.choose_key")
	manual := p.mode == decModeSpecify || len(matches) == 0
	if p.mode == decModeAuto && len(matches) > 1 && p.chosenFP == "" {
		keyLabel = s.tr("btn.choose_match")
		manual = false
	}
	if p.chosenFP != "" {
		keyLabel = s.tr("btn.change_key")
	}
	if rnpButton(c, keyLabel).FocusBind(&s.decryptFocus, "key-trigger").Clicked() {
		p.picker = true
		p.pickerAll = manual
		p.pickerSel = p.chosenFP
		p.pickerQ = ""
		s.decryptFocus = "picker-filter"
	}
}

func (s *uiState) viewDecryptKeyLine(c *ui.Context, file bool, matches []rnp.DecryptGroup) {
	p := s.decryptPane(file)
	if p.chosenFP == "" {
		if p.mode == decModeAuto && len(matches) > 1 {
			ui.Text(c, s.trf("note.decrypt_match_count", len(matches))).TextColor(c.Theme().TextMuted)
			return
		}
		anonOnly := p.insp.Anonymous > 0 && len(p.insp.NamedKeyIDs) == 0 && len(p.insp.NamedFPs) == 0
		if anonOnly && len(matches) == 0 {
			ui.Text(c, s.tr("note.decrypt_hidden")).TextColor(c.Theme().TextMuted)
			return
		}
		if len(matches) == 0 {
			ui.Text(c, s.tr("note.decrypt_nomatch")).TextColor(c.Theme().TextMuted)
			return
		}
	}
	if g, ok := rnp.GroupByFP(s.decryptGroups(), p.chosenFP); ok {
		if strings.TrimSpace(g.Name) != "" {
			ui.Text(c, g.Name)
		}
		ui.Text(c, g.PrimaryFP).Selectable()
	}
}

func (s *uiState) trf(key string, n int) string {
	return strings.ReplaceAll(s.tr(key), "{n}", itoa(n))
}

func (s *uiState) decryptCanRun(file bool) bool {
	p := s.decryptPane(file)
	if s.busy || p.insp.Class != rnp.ClassEncrypted {
		return false
	}
	if p.method == decMethodMessage {
		return p.insp.SKESK > 0 && strings.TrimSpace(s.decryptMessage(file)) != ""
	}
	if p.mismatch || p.chosenFP == "" {
		return false
	}
	if _, ok := rnp.GroupByFP(s.decryptGroups(), p.chosenFP); !ok {
		return false
	}
	if p.mode == decModeAuto {
		return groupIn(s.decryptMatches(p), p.chosenFP)
	}
	return true
}

func groupIn(groups []rnp.DecryptGroup, fp string) bool {
	_, ok := rnp.GroupByFP(groups, fp)
	return ok
}

func (s *uiState) viewDecryptDialogs(c *ui.Context) {
	if s.tab == 1 && s.textOp == studioOpDecrypt {
		s.viewDecryptPicker(c, false)
		s.viewDecryptUnlock(c, false)
	}
	if s.tab == 2 && s.fileOp == studioOpDecrypt {
		s.viewDecryptPicker(c, true)
		s.viewDecryptUnlock(c, true)
	}
}

func (s *uiState) viewDecryptPicker(c *ui.Context, file bool) {
	p := s.decryptPane(file)
	if !p.picker {
		return
	}
	open := true
	was := true
	width, _ := c.Size()
	ui.Modal(c, &open, func() {
		ui.Column(c).Width(520).MaxWidth(width - 48).Gap(8).Children(func() {
			title := "dlg.choose_key"
			hint := "dlg.choose_key_hint"
			if !p.pickerAll {
				title = "dlg.choose_match"
				hint = "dlg.choose_match_hint"
			}
			ui.Text(c, s.tr(title)).FontSize(18).Bold()
			ui.Text(c, s.tr(hint)).TextColor(c.Theme().TextMuted)
			ui.SearchField(c, &p.pickerQ).Placeholder(s.tr("placeholder.key_filter")).FocusBind(&s.decryptFocus, "picker-filter")
			list := s.decryptGroups()
			if !p.pickerAll {
				list = s.decryptMatches(p)
			}
			q := strings.ToLower(strings.TrimSpace(p.pickerQ))
			ui.Scroll(c).Height(220).Children(func() {
				ui.RadioGroup(c, func() {
					for _, g := range list {
						if q != "" && !strings.Contains(strings.ToLower(g.Name+" "+g.PrimaryFP), q) {
							continue
						}
						label := g.PrimaryFP
						if strings.TrimSpace(g.Name) != "" {
							label = g.Name + " " + g.PrimaryFP
						}
						ui.Radio(c, &p.pickerSel, g.PrimaryFP, label)
					}
				}).Label(s.tr(title))
			})
			ui.Row(c).Gap(8).Children(func() {
				if rnpButton(c, s.tr("btn.cancel")).Clicked() {
					open = false
				}
				ok := p.pickerSel != ""
				if rnpPrimaryButton(c, s.tr("btn.confirm")).Disabled(!ok).Clicked() && ok {
					p.chosenFP = p.pickerSel
					p.mode = decModeSpecify
					if !p.pickerAll {
						if groupIn(s.decryptMatches(p), p.chosenFP) {
							p.mode = decModeAuto
						}
					}
					p.mismatch = false
					p.result = decryptResult{}
					s.bumpDecrypt(p)
					p.unlock = false
					open = false
					s.decryptFocus = "key-trigger"
				}
			})
		})
	})
	if was && !open {
		p.picker = false
		p.pickerSel = ""
		if s.decryptFocus == "picker-filter" {
			s.decryptFocus = "key-trigger"
		}
	}
}

func (s *uiState) viewDecryptUnlock(c *ui.Context, file bool) {
	p := s.decryptPane(file)
	if !p.unlock {
		return
	}
	open := true
	width, _ := c.Size()
	ui.Modal(c, &open, func() {
		ui.Column(c).Width(480).MaxWidth(width - 48).Gap(8).Children(func() {
			ui.Text(c, s.tr("title.unlock_key")).FontSize(18).Bold()
			if g, ok := rnp.GroupByFP(s.decryptGroups(), p.chosenFP); ok && g.Name != "" {
				ui.Text(c, g.Name)
			}
			ui.Text(c, p.unlockFP).Selectable()
			if p.unlockSub {
				ui.Text(c, s.tr("label.unlock_sub")).TextColor(c.Theme().TextMuted)
			}
			ui.Field(c, s.tr("label.decrypt_key_pass"), func() {
				s.passphraseField(c, &p.unlockPass, &s.showDecryptUnlock, "", &s.decryptFocus, "unlock-pass")
			})
			if p.unlockBad {
				ui.Text(c, s.tr("err.unlock_pass")).TextColor(c.Theme().Danger)
			}
			ui.Row(c).Gap(8).Children(func() {
				if rnpButton(c, s.tr("btn.cancel")).Clicked() {
					open = false
				}
				ok := strings.TrimSpace(p.unlockPass) != ""
				if rnpPrimaryButton(c, s.tr("btn.ok")).Disabled(!ok).Clicked() && ok {
					p.unlockOK = true
					open = false
					s.submitDecrypt(file, decActDecrypt)
				}
			})
		})
	})
	if !open {
		accepted := p.unlockOK
		p.unlockOK = false
		if !accepted {
			p.unlock = false
			wipeString(&p.unlockPass)
			s.cancelDecrypt(file)
		}
	}
}

func (s *uiState) cancelDecrypt(file bool) {
	p := s.decryptPane(file)
	p.canceled = true
	p.result = decryptResult{}
	s.clearDecryptSecret(p, file)
	s.bumpDecrypt(p)
	if file {
		s.fileOutput = ""
		s.fileFormErr = ""
	} else {
		s.textOutput = ""
		s.textFormErr = ""
	}
}

func (s *uiState) submitDecrypt(file bool, act int) {
	p := s.decryptPane(file)
	retry := p.unlockPass != ""
	if !retry && !file {
		s.syncTextDecrypt()
	}
	if act == decActDecrypt && !retry && !s.decryptCanRun(file) {
		return
	}
	if s.busy {
		return
	}
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return
	}
	job := s.captureDecryptJob(file, act)
	p.canceled = false
	p.epoch = job.epoch
	s.busy = true
	if act == decActVerify {
		s.statusKey = "action.verify_text"
	} else if file {
		s.statusKey = "action.decrypt_file"
	} else {
		s.statusKey = "action.decrypt_text"
	}
	s.statusDone = false
	s.lastErr = ""
	ctx, cancel := context.WithCancel(context.Background())
	s.decryptCancel = cancel
	headless := s.mainWin == nil || s.mainWin.IsDestroyed()
	s.mu.Unlock()
	if file {
		s.fileFormErr = ""
		s.fileOutput = ""
	} else {
		s.textFormErr = ""
		s.textOutput = ""
	}
	var done chan struct{}
	if headless {
		done = make(chan struct{})
	}
	go func() {
		if done != nil {
			defer close(done)
		}
		res := runDecryptJob(ctx, job, s)
		for i := range job.pass {
			job.pass[i] = 0
		}
		wipeBytes(job.data)
		s.applyUI(func() {
			s.finishDecrypt(job, res)
		})
	}()
	if done != nil {
		<-done
	}
}

func (s *uiState) captureDecryptJob(file bool, act int) decryptJob {
	p := s.decryptPane(file)
	job := decryptJob{
		file: file, act: act, epoch: p.epoch, wsGen: s.wsGen, ws: s.workspace,
		lib: s.libPath, lang: s.langIdx, inputID: p.inputID, insp: p.insp,
		method: p.method, chosenFP: p.chosenFP, dest: s.fileDst, srcPath: s.fileSrc,
	}
	if act == decActDecrypt && p.method == decMethodMessage {
		job.pass = []byte(s.decryptMessage(file))
	}
	if p.unlockPass != "" {
		job.pass = []byte(p.unlockPass)
		job.unlockFP = p.unlockFP
		job.retry = true
		wipeString(&p.unlockPass)
		p.unlock = false
	}
	if !file {
		job.data = append([]byte(nil), []byte(s.textDecryptInput)...)
	}
	return job
}

func (s *uiState) decryptJobCurrent(job decryptJob) bool {
	if s.mainClosed || s.wsGen != job.wsGen {
		return false
	}
	p := s.decryptPane(job.file)
	if p.epoch != job.epoch || p.inputID != job.inputID || p.canceled {
		return false
	}
	if job.act == decActDecrypt && (p.method != job.method || p.chosenFP != job.chosenFP) {
		return false
	}
	if job.file && job.act == decActDecrypt && (s.fileDst != job.dest || s.fileSrc != job.srcPath) {
		return false
	}
	return true
}

func (s *uiState) finishDecrypt(job decryptJob, res decryptDone) {
	s.busy = false
	s.decryptCancel = nil
	defer func() {
		for i := range res.plain {
			res.plain[i] = 0
		}
	}()
	if !s.decryptJobCurrent(job) {
		return
	}
	p := s.decryptPane(job.file)
	if res.needUnlock {
		p.unlock = true
		p.unlockFP = res.unlockFP
		p.unlockSub = res.unlockSub
		p.unlockBad = false
		p.unlockPass = ""
		s.showDecryptUnlock = false
		s.decryptFocus = "unlock-pass"
		return
	}
	if res.badPass {
		p.unlock = true
		p.unlockBad = true
		p.unlockPass = ""
		s.showDecryptUnlock = false
		s.decryptFocus = "unlock-pass"
		return
	}
	if res.err != nil {
		if errors.Is(res.err, errDecryptStale) {
			return
		}
		s.statusDone = false
		if errors.Is(res.err, rnp.ErrDecryptMismatch) {
			p.mismatch = true
			s.setDecryptFormErr(job.file, s.tr("note.decrypt_mismatch"))
			return
		}
		if errors.Is(res.err, rnp.ErrMessagePassword) {
			s.setDecryptFormErr(job.file, s.tr("err.decrypt_message_pass"))
			return
		}
		if errors.Is(res.err, rnp.ErrExists) {
			s.setDecryptFormErr(job.file, s.tr("err.dest_exists"))
			return
		}
		if errors.Is(res.err, rnp.ErrAtomicUnsupported) {
			s.setDecryptFormErr(job.file, s.tr("err.decrypt_atomic"))
			return
		}
		s.setDecryptFormErr(job.file, s.safeNotice(res.err.Error()))
		return
	}
	s.clearDecryptSecret(p, job.file)
	p.mismatch = false
	kind := ""
	if job.act == decActDecrypt {
		kind = "key"
		if res.usedSym {
			kind = "pass"
		}
	}
	p.result = decryptResult{
		kind: kind, name: res.name, primary: res.primaryFP, sub: res.subFP,
		hasSub: res.hasSub, verify: res.verify, hasVer: res.sigs > 0, extract: res.extract,
	}
	in := actionInput{langIdx: job.lang}
	if res.sigs > 0 {
		p.result.report = formatVerify(in, res.verify)
		p.result.hasVer = true
	}
	if job.file {
		if res.published != "" {
			s.fileOutput = s.tr("status.file_done") + "\n" + res.published
		}
	} else if res.extract {
		s.textOutput = string(res.plain)
	} else if job.act == decActVerify {
		s.textOutput = p.result.report
	} else {
		s.textOutput = string(res.plain)
	}
	s.statusDone = true
}

var errDecryptStale = errors.New("decrypt request is no longer current")

func runDecryptJob(ctx context.Context, job decryptJob, s *uiState) decryptDone {
	if err := ctx.Err(); err != nil {
		return decryptDone{err: err}
	}
	if job.act == decActVerify {
		return runVerifyJob(ctx, job)
	}
	if job.file {
		info, err := os.Stat(job.srcPath)
		if err != nil {
			return decryptDone{err: err}
		}
		job.srcSize = info.Size()
		job.srcMod = info.ModTime().UnixNano()
		data, err := rnp.ReadRegularLimited(job.srcPath)
		if err != nil {
			return decryptDone{err: err}
		}
		defer func() {
			for i := range data {
				data[i] = 0
			}
		}()
		job.data = data
		if rnp.Inspect(data).Class != rnp.ClassEncrypted {
			return decryptDone{err: errDecryptStale}
		}
	}
	if job.method == decMethodMessage {
		res, err := rnp.AttemptDecrypt(ctx, job.lib, rnp.AttemptRequest{
			Data: job.data, Mode: rnp.AttemptPassword, UnlockPass: job.pass,
		})
		if err != nil {
			return decryptDone{err: err}
		}
		return finishPlain(ctx, job, s, res, "", "")
	}
	pub, sec, group, err := loadOneSecret(ctx, job)
	if err != nil {
		return decryptDone{err: err}
	}
	defer func() {
		wipeBytes(pub)
		wipeBytes(sec)
	}()
	hidden := job.insp.Anonymous > 0 && len(rnp.MatchGroups([]rnp.DecryptGroup{group}, job.insp.NamedKeyIDs, job.insp.NamedFPs)) == 0
	req := rnp.AttemptRequest{
		Data: job.data, Mode: rnp.AttemptKey, Public: pub, Secret: sec,
		AllowHidden: hidden, TextStrict: !job.file,
	}
	if job.retry {
		req.UnlockFP = job.unlockFP
		req.UnlockPass = job.pass
	}
	res, err := rnp.AttemptDecrypt(ctx, job.lib, req)
	if err != nil {
		var unlock *rnp.UnlockError
		if errors.As(err, &unlock) {
			member, ok := group.MemberByFP(unlock.Fingerprint)
			if !ok {
				return decryptDone{err: rnp.ErrDecryptMismatch}
			}
			return decryptDone{needUnlock: true, unlockFP: member.Fingerprint, unlockSub: member.IsSub}
		}
		if errors.Is(err, rnp.ErrBadKeyPass) {
			return decryptDone{badPass: true}
		}
		return decryptDone{err: err}
	}
	done := finishPlain(ctx, job, s, res, group.Name, group.PrimaryFP)
	if m, ok := group.MemberByID(done.usedID); ok && m.IsSub {
		done.hasSub = true
		done.subFP = m.Fingerprint
	}
	return done
}

func finishPlain(ctx context.Context, job decryptJob, s *uiState, res rnp.AttemptResult, name, primary string) decryptDone {
	if err := ctx.Err(); err != nil {
		wipeBytes(res.Plain)
		return decryptDone{err: err}
	}
	out := decryptDone{
		plain: res.Plain, usedID: res.UsedKeyID, usedSym: res.UsedSym,
		verify: res.Verify, sigs: res.SigCount, name: name, primaryFP: primary,
	}
	if job.file {
		info, err := os.Stat(job.srcPath)
		if err != nil || info.Size() != job.srcSize || info.ModTime().UnixNano() != job.srcMod {
			wipeBytes(res.Plain)
			return decryptDone{err: errDecryptStale}
		}
		st, err := rnp.StageDecrypt(job.dest, res.Plain)
		if err != nil {
			wipeBytes(res.Plain)
			return decryptDone{err: err}
		}
		s.mu.Lock()
		current := s.decryptJobCurrent(job)
		var perr error
		if current {
			perr = st.Publish()
		}
		s.mu.Unlock()
		if !current || perr != nil {
			st.Abort()
			wipeBytes(res.Plain)
			if perr != nil {
				return decryptDone{err: perr}
			}
			return decryptDone{err: errDecryptStale}
		}
		out.published = job.dest
		out.plain = nil
		wipeBytes(res.Plain)
	}
	return out
}

func loadOneSecret(ctx context.Context, job decryptJob) (pub, sec []byte, group rnp.DecryptGroup, err error) {
	sess, err := rnp.OpenOptionalPass(job.lib, nil)
	if err != nil {
		return nil, nil, rnp.DecryptGroup{}, err
	}
	defer sess.Close()
	if err := sess.LoadFrom(ctx, job.ws); err != nil {
		return nil, nil, group, err
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		return nil, nil, group, err
	}
	g, ok := rnp.GroupByFP(rnp.DecryptGroups(keys), job.chosenFP)
	if !ok {
		return nil, nil, group, rnp.ErrDecryptMismatch
	}
	sec, err = sess.MailSecretBytes(ctx, g.PrimaryFP)
	if err != nil {
		return nil, nil, group, err
	}
	pub, err = sess.MailPublicBytes(ctx)
	if err != nil {
		wipeBytes(sec)
		return nil, nil, group, err
	}
	return pub, sec, g, nil
}

func runVerifyJob(ctx context.Context, job decryptJob) decryptDone {
	sess, err := rnp.OpenOptionalPass(job.lib, nil)
	if err != nil {
		return decryptDone{err: err}
	}
	defer sess.Close()
	if strings.TrimSpace(job.ws) != "" {
		if err := sess.LoadPublic(ctx, job.ws); err != nil {
			return decryptDone{err: err}
		}
	}
	deadline, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	vr, plain, err := sess.VerifyInline(deadline, job.data)
	if err != nil {
		wipeBytes(plain)
		return decryptDone{err: err, verify: vr}
	}
	return decryptDone{plain: plain, verify: vr, sigs: 1, extract: true}
}

func (s *uiState) viewDecryptTextResult(c *ui.Context) {
	p := &s.textDec
	title := "label.decrypt_result"
	if p.insp.Class == rnp.ClassClearSigned || p.insp.Class == rnp.ClassInlineSigned || p.result.extract && p.result.kind == "" {
		title = "label.extracted"
	}
	if p.result.kind == "key" {
		s.viewKeyResult(c, p.result)
	} else if p.result.kind == "pass" {
		ui.Text(c, s.tr("note.decrypt_pass_result"))
	}
	if p.result.hasVer && p.result.report != "" {
		ui.Text(c, p.result.report).Selectable()
	}
	ui.Text(c, s.tr(title)).Bold()
	s.copyClearRow(c, &s.textOutput, "btn.copy_result", nil)
	ui.TextArea(c, &s.textOutput).Grow(1).MinHeight(160).Placeholder(s.tr("placeholder.result_output"))
}

func (s *uiState) viewKeyResult(c *ui.Context, res decryptResult) {
	if res.name != "" {
		ui.Text(c, res.name)
	}
	if res.primary != "" {
		ui.Text(c, res.primary).Selectable()
	}
	if res.hasSub && res.sub != "" {
		ui.Text(c, s.tr("label.decrypt_sub"))
		ui.Text(c, res.sub).Selectable()
	}
}

func (s *uiState) viewDecryptFileResult(c *ui.Context) {
	p := &s.fileDec
	if p.canceled {
		ui.Text(c, s.tr("status.decrypt_canceled"))
	}
	if p.result.kind == "key" {
		s.viewKeyResult(c, p.result)
	} else if p.result.kind == "pass" {
		ui.Text(c, s.tr("note.decrypt_pass_result"))
	}
	if p.result.hasVer && p.result.report != "" {
		ui.Text(c, p.result.report).Selectable()
	}
	ui.Text(c, s.tr("label.decrypt_result")).Bold()
	s.copyClearRow(c, &s.fileOutput, "btn.copy_result", nil)
	ui.TextArea(c, &s.fileOutput).Grow(1).MinHeight(160).Placeholder(s.tr("placeholder.result_output"))
}
