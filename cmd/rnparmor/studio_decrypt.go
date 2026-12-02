package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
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
	decActExtract = 2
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
	srcEpoch   uint64
	srcDigest  [32]byte
	srcID      rnp.FileID
	hasSrc     bool
	canceled   bool
	subPick    bool
	subHold    bool
	subFPs     []string
	subSel     string
	subQ       string
	result     decryptResult
	picker     bool
	pickerSel  string
	pickerQ    string
	pickerAll  bool
	unlock     bool
	unlockFP   string
	unlockSub  bool
	unlockPass mailPassphraseInput
	unlockBad  bool
	unlockOK   bool
	committed  bool
	receipt    string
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
	file      bool
	act       int
	epoch     uint64
	wsGen     uint64
	ws        string
	lib       string
	lang      int
	inputID   string
	data      []byte
	insp      rnp.Inspection
	method    int
	chosenFP  string
	pass      []byte
	unlockFP  string
	retry     bool
	explicit  bool
	dest      string
	srcPath   string
	srcDigest [32]byte
	srcID     rnp.FileID
	hasSrc    bool
	dirID     rnp.FileID
	hasDir    bool
	dirErr    error
}

type decryptDone struct {
	err        error
	needUnlock bool
	unlockFP   string
	unlockFPs  []string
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
		s.fileDecryptPass.clear()
		s.showFileDecPass = false
	} else {
		s.textDecryptPass.clear()
		s.showTextDecPass = false
	}
	p.unlockPass.clear()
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
	s.mu.Lock()
	p.srcEpoch++
	s.mu.Unlock()
	s.bumpDecrypt(p)
	p.chosenFP = ""
	p.hasSrc = false
	p.subPick = false
	p.subHold = false
	p.subFPs = nil
	p.subSel = ""
	p.subQ = ""
	p.mismatch = false
	p.canceled = false
	p.committed = false
	p.receipt = ""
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
	srcEpoch := s.fileDec.srcEpoch
	go func() {
		data, id, err := rnp.ReadRegularIdent(context.Background(), path, rnp.MaxInput)
		var insp rnp.Inspection
		var sum [32]byte
		readErr := ""
		has := false
		if err != nil {
			readErr = err.Error()
			insp = rnp.Inspection{Class: rnp.ClassPending, Reason: rnp.ReasonTruncated}
		} else {
			sum = sha256.Sum256(data)
			insp = rnp.Inspect(data)
			has = true
			for i := range data {
				data[i] = 0
			}
		}
		s.postFileClass(func() {
			if s.fileDec.srcEpoch != srcEpoch || s.fileSrc != path {
				return
			}
			s.fileDec.insp = insp
			s.fileDec.readErr = readErr
			s.fileDec.srcDigest = sum
			s.fileDec.srcID = id
			s.fileDec.hasSrc = has
			s.fileDec.checking = false
			s.fileDec.ready = true
			s.fileDec.applyClassDefaults()
		})
	}()
}

// headlessFrameHook runs at the end of a headless frame, before queued
// classification results are applied. Tests set it. Production leaves it nil.
var headlessFrameHook func()

// postFileClass delivers a file classification. A live window posts it to
// the UI queue. A headless frame that is still building queues it until the
// frame returns, on that same goroutine. Writing it from this worker during
// the frame races the form; a real window does not do that.
func (s *uiState) postFileClass(fn func()) {
	s.mu.Lock()
	win := s.mainWin
	if win != nil && !win.IsDestroyed() {
		s.mu.Unlock()
		s.applyUI(fn)
		return
	}
	if s.uiDepth > 0 {
		s.uiLater = append(s.uiLater, fn)
		s.mu.Unlock()
		return
	}
	fn()
	s.mu.Unlock()
}

// flushHeadlessFrame applies classification results queued during the frame.
func (s *uiState) flushHeadlessFrame() {
	s.mu.Lock()
	if s.uiDepth > 0 {
		s.uiDepth--
	}
	if s.uiDepth > 0 {
		s.mu.Unlock()
		return
	}
	later := s.uiLater
	s.uiLater = nil
	for _, fn := range later {
		fn()
	}
	s.mu.Unlock()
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
	p.committed = false
	p.receipt = ""
	if file {
		s.fileOutput = ""
		s.fileFormErr = ""
	} else {
		s.textOutput = ""
		s.textFormErr = ""
	}
	if p.method == decMethodMessage {
		p.unlockPass.clear()
		p.unlock = false
	} else if file {
		s.fileDecryptPass.clear()
	} else {
		s.textDecryptPass.clear()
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
	p.committed = false
	p.receipt = ""
	p.unlockPass.clear()
	p.unlock = false
	if file {
		s.fileOutput = ""
	} else {
		s.textOutput = ""
	}
}

func (s *uiState) decryptMessage(file bool) *mailPassphraseInput {
	if file {
		return &s.fileDecryptPass
	}
	return &s.textDecryptPass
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
	prevSrc := s.fileSrc
	prevDst := s.fileDst
	ui.Field(c, s.tr("label.source"), func() {
		s.filePathEditors(c, &s.fileSrc, "dlg.browse_source", "", "")
	})
	if s.fileSrc != prevSrc {
		// Typing or pasting applies while this field is built, after the
		// classification sync above. Retire in this same frame.
		s.retireFileDecryptPublish()
	}
	if s.fileDecryptShowsDest() {
		ui.Field(c, s.tr("label.destination"), func() {
			s.filePathEditors(c, &s.fileDst, "", "dlg.save_destination", s.fileSrc)
		})
	}
	if s.fileDst != prevDst {
		s.retireFileDecryptPublish()
	}
	s.viewDecryptForm(c, true)
}

// retireFileDecryptPublish drops an in-flight file publish and its receipt.
// The source classification generation is left alone. A native picker and a
// typed or pasted path call this in the action that accepts the path.
func (s *uiState) retireFileDecryptPublish() {
	s.bumpDecrypt(&s.fileDec)
	s.fileDec.result = decryptResult{}
	s.fileDec.committed = false
	s.fileDec.receipt = ""
	s.fileOutput = ""
	s.fileFormErr = ""
}

func (s *uiState) fileDecryptShowsDest() bool {
	return s.fileDec.insp.Class != rnp.ClassDetached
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
		ui.Text(c, s.tr("note.extract_unverified")).Bold()
		s.formError(c, s.fileFormErr)
		if rnpPrimaryButton(c, s.tr("btn.goto_verify")).Clicked() {
			s.fileOp = studioOpVerify
			s.fileDetached = false
			s.noteFileOpChanged()
		}
		can := strings.TrimSpace(s.fileDst) != "" && !s.busy
		if rnpButton(c, s.tr("btn.extract_original")).Disabled(!can).Clicked() && can {
			s.submitDecrypt(true, decActExtract)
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
		if p.method != decMethodMessage {
			prev := p.method
			p.method = decMethodMessage
			s.noteDecryptMethod(file, prev)
		}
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
			if p.method != decMethodPrivate {
				prev = p.method
				p.method = decMethodPrivate
				s.noteDecryptMethod(file, prev)
			}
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
	focus := "text-msg-pass"
	if file {
		pass = &s.fileDecryptPass
		show = &s.showFileDecPass
		focus = "file-msg-pass"
	}
	ui.Field(c, s.tr("label.decrypt_message"), func() {
		s.viewWipePass(c, pass, s.tr("placeholder.decrypt_message"), show, &s.decryptFocus, focus)
	})
	ui.Text(c, s.tr("hint.decrypt_message")).FontSize(12).TextColor(c.Theme().TextMuted)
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
	if p.mode == decModeAuto && len(matches) == 1 && !p.mismatch && p.chosenFP != matches[0].PrimaryFP {
		if file {
			s.retireFileDecryptPublish()
		} else {
			s.bumpDecrypt(p)
			p.result = decryptResult{}
			p.committed = false
			p.receipt = ""
			s.textOutput = ""
		}
		p.chosenFP = matches[0].PrimaryFP
	}
	if p.mode == decModeSpecify && knownKeyMismatch(p, matches) {
		ui.Text(c, s.tr("note.decrypt_mismatch")).TextColor(c.Theme().Danger)
		s.viewDecryptKeyButton(c, file, matches)
		s.viewDecryptKeyLine(c, file, matches)
		return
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
		for _, m := range g.Members {
			if m.Revoked {
				ui.Badge(c, s.tr("badge.revoked"))
				break
			}
		}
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
		return p.insp.SKESK > 0 && !s.decryptMessage(file).blank()
	}
	if p.mismatch || p.chosenFP == "" {
		return false
	}
	if knownKeyMismatch(p, s.decryptMatches(p)) {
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

func knownKeyMismatch(p *decryptPane, matches []rnp.DecryptGroup) bool {
	if p == nil || p.chosenFP == "" {
		return false
	}
	// A named mismatch rejects a hand-picked group only when every recipient
	// is named. An anonymous recipient keeps the explicitly chosen group.
	if p.insp.Anonymous > 0 {
		return false
	}
	if len(p.insp.NamedKeyIDs) == 0 && len(p.insp.NamedFPs) == 0 {
		return false
	}
	return !groupIn(matches, p.chosenFP)
}

func groupIn(groups []rnp.DecryptGroup, fp string) bool {
	_, ok := rnp.GroupByFP(groups, fp)
	return ok
}

func (s *uiState) viewDecryptDialogs(c *ui.Context) {
	if s.tab == 1 && s.textOp == studioOpDecrypt {
		s.viewDecryptPicker(c, false)
		s.viewDecryptSubkeys(c, false)
		s.viewDecryptUnlock(c, false)
	}
	if s.tab == 2 && s.fileOp == studioOpDecrypt {
		s.viewDecryptPicker(c, true)
		s.viewDecryptSubkeys(c, true)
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
			ui.Scroll(c).Height(220).Children(func() {
				ui.RadioGroup(c, func() {
					for _, g := range list {
						label := g.PrimaryFP
						if strings.TrimSpace(g.Name) != "" {
							label = g.Name + " " + g.PrimaryFP
						}
						if !decryptQueryHit(p.pickerQ, label) {
							continue
						}
						ui.Radio(c, &p.pickerSel, g.PrimaryFP, label)
					}
				}).Label(s.tr(title))
			})
			ui.Row(c).Gap(8).Children(func() {
				if rnpButton(c, s.tr("btn.cancel")).Clicked() {
					open = false
				}
				ok := pickerChoiceVisible(p.pickerSel, p.pickerQ, list)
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
					p.committed = false
					p.receipt = ""
					if file {
						s.fileOutput = ""
						s.fileFormErr = ""
					} else {
						s.textOutput = ""
						s.textFormErr = ""
					}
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

func decryptQueryHit(q, text string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return true
	}
	return strings.Contains(strings.ToLower(text), q)
}

func pickerChoiceVisible(sel, q string, list []rnp.DecryptGroup) bool {
	if sel == "" {
		return false
	}
	for _, g := range list {
		if g.PrimaryFP != sel {
			continue
		}
		label := g.PrimaryFP
		if strings.TrimSpace(g.Name) != "" {
			label = g.Name + " " + g.PrimaryFP
		}
		return decryptQueryHit(q, label)
	}
	return false
}

func subkeyChoiceVisible(sel, q string, fps []string) bool {
	if sel == "" {
		return false
	}
	for _, fp := range fps {
		if fp == sel && decryptQueryHit(q, fp) {
			return true
		}
	}
	return false
}

func (s *uiState) viewDecryptSubkeys(c *ui.Context, file bool) {
	p := s.decryptPane(file)
	if !p.subPick {
		return
	}
	open := true
	was := true
	width, _ := c.Size()
	ui.Modal(c, &open, func() {
		ui.Column(c).Width(520).MaxWidth(width - 48).Gap(8).Children(func() {
			ui.Text(c, s.tr("btn.choose_subkey")).FontSize(18).Bold()
			ui.Text(c, s.tr("note.subkey_candidates")).TextColor(c.Theme().TextMuted)
			// A search field clears itself on the first Escape and only then
			// lets the dialog close. This chooser uses a plain field so one
			// Escape closes it, with or without a filter, and focus returns
			// to the key button. Other filters stay search fields.
			ui.TextInput(c, &p.subQ).Placeholder(s.tr("placeholder.key_filter")).FocusBind(&s.decryptFocus, "sub-filter")
			ui.Text(c, s.tr("label.needs_passphrase")).TextColor(c.Theme().TextMuted)
			ui.Scroll(c).Height(220).Children(func() {
				ui.RadioGroup(c, func() {
					for _, fp := range p.subFPs {
						if !decryptQueryHit(p.subQ, fp) {
							continue
						}
						label := fp
						if g, ok := rnp.GroupByFP(s.decryptGroups(), p.chosenFP); ok {
							if m, ok := g.MemberByFP(fp); ok && m.Revoked {
								label = s.tr("badge.revoked") + " " + fp
							}
						}
						ui.Radio(c, &p.subSel, fp, label)
					}
				}).Label(s.tr("btn.choose_subkey"))
			})
			ui.Row(c).Gap(8).Children(func() {
				if rnpButton(c, s.tr("btn.cancel")).Clicked() {
					open = false
				}
				ok := subkeyChoiceVisible(p.subSel, p.subQ, p.subFPs)
				if rnpPrimaryButton(c, s.tr("btn.unlock_subkey")).Disabled(!ok).Clicked() && ok {
					p.unlockFP = p.subSel
					p.unlockSub = true
					p.unlock = true
					p.unlockBad = false
					p.unlockPass.clear()
					p.subHold = true
					p.subPick = false
					open = false
					s.decryptFocus = "unlock-pass"
				}
			})
		})
	})
	if was && !open && p.subPick {
		p.subPick = false
		p.subSel = ""
		p.subQ = ""
		p.subHold = false
		s.decryptFocus = "key-trigger"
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
				s.viewWipePass(c, &p.unlockPass, s.tr("placeholder.unlock_pass"), &s.showDecryptUnlock, &s.decryptFocus, "unlock-pass")
			})
			if p.unlockBad {
				ui.Text(c, s.tr("err.unlock_pass")).TextColor(c.Theme().Danger)
			}
			ui.Row(c).Gap(8).Children(func() {
				if rnpButton(c, s.tr("btn.cancel")).Clicked() {
					open = false
				}
				ok := !p.unlockPass.blank()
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
			p.unlockPass.clear()
			if p.subHold {
				p.subPick = true
				p.subSel = ""
				p.subQ = ""
				s.decryptFocus = "sub-filter"
				return
			}
			s.cancelDecrypt(file)
		}
	}
}

func (s *uiState) cancelDecrypt(file bool) {
	p := s.decryptPane(file)
	s.mu.Lock()
	if p.committed {
		s.mu.Unlock()
		return
	}
	p.canceled = true
	p.result = decryptResult{}
	p.subPick = false
	p.subHold = false
	p.subFPs = nil
	p.subSel = ""
	s.mu.Unlock()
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
	retry := !p.unlockPass.blank()
	if !retry && !file {
		s.syncTextDecrypt()
	}
	if act == decActDecrypt && !retry && !s.decryptCanRun(file) {
		return
	}
	if act == decActExtract {
		class := p.insp.Class
		if !file || (class != rnp.ClassClearSigned && class != rnp.ClassInlineSigned) || strings.TrimSpace(s.fileDst) == "" {
			return
		}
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
	p.committed = false
	p.receipt = ""
	p.result = decryptResult{}
	p.epoch = job.epoch
	s.busy = true
	s.decryptLive++
	if act == decActVerify {
		s.statusKey = "action.verify_text"
	} else if act == decActExtract {
		s.statusKey = "action.decrypt_file"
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
		var res decryptDone
		func() {
			defer s.endDecryptJob()
			if job.file {
				id, err := rnp.DirectoryID(filepath.Dir(job.dest))
				if err != nil {
					job.dirErr = err
				} else {
					job.dirID = id
					job.hasDir = true
				}
			}
			res = runDecryptJob(ctx, job, s)
			for i := range job.pass {
				job.pass[i] = 0
			}
			wipeBytes(job.data)
		}()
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
		lib: s.libPath, lang: s.langIdx, inputID: p.inputID, insp: copyInspection(p.insp),
		method: p.method, chosenFP: p.chosenFP, dest: s.fileDst, srcPath: s.fileSrc,
		srcDigest: p.srcDigest, srcID: p.srcID, hasSrc: p.hasSrc,
	}
	if act == decActDecrypt && p.method == decMethodMessage {
		job.pass = s.decryptMessage(file).take()
	}
	if !p.unlockPass.blank() {
		if len(job.pass) > 0 {
			for i := range job.pass {
				job.pass[i] = 0
			}
		}
		job.pass = p.unlockPass.take()
		job.unlockFP = p.unlockFP
		job.retry = true
		p.unlock = false
		p.subPick = false
	}
	job.explicit = p.mode == decModeSpecify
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
	return true
}

// decryptReceiptCurrent reports whether a publish that already won still
// belongs to this request. Cancel does not change the generation, so that
// one success receipt stays. A new source, destination, input, method, or
// key does. Changing a path and changing it back is still a new generation,
// and the late callback must not write the old path back.
func (s *uiState) decryptReceiptCurrent(job decryptJob) bool {
	if s.mainClosed || s.wsGen != job.wsGen {
		return false
	}
	p := s.decryptPane(job.file)
	if p.epoch != job.epoch || p.inputID != job.inputID {
		return false
	}
	if job.file && (s.fileDst != job.dest || s.fileSrc != job.srcPath) {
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
	current := s.decryptJobCurrent(job)
	p := s.decryptPane(job.file)
	if res.published != "" {
		if !s.decryptReceiptCurrent(job) {
			if p.receipt == res.published {
				p.receipt = ""
				p.committed = false
				if job.file {
					s.fileOutput = ""
				}
			}
			s.clearDecryptSecret(p, job.file)
			return
		}
		p.committed = true
		p.canceled = false
		p.receipt = res.published
		s.clearDecryptSecret(p, job.file)
		s.fileOutput = s.tr("status.file_done") + "\n" + res.published
		if res.extract {
			s.fileOutput += "\n" + s.tr("note.extract_unverified")
			p.result = decryptResult{extract: true}
		} else {
			kind := "key"
			if res.usedSym {
				kind = "pass"
			}
			p.result = decryptResult{
				kind: kind, name: res.name, primary: res.primaryFP, sub: res.subFP,
				hasSub: res.hasSub, verify: res.verify, hasVer: res.sigs > 0,
			}
			if res.sigs > 0 {
				p.result.report = formatVerify(actionInput{langIdx: job.lang}, res.verify)
				p.result.hasVer = true
			}
		}
		s.statusDone = true
		return
	}
	if !current {
		s.clearDecryptSecret(p, job.file)
		return
	}
	if res.needUnlock && len(res.unlockFPs) >= 2 {
		p.subPick = true
		p.subHold = true
		p.subFPs = append([]string(nil), res.unlockFPs...)
		p.subSel = ""
		p.subQ = ""
		p.unlock = false
		p.unlockBad = false
		s.decryptFocus = "sub-filter"
		return
	}
	if res.needUnlock {
		p.unlock = true
		p.unlockFP = res.unlockFP
		p.unlockSub = res.unlockSub
		p.unlockBad = false
		p.unlockPass.clear()
		s.showDecryptUnlock = false
		s.decryptFocus = "unlock-pass"
		return
	}
	if res.badPass {
		fp := p.unlockFP
		sub := p.unlockSub
		s.clearDecryptSecret(p, job.file)
		p.unlock = true
		p.unlockBad = true
		p.unlockFP = fp
		p.unlockSub = sub
		s.decryptFocus = "unlock-pass"
		return
	}
	if res.err != nil {
		s.clearDecryptSecret(p, job.file)
		if errors.Is(res.err, errDecryptStale) {
			return
		}
		s.statusDone = false
		if errors.Is(res.err, rnp.ErrDecryptMismatch) {
			p.mismatch = true
			s.setDecryptFormErr(job.file, s.tr("note.decrypt_mismatch"))
			return
		}
		if errors.Is(res.err, rnp.ErrDecryptUndetermined) {
			p.mismatch = true
			s.setDecryptFormErr(job.file, s.tr("note.decrypt_undetermined"))
			return
		}
		if errors.Is(res.err, rnp.ErrDecryptIntegrity) {
			p.mismatch = false
			s.setDecryptFormErr(job.file, s.tr("err.decrypt_integrity"))
			return
		}
		if errors.Is(res.err, rnp.ErrMessagePassword) {
			p.mismatch = false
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
			if res.extract {
				s.fileOutput += "\n" + s.tr("note.extract_unverified")
				p.result.kind = ""
				p.result.hasVer = false
				p.result.report = ""
			}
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

// decryptBeforePublishLock runs after the plaintext is staged and before
// the publish decision takes s.mu. Tests rewrite the source there. Nil in the app.
var decryptBeforePublishLock func()

func runDecryptJob(ctx context.Context, job decryptJob, s *uiState) decryptDone {
	if err := ctx.Err(); err != nil {
		return decryptDone{err: err}
	}
	if job.act == decActVerify {
		return runVerifyJob(ctx, job)
	}
	if job.act == decActExtract {
		return runExtractJob(ctx, job, s)
	}
	if job.file {
		data, err := rereadBound(ctx, job)
		if err != nil {
			return decryptDone{err: err}
		}
		defer wipeBytes(data)
		job.data = append([]byte(nil), data...)
		if rnp.Inspect(data).Class != rnp.ClassEncrypted {
			wipeBytes(job.data)
			return decryptDone{err: errDecryptStale}
		}
	}
	if job.method == decMethodMessage {
		pub := loadDecryptPublic(ctx, job)
		defer wipeBytes(pub)
		res, err := rnp.AttemptDecrypt(ctx, job.lib, rnp.AttemptRequest{
			Data: job.data, Mode: rnp.AttemptPassword, Public: pub,
			UnlockPass: job.pass, TextStrict: !job.file,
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
	// Automatic matching does not adopt a group from an anonymous packet.
	// When the ciphertext names any recipient, only an explicit group or a
	// retry of one of its subkeys may decrypt an anonymous packet. A fully
	// anonymous message still allows the chosen group. The secret above is
	// only that group, and a retry fingerprint was checked before export.
	namedPresent := len(job.insp.NamedKeyIDs) > 0 || len(job.insp.NamedFPs) > 0
	hidden := job.insp.Anonymous > 0 && (job.explicit || job.retry || !namedPresent)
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
			return unlockFromGroup(group, unlock)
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
	if job.act == decActExtract {
		out.extract = true
		out.sigs = 0
	}
	if job.file {
		if err := recheckBound(ctx, job); err != nil {
			wipeBytes(res.Plain)
			return decryptDone{err: err}
		}
		if !job.hasDir {
			wipeBytes(res.Plain)
			if job.dirErr != nil {
				return decryptDone{err: job.dirErr}
			}
			return decryptDone{err: errDecryptStale}
		}
		dirNow, err := rnp.DirectoryID(filepath.Dir(job.dest))
		if err != nil || !dirNow.Same(job.dirID) {
			wipeBytes(res.Plain)
			return decryptDone{err: errDecryptStale}
		}
		st, err := rnp.StageDecrypt(job.dest, res.Plain)
		if err != nil {
			wipeBytes(res.Plain)
			return decryptDone{err: err}
		}
		if !st.DirID().Same(job.dirID) {
			if aerr := st.Abort(); aerr != nil {
				wipeBytes(res.Plain)
				return decryptDone{err: aerr}
			}
			wipeBytes(res.Plain)
			return decryptDone{err: errDecryptStale}
		}
		if decryptBeforePublishLock != nil {
			decryptBeforePublishLock()
		}
		s.mu.Lock()
		current := s.decryptJobCurrent(job)
		if current {
			data, id, rerr := rnp.ReadRegularIdent(context.Background(), job.srcPath, rnp.MaxInput)
			if rerr != nil || !id.Same(job.srcID) || sha256.Sum256(data) != job.srcDigest {
				current = false
			}
			wipeBytes(data)
			if id, ierr := rnp.DirectoryID(filepath.Dir(job.dest)); ierr != nil || !id.Same(job.dirID) {
				current = false
			}
		}
		var perr error
		if current {
			perr = st.Publish()
			if perr == nil {
				pane := s.decryptPane(job.file)
				pane.committed = true
				pane.canceled = false
				pane.receipt = job.dest
			}
		}
		s.mu.Unlock()
		if !current || perr != nil {
			if aerr := st.Abort(); aerr != nil {
				if perr != nil {
					perr = errors.Join(perr, aerr)
				} else {
					perr = aerr
				}
			}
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

func rereadBound(ctx context.Context, job decryptJob) ([]byte, error) {
	if !job.hasSrc || !job.srcID.Valid() {
		return nil, errDecryptStale
	}
	data, id, err := rnp.ReadRegularIdent(ctx, job.srcPath, rnp.MaxInput)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if !id.Same(job.srcID) || sum != job.srcDigest {
		wipeBytes(data)
		return nil, errDecryptStale
	}
	return data, nil
}

func recheckBound(ctx context.Context, job decryptJob) error {
	data, err := rereadBound(ctx, job)
	wipeBytes(data)
	return err
}

func unlockFromGroup(group rnp.DecryptGroup, unlock *rnp.UnlockError) decryptDone {
	if unlock == nil {
		return decryptDone{err: rnp.ErrDecryptMismatch}
	}
	asked := unlock.Fingerprints
	if len(asked) == 0 && unlock.Fingerprint != "" {
		asked = []string{unlock.Fingerprint}
	}
	var locked []string
	var one rnp.DecryptMember
	for _, fp := range asked {
		m, ok := group.MemberByFP(fp)
		if !ok || (!m.Protected && !m.Locked) {
			continue
		}
		locked = append(locked, m.Fingerprint)
		one = m
	}
	if len(locked) >= 2 {
		return decryptDone{needUnlock: true, unlockFPs: locked, unlockSub: true}
	}
	if len(locked) == 1 {
		return decryptDone{needUnlock: true, unlockFP: one.Fingerprint, unlockSub: one.IsSub}
	}
	if len(asked) == 1 {
		m, ok := group.MemberByFP(asked[0])
		if !ok {
			return decryptDone{err: rnp.ErrDecryptMismatch}
		}
		return decryptDone{needUnlock: true, unlockFP: m.Fingerprint, unlockSub: m.IsSub}
	}
	return decryptDone{err: rnp.ErrDecryptMismatch}
}

func loadDecryptPublic(ctx context.Context, job decryptJob) []byte {
	if strings.TrimSpace(job.ws) == "" || strings.TrimSpace(job.lib) == "" {
		return nil
	}
	sess, err := rnp.OpenOptionalPass(job.lib, nil)
	if err != nil {
		return nil
	}
	defer sess.Close()
	if err := sess.LoadPublic(ctx, job.ws); err != nil {
		return nil
	}
	pub, err := sess.MailPublicBytes(ctx)
	if err != nil {
		return nil
	}
	return pub
}

func runExtractJob(ctx context.Context, job decryptJob, s *uiState) decryptDone {
	if !job.file {
		return decryptDone{err: errDecryptStale}
	}
	data, err := rereadBound(ctx, job)
	if err != nil {
		return decryptDone{err: err}
	}
	defer wipeBytes(data)
	class := rnp.Inspect(data).Class
	if class != rnp.ClassClearSigned && class != rnp.ClassInlineSigned {
		return decryptDone{err: errDecryptStale}
	}
	sess, err := rnp.OpenOptionalPass(job.lib, nil)
	if err != nil {
		return decryptDone{err: err}
	}
	defer sess.Close()
	pub := loadDecryptPublic(ctx, job)
	defer wipeBytes(pub)
	if len(pub) > 0 {
		if _, err := sess.ImportKeys(ctx, pub); err != nil {
			return decryptDone{err: err}
		}
	}
	plain, err := sess.ExtractLiteral(ctx, data)
	if err != nil {
		wipeBytes(plain)
		return decryptDone{err: err}
	}
	res := rnp.AttemptResult{Plain: plain}
	done := finishPlain(ctx, job, s, res, "", "")
	done.extract = true
	done.sigs = 0
	done.verify = rnp.VerifyResult{}
	return done
}

func copyInspection(in rnp.Inspection) rnp.Inspection {
	in.NamedKeyIDs = append([]string(nil), in.NamedKeyIDs...)
	in.NamedFPs = append([]string(nil), in.NamedFPs...)
	return in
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
	if job.retry && job.unlockFP != "" {
		if _, ok := g.MemberByFP(job.unlockFP); !ok {
			return nil, nil, g, rnp.ErrDecryptMismatch
		}
		sec, err = sess.MailSecretOne(ctx, job.unlockFP)
	} else {
		sec, err = sess.MailSecretBytes(ctx, g.PrimaryFP)
	}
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
	s.mu.Lock()
	canceled := s.fileDec.canceled
	committed := s.fileDec.committed
	result := s.fileDec.result
	s.mu.Unlock()
	if canceled && !committed {
		ui.Text(c, s.tr("status.decrypt_canceled"))
	}
	if result.extract {
		ui.Text(c, s.tr("note.extract_unverified")).Bold()
	} else if result.kind == "key" {
		s.viewKeyResult(c, result)
	} else if result.kind == "pass" {
		ui.Text(c, s.tr("note.decrypt_pass_result"))
	}
	if !result.extract && result.hasVer && result.report != "" {
		ui.Text(c, result.report).Selectable()
	}
	ui.Text(c, s.tr("label.decrypt_result")).Bold()
	s.copyClearRow(c, &s.fileOutput, "btn.copy_result", nil)
	ui.TextArea(c, &s.fileOutput).Grow(1).MinHeight(160).Placeholder(s.tr("placeholder.result_output"))
}
