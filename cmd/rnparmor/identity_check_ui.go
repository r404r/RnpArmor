package main

import (
	"errors"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	idModeCheck = 0
	idModeClear = 1
)

type idChoice struct {
	uid   string
	stale bool
}

func (s *uiState) ensureIdentityLoaded() {
	dir, err := workspaceDir(s.workspace)
	if err != nil {
		if strings.TrimSpace(s.workspace) == "" {
			s.idBook = identityBook{}
			s.idLoadErr = nil
			s.idDir = ""
			s.idLoaded = true
			return
		}
		s.idBook = identityBook{}
		s.idLoadErr = err
		s.idDir = strings.TrimSpace(s.workspace)
		s.idLoaded = true
		return
	}
	if s.idLoaded && s.idDir == dir {
		return
	}
	book, lerr := loadIdentityBook(dir)
	s.idBook = book
	s.idLoadErr = lerr
	s.idDir = dir
	s.idLoaded = true
}

func (s *uiState) identityErrText(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errIdentityCorrupt) {
		return s.tr("err.id_corrupt")
	}
	return s.tr("err.id_save")
}

func (s *uiState) viewIdentityNotes(k rnp.KeySummary) {
	if !isPrimaryRow(k) || k.HasSecret {
		return
	}
	s.ensureIdentityLoaded()

	stale := s.idBook.staleUIDs(k.Fingerprint, k.UserIDs)
	var live []string
	for _, uid := range k.UserIDs {
		if uid != "" && s.idBook.checked(k.Fingerprint, uid) {
			live = append(live, uid)
		}
	}
	if s.idLoadErr == nil && len(live) == 0 && len(stale) == 0 {
		return
	}
	ui.Text(s.tr("label.id_heading")).Style(style.FontWeight(style.Bold))
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if s.idLoadErr != nil {
		ui.Text(s.identityErrText(s.idLoadErr)).Style(style.FontSize(12), style.TextColor(style.Palette.Danger))
	}
	for _, uid := range live {
		ui.Text(uid).Style(style.FontSize(12))
		ui.Text(s.tr("label.id_status")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	}
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if len(stale) > 0 {
		ui.Text(s.tr("label.id_stale_heading")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		for _, uid := range stale {
			ui.Text(uid).Style(style.FontSize(12))
			ui.Text(s.tr("label.id_stale")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		}
	}
	ui.Text(s.tr("hint.id_local_only")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
}

func (s *uiState) openIdentityWindow(k rnp.KeySummary, mode int) {
	if !isPrimaryRow(k) || k.HasSecret {
		return
	}
	s.prepareIdentity(k, mode)
	title := s.tr("title.id_check")
	if mode == idModeClear {
		title = s.tr("title.id_clear")
	}
	already := s.idWin != nil && !s.idWin.IsDestroyed()
	s.openChild(title, 640, 640, s.viewIdentity, &s.idWin)
	if s.idWin == nil || s.idWin.IsDestroyed() {
		s.idWorkspace = ""
		return
	}
	if already {
		s.idWin.SetTitle(title)
		return
	}
	s.idWin.OnClosed(func() {
		s.idChecked = false
		s.idStep = 0
		s.idErr = ""
		s.idWorkspace = ""
	})
}

func (s *uiState) closeIdentityWindow() {
	s.idChecked = false
	s.idStep = 0
	s.idErr = ""
	s.idWorkspace = ""
	if s.idWin != nil && !s.idWin.IsDestroyed() {
		s.idWin.Close()
	}
}

// noteIdentityWorkspaceSwitch closes an open check when the folder changes.
// The window is not modal, so a later submit must not write the old user IDs
// into the new folder. The alert is the only notice after the window closes.
func (s *uiState) noteIdentityWorkspaceSwitch(next string) {
	bound := strings.TrimSpace(s.idWorkspace)
	if bound == "" {
		return
	}
	nextDir, err := workspaceDir(next)
	if err == nil && nextDir == bound {
		return
	}
	s.showAlert(s.tr("alert.error"), s.tr("err.id_workspace_changed"))
	s.closeIdentityWindow()
}

func (s *uiState) prepareIdentity(k rnp.KeySummary, mode int) {
	s.ensureIdentityLoaded()
	dir, err := workspaceDir(s.workspace)
	if err != nil {
		dir = ""
	}
	s.idWorkspace = dir
	s.idMode = mode
	s.idTarget = k.Fingerprint
	s.idStep = 0
	s.idChecked = false
	s.idErr = ""
	seen := map[string]bool{}
	var choices []idChoice
	for _, uid := range k.UserIDs {
		if uid == "" || seen[uid] {
			continue
		}
		seen[uid] = true
		choices = append(choices, idChoice{uid: uid})
	}
	if mode == idModeClear {
		for _, uid := range s.idBook.staleUIDs(k.Fingerprint, k.UserIDs) {
			if uid == "" || seen[uid] {
				continue
			}
			seen[uid] = true
			choices = append(choices, idChoice{uid: uid, stale: true})
		}
	}
	s.idChoices = choices
	s.idPick = make([]bool, len(choices))
}

func (s *uiState) viewIdentity() {
	prepareSurface()

	if len(s.idPick) != len(s.idChoices) {
		s.idPick = make([]bool, len(s.idChoices))
	}
	if s.idMode != idModeClear {
		s.idMode = idModeCheck
	}
	if s.idMode == idModeCheck && s.idStep != 1 {
		s.idStep = 0
	}
	title := s.tr("title.id_check")
	if s.idMode == idModeClear {
		title = s.tr("title.id_clear")
	}
	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(12)).Children(func() {
		rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			ui.ScrollView().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
				ui.Column().Style(style.Padding(16), style.Gap(8)).Children(func() {
					ui.Text(title).Style(style.FontSize(18), style.FontWeight(style.Bold))
					ui.Text(s.tr("hint.id_local_only")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
					// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
					if s.idLoadErr != nil {
						ui.Text(s.identityErrText(s.idLoadErr)).Style(style.FontSize(12), style.TextColor(style.Palette.Danger))
					}
					if s.idMode == idModeCheck && s.idStep == 1 {
						s.viewIdentityConfirm()
					} else {
						s.viewIdentityPick()
					}
					// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
					if s.idErr != "" {
						ui.Text(s.idErr).Style(style.TextColor(style.Palette.Danger))
					}
				})
			})
		})
	})
}

func (s *uiState) viewIdentityPick() {
	ui.Text(s.tr("label.id_fp")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	s.viewFingerprintBlock(s.idTarget)
	ui.Text(s.tr("label.cert_uids")).Style(style.FontWeight(style.Bold))
	// TODO(mygo 1.0): this if runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	if len(s.idChoices) == 0 {
		ui.Text(s.tr("empty.id_uids")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	}
	// TODO(mygo 1.0): this loop runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	for i := range s.idChoices {
		// TODO(mygo 1.0): ui.Checkbox takes a signal in 1.0, not a pointer: keep s.idPick[i] in a *ui.Signal and pass it
		ui.Checkbox(s.bindBool(&s.idPick[i]), s.idChoices[i].uid)
		if s.idChoices[i].stale {
			ui.Text(s.tr("label.id_stale")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
		}
	}
	ui.Row().Style(style.Gap(8), style.Wrap(true)).Children(func() {
		if s.idMode == idModeClear {
			rnpPrimaryButton(s.tr("btn.id_clear_do")).OnClick(func() {
				s.submitIdentity()
			})
		} else {
			rnpPrimaryButton(s.tr("btn.id_review")).OnClick(func() {
				s.reviewIdentity()
				s.bumpUI()
			})
		}
		rnpButton(s.tr("btn.close")).OnClick(func() {
			s.closeIdentityWindow()
		})
	})
}

func (s *uiState) viewIdentityConfirm() {
	ui.Text(s.tr("label.id_fp")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
	s.viewFingerprintBlock(s.idTarget)
	ui.Text(s.tr("label.cert_selected_uids")).Style(style.FontWeight(style.Bold))
	// TODO(mygo 1.0): this loop runs once, as the view is made: if it depends on state, use ui.Show, ui.For or ui.Dynamic
	for _, uid := range selectedIdentityUIDs(s.idChoices, s.idPick) {
		ui.Text(uid)
	}
	// TODO(mygo 1.0): ui.Checkbox takes a signal in 1.0, not a pointer: keep s.idChecked in a *ui.Signal and pass it
	ui.Checkbox(s.bindBool(&s.idChecked), s.tr("check.id_compared"))
	ui.Row().Style(style.Gap(8), style.Wrap(true)).Children(func() {
		rnpPrimaryButton(s.tr("btn.id_save")).OnClick(func() {
			s.submitIdentity()
		})
		// TODO(mygo 1.0): this handler changes s.idStep, s.idChecked, s.idErr, which the view now reads once: keep it in a signal (ui.NewSignal) and give the elements showing it the signal or a function
		rnpButton(s.tr("btn.cert_back")).OnClick(func() {
			s.idStep = 0
			s.idChecked = false
			s.idErr = ""
			s.bumpUI()
		})
		rnpButton(s.tr("btn.close")).OnClick(func() {
			s.closeIdentityWindow()
		})
	})
}

func (s *uiState) reviewIdentity() {
	if len(selectedIdentityUIDs(s.idChoices, s.idPick)) == 0 {
		s.idErr = s.tr("err.id_no_uid")
		return
	}
	s.idErr = ""
	s.idChecked = false
	s.idStep = 1
}

func (s *uiState) submitIdentity() {
	selected := selectedIdentityUIDs(s.idChoices, s.idPick)
	if len(selected) == 0 {
		s.idErr = s.tr("err.id_no_uid")
		return
	}
	if s.idMode != idModeClear {
		if s.idStep != 1 || !s.idChecked {
			s.idErr = s.tr("err.id_need_check")
			return
		}
	}
	bound := strings.TrimSpace(s.idWorkspace)
	live, lerr := workspaceDir(s.workspace)
	if bound == "" || lerr != nil || live != bound {
		s.idErr = s.tr("err.id_workspace_changed")
		return
	}
	key, ok := s.identityTargetKey()
	if !ok {
		s.idErr = s.tr("err.id_target_gone")
		return
	}
	var (
		next identityBook
		err  error
	)
	if s.idMode == idModeClear {
		book, loadErr := loadIdentityBook(bound)
		if loadErr != nil {
			s.idErr = s.identityErrText(loadErr)
			if errors.Is(loadErr, errIdentityCorrupt) {
				s.idBook = identityBook{}
				s.idLoadErr = loadErr
			}
			return
		}
		if !identityClearUIDsOK(key, book, selected) {
			s.idErr = s.tr("err.id_uid_gone")
			return
		}
		next, err = clearIdentityCheck(bound, s.idTarget, selected)
	} else {
		if !identityUIDsCurrent(key, selected) {
			s.idErr = s.tr("err.id_uid_gone")
			return
		}
		next, err = confirmIdentityCheck(bound, s.idTarget, selected, time.Now().Unix())
	}
	if err != nil {
		s.idErr = s.identityErrText(err)
		if errors.Is(err, errIdentityCorrupt) {
			s.idBook = identityBook{}
			s.idLoadErr = err
		}
		return
	}
	s.idBook = next
	s.idLoadErr = nil
	s.idDir = bound
	s.idLoaded = true
	s.idErr = ""
	s.closeIdentityWindow()
}

func (s *uiState) identityTargetKey() (rnp.KeySummary, bool) {
	want := normFP(s.idTarget)
	if want == "" {
		return rnp.KeySummary{}, false
	}
	for _, k := range s.keys {
		if normFP(k.Fingerprint) != want || !isPrimaryRow(k) || k.HasSecret {
			continue
		}
		return k, true
	}
	return rnp.KeySummary{}, false
}

func identityUIDsCurrent(k rnp.KeySummary, selected []string) bool {
	have := map[string]bool{}
	for _, uid := range k.UserIDs {
		if uid != "" {
			have[uid] = true
		}
	}
	for _, uid := range selected {
		if uid == "" || !have[uid] {
			return false
		}
	}
	return len(selected) > 0
}

func identityClearUIDsOK(k rnp.KeySummary, book identityBook, selected []string) bool {
	have := map[string]bool{}
	for _, uid := range k.UserIDs {
		if uid != "" {
			have[uid] = true
		}
	}
	fp := normFP(k.Fingerprint)
	recorded := map[string]bool{}
	for _, rec := range book.Records {
		if rec.Fingerprint == fp && rec.UID != "" {
			recorded[rec.UID] = true
		}
	}
	for _, uid := range selected {
		if uid == "" || (!have[uid] && !recorded[uid]) {
			return false
		}
	}
	return len(selected) > 0
}

func selectedIdentityUIDs(choices []idChoice, picks []bool) []string {
	out := make([]string, 0, len(choices))
	seen := map[string]bool{}
	for i, choice := range choices {
		if choice.uid == "" || seen[choice.uid] {
			continue
		}
		if i < len(picks) && picks[i] {
			seen[choice.uid] = true
			out = append(out, choice.uid)
		}
	}
	return out
}
