package main

import (
	"errors"
	"strings"
	"time"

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

func (s *uiState) viewIdentityNotes(c *ui.Context, k rnp.KeySummary) {
	if !isPrimaryRow(k) || k.HasSecret {
		return
	}
	s.ensureIdentityLoaded()
	t := c.Theme()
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
	ui.Text(c, s.tr("label.id_heading")).Bold()
	if s.idLoadErr != nil {
		ui.Text(c, s.identityErrText(s.idLoadErr)).FontSize(12).TextColor(t.Danger)
	}
	for _, uid := range live {
		ui.Text(c, uid).FontSize(12)
		ui.Text(c, s.tr("label.id_status")).FontSize(12).TextColor(t.TextMuted)
	}
	if len(stale) > 0 {
		ui.Text(c, s.tr("label.id_stale_heading")).FontSize(12).TextColor(t.TextMuted)
		for _, uid := range stale {
			ui.Text(c, uid).FontSize(12)
			ui.Text(c, s.tr("label.id_stale")).FontSize(12).TextColor(t.TextMuted)
		}
	}
	ui.Text(c, s.tr("hint.id_local_only")).FontSize(12).TextColor(t.TextMuted)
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
	})
}

func (s *uiState) closeIdentityWindow() {
	s.idChecked = false
	s.idStep = 0
	s.idErr = ""
	if s.idWin != nil && !s.idWin.IsDestroyed() {
		s.idWin.Close()
	}
}

func (s *uiState) prepareIdentity(k rnp.KeySummary, mode int) {
	s.ensureIdentityLoaded()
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

func (s *uiState) viewIdentity(c *ui.Context) {
	prepareSurface(c)
	t := c.Theme()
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
	ui.Column(c).Fill().Padding(12).Children(func() {
		rnpCard(c).Fill().Children(func() {
			ui.Scroll(c).Fill().Children(func() {
				ui.Column(c).Padding(16).Gap(8).Children(func() {
					ui.Text(c, title).FontSize(18).Bold()
					ui.Text(c, s.tr("hint.id_local_only")).FontSize(12).TextColor(t.TextMuted)
					if s.idLoadErr != nil {
						ui.Text(c, s.identityErrText(s.idLoadErr)).FontSize(12).TextColor(t.Danger)
					}
					if s.idMode == idModeCheck && s.idStep == 1 {
						s.viewIdentityConfirm(c)
					} else {
						s.viewIdentityPick(c)
					}
					if s.idErr != "" {
						ui.Text(c, s.idErr).TextColor(t.Danger)
					}
				})
			})
		})
	})
}

func (s *uiState) viewIdentityPick(c *ui.Context) {
	ui.Text(c, s.tr("label.id_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
	s.viewFingerprintBlock(c, s.idTarget)
	ui.Text(c, s.tr("label.cert_uids")).Bold()
	if len(s.idChoices) == 0 {
		ui.Text(c, s.tr("empty.id_uids")).FontSize(12).TextColor(c.Theme().TextMuted)
	}
	for i := range s.idChoices {
		ui.Checkbox(c, &s.idPick[i], s.idChoices[i].uid)
		if s.idChoices[i].stale {
			ui.Text(c, s.tr("label.id_stale")).FontSize(12).TextColor(c.Theme().TextMuted)
		}
	}
	ui.Row(c).Gap(8).Wrap().Children(func() {
		if s.idMode == idModeClear {
			if rnpPrimaryButton(c, s.tr("btn.id_clear_do")).Clicked() {
				s.submitIdentity()
			}
		} else if rnpPrimaryButton(c, s.tr("btn.id_review")).Clicked() {
			s.reviewIdentity()
		}
		if rnpButton(c, s.tr("btn.close")).Clicked() {
			s.closeIdentityWindow()
		}
	})
}

func (s *uiState) viewIdentityConfirm(c *ui.Context) {
	ui.Text(c, s.tr("label.id_fp")).FontSize(12).TextColor(c.Theme().TextMuted)
	s.viewFingerprintBlock(c, s.idTarget)
	ui.Text(c, s.tr("label.cert_selected_uids")).Bold()
	for _, uid := range selectedIdentityUIDs(s.idChoices, s.idPick) {
		ui.Text(c, uid)
	}
	ui.Checkbox(c, &s.idChecked, s.tr("check.id_compared"))
	ui.Row(c).Gap(8).Wrap().Children(func() {
		if rnpPrimaryButton(c, s.tr("btn.id_save")).Clicked() {
			s.submitIdentity()
		}
		if rnpButton(c, s.tr("btn.cert_back")).Clicked() {
			s.idStep = 0
			s.idChecked = false
			s.idErr = ""
		}
		if rnpButton(c, s.tr("btn.close")).Clicked() {
			s.closeIdentityWindow()
		}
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
	var (
		next identityBook
		err  error
	)
	if s.idMode == idModeClear {
		next, err = clearIdentityCheck(s.workspace, s.idTarget, selected)
	} else {
		if s.idStep != 1 || !s.idChecked {
			s.idErr = s.tr("err.id_need_check")
			return
		}
		next, err = confirmIdentityCheck(s.workspace, s.idTarget, selected, time.Now().Unix())
	}
	if err != nil {
		s.idErr = s.identityErrText(err)
		if errors.Is(err, errIdentityCorrupt) {
			s.idBook = identityBook{}
			s.idLoadErr = err
		}
		return
	}
	dir, derr := workspaceDir(s.workspace)
	if derr != nil {
		dir = strings.TrimSpace(s.workspace)
	}
	s.idBook = next
	s.idLoadErr = nil
	s.idDir = dir
	s.idLoaded = true
	s.idErr = ""
	s.closeIdentityWindow()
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
