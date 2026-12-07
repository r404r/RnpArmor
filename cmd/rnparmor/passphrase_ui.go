package main

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	guideURLEN = "https://github.com/r404r/RnpArmor/blob/main/docs/USER_GUIDE.md"
	guideURLZH = "https://github.com/r404r/RnpArmor/blob/main/docs/USER_GUIDE.zh-CN.md"
)

// pageGuideURL returns the GitHub guide URL for the whole guide or an HTML id.
// Japanese uses the English guide.
func pageGuideURL(lang Lang, anchor string) string {
	anchor = strings.TrimPrefix(strings.TrimSpace(anchor), "#")
	base := guideURLEN
	if lang == LangZH {
		base = guideURLZH
	}
	if anchor == "" {
		return base
	}
	return base + "#" + anchor
}

func (s *uiState) openUserGuide(anchor string) {
	url := pageGuideURL(s.lang(), anchor)
	go func() { _ = mygo.Shell.OpenExternal(url) }()
}

// pageHelpButton is the "?" for one user-guide anchor. Only Portable Keyring
// calls it today; later pages pass their own anchor.
func (s *uiState) pageHelpButton(anchor string) {
	btn := rnpButton("?").Tooltip(s.tr("tip.page_help"))
	btn.OnClick(func() {
		s.openUserGuide(anchor)
	})
}

func (s *uiState) opPassWindowOptions() mygo.WindowOptions {
	return s.ownedWindowOptions(s.tr("title.op_pass"), 480, 240, true, s.viewOpPass)
}

// askOpPassphrase opens one modal for this operation. Cancel does not call onOK.
// The typed value is not stored on the session or in the config.
func (s *uiState) askOpPassphrase(onOK func(string)) {
	s.opPass = ""
	s.opPassShow = false
	s.opPassErr = ""
	s.opPassFn = onOK
	if s.opPassWin != nil && !s.opPassWin.IsDestroyed() {
		s.opPassWin.Show()
		s.opPassWin.Focus()
		return
	}
	s.presentChild(s.opPassWindowOptions(), &s.opPassWin)
	if s.opPassWin != nil && !s.opPassWin.IsDestroyed() {
		s.opPassWin.OnClosed(func() {
			s.opPass = ""
			s.opPassShow = false
			s.opPassErr = ""
			s.opPassFn = nil
		})
	}
}

func (s *uiState) viewOpPass() {
	prepareSurface()

	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(16), style.Gap(10)).Children(func() {
		ui.Text(s.tr("title.op_pass")).Style(style.FontSize(16), style.FontWeight(style.Bold))
		s.passphraseRow(&s.opPass, &s.opPassShow, "")
		ui.Show(func() bool { return s.opPassErr != "" }, func() {
			ui.Text(func() string { return s.opPassErr }).Style(style.TextColor(style.Palette.Danger))
		})
		ui.Row().Style(style.Gap(8), style.Justify(style.End)).Children(func() {
			rnpPrimaryButton(s.tr("btn.ok")).OnClick(func() {
				s.acceptOpPass()
			})
			rnpButton(s.tr("btn.cancel")).OnClick(func() {
				s.cancelOpPass()
			})
		})
	})
}

func (s *uiState) acceptOpPass() {
	if strings.TrimSpace(s.opPass) == "" {
		s.opPassErr = s.tr("err.pass_empty")
		s.bumpUI()
		return
	}
	pass := s.opPass
	fn := s.opPassFn
	s.opPassFn = nil
	s.opPass = ""
	s.opPassShow = false
	s.opPassErr = ""
	if s.opPassWin != nil && !s.opPassWin.IsDestroyed() {
		s.opPassWin.Close()
	}
	if fn != nil {
		fn(pass)
	}
}

func (s *uiState) cancelOpPass() {
	s.opPassFn = nil
	s.opPass = ""
	s.opPassShow = false
	s.opPassErr = ""
	if s.opPassWin != nil && !s.opPassWin.IsDestroyed() {
		s.opPassWin.Close()
	}
}

func passFilled(v string) bool {
	return strings.TrimSpace(v) != ""
}

// blockedWithoutPass stops a protected secret operation that has no
// passphrase for this call. An unprotected secret is allowed through.
func blockedWithoutPass(protected bool, opPass, msg string) error {
	if protected && strings.TrimSpace(opPass) == "" {
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func (s *uiState) selectedSecretProtected() bool {
	return keyringSecretProtected(s.keys, s.selected)
}

func (s *uiState) anyLoadedSecretProtected() bool {
	for _, k := range s.keys {
		if secretOrSubProtected(k) {
			return true
		}
	}
	return false
}

func (s *uiState) signSecretProtected() bool {
	fp := strings.TrimSpace(s.textSigner)
	if fp == "" {
		fp = strings.TrimSpace(s.selected)
	}
	return fingerprintSecretProtected(s.keys, fp)
}

// keyringSecretProtected is true when copying or exporting fp would read a
// protected secret. A primary fingerprint includes its subkeys.
func keyringSecretProtected(keys []rnp.KeySummary, fp string) bool {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return false
	}
	for _, k := range keys {
		if fpEqualText(k.Fingerprint, fp) {
			return secretOrSubProtected(k)
		}
		for _, sub := range k.Subkeys {
			if fpEqualText(sub.Fingerprint, fp) {
				return sub.HasSecret && sub.IsProtected
			}
		}
	}
	return false
}

func secretOrSubProtected(k rnp.KeySummary) bool {
	if k.HasSecret && k.IsProtected {
		return true
	}
	for _, sub := range k.Subkeys {
		if sub.HasSecret && sub.IsProtected {
			return true
		}
	}
	return false
}

func fingerprintSecretProtected(keys []rnp.KeySummary, fp string) bool {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return false
	}
	for _, k := range keys {
		if fpEqualText(k.Fingerprint, fp) {
			return k.HasSecret && k.IsProtected
		}
		for _, sub := range k.Subkeys {
			if fpEqualText(sub.Fingerprint, fp) {
				return sub.HasSecret && sub.IsProtected
			}
		}
	}
	return false
}

// runWithSecretPass uses a passphrase the user already typed. When the field
// is empty and the secret is protected, it asks once and does not run on cancel.
func (s *uiState) runWithSecretPass(typed string, protected bool, title string, fn sessionAction) {
	if passFilled(typed) || !protected {
		s.pendingOpPass = typed
		s.run(title, fn)
		return
	}
	s.askOpPassphrase(func(pass string) {
		s.pendingOpPass = pass
		s.run(title, fn)
	})
}

func (s *uiState) finishEncrypt(file bool, title string, fn sessionAction) {
	if !s.encSign {
		s.run(title, fn)
		return
	}
	local := s.textSignPass
	if file {
		local = s.fileSignPass
	}
	if passFilled(local) || !s.signSecretProtected() {
		s.run(title, fn)
		return
	}
	s.askOpPassphrase(func(pass string) {
		s.pendingOpPass = pass
		s.run(title, fn)
	})
}

func (s *uiState) beginCopySecret() {
	if strings.TrimSpace(s.selected) == "" {
		s.lastErr = s.tr("err.no_key_selected")
		return
	}
	if !s.selectedSecretProtected() {
		s.run("action.copy_secret", s.copySecretKey)
		return
	}
	s.askOpPassphrase(func(pass string) {
		s.pendingOpPass = pass
		s.run("action.copy_secret", s.copySecretKey)
	})
}

func (s *uiState) beginProtectedExport(kind string) {
	if strings.TrimSpace(s.selected) == "" {
		s.lastErr = s.tr("err.no_key_selected")
		return
	}
	if !s.selectedSecretProtected() {
		s.exportArmored(kind, "")
		return
	}
	s.askOpPassphrase(func(pass string) {
		s.exportArmored(kind, pass)
	})
}
