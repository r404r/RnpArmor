package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const toastLifetime = 4 * time.Second

// flushPendingToasts moves queued notices into the window before the
// toast viewport for this frame is built.
func (s *uiState) flushPendingToasts() {
	c := ui.Current()
	if len(s.pendingToasts) == 0 {
		return
	}
	pending := s.pendingToasts
	s.pendingToasts = nil
	for _, ts := range pending {
		c.AddToast(ts)
	}
}

func (s *uiState) viewStatusBar() ui.Element {
	return ui.Row().Style(style.NoShrink(true), style.Padding(6, 12), style.Gap(12), style.Align(style.Center), style.Background(style.RGBA(255, 255, 255, 0.82)), style.BorderColor(style.Hex("#d8dfe9")), style.BorderWidth(1, 0, 0, 0)).
		Role(ui.RoleStatus).Children(func() {
		ui.Textf("librnp %s", s.version).Style(style.SingleLine(true), style.NoShrink(true), style.TextColor(style.Palette.TextMuted))
		shown := s.libPath
		if shown == "" {
			shown = "—"
		}
		tip := s.libPath
		if tip != "" {
			tip += "\n"
		}
		tip += s.tr("tip.copy_lib_path")
		path := ui.Text(shown).Style(style.Grow(1), style.Shrink(1), style.SingleLine(true)).Tooltip(tip)
		path.OnClick(func() {
			s.copyLibPath()
		})
		ui.Text(s.statusBarRight()).Style(style.SingleLine(true), style.NoShrink(true), style.TextColor(style.Palette.TextMuted))
	})
}

func (s *uiState) viewToastViewport() {
	ui.ToastViewportBase(func(viewport ui.Element) {
		viewport.Style(
			style.Position(style.Absolute),
			style.Bottom(44), style.Left(16), style.Right(16),
			style.Align(style.Center),
			style.Gap(8),
		)
	}, func(t ui.ToastParts) {
		g, fg, border := toastGlass(t.Type)
		t.Root.Style(
			style.Direction(style.Horizontal),
			style.Align(style.Center),
			style.Gap(12),
			style.Padding(10, 14),
			style.Radius(10),
			style.MaxWidth(520),
			style.BorderWidth(1),
			style.BorderColor(border),
			style.TextColor(fg),
			style.Shadow(style.BoxShadow{X: 0, Y: 8, Blur: 24, Spread: 0, Color: style.RGBA(15, 23, 42, 0.16)}),
		).Material(g)
		t.Root.Children(func() {
			ui.Column().Style(style.Shrink(1), style.Gap(2)).Children(func() {
				ui.Text(t.Title).Style(style.FontWeight(style.Bold), style.SingleLine(true))
				if t.Description != "" {
					ui.Text(t.Description).Style(style.FontSize(12))
				}
			})
			t.CloseButton().Label(s.tr("btn.close")).Children(func() {
				ui.Text("×").Style(style.TextColor(fg))
			})
		})
	})
}

func countPrimaryKeys(keys []rnp.KeySummary) int {
	n := 0
	for _, k := range keys {
		if isPrimaryRow(k) {
			n++
		}
	}
	return n
}

func formatPrimaryCount(lang Lang, n int) string {
	if lang == LangEN && n == 1 {
		return Tr(lang, "status.key_count_one")
	}
	return fmt.Sprintf(Tr(lang, "status.key_count_many"), n)
}

func (s *uiState) statusBarRight() string {
	return formatPrimaryCount(s.lang(), countPrimaryKeys(s.keys)) + "  ·  " + s.statusBarState()
}

func (s *uiState) statusBarState() string {
	if !s.busy {
		return s.tr("status.ready")
	}
	name := s.tr(s.statusKey)
	if name == "" || name == s.statusKey {
		return s.tr("state.busy")
	}
	return s.tr("state.busy") + " · " + name
}

func (s *uiState) copyLibPath() {
	s.copyTextAndToast(s.libPath, s.tr("toast.path_copied"))
}

func (s *uiState) copyFingerprintText(text string) {
	s.copyTextAndToast(text, s.tr("toast.fingerprint_copied"))
}

func (s *uiState) copyTextAndToast(text, title string) {
	go func() {
		err := mygo.Clipboard.Write(transfer.TextData(text))
		mygo.RunOnMain(func() {
			if err != nil {
				s.reportAsyncErr(err)
				return
			}
			s.enqueueToast(title, "", "success")
			s.invalidateAll()
		})
	}()
}

func (s *uiState) enqueueToast(title, desc, kind string) {
	s.enqueueToastFor(title, desc, kind, toastLifetime)
}

func (s *uiState) enqueueToastFor(title, desc, kind string, timeout time.Duration) {
	if timeout <= 0 {
		timeout = toastLifetime
	}
	s.toastSeq++
	s.pendingToasts = append(s.pendingToasts, ui.Toast{
		ID:          fmt.Sprintf("fb-%d", s.toastSeq),
		Title:       title,
		Description: desc,
		Type:        kind,
		Timeout:     timeout,
	})
}

func (s *uiState) showAlert(title, msg string) {
	s.alertOpen = true
	s.alertTitle = title
	s.alertMsg = msg
}

// noteActionFeedback applies scheme A after applyResult.
// A child-window failure stays on that window's inline error
// (newKeyErr, importErr, subErr, expiryErr, revokeErr, certErr). A main-window
// AlertDialog would open behind the child and pull focus off the field
// the user is correcting. Once that child is closed, the alert is the
// only place the error can be seen. Startup keyring load is silent.
func (s *uiState) noteActionFeedback(title string, out actionOutcome, silent bool) {
	if out.err != nil && !s.actionErrorVisible(title, out) {
		return
	}
	if out.err == nil && strings.TrimSpace(out.res.importNote) != "" {
		msg := s.safeNotice(out.res.importNote)
		s.lastErr = msg
		s.showAlert(s.tr("dlg.import_file"), msg)
		return
	}
	switch feedbackRoute(title, out.err != nil, silent, s.childOwnsError(title)) {
	case "none", "inline":
		return
	case "alert":
		if out.err != nil {
			s.showAlert(s.tr("alert.error"), s.safeNotice(s.tr(title)+": "+out.err.Error()))
			return
		}
		body := s.textOutput
		if title == "action.verify_file" {
			body = s.fileOutput
		}
		s.showAlert(s.tr(title), s.safeNotice(body))
	default:
		s.enqueueToast(s.tr(title), s.tr("toast.done"), "success")
	}
}

func feedbackRoute(title string, failed, silent, childOpen bool) string {
	if silent {
		return "none"
	}
	if failed {
		if childOpen && childActionTitle(title) {
			return "inline"
		}
		return "alert"
	}
	switch title {
	case "action.verify_text", "action.verify_file":
		return "alert"
	default:
		return "toast"
	}
}

// actionErrorVisible reports whether this call's error still belongs to
// the window that started it. A newer workspace or certify window does
// not show the older error.
func (s *uiState) actionErrorVisible(title string, out actionOutcome) bool {
	switch title {
	case "action.certify_uids", "action.export_certified_public":
		return s.certActionCurrent(out)
	case "action.preview_certs":
		return s.previewActionCurrent(out)
	case "action.merge_certs":
		return s.mergeActionCurrent(out)
	default:
		return true
	}
}

func childActionTitle(title string) bool {
	switch title {
	case "action.generate_key", "action.import_keys", "action.add_subkey", "action.set_key_expiry", "action.revoke_key", "action.certify_uids", "action.export_certified_public", "action.merge_certs":
		return true
	default:
		return false
	}
}

func (s *uiState) childOwnsError(title string) bool {
	if !childActionTitle(title) {
		return false
	}
	var w *mygo.Window
	switch title {
	case "action.generate_key":
		w = s.newKeyWin
	case "action.import_keys":
		w = s.importWin
	case "action.add_subkey":
		w = s.addSubWin
	case "action.set_key_expiry":
		w = s.expiryWin
	case "action.revoke_key":
		w = s.revokeWin
	case "action.certify_uids", "action.export_certified_public":
		w = s.certWin
	case "action.merge_certs":
		w = s.mergeWin
	}
	return w != nil && !w.IsDestroyed()
}

func (s *uiState) safeNotice(msg string) string {
	for _, sec := range []string{
		s.passphrase, s.pendingOpPass, s.opPass, s.newKeyPass, s.newKeyPass2, s.encPassword, s.encPassword2,
		s.fileEncPassword, s.fileEncPassword2, s.textSignPass,
		s.fileSignPass, s.subPass, s.expiryPass, s.revokePass, s.certPass,
	} {
		if len(sec) < 4 {
			continue
		}
		msg = strings.ReplaceAll(msg, sec, "••••")
	}
	for _, field := range []*mailPassphraseInput{&s.textDecryptPass, &s.fileDecryptPass, &s.textDec.unlockPass, &s.fileDec.unlockPass} {
		if len(field.bytes) < 4 {
			continue
		}
		msg = strings.ReplaceAll(msg, string(field.bytes), "••••")
	}
	if strings.Contains(msg, "BEGIN PGP PRIVATE") || strings.Contains(msg, "BEGIN PGP SECRET") {
		return s.tr("alert.redacted")
	}
	if len(msg) > 600 {
		msg = msg[:600]
	}
	return msg
}
