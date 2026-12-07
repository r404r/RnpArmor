package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func (s *uiState) openKeyserverPublish() {
	if strings.TrimSpace(s.selected) == "" {
		s.ksErr = s.tr("err.no_key_selected")
		s.showAlert(s.tr("alert.error"), s.ksErr)
		return
	}
	s.ksErr = ""
	s.ksNote = ""
	s.openChild(s.tr("title.publish_key"), 560, 480, s.viewKeyserverPublish, &s.ksWin)
}

func (s *uiState) openKeyserverSearch() {
	s.ksErr = ""
	if s.ksSearchWin != nil && !s.ksSearchWin.IsDestroyed() {
		s.ksSearchWin.Show()
		s.ksSearchWin.Focus()
		return
	}
	s.presentChild(s.searchWindowOptions(), &s.ksSearchWin)
}

// searchWindowOptions is the keyserver search window. It is modal to the
// main window (a sheet on macOS). Other child windows stay non-modal.
func (s *uiState) searchWindowOptions() mygo.WindowOptions {
	return s.ownedWindowOptions(s.tr("title.search_keyserver"), 640, 520, true, s.viewKeyserverSearch)
}

func (s *uiState) closeKeyserverWindows() {
	s.ksToken = ""
	if s.ksWin != nil && !s.ksWin.IsDestroyed() {
		s.ksWin.Close()
	}
	if s.ksSearchWin != nil && !s.ksSearchWin.IsDestroyed() {
		s.ksSearchWin.Close()
	}
}

func (s *uiState) viewKeyserverPublish() {
	prepareSurface()

	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(12)).Children(func() {
		rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(16), style.Gap(8)).Children(func() {
			ui.Text(s.tr("title.publish_key")).Style(style.FontSize(18), style.FontWeight(style.Bold))
			s.keyserverPicker()
			if s.ksServer == ksIndexForServer(ksServerUbuntu) {
				ui.Text(s.tr("hint.ks_ubuntu")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
			}
			ui.Show(func() bool { return s.ksErr != "" }, func() {
				ui.Text(func() string { return s.ksErr }).Style(style.TextColor(style.Palette.Danger))
			})
			ui.Show(func() bool { return s.ksNote != "" }, func() {
				ui.Text(func() string { return s.ksNote }).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
			})
			for _, em := range s.ksEmails {
				ui.Textf("%s · %s", em.Email, s.ksStatusLabel(em.Status))
			}
			ui.Row().Style(style.Gap(8)).Children(func() {
				rnpPrimaryButton(s.tr("btn.publish_public")).OnClick(func() {
					s.publishSelected()
				})
				rnpButton(s.tr("btn.close")).OnClick(func() {
					s.ksToken = ""
					if s.ksWin != nil && !s.ksWin.IsDestroyed() {
						s.ksWin.Close()
					}
				})
			})
		})
	})
}

func (s *uiState) viewKeyserverSearch() {
	c := ui.Current()
	prepareSurface()
	t := c.Theme()
	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(12)).Children(func() {
		rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(16), style.Gap(8)).Children(func() {
			ui.Text(s.tr("title.search_keyserver")).Style(style.FontSize(18), style.FontWeight(style.Bold))
			s.keyserverPicker()
			ui.TextInput(s.bindStr(&s.ksQuery)).Placeholder(s.tr("placeholder.ks_query")).Style(style.MinHeight(72), style.MaxHeight(72))
			rnpPrimaryButton(s.tr("btn.ks_search")).Style(style.AlignSelf(style.Start)).OnClick(func() {
				s.searchSelectedServer()
			})
			ui.Show(func() bool { return s.ksErr != "" }, func() {
				ui.Text(func() string { return s.ksErr }).Style(style.TextColor(style.Palette.Danger))
			})
			s.keyserverResults(t)
			ui.Row().Style(style.Justify(style.End)).Children(func() {
				rnpButton(s.tr("btn.close")).OnClick(func() {
					if s.ksSearchWin != nil && !s.ksSearchWin.IsDestroyed() {
						s.ksSearchWin.Close()
					}
				})
			})
		})
	})
}

// keyserverResults is the framed, always-visible result area. Before a
// search the frame is empty under its title. A finished search with no
// hits, no error, and no busy flag shows the empty line inside the frame.
func (s *uiState) keyserverResults(t *ui.Theme) {
	ui.Column().Style(style.Grow(1), style.MinHeight(120), style.Radius(8), style.BorderWidth(1), style.BorderColor(style.Hex("#d8dfe9")), style.Padding(8), style.Gap(6)).Children(func() {
		ui.Text(s.tr("title.ks_results")).Style(style.FontSize(13), style.FontWeight(style.Bold))
		ui.ScrollView().Style(style.Grow(1), style.MinHeight(0)).Children(func() {
			if !s.ksSearched {
				return
			}
			if len(s.ksHits) == 0 && s.ksErr == "" && !s.ksBusy {
				ui.Text(s.tr("empty.ks_hits")).Style(style.TextColor(style.Palette.TextMuted))
				return
			}
			for i := range s.ksHits {
				hit := s.ksHits[i]
				idx := i
				ui.Column().Style(style.Gap(2), style.Padding(4, 0, 4, 0)).Children(func() {
					fp := hit.Fingerprint
					if fp == "" {
						fp = "—"
					}
					ui.Textf("%s: %s", s.tr("label.fingerprint"), fp)
					uid := strings.Join(hit.UIDs, "; ")
					if uid == "" {
						uid = "—"
					}
					ui.Textf("%s: %s", s.tr("label.ks_uid"), uid)
					algo := hit.Algorithm
					if algo == "" {
						algo = s.tr("label.ks_algo_unknown")
					}
					ui.Textf("%s: %s", s.tr("col.algorithm"), algo)
					label := s.tr("btn.ks_import")
					if hit.KeyText == "" {
						label = s.tr("btn.ks_download")
					}
					rnpButton(label).OnClick(func() {
						s.chooseKeyserverHit(idx)
					})
				})
			}
		})
	})
}

func (s *uiState) keyserverPicker() {
	labels := []string{ksServerOpenPGP, ksServerUbuntu}
	cur := labels[ksIndexForServer(ksServerByIndex(s.ksServer))]
	s.ksServer = ksIndexForServer(cur)
	picked := ui.NewSignal(cur)
	ui.Field(s.tr("label.ks_server"), func() {
		ui.Select(picked, labels).Style(style.Grow(1)).OnChange(func() {
			s.ksServer = ksIndexForServer(picked.Peek())
			s.bumpUI()
		})
	})
}

func (s *uiState) ksStatusLabel(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "unpublished":
		return s.tr("ks.status.unpublished")
	case "published":
		return s.tr("ks.status.published")
	case "pending":
		return s.tr("ks.status.pending")
	case "revoked":
		return s.tr("ks.status.revoked")
	default:
		if strings.TrimSpace(status) == "" {
			return s.tr("label.ks_algo_unknown")
		}
		return status
	}
}

func (s *uiState) explainKS(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, errKSNotFound):
		return s.tr("err.ks_not_found")
	case errors.Is(err, errKSRate):
		return s.tr("err.ks_rate")
	case errors.Is(err, errKSMaint):
		return s.tr("err.ks_maintenance")
	case errors.Is(err, errKSTooLarge):
		return s.tr("err.ks_too_large")
	case errors.Is(err, errKSSecret):
		return s.tr("err.ks_secret")
	case errors.Is(err, errKSNotPublic):
		return s.tr("err.ks_not_public")
	case errors.Is(err, errKSShortID):
		return s.tr("err.ks_short_id")
	case errors.Is(err, errKSBadQuery):
		return s.tr("err.ks_bad_query")
	case errors.Is(err, errKSInsecure), errors.Is(err, errKSRedirect):
		return s.tr("err.ks_insecure")
	case errors.Is(err, errKSNetwork), errors.Is(err, errKSStatus):
		return s.tr("err.ks_network")
	default:
		return s.safeNotice(err.Error())
	}
}

func (s *uiState) publishSelected() {
	if strings.TrimSpace(s.selected) == "" {
		s.ksErr = s.tr("err.no_key_selected")
		return
	}
	if s.ksBusy {
		return
	}
	s.mu.Lock()
	sessionBusy := s.busy
	s.mu.Unlock()
	if sessionBusy {
		s.ksErr = s.tr("state.busy")
		return
	}
	if ksServerByIndex(s.ksServer) == ksServerUbuntu {
		parent := s.ksWin
		if parent == nil || parent.IsDestroyed() {
			parent = s.mainWin
		}
		title := s.tr("dlg.ks_ubuntu_title")
		msg := s.tr("hint.ks_ubuntu")
		cont := s.tr("btn.publish_public")
		cancel := s.tr("btn.cancel")
		go func() {
			res, err := mygo.Dialog.Message(mygo.MessageOptions{
				Parent:             parent,
				Type:               mygo.MessageWarning,
				Title:              title,
				Message:            msg,
				Buttons:            []string{cont, cancel},
				CancelButton:       1,
				DestructiveButtons: []int{0},
			})
			if err != nil {
				s.reportAsyncErr(err)
				return
			}
			if !confirmButton(res.Button) {
				return
			}
			mygo.RunOnMain(func() { s.beginPublishExport() })
		}()
		return
	}
	s.beginPublishExport()
}

func (s *uiState) beginPublishExport() {
	s.ksBusy = true
	s.ksErr = ""
	s.ksNote = ""
	s.ksEmails = nil
	s.ksToken = ""
	s.run("action.publish_key", s.exportForPublish)
}

func (s *uiState) exportForPublish(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if sess == nil {
		return actionResult{}, errKSNetwork
	}
	return s.exportForPublishSession(ctx, in, sess.ExportKey)
}

func (s *uiState) exportForPublishSession(ctx context.Context, in actionInput, export func(context.Context, string, bool) (string, error)) (actionResult, error) {
	if strings.TrimSpace(in.selected) == "" {
		return actionResult{}, errKSBadQuery
	}
	armor, err := export(ctx, in.selected, false)
	if err != nil {
		return actionResult{}, err
	}
	if err := validatePublicArmor(armor); err != nil {
		return actionResult{}, err
	}
	return actionResult{
		hasKeyserverArmor: true,
		keyserverArmor:    armor,
		keyserverHost:     ksServerByIndex(in.ksServer),
		keyserverLocale:   string(LangByIndex(in.langIdx)),
	}, nil
}

func (s *uiState) uploadPublishedArmor(host, locale, armor string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := publishToKeyserver(ctx, nil, host, armor, locale)
		mygo.RunOnMain(func() {
			s.ksBusy = false
			s.ksToken = res.Token
			s.ksEmails = res.Emails
			if err != nil {
				s.ksErr = s.explainKS(err)
				s.ksNote = ""
			} else if host == ksServerUbuntu {
				s.ksErr = ""
				s.ksNote = s.tr("hint.ks_ubuntu_done")
			} else {
				s.ksErr = ""
				s.ksNote = s.tr("hint.ks_verify_email")
			}
			s.invalidateAll()
		})
	}()
}

func (s *uiState) searchSelectedServer() {
	if s.ksBusy {
		return
	}
	query := s.ksQuery
	if _, _, err := classifyKeyserverQuery(query); err != nil {
		s.ksErr = s.explainKS(err)
		s.ksHits = nil
		return
	}
	host := ksServerByIndex(s.ksServer)
	s.ksBusy = true
	s.ksErr = ""
	s.ksHits = nil
	s.ksSearched = false
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		hits, err := searchKeyserver(ctx, nil, host, query)
		mygo.RunOnMain(func() {
			s.ksBusy = false
			s.ksSearched = true
			if err != nil {
				s.ksErr = s.explainKS(err)
				s.ksHits = nil
			} else {
				s.ksErr = ""
				s.ksHits = hits
			}
			s.invalidateAll()
		})
	}()
}

func (s *uiState) chooseKeyserverHit(i int) {
	if s.ksBusy || i < 0 || i >= len(s.ksHits) {
		return
	}
	hit := s.ksHits[i]
	if hit.KeyText != "" {
		s.confirmKeyserverImport(hit)
		return
	}
	fp := hit.Fingerprint
	s.ksBusy = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		text, err := (&ksClient{}).downloadHKP(ctx, fp)
		mygo.RunOnMain(func() {
			s.ksBusy = false
			if err != nil {
				s.ksErr = s.explainKS(err)
				s.invalidateAll()
				return
			}
			got, derr := describePublicArmor(text)
			if derr != nil {
				s.ksErr = s.explainKS(derr)
				s.invalidateAll()
				return
			}
			if got.Fingerprint == "" {
				got.Fingerprint = hit.Fingerprint
			}
			if got.Algorithm == "" {
				got.Algorithm = hit.Algorithm
			}
			if len(got.UIDs) == 0 {
				got.UIDs = hit.UIDs
			}
			s.invalidateAll()
			s.confirmKeyserverImport(got)
		})
	}()
}

func (s *uiState) confirmKeyserverImport(hit ksHit) {
	parent := s.ksSearchWin
	if parent == nil || parent.IsDestroyed() {
		parent = s.mainWin
	}
	fp := hit.Fingerprint
	if fp == "" {
		fp = "—"
	}
	uid := strings.Join(hit.UIDs, "; ")
	if uid == "" {
		uid = "—"
	}
	algo := hit.Algorithm
	if algo == "" {
		algo = s.tr("label.ks_algo_unknown")
	}
	msg := s.tr("label.fingerprint") + ": " + fp + "\n" +
		s.tr("label.ks_uid") + ": " + uid + "\n" +
		s.tr("col.algorithm") + ": " + algo + "\n" +
		s.tr("hint.ks_no_trust")
	title := s.tr("dlg.ks_import_title")
	cont := s.tr("btn.ks_import")
	cancel := s.tr("btn.cancel")
	keytext := hit.KeyText
	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{
			Parent:       parent,
			Type:         mygo.MessageInfo,
			Title:        title,
			Message:      msg,
			Buttons:      []string{cont, cancel},
			CancelButton: 1,
		})
		if err != nil {
			s.reportAsyncErr(err)
			return
		}
		if !confirmButton(res.Button) {
			return
		}
		mygo.RunOnMain(func() {
			s.importBytes = []byte(keytext)
			s.run("action.import_keys", s.importKeyBytes)
		})
	}()
}
