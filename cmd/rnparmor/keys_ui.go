package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/assets/icons"
	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	keyFilterAll = iota
	keyFilterMine
	keyFilterPublic

	keyIDModeShort = 0
	keyIDModeFull  = 1

	keyListPanePadding = 6
	// windowContentPadding is the inset around the main window's pages.
	// The key list measures its pane from this, since that pane is what
	// Name / Email has to meet.
	windowContentPadding = 14
)

type keysLayout struct {
	pane, toolbar, fullToolbar, compactToolbar ui.Element
}

type keyToolbarAction struct {
	label string
	run   func()
}

func (s *uiState) keyToolbarActions() []keyToolbarAction {
	return []keyToolbarAction{
		{s.tr("btn.import_file"), s.chooseImportFile},
		{s.tr("btn.import_text"), s.openImportTextWindow},
		{s.tr("btn.merge_certs"), s.chooseCertFile},
		{s.tr("btn.refresh"), func() { s.run("action.list_keys", s.reloadKeys) }},
		{s.tr("btn.search_keyserver"), s.openKeyserverSearch},
	}
}

func keyToolbarMenu(m *ui.Menu, actions []keyToolbarAction) {
	for _, action := range actions {
		if m.Item(action.label).Chosen() {
			action.run()
		}
	}
}

func (s *uiState) buildKeyToolbar(c *ui.Context, row ui.Element, actions []keyToolbarAction, compact, measure bool) {
	row.Children(func() {
		if rnpPrimaryButton(c, s.tr("btn.new_key")).Clicked() && !measure {
			s.openNewKeyWindow()
		}
		if compact {
			s.menuBarButton(c, s.tr("btn.more_key_actions"), func(m *ui.Menu) {
				if !measure {
					keyToolbarMenu(m, actions)
				}
			})
			return
		}
		for _, action := range actions {
			if rnpButton(c, action.label).Clicked() && !measure {
				action.run()
			}
		}
	})
}

func (s *uiState) viewKeys(c *ui.Context) keysLayout {
	t := c.Theme()
	s.ensureKeyTable()
	var layout keysLayout
	workspace := ui.Column(c).Gap(8).Grow(1).MinHeight(0)
	if _, height := c.Size(); height*c.Zoom() < float32(s.keyWindowMinHeight) {
		// A small screen or an extreme text size can still exceed the
		// available space. Keep the Keys controls out of the status bar.
		workspace.Clip()
	}
	workspace.Children(func() {
		ui.Column(c).Gap(8).Shrink(0).Children(func() {
			actions := s.keyToolbarActions()
			row := func() ui.Element { return ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center) }
			measure := func() ui.Element {
				return row().Absolute().Top(0).Left(0).Right(0).Invisible()
			}
			layout.toolbar = row()
			s.buildKeyToolbar(c, layout.toolbar, actions, s.keyToolbarCompact, false)
			// Both measurements use this frame's width and font. Neither
			// can affect layout, take focus, or run a command.
			layout.fullToolbar, layout.compactToolbar = measure(), measure()
			s.buildKeyToolbar(c, layout.fullToolbar, actions, false, true)
			s.buildKeyToolbar(c, layout.compactToolbar, actions, true, true)
			s.workspaceChooser(c)
		})
		ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Shrink(0).Children(func() {
			s.viewKeyScope(c)
			ui.Segmented(c, &s.keyIDMode, s.tr("seg.id16"), s.tr("seg.fp40"))
			ui.SearchField(c, &s.keySearch).Placeholder(s.tr("placeholder.search")).Grow(1).MinWidth(225)
		})

		primaries := filterPrimaryKeys(s.keys, s.keyFilter, s.keySearch)
		if s.keyTable.Sort != nil {
			sortKeyRows(primaries, *s.keyTable.Sort, s.keyIDMode)
		}
		collapsed := s.effectiveKeyFolds(primaries)
		rows := buildKeyTableRows(primaries, collapsed)
		s.bindKeyTable(rows, collapsed)
		if c.Preferences().TextScale > 1.25 {
			// At larger text sizes, keep a line of the active font inside the
			// table's fixed-height rows, including CJK glyphs and the outline.
			_, line := c.MeasureText(0, ui.Span{Text: s.tr("badge.secret")})
			s.keyTable.RowHeight = max(s.keyTable.RowHeight, float32(math.Ceil(float64(line)))+4)
		}
		detailIdx := -1
		for i := range primaries {
			if s.selected != "" && primaries[i].Fingerprint == s.selected {
				detailIdx = i
				break
			}
		}
		titleKey, idWidth := idColumnSpec(s.keyIDMode)
		statusWidth := float32(78)
		if s.keyIDMode == keyIDModeShort {
			statusWidth = 86 // Room for the bold status and selection edge.
		}
		typeWidth := float32(120) + max(0, c.Preferences().TextScale-1)*64
		cols := []ui.TableColumn{
			{Title: s.tr("col.type"), ID: "type", Width: typeWidth, MinWidth: 100, Sortable: true},
			{Title: s.tr("col.name"), ID: "name", Width: 170, MinWidth: 120, Sortable: true},
			{Title: s.tr(titleKey), ID: "id", Width: idWidth, MinWidth: 120, Sortable: true},
			s.sizeKeyAlgorithmColumn(c, rows),
			{Title: s.tr("col.status"), ID: "status", Width: statusWidth, MinWidth: 68, Sortable: true},
		}
		layout.pane = ui.SplitPercent(c, &s.keySplitPct, func() {
			rnpCard(c).Fill().Padding(keyListPanePadding).Children(func() {
				if len(rows) == 0 {
					key := "empty.keys"
					if strings.TrimSpace(s.keySearch) != "" || s.keyFilter != keyFilterAll {
						key = "empty.search"
					}
					ui.Text(c, s.tr(key)).TextColor(t.TextMuted).Padding(8, 0, 8, 0)
					return
				}
				s.viewKeyTable(c, cols, rows, collapsed)
			})
		}, func() {
			rnpCard(c).Fill().Children(func() {
				s.viewKeyDetail(c, primaries, detailIdx)
			})
		}).Grow(1).MinHeight(0)
	})
	return layout
}

func (s *uiState) updateKeysLayout(c *ui.Context, shell ui.Element, layout keysLayout, statusBar ui.Element, bottomPadding float32) {
	keys := s.tab == 0
	// Allow one full native table row, the header, and its overlay scrollbar.
	paneMin := 2*(keyListPanePadding+1) + c.Theme().Space(8) + 1 + s.keyTable.RowHeight + 8
	viewWidth, viewHeight := c.Size()
	zoom := c.Zoom()
	shell.DrawOver(func(_ *ui.Painter, _ ui.Rect) {
		height := 0
		if keys {
			shown := layout.toolbar.LayoutBounds().H
			full, compact := layout.fullToolbar.LayoutBounds().H, layout.compactToolbar.LayoutBounds().H
			top, status := layout.pane.LayoutBounds().Y, statusBar.LayoutBounds().H
			if shown <= 0 || full <= 0 || compact <= 0 || top <= 0 || status <= 0 {
				return
			}
			fixed := top - shown + paneMin + bottomPadding + status
			fullHeight := float32(math.Ceil(float64((fixed + full) * zoom)))
			useCompact := viewHeight*zoom < fullHeight
			if useCompact != s.keyToolbarCompact {
				s.keyToolbarCompact = useCompact
				c.AnimationFrame()
			}
			// The native minimum must let a person resize through the
			// breakpoint and still leave space for the compact layout.
			height = int(math.Ceil(float64((fixed + min(full, compact)) * zoom)))
		}
		if s.mainWin == nil || height == s.keyWindowMinHeight {
			return
		}
		s.keyWindowMinHeight = height
		window := s.mainWin
		// Apply the native geometry after this frame has finished painting.
		go mygo.RunOnMain(func() {
			if window.IsDestroyed() || height != s.keyWindowMinHeight {
				return
			}
			if height == 0 {
				window.SetMinimumSize(0, 0)
				return
			}
			frame, client := window.Bounds(), window.ContentBounds()
			decoration := max(0, frame.Height-client.Height)
			work := mygo.Screen.DisplayMatching(frame).WorkArea
			clientHeight := height
			if work.Height > decoration {
				clientHeight = min(clientHeight, work.Height-decoration)
			}
			frameHeight := clientHeight
			if runtime.GOOS != "linux" {
				// GTK sizes the client. Win32 and AppKit size the frame.
				frameHeight += decoration
			}
			window.SetMinimumSize(0, frameHeight)
			if clientHeight < height {
				window.Invalidate() // Clip the unfitted controls on the next frame.
			}
			if clientHeight <= client.Height {
				return
			}
			// Let the window manager finish any resize already in flight.
			// Only repair a still-short window for the width we measured.
			time.AfterFunc(120*time.Millisecond, func() {
				mygo.RunOnMain(func() {
					if window.IsDestroyed() || s.tab != 0 || s.keyWindowMinHeight != height ||
						window.IsMaximized() || window.IsFullScreen() {
						return
					}
					now := window.ContentBounds()
					if now.Width != client.Width || now.Height != client.Height ||
						math.Abs(float64(float32(now.Width)-viewWidth*zoom)) > 1 {
						return
					}
					frame := window.Bounds()
					if work.Height > decoration {
						y := max(work.Y, min(frame.Y, work.Y+work.Height-clientHeight-decoration))
						now.Y += y - frame.Y
					}
					now.Height = clientHeight
					window.SetContentBounds(now)
				})
			})
		})
	})
}

func (s *uiState) viewKeyDetail(c *ui.Context, rows []rnp.KeySummary, idx int) {
	if idx < 0 || idx >= len(rows) {
		ui.Text(c, s.tr("empty.select")).TextColor(c.Theme().TextMuted).Margin(8)
		return
	}
	t := c.Theme()
	k := rows[idx]
	ui.Scroll(c).Grow(1).MinHeight(0).Children(func() {
		ui.Column(c).Padding(8).Gap(8).Children(func() {
			ui.Text(c, k.PrimaryUID).Bold()
			if d := s.keyDisplay[k.Fingerprint]; d.Curve != "" && d.EncryptionCurve != "" {
				ui.Textf(c, "%s: %s + %s", s.tr("label.key_combination"), d.Curve, d.EncryptionCurve)
			}
			ui.Row(c).Gap(6).Children(func() {
				if k.HasSecret {
					ui.Badge(c, s.tr("badge.secret_public"))
					if !k.IsProtected {
						ui.Badge(c, s.tr("badge.unprotected"))
					}
				} else {
					ui.Badge(c, s.tr("badge.public"))
				}
				ui.Badge(c, s.tr("badge."+keyStatusCode(k, time.Now().UTC())))
				if k.CanCertify {
					ui.Badge(c, s.tr("badge.certify"))
				}
				if k.CanSign {
					ui.Badge(c, s.tr("badge.sign"))
				}
				if k.CanEncrypt {
					ui.Badge(c, s.tr("badge.encrypt"))
				}
				if k.CanAuth {
					ui.Badge(c, s.tr("badge.auth"))
				}
			})
			grouped := groupFingerprint(k.Fingerprint)
			ui.Text(c, s.tr("label.fingerprint")).FontSize(12).TextColor(t.TextMuted)
			ui.Text(c, grouped)
			if rnpButton(c, s.tr("btn.copy_fingerprint")).Clicked() {
				s.copyFingerprintText(grouped)
			}
			ui.Textf(c, "%s: %s", s.tr("label.key_id"), keyIDText(k.Fingerprint, k.KeyID, keyIDModeShort))
			ui.Textf(c, "%s: %s", s.tr("col.algorithm"), s.keyAlgorithmText(k))
			ui.Textf(c, "%s: %s", s.tr("label.created"), formatKeyDate(uint64(k.CreatedUnix), s.tr("label.never")))
			ui.Textf(c, "%s: %s", s.tr("label.expires"), formatKeyDate(k.ExpiresUnix, s.tr("label.never")))

			ui.Row(c).Gap(8).AlignItems(ui.Center).Padding(8, 0, 0, 0).Children(func() {
				ui.Text(c, s.tr("label.subkeys")).Bold()
				if k.HasSecret {
					if rnpButton(c, s.tr("btn.add_subkey")).Clicked() {
						s.openAddSubkeyWindow()
					}
				}
			})
			if len(k.Subkeys) == 0 {
				ui.Text(c, s.tr("empty.subkeys")).FontSize(12).TextColor(t.TextMuted)
			}
			for _, sub := range k.Subkeys {
				s.viewSubkeyCard(c, k.HasSecret, sub)
			}

			s.viewCertifications(c, k)
			s.viewIdentityNotes(c, k)

			ui.Row(c).Gap(8).Wrap().Padding(8, 0, 0, 0).Children(func() {
				if rnpButton(c, s.tr("btn.copy_public")).Clicked() {
					s.run("action.copy_public", s.copyPublicKey)
				}
				if rnpButton(c, s.tr("btn.export_public_asc")).Clicked() {
					s.exportArmored("public", "")
				}
				if rnpButton(c, s.tr("btn.publish_public")).Clicked() {
					s.openKeyserverPublish()
				}
				if isPrimaryRow(k) && !k.HasSecret {
					if rnpButton(c, s.tr("btn.certify_uids")).Clicked() {
						s.openCertifyWindow(k)
					}
					if rnpButton(c, s.tr("btn.id_check")).Clicked() {
						s.openIdentityWindow(k, idModeCheck)
					}
					if rnpButton(c, s.tr("btn.id_clear")).Clicked() {
						s.openIdentityWindow(k, idModeClear)
					}
				}
			})
			if k.HasSecret {
				ui.Row(c).Gap(8).Wrap().Children(func() {
					if rnpButton(c, s.tr("btn.export_secret_asc")).Clicked() {
						s.beginProtectedExport("secret")
					}
					if rnpButton(c, s.tr("btn.copy_secret")).Clicked() {
						s.beginCopySecret()
					}
					if rnpButton(c, s.tr("btn.revocation")).Clicked() {
						s.beginProtectedExport("revocation")
					}
				})
			}
			if rnpDangerButton(c, s.tr("btn.delete_key_ellipsis")).Clicked() {
				s.confirmDelete()
			}

			ui.Collapsible(c, s.tr("label.raw_json"), &s.keyJSONOpen, func() {
				if rnpButton(c, s.tr("btn.load_json")).Clicked() {
					s.run("action.key_json", s.loadKeyJSON)
				}
				ui.TextArea(c, &s.keyJSON).Height(160).Placeholder(s.tr("placeholder.key_output"))
			})
		})
	})
}

func (s *uiState) workspaceChooser(c *ui.Context) {
	path := s.workspace
	ui.Row(c).Gap(8).Grow(1).Children(func() {
		ui.TextInput(c, &path).ReadOnly(true).Grow(1)
		if rnpButton(c, s.tr("btn.choose_folder")).Clicked() {
			s.chooseWorkspace()
		}
	})
}

func (s *uiState) chooseWorkspace() {
	parent := s.mainWin
	def := s.workspace
	title := s.tr("dlg.choose_folder")
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:            parent,
			Title:             title,
			DefaultPath:       def,
			Directory:         true,
			CreateDirectories: true,
		})
		if err != nil {
			s.reportAsyncErr(err)
			return
		}
		if len(paths) == 0 || strings.TrimSpace(paths[0]) == "" {
			return
		}
		dir := paths[0]
		if abs, aerr := normalizeWorkspace(dir); aerr == nil {
			dir = abs
		}
		mygo.RunOnMain(func() {
			if !s.adoptWorkspace(dir) {
				return
			}
			s.noteIdentityWorkspaceSwitch(dir)
			if usableSavedWorkspace(dir) {
				s.savedWorkspace = strings.TrimSpace(dir)
				s.keepWorkspace = true
				s.savePreferences()
			}
			s.run("action.list_keys", s.reloadKeys)
		})
	}()
}

// importFile is one key file chosen for this batch. Name is the base name
// shown if the file is skipped. Data is wiped after the attempt.
type importFile struct {
	Name string
	Data []byte
}

// keyImportDialogOptions is the keyring Import File picker.
// Multiple is MyGo's existing flag. GTK, AppKit, and the Windows
// IFileOpenDialog already honor it. One selected file still imports.
// The mail public-key check keeps its own single-file dialog.
func keyImportDialogOptions(parent *mygo.Window, title string) mygo.OpenDialogOptions {
	return mygo.OpenDialogOptions{
		Parent:   parent,
		Title:    title,
		Multiple: true,
		Filters: []mygo.FileFilter{{
			Name:       "OpenPGP",
			Extensions: []string{"asc", "pgp", "gpg", "key"},
		}},
	}
}

func (s *uiState) chooseImportFile() {
	parent := s.mainWin
	title := s.tr("dlg.import_file")
	captured := s.workspace
	capturedGen := s.wsGen
	go func() {
		paths, err := mygo.Dialog.Open(keyImportDialogOptions(parent, title))
		if err != nil {
			s.reportAsyncErr(err)
			return
		}
		files, rerr := readImportFiles(paths)
		if rerr != nil {
			wipeImportFiles(files)
			s.reportAsyncErr(rerr)
			return
		}
		if len(files) == 0 {
			return
		}
		mygo.RunOnMain(func() {
			if !importWorkspaceCurrent(captured, capturedGen, s.workspace, s.wsGen) {
				wipeImportFiles(files)
				s.reportAsyncErr(errors.New(s.tr("err.import_workspace")))
				return
			}
			s.importFiles = files
			s.run("action.import_keys", s.importKeyBytes)
		})
	}()
}

// importWorkspaceCurrent reports whether the folder captured when the
// files were chosen is still the folder this import may write.
func importWorkspaceCurrent(captured string, capturedGen uint64, current string, currentGen uint64) bool {
	return strings.TrimSpace(captured) == strings.TrimSpace(current) && capturedGen == currentGen
}

// readImportFiles loads each chosen path once. An empty selection is cancel
// and returns no files and no error. An empty file is kept so the import can
// skip it by name. Any other read error drops the bytes already read.
// Reading uses the existing regular-file helper, so a symlink or other
// special file is not followed and a file past the input limit is refused.
func readImportFiles(paths []string) ([]importFile, error) {
	var out []importFile
	seen := map[string]bool{}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		abs, err := filepath.Abs(clean)
		if err != nil {
			wipeImportFiles(out)
			return nil, err
		}
		b, err := rnp.ReadRegularFile(abs)
		if err != nil {
			if errors.Is(err, rnp.ErrEmpty) {
				out = append(out, importFile{Name: filepath.Base(abs)})
				continue
			}
			wipeImportFiles(out)
			return nil, err
		}
		out = append(out, importFile{Name: filepath.Base(abs), Data: b})
	}
	return out, nil
}

func wipeImportFiles(files []importFile) {
	for i := range files {
		wipeBytes(files[i].Data)
		files[i].Data = nil
	}
}

func importFileLabel(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == ".." || strings.Contains(strings.ToUpper(base), "BEGIN PGP") {
		return "file"
	}
	return base
}

func (s *uiState) exportArmored(kind, pass string) {
	if strings.TrimSpace(s.selected) == "" {
		s.lastErr = s.tr("err.no_key_selected")
		return
	}
	parent := s.mainWin
	fp := strings.TrimSpace(s.selected)
	titleKey := "dlg.export_public"
	suffix := ".asc"
	if kind == "secret" {
		titleKey = "dlg.export_secret"
	}
	if kind == "revocation" {
		titleKey = "dlg.export_revocation"
		suffix = ".rev.asc"
	}
	title := s.tr(titleKey)
	risk := s.tr("hint.secret_export")
	cont := s.tr("btn.export_secret_asc")
	cancel := s.tr("btn.cancel")
	base := fp
	if len(base) > 16 {
		base = base[len(base)-16:]
	}
	def := filepath.Join(s.workspace, base+suffix)
	go func() {
		if kind == "secret" {
			res, err := mygo.Dialog.Message(mygo.MessageOptions{
				Parent:             parent,
				Type:               mygo.MessageWarning,
				Title:              title,
				Message:            risk,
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
		}
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:      parent,
			Title:       title,
			DefaultPath: def,
			Filters:     []mygo.FileFilter{{Name: "ASCII Armor", Extensions: []string{"asc"}}},
		})
		if err != nil {
			s.reportAsyncErr(err)
			return
		}
		if strings.TrimSpace(path) == "" {
			return
		}
		mygo.RunOnMain(func() {
			if pass != "" {
				s.pendingOpPass = pass
			}
			s.exportPath = path
			s.exportKind = kind
			switch kind {
			case "secret":
				s.run("action.export_secret_file", s.exportSecretFile)
			case "revocation":
				s.run("action.export_revocation", s.exportRevocation)
			default:
				s.run("action.export_public_file", s.exportPublicFile)
			}
		})
	}()
}

func (s *uiState) confirmDelete() {
	if strings.TrimSpace(s.selected) == "" {
		s.lastErr = s.tr("err.no_key_selected")
		return
	}
	parent := s.mainWin
	fp := strings.TrimSpace(s.selected)
	hasSecret := false
	for _, k := range s.keys {
		if k.Fingerprint == fp && k.HasSecret {
			hasSecret = true
			break
		}
	}
	title := s.tr("dlg.delete_title")
	msg := s.tr(deleteWarningKey(hasSecret))
	del := s.tr("btn.delete")
	cancel := s.tr("btn.cancel")
	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{
			Parent:             parent,
			Type:               mygo.MessageWarning,
			Title:              title,
			Message:            msg,
			Detail:             fp,
			Buttons:            []string{del, cancel},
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
		mygo.RunOnMain(func() {
			s.run("action.delete_key", s.deleteKey)
		})
	}()
}

func (s *uiState) reportAsyncErr(err error) {
	if err == nil {
		return
	}
	mygo.RunOnMain(func() {
		msg := s.safeNotice(err.Error())
		s.lastErr = msg
		s.statusDone = false
		s.showAlert(s.tr("alert.error"), msg)
		s.invalidateAll()
	})
}

func (s *uiState) openNewKeyWindow() {
	s.resetNewKeyPassUI()
	already := s.newKeyWin != nil && !s.newKeyWin.IsDestroyed()
	w, h := newKeyWindowSize()
	s.openChild(s.tr("title.new_key"), w, h, s.viewNewKey, &s.newKeyWin)
	if !already && s.newKeyWin != nil && !s.newKeyWin.IsDestroyed() {
		s.newKeyWin.OnClosed(func() {
			s.resetNewKeyPassUI()
		})
	}
}

func (s *uiState) openImportTextWindow() {
	s.openChild(s.tr("title.import_text"), 560, 420, s.viewImportText, &s.importWin)
}

// childWindowOptions is what openChild uses for every shared child
// window. Modal stays false. The keyserver search window does not use it.
func (s *uiState) childWindowOptions(title string, width, height int, content func(*ui.Context)) mygo.WindowOptions {
	return s.ownedWindowOptions(title, width, height, false, content)
}

// ownedWindowOptions builds a child of the main window. modal is true for
// the keyserver search window and the one-shot secret-key passphrase window.
func (s *uiState) ownedWindowOptions(title string, width, height int, modal bool, content func(*ui.Context)) mygo.WindowOptions {
	opts := mygo.WindowOptions{
		Title:   title,
		Width:   width,
		Height:  height,
		Modal:   modal,
		Content: ui.View(content),
	}
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		opts.Parent = s.mainWin
	}
	return opts
}

func (s *uiState) openChild(title string, width, height int, content func(*ui.Context), slot **mygo.Window) {
	if *slot != nil && !(*slot).IsDestroyed() {
		(*slot).Show()
		(*slot).Focus()
		return
	}
	s.presentChild(s.childWindowOptions(title, width, height, content), slot)
}

func (s *uiState) presentChild(opts mygo.WindowOptions, slot **mygo.Window) {
	win := mygo.NewWindow(opts)
	if err := win.SetIcon(icons.AppIconPNG); err != nil {
		log.Printf("child icon: %v", err)
	}
	if runtime.GOOS != "darwin" {
		win.SetMenu(nil)
	}
	win.OnClosed(func() {
		if slot == &s.ksWin {
			s.ksToken = ""
		}
		if *slot == win {
			*slot = nil
		}
		s.invalidateAll()
	})
	*slot = win
}

func (s *uiState) closeNewKeyWindow() {
	s.resetNewKeyPassUI()
	if s.newKeyWin != nil && !s.newKeyWin.IsDestroyed() {
		s.newKeyWin.Close()
	}
}

// resetNewKeyPassUI hides both passphrases, clears the inline error, and
// drops the submit-check flag. Open, close, and a successful generate call it.
func (s *uiState) resetNewKeyPassUI() {
	s.newKeyShowPass = false
	s.newKeyShowPass2 = false
	s.newKeyErr = ""
	s.newKeyChecked = false
}

func (s *uiState) closeImportWindow() {
	if s.importWin != nil && !s.importWin.IsDestroyed() {
		s.importWin.Close()
	}
}

func (s *uiState) viewImportText(c *ui.Context) {
	prepareSurface(c)
	t := c.Theme()
	ui.Column(c).Fill().Padding(12).Children(func() {
		rnpCard(c).Fill().Padding(16).Gap(8).Children(func() {
			ui.Text(c, s.tr("title.import_text")).FontSize(18).Bold()
			ui.TextArea(c, &s.importText).Height(220).Placeholder(s.tr("placeholder.import_text"))
			if s.importErr != "" {
				ui.Text(c, s.importErr).TextColor(t.Danger)
			}
			ui.Row(c).Gap(8).Children(func() {
				if rnpButton(c, s.tr("btn.paste_clipboard")).Clicked() {
					b, err := mygo.Clipboard.ReadFormat(transfer.Text)
					if err != nil {
						s.importErr = err.Error()
						return
					}
					s.importText = string(b)
					s.importErr = ""
				}
				if rnpPrimaryButton(c, s.tr("btn.import")).Clicked() {
					if strings.TrimSpace(s.importText) == "" {
						s.importErr = s.tr("err.import_empty")
						return
					}
					s.importErr = ""
					s.importBytes = []byte(s.importText)
					s.closeImportOnSuccess = true
					s.run("action.import_keys", s.importKeyBytes)
				}
				if rnpButton(c, s.tr("btn.close")).Clicked() {
					s.closeImportWindow()
				}
			})
		})
	})
}

func (s *uiState) ensureKeyTable() {
	if s.keyTable.Selected == nil || s.keyTable.Sort == nil {
		s.keySel = -1
		s.keyTable.Selected = &s.keySel
		s.keyTable.Sort = &s.keySort
	}
	s.keyTable.RowHeight = 34
	if s.keySplitPct <= 0 {
		s.keySplitPct = 58
	}
}

func (s *uiState) bindKeyTable(rows []keyTableRow, collapsed map[string]bool) {
	s.ensureKeyTable()
	if keyCollapsed(collapsed, s.selected) {
		s.selectedSubkey = ""
	}
	sort := ui.SortOrder{}
	if s.keyTable.Sort != nil {
		sort = *s.keyTable.Sort
	}
	sig := fmt.Sprintf("%d\x00%s\x00%s\x00%t\x00%s", s.keyFilter, s.keySearch, sort.Column, sort.Descending, collapseSig(collapsed))
	picked := -1
	if s.keyTable.Selected != nil {
		picked = *s.keyTable.Selected
	}
	if s.selected == s.shownSelected && s.selectedSubkey == s.shownSubkey && sig == s.shownSig && picked >= 0 && picked < len(rows) {
		primary, sub := selectionForTableRow(rows[picked])
		if primary != s.selected || sub != s.selectedSubkey {
			s.selected = primary
			s.selectedSubkey = sub
		}
	}
	idx := -1
	for i := range rows {
		if s.selectedSubkey != "" {
			if rows[i].Sub && rows[i].Key.Fingerprint == s.selectedSubkey && rows[i].PrimaryFP == s.selected {
				idx = i
				break
			}
			continue
		}
		if !rows[i].Sub && rows[i].Key.Fingerprint == s.selected {
			idx = i
			break
		}
	}
	if s.keyTable.Selected != nil {
		*s.keyTable.Selected = idx
	}
	s.shownSelected = s.selected
	s.shownSubkey = s.selectedSubkey
	s.shownSig = sig
	s.keyTable.Key = func(i int) any {
		if i < 0 || i >= len(rows) {
			return i
		}
		if rows[i].Sub {
			return "s:" + rows[i].Key.Fingerprint
		}
		return "p:" + rows[i].Key.Fingerprint
	}
}

func (s *uiState) importKeyBytes(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	if len(in.importFiles) > 0 {
		return importNamedKeyFiles(sess, ctx, in)
	}
	if strings.TrimSpace(string(in.importData)) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.import_empty"))
	}
	defer wipeBytes(in.importData)
	if _, err := sess.ImportKeys(ctx, in.importData); err != nil {
		return actionResult{}, err
	}
	return actionResult{persist: persistUpdate}, nil
}

// errImportOpen means the library could not be opened. It is not a bad file.
var errImportOpen = errors.New("import open")

// importNamedKeyFiles checks each file in its own empty session, then imports
// only the accepted files into the workspace session and lets the caller save
// once. A file is accepted only when that session actually holds a key.
// librnp cannot roll back one ImportKeys call. A failure while merging an
// accepted file returns before persist, and closing that session leaves the
// keyring files unchanged.
func importNamedKeyFiles(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	defer wipeImportFiles(in.importFiles)
	if err := ctx.Err(); err != nil {
		return actionResult{}, err
	}
	var good []importFile
	var skipped []string
	for i := range in.importFiles {
		file := in.importFiles[i]
		err := keyFileImports(ctx, in.libPath, file.Data)
		if err == nil {
			good = append(good, file)
			continue
		}
		if errors.Is(err, errImportOpen) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return actionResult{}, ctx.Err()
			}
			return actionResult{}, err
		}
		skipped = append(skipped, importFileLabel(file.Name))
	}
	if len(good) == 0 {
		return actionResult{}, fmt.Errorf(in.tr("err.import_none"), strings.Join(skipped, ", "))
	}
	for _, file := range good {
		if _, err := sess.ImportKeys(ctx, file.Data); err != nil {
			return actionResult{}, fmt.Errorf(in.tr("err.import_aborted"), importFileLabel(file.Name))
		}
	}
	res := actionResult{persist: persistUpdate}
	if len(skipped) > 0 {
		res.importNote = fmt.Sprintf(in.tr("note.import_partial"), len(good), strings.Join(skipped, ", "))
	}
	return res, nil
}

func keyFileImports(ctx context.Context, lib string, data []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("empty")
	}
	probe, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		return fmt.Errorf("%w", errImportOpen)
	}
	defer probe.Close()
	if _, err := probe.ImportKeys(ctx, data); err != nil {
		return err
	}
	pub, sec, err := probe.Counts(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w", errImportOpen)
	}
	if pub == 0 && sec == 0 {
		return errors.New("no keys")
	}
	return nil
}

func (s *uiState) exportPublicFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return writeKeyExport(sess, ctx, in, false, false)
}

func (s *uiState) exportSecretFile(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return writeKeyExport(sess, ctx, in, true, false)
}

func (s *uiState) exportRevocation(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return writeKeyExport(sess, ctx, in, false, true)
}

func writeKeyExport(sess *rnp.Session, ctx context.Context, in actionInput, secret, rev bool) (actionResult, error) {
	if strings.TrimSpace(in.selected) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.no_key_selected"))
	}
	if secret || rev {
		if err := blockedWithoutPass(in.selectedProtected, in.opPassphrase, in.tr("err.pass_empty")); err != nil {
			return actionResult{}, err
		}
	}
	var (
		v   string
		err error
	)
	if rev {
		v, err = sess.ExportRevocation(ctx, in.selected, "retired", "")
	} else {
		v, err = sess.ExportKey(ctx, in.selected, secret)
	}
	if err != nil {
		return actionResult{}, err
	}
	res := actionResult{hasKeyJSON: true, keyJSON: v}
	path := strings.TrimSpace(in.exportPath)
	if path != "" {
		mode := os.FileMode(0o644)
		if secret || rev {
			mode = 0o600
		}
		if err := writeExportFile(path, []byte(v), mode); err != nil {
			return actionResult{}, err
		}
	}
	return res, nil
}

func (s *uiState) copyPublicKey(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return copySelectedKey(sess, ctx, in, false)
}

func (s *uiState) copySecretKey(sess *rnp.Session, ctx context.Context, in actionInput) (actionResult, error) {
	return copySelectedKey(sess, ctx, in, true)
}

func copySelectedKey(sess *rnp.Session, ctx context.Context, in actionInput, secret bool) (actionResult, error) {
	if strings.TrimSpace(in.selected) == "" {
		return actionResult{}, fmt.Errorf("%s", in.tr("err.no_key_selected"))
	}
	if secret {
		if err := blockedWithoutPass(in.selectedProtected, in.opPassphrase, in.tr("err.pass_empty")); err != nil {
			return actionResult{}, err
		}
	}
	v, err := sess.ExportKey(ctx, in.selected, secret)
	if err != nil {
		return actionResult{}, err
	}
	return actionResult{hasCopy: true, copyText: v, copyConcealed: secret}, nil
}

func deliverClipboard(res *actionResult) error {
	if res == nil || !res.hasCopy {
		return nil
	}
	text := res.copyText
	concealed := res.copyConcealed
	res.copyText = ""
	res.hasCopy = false
	res.copyConcealed = false
	buf := []byte(text)
	defer func() {
		for i := range buf {
			buf[i] = 0
		}
	}()
	var opts []mygo.ClipboardOptions
	if concealed {
		opts = append(opts, mygo.ClipboardOptions{Concealed: true})
	}
	return mygo.Clipboard.Write(transfer.TextData(string(buf)), opts...)
}

func writeExportFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func (s *uiState) deleteKeyConfirmed(confirmed bool) error {
	button := 1
	if confirmed {
		button = 0
	}
	if !confirmButton(button) {
		return nil
	}
	s.run("action.delete_key", s.deleteKey)
	if s.busy {
		return fmt.Errorf("delete: still busy")
	}
	if s.lastErr != "" {
		return fmt.Errorf("delete: %s", s.lastErr)
	}
	return nil
}

func confirmButton(index int) bool { return index == 0 }

func deleteWarningKey(hasSecret bool) string {
	if hasSecret {
		return "dlg.delete_secret"
	}
	return "dlg.delete_public"
}

func validateNewKey(name, email, pass, confirm string, expiry int, base rnp.KeyGenRequest) (rnp.KeyGenRequest, string) {
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	if name == "" && email == "" {
		return rnp.KeyGenRequest{}, "err.name_or_email"
	}
	if pass != confirm {
		return rnp.KeyGenRequest{}, "err.pass_mismatch"
	}
	uid := name
	switch {
	case name != "" && email != "":
		uid = name + " <" + email + ">"
	case email != "":
		uid = email
	}
	req := base
	req.UserID = uid
	req.ExpirationSec = expirySeconds(expiry)
	req.Unprotected = pass == "" && confirm == ""
	return req, ""
}

func expirySeconds(idx int) uint32 {
	const year = 365 * 24 * 60 * 60
	switch idx {
	case 1:
		return year
	case 2:
		return 2 * year
	case 3:
		return 5 * year
	default:
		return 0
	}
}

func isPrimaryRow(k rnp.KeySummary) bool {
	if k.IsPrimary {
		return true
	}
	return !k.IsSub
}

func filterPrimaryKeys(keys []rnp.KeySummary, filter int, query string) []rnp.KeySummary {
	q := normalizeKeyQuery(query)
	out := make([]rnp.KeySummary, 0, len(keys))
	for _, k := range keys {
		if !isPrimaryRow(k) {
			continue
		}
		switch filter {
		case keyFilterMine:
			if !k.HasSecret {
				continue
			}
		case keyFilterPublic:
			if k.HasSecret {
				continue
			}
		}
		if q != "" && !keyMatchesQuery(k, q) {
			continue
		}
		out = append(out, k)
	}
	return out
}

func keyMatchesQuery(k rnp.KeySummary, q string) bool {
	return keyBlobMatch(k, q) || keySubkeyMatchesQuery(k, q)
}

func normalizeKeyQuery(query string) string {
	return strings.ToLower(strings.TrimSpace(query))
}

func keySubkeyMatchesQuery(k rnp.KeySummary, q string) bool {
	for i := range k.Subkeys {
		if keyBlobMatch(k.Subkeys[i], q) {
			return true
		}
	}
	return false
}

func keyBlobMatch(k rnp.KeySummary, q string) bool {
	blob := strings.ToLower(k.PrimaryUID + " " + k.KeyID + " " + k.Fingerprint + " " + k.Algorithm)
	return strings.Contains(blob, q)
}

func sortKeyRows(rows []rnp.KeySummary, order ui.SortOrder, idMode int) {
	if strings.TrimSpace(order.Column) == "" {
		return
	}
	slices.SortStableFunc(rows, func(a, b rnp.KeySummary) int {
		cmp := strings.Compare(strings.ToLower(keySortValue(a, order.Column, idMode)), strings.ToLower(keySortValue(b, order.Column, idMode)))
		if order.Descending {
			return -cmp
		}
		return cmp
	})
}

func keySortValue(k rnp.KeySummary, column string, idMode int) string {
	switch column {
	case "type":
		if k.HasSecret {
			return "secret"
		}
		return "public"
	case "name":
		return k.PrimaryUID
	case "id":
		return keyIDText(k.Fingerprint, k.KeyID, idMode)
	case "alg":
		return k.Algorithm
	case "status":
		return keyStatusCode(k, time.Now().UTC())
	default:
		return k.PrimaryUID
	}
}

func idColumnSpec(mode int) (titleKey string, width float32) {
	if mode == keyIDModeFull {
		return "col.fingerprint", 340
	}
	return "col.key_id", 150
}

func keyIDText(fp, keyID string, mode int) string {
	fp = stripID(fp)
	keyID = stripID(keyID)
	if mode == keyIDModeFull {
		if fp != "" {
			return fp
		}
		return keyID
	}
	if len(keyID) >= 16 {
		return keyID[len(keyID)-16:]
	}
	if keyID != "" {
		return keyID
	}
	if len(fp) >= 16 {
		return fp[len(fp)-16:]
	}
	return fp
}

func groupFingerprint(fp string) string {
	raw := stripID(fp)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func stripID(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

func keyStatusCode(k rnp.KeySummary, now time.Time) string {
	if k.IsRevoked {
		return "revoked"
	}
	if k.ExpiresUnix > 0 && int64(k.ExpiresUnix) <= now.Unix() {
		return "expired"
	}
	return "valid"
}

func formatKeyDate(sec uint64, never string) string {
	if sec == 0 {
		return never
	}
	return time.Unix(int64(sec), 0).UTC().Format("2006-01-02")
}
