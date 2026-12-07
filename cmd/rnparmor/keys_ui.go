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
	"github.com/egoist/mygo/style"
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
		action := action
		m.Item(action.label).OnClick(action.run)
	}
}

func (s *uiState) buildKeyToolbar(row ui.Element, actions []keyToolbarAction, compact, measure bool) {
	row.Children(func() {
		newKey := rnpDensePad(rnpPrimaryButton(s.tr("btn.new_key")))
		if measure {
			newKey.Disabled(true)
		} else {
			newKey.OnClick(s.openNewKeyWindow)
		}
		if compact {
			s.menuBarButton(s.tr("btn.more_key_actions"), func(m *ui.Menu) {
				if !measure {
					keyToolbarMenu(m, actions)
				}
			})
			return
		}
		for _, action := range actions {
			action := action
			btn := rnpDensePad(rnpButton(action.label))
			if measure {
				btn.Disabled(true)
			} else {
				btn.OnClick(action.run)
			}
		}
	})
}

func (s *uiState) viewKeys() keysLayout {
	c := ui.Current()
	s.ensureKeyTable()
	var layout keysLayout
	workspace := ui.Column().Style(style.Gap(8), style.Grow(1), style.MinHeight(0))
	// A small screen or an extreme text size can still exceed the
	// available space. Keep the Keys controls out of the status bar.
	workspace.Style(style.Dynamic(func() style.Attr {
		if c.Size().Get().Height*c.Zoom() < float32(s.keyWindowMinHeight) {
			return style.Overflow(style.Clip)
		}
		return style.Attr{}
	}))
	idSig := s.bindInt(&s.keyIDMode)
	searchSig := s.bindStr(&s.keySearch)
	filterSig := s.bindInt(&s.keyFilter)
	foldSig := s.ensureFoldSignal()
	s.ensureKeySortSignal()
	// Search and the id control stay outside this key so typing does not
	// remount them. The split itself stays too, so its drag position and
	// the layout measurement keep the same elements. The scope filter is
	// in the key so a change refreshes the list without rebuilding the
	// segmented control, which would drop its keyboard focus. A disclosure
	// toggle is in the key so the list drops a collapsed child's selection.
	listKey := func() string {
		order := ui.SortOrder{}
		if s.keySortSig != nil {
			order = s.keySortSig.Get()
		}
		return fmt.Sprintf("%d\x00%s\x00%s\x00%t\x00%d\x00%d", idSig.Get(), searchSig.Get(), order.Column, order.Descending, filterSig.Get(), foldSig.Get())
	}
	workspace.Children(func() {
		ui.Column().Style(style.Gap(8), style.NoShrink(true)).Children(func() {
			actions := s.keyToolbarActions()
			row := func() ui.Element { return ui.Row().Style(style.Gap(8), style.Wrap(true), style.Align(style.Center)) }
			measure := func() ui.Element {
				return row().Style(style.Position(style.Absolute), style.Top(0), style.Left(0), style.Right(0), style.Invisible(true))
			}
			layout.toolbar = row()
			s.buildKeyToolbar(layout.toolbar, actions, s.keyToolbarCompact, false)
			// Both measurements use this frame's width and font. Neither
			// can affect layout, take focus, or run a command.
			layout.fullToolbar, layout.compactToolbar = measure(), measure()
			s.buildKeyToolbar(layout.fullToolbar, actions, false, true)
			s.buildKeyToolbar(layout.compactToolbar, actions, true, true)
			s.workspaceChooser()
		})
		ui.Row().Style(style.Gap(8), style.Wrap(true), style.Align(style.Center), style.NoShrink(true)).Children(func() {
			s.viewKeyScope()
			ui.Segmented(idSig, s.tr("seg.id16"), s.tr("seg.fp40"))
			ui.SearchField(searchSig).Placeholder(s.tr("placeholder.search")).Style(style.Grow(1), style.MinWidth(225))
		})

		layout.pane = ui.SplitPercent(s.bindF32(&s.keySplitPct), func() {
			rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(keyListPanePadding)).Children(func() {
				ui.DynamicOn(listKey, func(string) {
					primaries, rows, collapsed, cols := s.keyTablePage(c, idSig.Peek(), searchSig.Peek())
					if len(rows) == 0 {
						key := "empty.keys"
						if strings.TrimSpace(searchSig.Peek()) != "" || s.keyFilter != keyFilterAll {
							key = "empty.search"
						}
						ui.Text(s.tr(key)).Style(style.TextColor(style.Palette.TextMuted), style.Padding(8, 0, 8, 0))
						return
					}
					_ = primaries
					s.viewKeyTable(cols, rows, collapsed)
				})
			})
		}, func() {
			rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
				ui.DynamicOn(func() string {
					id := ""
					if s.keyRowSig != nil {
						id = s.keyRowSig.Get()
					}
					return listKey() + "\x00" + id
				}, func(string) {
					primaries, _, _, _ := s.keyTablePage(c, idSig.Peek(), searchSig.Peek())
					detailIdx := -1
					for i := range primaries {
						if s.selected != "" && primaries[i].Fingerprint == s.selected {
							detailIdx = i
							break
						}
					}
					s.viewKeyDetail(primaries, detailIdx)
				})
			})
		}).Style(style.Grow(1), style.MinHeight(0))
	})
	return layout
}

// keyTablePage filters, sorts and measures the keys table for one search.
func (s *uiState) keyTablePage(c *ui.Context, idMode int, query string) ([]rnp.KeySummary, []keyTableRow, map[string]bool, []ui.TableColumn) {
	s.ensureKeyTable()
	primaries := filterPrimaryKeys(s.keys, s.keyFilter, query)
	if s.keyTable.Sort != nil {
		sortKeyRows(primaries, *s.keyTable.Sort, idMode)
	}
	collapsed := s.effectiveKeyFolds(primaries)
	rows := buildKeyTableRows(primaries, collapsed)
	s.bindKeyTable(rows, collapsed)
	if c.Preferences().TextScale > 1.25 {
		line := ui.ShapeText(s.tr("badge.secret"), style.Attr{}, 0).Height
		s.keyTable.RowHeight = max(s.keyTable.RowHeight, float32(math.Ceil(float64(line)))+4)
	}
	titleKey, idWidth := idColumnSpec(idMode)
	statusWidth := float32(78)
	if idMode == keyIDModeShort {
		statusWidth = 86
	}
	typeWidth := float32(120) + max(0, c.Preferences().TextScale-1)*64
	cols := []ui.TableColumn{
		{Title: s.tr("col.type"), ID: "type", Width: typeWidth, MinWidth: 100, Sortable: true},
		{Title: s.tr("col.name"), ID: "name", Width: 170, MinWidth: 120, Sortable: true},
		{Title: s.tr(titleKey), ID: "id", Width: idWidth, MinWidth: 120, Sortable: true},
		s.sizeKeyAlgorithmColumn(rows),
		{Title: s.tr("col.status"), ID: "status", Width: statusWidth, MinWidth: 68, Sortable: true},
	}
	return primaries, rows, collapsed, cols
}

func (s *uiState) updateKeysLayout(shell ui.Element, _ keysLayout, statusBar ui.Element, bottomPadding float32) {
	c := ui.Current()
	// Allow one full native table row, the header, and its overlay scrollbar.
	paneMin := 2*(keyListPanePadding+1) + c.Theme().Space(8) + 1 + s.keyTable.RowHeight + 8
	shell.DrawOver(func(p *ui.Painter, _ ui.Rect) {
		sz := c.Size().Peek()
		viewWidth, viewHeight := sz.Width, sz.Height
		zoom := c.Zoom()
		height := 0
		layout := s.keysLive
		if s.tab == 0 && s.keysLiveOn {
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
				p.RepaintNext()
				// Draw must not rebuild the view. Post the structural bump.
				c.Post(func() { s.bumpUI() })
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
				window.Invalidate()
				s.bumpUI()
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

func (s *uiState) viewKeyDetail(rows []rnp.KeySummary, idx int) {
	if idx < 0 || idx >= len(rows) {
		ui.Text(s.tr("empty.select")).Style(style.TextColor(style.Palette.TextMuted), style.Margin(8))
		return
	}

	k := rows[idx]
	ui.ScrollView().Style(style.Grow(1), style.MinHeight(0)).Children(func() {
		// NoShrink keeps action buttons at their real height. A shrinking
		// column is laid into the viewport and crushes those buttons.
		// Gap 4 keeps the action row inside the card. MyGo 1.0 lines and
		// buttons are taller than 0.10, and Gap 8 pushed the last row
		// under the clip on the 769-tall keys page.
		ui.Column().Style(style.Padding(4), style.Gap(2), style.NoShrink(true), style.Width(style.Fill), style.MinWidth(0)).Children(func() {
			ui.Text(k.PrimaryUID).Style(style.FontWeight(style.Bold))
			if d := s.keyDisplay[k.Fingerprint]; d.Curve != "" && d.EncryptionCurve != "" {
				ui.Textf("%s: %s + %s", s.tr("label.key_combination"), d.Curve, d.EncryptionCurve)
			}
			ui.Row().Style(style.Gap(6)).Children(func() {
				if k.HasSecret {
					ui.Badge(s.tr("badge.secret_public"))
					if !k.IsProtected {
						ui.Badge(s.tr("badge.unprotected"))
					}
				} else {
					ui.Badge(s.tr("badge.public"))
				}
				ui.Badge(s.tr("badge." + keyStatusCode(k, time.Now().UTC())))
				if k.CanCertify {
					ui.Badge(s.tr("badge.certify"))
				}
				if k.CanSign {
					ui.Badge(s.tr("badge.sign"))
				}
				if k.CanEncrypt {
					ui.Badge(s.tr("badge.encrypt"))
				}
				if k.CanAuth {
					ui.Badge(s.tr("badge.auth"))
				}
			})
			grouped := groupFingerprint(k.Fingerprint)
			ui.Text(s.tr("label.fingerprint")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
			ui.Text(grouped)
			rnpDensePad(rnpButton(s.tr("btn.copy_fingerprint"))).OnClick(func() {
				s.copyFingerprintText(grouped)
			})
			ui.Textf("%s: %s", s.tr("label.key_id"), keyIDText(k.Fingerprint, k.KeyID, keyIDModeShort))
			ui.Textf("%s: %s", s.tr("col.algorithm"), s.keyAlgorithmText(k))
			ui.Textf("%s: %s", s.tr("label.created"), formatKeyDate(uint64(k.CreatedUnix), s.tr("label.never")))
			ui.Textf("%s: %s", s.tr("label.expires"), formatKeyDate(k.ExpiresUnix, s.tr("label.never")))

			ui.Row().Style(style.Gap(8), style.Align(style.Center)).Children(func() {
				ui.Text(s.tr("label.subkeys")).Style(style.FontWeight(style.Bold))
				if k.HasSecret {
					rnpDensePad(rnpButton(s.tr("btn.add_subkey"))).OnClick(func() {
						s.openAddSubkeyWindow()
					})
				}
			})
			if len(k.Subkeys) == 0 {
				ui.Text(s.tr("empty.subkeys")).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
			}
			for _, sub := range k.Subkeys {
				s.viewSubkeyCard(k.HasSecret, sub)
			}

			s.viewCertifications(k)
			s.viewIdentityNotes(k)

			ui.Row().Style(style.Gap(4), style.Wrap(true)).Children(func() {
				rnpDensePad(rnpButton(s.tr("btn.copy_public"))).OnClick(func() {
					s.run("action.copy_public", s.copyPublicKey)
				})
				rnpDensePad(rnpButton(s.tr("btn.export_public_asc"))).OnClick(func() {
					s.exportArmored("public", "")
				})
				rnpDensePad(rnpButton(s.tr("btn.publish_public"))).OnClick(func() {
					s.openKeyserverPublish()
				})
				if isPrimaryRow(k) && !k.HasSecret {
					rnpDensePad(rnpButton(s.tr("btn.certify_uids"))).OnClick(func() {
						s.openCertifyWindow(k)
					})
					rnpDensePad(rnpButton(s.tr("btn.id_check"))).OnClick(func() {
						s.openIdentityWindow(k, idModeCheck)
					})
					rnpDensePad(rnpButton(s.tr("btn.id_clear"))).OnClick(func() {
						s.openIdentityWindow(k, idModeClear)
					})
				}
			})
			if k.HasSecret {
				ui.Row().Style(style.Gap(4), style.Wrap(true)).Children(func() {
					rnpDensePad(rnpButton(s.tr("btn.export_secret_asc"))).OnClick(func() {
						s.beginProtectedExport("secret")
					})
					rnpDensePad(rnpButton(s.tr("btn.copy_secret"))).OnClick(func() {
						s.beginCopySecret()
					})
					rnpDensePad(rnpButton(s.tr("btn.revocation"))).OnClick(func() {
						s.beginProtectedExport("revocation")
					})
				})
			}
			rnpDensePad(rnpDangerButton(s.tr("btn.delete_key_ellipsis"))).OnClick(func() {
				s.confirmDelete()
			})

			ui.Collapsible(s.tr("label.raw_json"), s.bindBool(&s.keyJSONOpen), func() {
				rnpButton(s.tr("btn.load_json")).OnClick(func() {
					s.run("action.key_json", s.loadKeyJSON)
				})
				ui.TextArea(s.bindStr(&s.keyJSON)).Placeholder(s.tr("placeholder.key_output")).Style(style.Height(160))
			})
		})
	})
}

func (s *uiState) workspaceChooser() {
	ui.Row().Style(style.Gap(8), style.Grow(1)).Children(func() {
		ui.TextInput(ui.NewSignal(s.workspace)).ReadOnly(true).Style(style.Grow(1))
		rnpButton(s.tr("btn.choose_folder")).OnClick(func() {
			s.chooseWorkspace()
		})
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
func (s *uiState) childWindowOptions(title string, width, height int, content func()) mygo.WindowOptions {
	return s.ownedWindowOptions(title, width, height, false, content)
}

// ownedWindowOptions builds a child of the main window. modal is true for
// the keyserver search window and the one-shot secret-key passphrase window.
func (s *uiState) ownedWindowOptions(title string, width, height int, modal bool, content func()) mygo.WindowOptions {
	opts := mygo.WindowOptions{
		Title:   title,
		Width:   width,
		Height:  height,
		Modal:   modal,
		Content: ui.View(func() { s.mountView(content) }),
	}
	if s.mainWin != nil && !s.mainWin.IsDestroyed() {
		opts.Parent = s.mainWin
	}
	return opts
}

func (s *uiState) openChild(title string, width, height int, content func(), slot **mygo.Window) {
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

func (s *uiState) viewImportText() {
	prepareSurface()

	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(12)).Children(func() {
		rnpCard().Style(style.Width(style.Fill), style.Height(style.Fill), style.Padding(16), style.Gap(8)).Children(func() {
			ui.Text(s.tr("title.import_text")).Style(style.FontSize(18), style.FontWeight(style.Bold))
			importSig := s.bindStr(&s.importText)
			ui.TextArea(importSig).Placeholder(s.tr("placeholder.import_text")).Style(style.Height(220))
			ui.Show(func() bool { return s.importErr != "" }, func() {
				ui.Text(func() string { return s.importErr }).Style(style.TextColor(style.Palette.Danger))
			})
			ui.Row().Style(style.Gap(8)).Children(func() {
				rnpButton(s.tr("btn.paste_clipboard")).OnClick(func() {
					b, err := mygo.Clipboard.ReadFormat(transfer.Text)
					if err != nil {
						s.importErr = err.Error()
						s.bumpUI()
						return
					}
					importSig.Set(string(b))
					s.importErr = ""
					s.bumpUI()
				})
				rnpPrimaryButton(s.tr("btn.import")).OnClick(func() {
					if strings.TrimSpace(importSig.Peek()) == "" {
						s.importErr = s.tr("err.import_empty")
						s.bumpUI()
						return
					}
					s.importErr = ""
					s.importBytes = []byte(importSig.Peek())
					s.closeImportOnSuccess = true
					s.run("action.import_keys", s.importKeyBytes)
				})
				rnpButton(s.tr("btn.close")).OnClick(func() {
					s.closeImportWindow()
				})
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
