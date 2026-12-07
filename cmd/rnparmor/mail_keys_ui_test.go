package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func TestMailKeyPreviewNarrowLanguages(t *testing.T) {
	for _, width := range []int{320, 340, 360} {
		for _, lang := range []Lang{LangEN, LangZH, LangJA} {
			state := newMailKeyState(t)
			state.langIdx = LangIndex(lang)
			state.mail.keyHold = sampleMailKeyHold(state)
			tt := ui.NewTester(state.view, float32(width), 1200)
			tt.Frame()
			for _, key := range []string{
				"view_attached_keys", "import_key_file", "key_preview_title", "key_hint_not_trust",
				"key_source_mime", "key_clue", "key_uid", "key_primary", "key_subkey", "key_signing",
				"key_trial_reverify", "key_packet_id", "key_confirm",
			} {
				if !tt.HasText(state.mailText(key)) {
					t.Errorf("%s %d missing %s", lang, width, key)
				}
			}
			if !tt.HasText(state.tr("btn.cancel")) {
				t.Errorf("%s %d missing cancel", lang, width)
			}
			if state.mail.scroll.MaxX() != 0 {
				t.Errorf("%s %d mail view scrolls sideways (%v)", lang, width, state.mail.scroll.MaxX())
			}
			box, ok := tt.Find(state.mailText("key_confirm"))
			if !ok || box.W < 20 || box.H < 10 || box.X < 0 || box.Y < 0 || box.X+box.W > float32(width)+1 || box.Y+box.H > 1201 {
				t.Errorf("%s %d confirm outside the window: %+v", lang, width, box)
			}
			for _, key := range []string{"view_attached_keys", "import_key_file"} {
				action, found := tt.Find(state.mailText(key))
				if !found || action.W < 20 || action.H < 10 || action.X+action.W > float32(width)+1 {
					t.Errorf("%s %d action %s is not inside the window: %+v", lang, width, key, action)
				}
			}
			if tt.HasText(state.tr("btn.copy_fingerprint")) || tt.HasText(state.mailText("copy_primary_fingerprint")) {
				t.Errorf("%s %d key preview added a fingerprint copy button", lang, width)
			}
		}
	}
}

func TestMailKeyPreviewKeepsWrappedContentAndActionsReachable(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		for _, width := range []int{360, 680, 1120} {
			for _, zoom := range []float32{1, 1.25, 1.5} {
				t.Run(fmt.Sprintf("%s/%d/%g", lang, width, zoom), func(t *testing.T) {
					const height = 780
					state := newMailKeyState(t)
					state.langIdx = LangIndex(lang)
					hold := sampleMailKeyHold(state)
					state.mail.keyHold = hold
					first := &hold.preview.Candidates[0]
					longUID := strings.Repeat("中文 日本語 Long user ID ", 4) + "<qa@example.test>"
					first.UIDs = []string{longUID}
					first.Clues[0].Text = strings.Repeat("unbroken", 24) + ".asc"
					first.Subkeys = []string{strings.Repeat("EF", 32)}
					for i := 0; i < 3; i++ {
						hold.preview.Candidates = append(hold.preview.Candidates, *first)
					}
					tt := ui.NewTester(state.view, float32(width), height)
					setTesterPreferences(tt, ui.Preferences{TextScale: 1.15, HighContrast: zoom > 1})
					tt.SetZoom(zoom)
					find := func(label string) ui.Rect {
						t.Helper()
						r, ok := tt.Find(label)
						if !ok || r.W <= 0 || r.H <= 0 || r.X < 0 || r.Y < 0 ||
							r.X+r.W > float32(width) || r.Y+r.H > height {
							t.Fatalf("%q outside window: %+v", label, r)
						}
						return r
					}
					title := state.mailText("key_preview_title")
					titleAt := find(title)
					cancel := state.tr("btn.cancel")
					confirm := state.mailText("key_confirm")
					cancelAt, confirmAt := find(cancel), find(confirm)
					checkBody := func(label string) {
						t.Helper()
						layout, ok := tt.Find(label)
						if !ok || layout.W < 1 || layout.X < titleAt.X-1 || layout.X+layout.W > titleAt.X+titleAt.W {
							t.Fatalf("%q exceeds the modal width: %+v title %+v", label, layout, titleAt)
						}
						// The full box can extend past the window at high zoom.
						// AccessNamed measures the part clipped by the scroller.
						item, ok := tt.AccessNamed(label)
						vis := item.Bounds
						if !ok || vis.W < 1 || vis.H < 1 || vis.Y < titleAt.Y+titleAt.H-1 || vis.Y+vis.H > cancelAt.Y {
							t.Fatalf("%q is not visible between the title and footer: %+v title %+v footer %+v", label, vis, titleAt, cancelAt)
						}
					}
					checkBody(state.mailText("key_hint_not_trust"))
					checkBody(state.mailText("key_clue") + ": " + first.Clues[0].Text)
					if hold.scroll.MaxX() != 0 || hold.scroll.MaxY() <= 0 {
						t.Fatalf("invalid scroll limits: %v, %v", hold.scroll.MaxX(), hold.scroll.MaxY())
					}
					for i := 0; i < 5 && !tt.Focused(title); i++ {
						tt.Key(0, ui.KeyTab)
					}
					if !tt.Focused(title) {
						t.Fatal("candidate list is not reachable by keyboard")
					}
					tt.Key(0, ui.KeyPageDown)
					if hold.scroll.Y() <= 0 {
						t.Fatal("Page Down did not scroll the candidate list")
					}
					tt.Key(0, ui.KeyEnd)
					if hold.scroll.Y() != hold.scroll.MaxY() || find(cancel) != cancelAt || find(confirm) != confirmAt {
						t.Fatal("keyboard could not reach the end with both actions pinned")
					}
					checkBody(state.mailText("key_packet_id") + ": " + hold.preview.Trials[0].PacketID)
					for _, label := range []string{
						state.mailText("key_uid") + ": " + longUID,
						groupFingerprint(first.PrimaryFingerprint), groupFingerprint(first.Subkeys[0]),
					} {
						if !tt.HasText(label) {
							t.Fatalf("truncated text: %q", label)
						}
					}
					tt.Key(0, ui.KeyHome)
					if hold.scroll.Y() != 0 {
						t.Fatal("Home did not return to the beginning")
					}
					for i := 0; i < 5 && !tt.Focused(confirm); i++ {
						tt.Key(0, ui.KeyTab)
					}
					if !tt.Focused(confirm) {
						t.Fatal("confirmation is not reachable by keyboard")
					}
					if err := tt.Click(cancel); err != nil || state.mail.keyHold != nil {
						t.Fatalf("cancel was not reachable: %v", err)
					}
				})
			}
		}
	}
}

func TestMailKeyPreviewCancelWorkspaceAndConfirm(t *testing.T) {
	state := newMailKeyState(t)
	var applies int
	state.mail.keyApply = func(context.Context, mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		applies++
		return mailpgp.KeyApplyResult{}, errors.New("apply should not run")
	}
	state.mail.keyHold = sampleMailKeyHold(state)
	tt := ui.NewTester(state.view, 360, 1200)
	tt.Frame()
	if err := tt.Click(state.tr("btn.cancel")); err != nil {
		t.Fatal(err)
	}
	if state.mail.keyHold != nil || state.mail.keyNotice != "key_canceled" || applies != 0 {
		t.Fatalf("cancel wrote or kept the preview: hold=%v notice=%s applies=%d", state.mail.keyHold != nil, state.mail.keyNotice, applies)
	}

	state.mail.keyNotice = ""
	state.mail.keyHold = sampleMailKeyHold(state)
	state.workspace = t.TempDir()
	tt.Frame()
	_ = tt.Click(state.mailText("key_confirm"))
	if applies != 0 || state.mail.keyHold == nil {
		t.Fatalf("stale confirm applied or closed the preview: applies=%d hold=%v", applies, state.mail.keyHold != nil)
	}
	next := t.TempDir()
	if !state.adoptWorkspace(next) || state.mail.keyHold != nil || applies != 0 {
		t.Fatal("switching workspace kept the preview or wrote")
	}

	state = newMailKeyState(t)
	updates := queueMailKeyUpdates(t, state)
	state.mail.keyHold = sampleMailKeyHold(state)
	var reload int
	var gotPackets []byte
	var gotSelected string
	processed := make(chan mailpgp.Request, 1)
	state.mail.keyReload = func() { reload++ }
	state.mail.keyApply = func(_ context.Context, in mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		gotPackets = append([]byte(nil), in.Packets...)
		gotSelected = in.Selected
		return mailpgp.KeyApplyResult{Written: true}, nil
	}
	state.mail.processor = func(_ context.Context, req mailpgp.Request, _ mailpgp.Callbacks) (mailpgp.Result, error) {
		processed <- req
		return mailpgp.Result{Protection: mailpgp.ProtectionSigned, Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureValid}}}, nil
	}
	tt = ui.NewTester(state.view, 360, 1200)
	tt.Frame()
	if err := tt.Click(state.mailText("key_confirm")); err != nil {
		t.Fatal(err)
	}
	awaitMailValue(t, updates)()
	req := awaitMailValue(t, processed)
	awaitMailValue(t, updates)()
	if reload != 1 || !bytes.Equal(gotPackets, []byte{1, 2, 3, 4}) || gotSelected != strings.Repeat("AB", 20) || req.Path != "/tmp/phase3-mail.eml" {
		t.Fatalf("confirm reload=%d packets=%v selected=%q path=%q", reload, gotPackets, gotSelected, req.Path)
	}
	if state.mail.keyNotice != "key_written" {
		t.Fatalf("notice = %q", state.mail.keyNotice)
	}
	tt.Frame()
	if !tt.HasText(state.mailText("key_written")) {
		t.Fatal("the written notice is not on the new check")
	}
}

func TestMailKeyFileAndStalePreview(t *testing.T) {
	state := newMailKeyState(t)
	updates := queueMailKeyUpdates(t, state)
	state.mail.keyPick = func(apply func(string)) { apply("note.txt") }
	state.mail.keyPreview = func(_ context.Context, in mailpgp.KeyInspect) (mailpgp.KeyPreview, error) {
		if in.Origin != mailpgp.KeySourceFile || in.FilePath != "note.txt" {
			t.Errorf("file import origin %q path %q", in.Origin, in.FilePath)
		}
		return mailpgp.KeyPreview{}, mailpgp.ErrNoPublicKey
	}
	tt := ui.NewTester(state.view, 360, 1200)
	tt.Frame()
	if err := tt.Click(state.mailText("import_key_file")); err != nil {
		t.Fatal(err)
	}
	awaitMailValue(t, updates)()
	if state.mail.keyHold != nil || state.mail.keyNotice != "" || state.mail.keyProblem != "key_no_key" {
		t.Fatal("a file without a public key opened a preview")
	}
	tt.Frame()
	if !tt.HasText(state.mailText("key_no_key")) {
		t.Fatal("missing public-key message is not shown")
	}

	state.mail.keyProblem = ""
	started := make(chan struct{})
	release := make(chan struct{})
	preview := sampleMailKeyHold(state).preview
	state.mail.keyPreview = func(_ context.Context, in mailpgp.KeyInspect) (mailpgp.KeyPreview, error) {
		if in.Origin != "mail" || in.FilePath != "" {
			t.Errorf("mail preview origin %q path %q", in.Origin, in.FilePath)
		}
		close(started)
		<-release
		return preview, nil
	}
	tt.Frame()
	if err := tt.Click(state.mailText("view_attached_keys")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("preview did not start")
	}
	if !state.adoptWorkspace(t.TempDir()) {
		t.Fatal("workspace did not change during the preview")
	}
	close(release)
	awaitMailValue(t, updates)()
	tt.Frame()
	if state.mail.keyHold != nil || state.mail.keyNotice != "" || state.mail.keyProblem != "" {
		t.Fatal("a preview finished onto a different workspace")
	}
}

func TestMailKeyPreviewDoesNotOpenAfterLeavingMail(t *testing.T) {
	state := newMailKeyState(t)
	updates := queueMailKeyUpdates(t, state)
	preview := sampleMailKeyHold(state).preview
	state.mail.keyPreview = func(context.Context, mailpgp.KeyInspect) (mailpgp.KeyPreview, error) {
		return preview, nil
	}
	state.requestMailKeys("mail", "")
	state.fileOp = studioOpVerify
	awaitMailValue(t, updates)()
	if state.mail.keyHold != nil || state.mail.keyBusy || state.mail.keyProblem != "" || state.mail.keyNotice != "" {
		t.Fatal("a preview finished on a different File Workbench page")
	}
}

func TestMailKeyPreviewPreservesPacketsUntilConfirm(t *testing.T) {
	state := newMailKeyState(t)
	updates := queueMailKeyUpdates(t, state)

	preview := sampleMailKeyHold(state).preview
	packets := bytes.Clone(preview.Candidates[0].Packets)
	state.mail.keyPreview = func(context.Context, mailpgp.KeyInspect) (mailpgp.KeyPreview, error) {
		return preview, nil
	}
	state.mail.keyApply = func(_ context.Context, in mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		if !bytes.Equal(in.Packets, packets) || in.Selected != preview.Candidates[0].PrimaryFingerprint {
			t.Errorf("confirmation got fingerprint %q packets %v, want %q and %v",
				in.Selected, in.Packets, preview.Candidates[0].PrimaryFingerprint, packets)
		}
		return mailpgp.KeyApplyResult{Pending: true}, nil
	}
	tt := ui.NewTester(state.view, 680, 769)
	tt.Frame()
	if err := tt.Click(state.mailText("view_attached_keys")); err != nil {
		t.Fatal(err)
	}
	awaitMailValue(t, updates)()
	tt.Frame()
	if err := tt.Click(state.mailText("key_confirm")); err != nil {
		t.Fatal(err)
	}
	awaitMailValue(t, updates)()
	if state.mail.keyNotice != "key_write_pending" {
		t.Fatalf("notice = %q", state.mail.keyNotice)
	}
}

func TestMailKeyConfirmRequiresATrialMatch(t *testing.T) {
	for _, outcome := range []string{mailpgp.TrialBad, mailpgp.TrialMismatch, mailpgp.TrialUnchecked, mailpgp.TrialSealed, mailpgp.TrialMissing} {
		state := newMailKeyState(t)
		hold := sampleMailKeyHold(state)
		hold.preview.Trials[0].Outcome = outcome
		state.mail.keyHold = hold
		applies := 0
		state.mail.keyApply = func(context.Context, mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
			applies++
			return mailpgp.KeyApplyResult{Written: true}, nil
		}
		tt := ui.NewTester(state.view, 360, 1400)
		tt.Frame()
		_ = tt.Click(state.mailText("key_confirm"))
		if applies != 0 {
			t.Fatalf("%s confirm wrote", outcome)
		}
	}

	state := newMailKeyState(t)
	updates := queueMailKeyUpdates(t, state)
	hold := sampleMailKeyHold(state)
	second := hold.preview.Candidates[0]
	second.PrimaryFingerprint = strings.Repeat("EF", 20)
	second.Packets = []byte{5, 6, 7, 8}
	hold.preview.Candidates = append(hold.preview.Candidates, second)
	hold.preview.Trials = append(hold.preview.Trials, mailpgp.SigTrial{
		Outcome: mailpgp.TrialReverify, PrimaryFingerprint: second.PrimaryFingerprint, Candidate: 1,
	})
	state.mail.keyHold = hold
	var got []byte
	var selected string
	state.mail.keyApply = func(_ context.Context, in mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		got = append([]byte(nil), in.Packets...)
		selected = in.Selected
		return mailpgp.KeyApplyResult{Written: true}, nil
	}
	state.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		return mailpgp.Result{Protection: mailpgp.ProtectionSigned}, nil
	}
	tt := ui.NewTester(state.view, 360, 1600)
	tt.Frame()
	_ = tt.Click(state.mailText("key_confirm"))
	if got != nil {
		t.Fatal("confirm wrote before a key was selected")
	}
	if err := tt.Click(state.mailText("key_select")); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click(state.mailText("key_select")); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click(state.mailText("key_confirm")); err != nil {
		t.Fatal(err)
	}
	awaitMailValue(t, updates)()
	awaitMailValue(t, updates)()
	if selected != second.PrimaryFingerprint || !bytes.Equal(got, []byte{5, 6, 7, 8}) {
		t.Fatalf("selected %s packets %v", selected, got)
	}
}

func TestMailKeyLateAndPendingResults(t *testing.T) {
	state := newMailKeyState(t)
	updates := queueMailKeyUpdates(t, state)
	state.mail.keyHold = sampleMailKeyHold(state)
	processed := make(chan struct{}, 1)
	state.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		processed <- struct{}{}
		return mailpgp.Result{}, nil
	}
	state.mail.keyApply = func(context.Context, mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		return mailpgp.KeyApplyResult{Written: true}, nil
	}
	tt := ui.NewTester(state.view, 360, 1400)
	tt.Frame()
	if err := tt.Click(state.mailText("key_confirm")); err != nil {
		t.Fatal(err)
	}
	late := awaitMailValue(t, updates)
	if !state.adoptWorkspace(t.TempDir()) {
		t.Fatal("workspace did not change")
	}
	state.mail.keyNotice = "keep-page"
	late()
	select {
	case <-processed:
		t.Fatal("a late result opened the new page")
	case <-time.After(100 * time.Millisecond):
	}
	if state.mail.keyNotice != "keep-page" || state.mail.keyBusy {
		t.Fatalf("notice %q busy %v", state.mail.keyNotice, state.mail.keyBusy)
	}

	state = newMailKeyState(t)
	updates = queueMailKeyUpdates(t, state)
	state.mail.keyHold = sampleMailKeyHold(state)
	state.mail.keyApply = func(context.Context, mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		return mailpgp.KeyApplyResult{Pending: true}, nil
	}
	state.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		t.Errorf("pending result started another check")
		return mailpgp.Result{}, nil
	}
	tt = ui.NewTester(state.view, 360, 1400)
	tt.Frame()
	if err := tt.Click(state.mailText("key_confirm")); err != nil {
		t.Fatal(err)
	}
	awaitMailValue(t, updates)()
	if state.mail.keyNotice != "key_write_pending" {
		t.Fatalf("notice %q", state.mail.keyNotice)
	}
	tt.Frame()
	if !tt.HasText(state.mailText("key_write_pending")) {
		t.Fatal("pending notice is not shown")
	}
}

func TestMailVerifiedSignatureHidesKeyActions(t *testing.T) {
	state := newMailKeyState(t)
	state.mail.result.Signatures = []mailpgp.Signature{{Status: mailpgp.SignatureValid}}
	tt := ui.NewTester(state.view, 360, 640)
	tt.Frame()
	if tt.HasText(state.mailText("view_attached_keys")) || tt.HasText(state.mailText("import_key_file")) {
		t.Fatal("key actions are visible when the signature is not missing a key")
	}
}

func newMailKeyState(t *testing.T) *uiState {
	t.Helper()
	ws := t.TempDir()
	state := &uiState{tab: 2, fileOp: studioOpMail, workspace: ws, langIdx: LangIndex(LangEN)}
	state.mailDispatch = func(fn func()) { fn() }
	state.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		return mailpgp.Result{}, errors.New("unexpected mail process")
	}
	state.mail.req = mailpgp.Request{Path: "/tmp/phase3-mail.eml", Workspace: ws}
	state.mail.resultReady = true
	state.mail.result = mailpgp.Result{
		Protection: mailpgp.ProtectionSigned,
		Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureMissingKey}},
	}
	t.Cleanup(state.resetMail)
	return state
}

func sampleMailKeyHold(state *uiState) *mailKeyHold {
	primary := strings.Repeat("AB", 20)
	sub := strings.Repeat("CD", 20)
	return &mailKeyHold{
		epoch:     state.mail.epoch,
		path:      state.mail.req.Path,
		layer:     append([]int(nil), state.mail.req.Layer...),
		workspace: state.workspace,
		preview: mailpgp.KeyPreview{
			Candidates: []mailpgp.KeyCandidate{{
				Source:             mailpgp.KeySourceMIME,
				Clues:              []mailpgp.KeyClue{{Source: mailpgp.KeySourceMIME, Text: "alice.asc"}},
				UIDs:               []string{"Alice Example <alice@example.test>"},
				PrimaryFingerprint: primary,
				Subkeys:            []string{sub},
				Packets:            []byte{1, 2, 3, 4},
			}},
			Trials: []mailpgp.SigTrial{{
				Outcome:            mailpgp.TrialReverify,
				SigningFingerprint: sub,
				PrimaryFingerprint: primary,
				PacketID:           "0123456789ABCDEF",
				Candidate:          0,
			}},
			Packets: []byte{9, 9, 9, 9},
		},
	}
}

// Workers wait for each queued update while the test runs it between frames,
// matching MyGo's synchronous RunOnMain dispatch.
func queueMailKeyUpdates(t *testing.T, state *uiState) <-chan func() {
	t.Helper()
	updates := make(chan func())
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	state.mailDispatch = func(fn func()) {
		done := make(chan struct{})
		select {
		case updates <- func() {
			defer close(done)
			fn()
		}:
			<-done
		case <-stop:
		}
	}
	return updates
}
