package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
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
			tt := ui.NewTester(state.view, width, 1200)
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
			if state.mail.scroll.MaxX != 0 {
				t.Errorf("%s %d mail view scrolls sideways (%v)", lang, width, state.mail.scroll.MaxX)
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
	state.mail.keyHold = sampleMailKeyHold(state)
	var reload int
	var gotPackets []byte
	processed := make(chan mailpgp.Request, 1)
	state.mail.keyReload = func() { reload++ }
	state.mail.keyApply = func(_ context.Context, in mailpgp.KeyApply) (mailpgp.KeyApplyResult, error) {
		gotPackets = append([]byte(nil), in.Packets...)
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
	var req mailpgp.Request
	select {
	case req = <-processed:
	case <-time.After(2 * time.Second):
		t.Fatal("confirm did not check the same mail again")
	}
	if reload != 1 || !bytes.Equal(gotPackets, []byte{1, 2, 3, 4}) || req.Path != "/tmp/phase3-mail.eml" {
		t.Fatalf("confirm reload=%d packets=%v path=%q", reload, gotPackets, req.Path)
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
	waitMailKey(t, func() bool { return state.mail.keyProblem == "key_no_key" })
	if state.mail.keyHold != nil || state.mail.keyNotice != "" {
		t.Fatal("a file without a public key opened a preview")
	}
	tt.Frame()
	if !tt.HasText(state.mailText("key_no_key")) {
		t.Fatal("missing public-key message is not shown")
	}

	state.mail.keyProblem = ""
	var once sync.Once
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{}, 1)
	state.mailDispatch = func(fn func()) {
		fn()
		select {
		case finished <- struct{}{}:
		default:
		}
	}
	state.mail.keyPreview = func(_ context.Context, in mailpgp.KeyInspect) (mailpgp.KeyPreview, error) {
		if in.Origin != "mail" || in.FilePath != "" {
			t.Errorf("mail preview origin %q path %q", in.Origin, in.FilePath)
		}
		once.Do(func() { close(started) })
		<-release
		return sampleMailKeyHold(state).preview, nil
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
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("preview did not return")
	}
	tt.Frame()
	if state.mail.keyHold != nil || state.mail.keyNotice != "" || state.mail.keyProblem != "" {
		t.Fatal("a preview finished onto a different workspace")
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
			}},
			Trials: []mailpgp.SigTrial{{
				Outcome:            mailpgp.TrialReverify,
				SigningFingerprint: sub,
				PrimaryFingerprint: primary,
				PacketID:           "0123456789ABCDEF",
				Candidate:          0,
			}},
			Packets: []byte{1, 2, 3, 4},
		},
	}
}

func waitMailKey(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the key preview")
}
