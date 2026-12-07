package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

func TestMailResultOutcomeAndHeaderSources(t *testing.T) {
	state := &uiState{tab: 2, fileOp: studioOpMail}
	m := &state.mail
	m.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		return mailpgp.Result{}, errors.New("unexpected test call")
	}
	m.resultReady = true
	m.result = mailpgp.Result{
		Protection: mailpgp.ProtectionSigned,
		Header: mailpgp.Header{
			Subject: strings.Repeat("中文 日本語 Outlook mail ", 8),
			From:    "Do not use this fallback",
			Fields: mailpgp.HeaderFields{
				From: mailpgp.HeaderField{Value: "Sender <proxy@example.test>", Origin: mailpgp.HeaderOriginSender, Covered: true},
				To:   mailpgp.HeaderField{Value: "To <recipient@example.test>", Origin: mailpgp.HeaderOriginMessage, Covered: true},
				Date: mailpgp.HeaderField{Origin: mailpgp.HeaderOriginOutlook, Damaged: true},
			},
		},
		Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureMissingKey}},
	}
	t.Cleanup(state.resetMail)
	tt := ui.NewTester(state.view, 1120, 780)
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		t.Run(string(lang), func(t *testing.T) {
			state.langIdx = LangIndex(lang)
			tt.Frame()
			texts := tt.Texts()
			for _, key := range []string{"decrypt_unneeded", "verify_missing", "header.covered", "header.outlook",
				"header.outside", "actual_sender", "date_missing", "body_warning"} {
				if !tt.HasText(state.mailText(key)) {
					t.Errorf("missing %q", key)
				}
			}
			for _, key := range []string{"decrypt_done", "sig.valid", "header.damaged", "retry", "from"} {
				if slices.Contains(texts, state.mailText(key)) || slices.Contains(texts, "✓ "+state.mailText(key)) {
					t.Errorf("unexpected %q", key)
				}
			}
			decrypt, _ := tt.Find(state.mailText("decryption"))
			verify, _ := tt.Find(state.mailText("signature"))
			subject, ok := tt.Find(strings.TrimSpace(m.result.Header.Subject))
			if !ok || subject.W < 800 || decrypt.Y != verify.Y || verify.X <= decrypt.X {
				t.Fatalf("wide result layout: decrypt %v, verification %v, subject %v", decrypt, verify, subject)
			}
		})
	}

	for _, tc := range []struct {
		problem string
		protect mailpgp.Protection
		ready   bool
		sigs    []mailpgp.Signature
		decrypt string
		verify  []mailStatus
	}{
		{"", mailpgp.ProtectionPlain, true, nil, "decrypt_unneeded", []mailStatus{{"no_signature", "—"}}},
		{"missing_secret", "", false, nil, "decrypt_missing", []mailStatus{{"verify_pending", "—"}}},
		{"bad_passphrase", mailpgp.ProtectionEncrypted, false, nil, "decrypt_failed", []mailStatus{{"verify_pending", "—"}}},
		{"lossy_msg", "", false, nil, "decrypt_unchecked", []mailStatus{{"verify_pending", "—"}}},
		{"", mailpgp.ProtectionEncrypted, true, nil, "decrypt_done", []mailStatus{{"no_signature", "—"}}},
		{"", mailpgp.ProtectionSigned, true, nil, "decrypt_unneeded", []mailStatus{{"verify_unchecked", "⚠"}}},
		{"", mailpgp.ProtectionEncryptedSigned, true,
			[]mailpgp.Signature{{Status: mailpgp.SignatureValid}, {Status: mailpgp.SignatureInvalid}, {Status: mailpgp.SignatureMissingKey}},
			"decrypt_done", []mailStatus{{"verify_failed", "✕"}, {"verify_missing", "⚠"}, {"sig.valid", "✓"}}},
	} {
		m.problem, m.result.Protection, m.resultReady, m.result.Signatures = tc.problem, tc.protect, tc.ready, tc.sigs
		if d, v := mailDecryptStatus(m), mailVerifySummary(m); d.key != tc.decrypt || !slices.Equal(v, tc.verify) {
			t.Errorf("status for %q/%q: decrypt %v, verify %v", tc.problem, tc.protect, d, v)
		}
	}
}

func TestMailResultNarrowCopyAndScrollBoundaries(t *testing.T) {
	state := &uiState{tab: 2, fileOp: studioOpMail, langIdx: LangIndex(LangJA)}
	m := &state.mail
	fp := strings.Repeat("01ABCDEF", 8)
	primary := strings.Repeat("DEADBEEF", 8)
	m.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		return mailpgp.Result{}, errors.New("unexpected test call")
	}
	m.resultReady = true
	m.result = mailpgp.Result{
		Protection: mailpgp.ProtectionEncryptedSigned,
		Header:     mailpgp.Header{Subject: strings.Repeat("長い件名 / Long mail subject ", 12), Date: "Tue, 01 Dec 2026 08:15:00 +0800"},
		UsedKey:    &mailpgp.Key{PrimaryFingerprint: primary},
		Candidates: []mailpgp.Key{{Fingerprint: fp}},
		Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureValid, Signer: mailpgp.Key{Fingerprint: fp},
			CreatedUnix: uint64(time.Date(2026, 12, 1, 0, 15, 0, 0, time.UTC).Unix())}},
	}
	m.attachments = newMailAttachmentSet([]mailpgp.Attachment{{Name: "test.txt", Bytes: []byte("synthetic")}})
	m.checked = make([]bool, 1)
	t.Cleanup(state.resetMail)
	tt := ui.NewTester(state.view, 760, 640)
	setTesterPreferences(tt, ui.Preferences{HighContrast: true, TextScale: 1.15})
	for _, zoom := range []float32{1, 1.25, 1.5} {
		tt.SetZoom(zoom)
		if m.scroll.MaxX() != 0 {
			t.Fatalf("result scrolls sideways at %g zoom", zoom)
		}
	}
	tt.SetZoom(1.25)
	if slices.Contains(tt.Texts(), state.mailText("retry")) {
		t.Fatal("successful decryption unexpectedly expanded the retry controls")
	}
	first, _ := tt.Find(state.mailText("decryption"))
	second, _ := tt.Find(state.mailText("signature"))
	if second.Y <= first.Y || m.scroll.MaxX() != 0 || m.scroll.MaxY() <= 0 {
		t.Fatalf("narrow layout or scroll bounds invalid: %v %v (%v, %v)", first, second, m.scroll.MaxX(), m.scroll.MaxY())
	}
	if count := strings.Count(strings.Join(tt.Texts(), "\n"), "2026-12-01 00:15:00 UTC"); count != 2 {
		t.Fatalf("mail time and signature time use different representations (%d)", count)
	}

	// Verify the fixed tab and status regions plus the scroll extent.
	tabBefore, _ := tt.Find(state.mailText("tab"))
	tt.Scroll(ui.Point{X: 370, Y: 380}, 0, 10000)
	tabAfter, _ := tt.Find(state.mailText("tab"))
	if tabBefore != tabAfter || m.scroll.Y() != m.scroll.MaxY() || m.scroll.MaxX() != 0 {
		t.Fatalf("tab shifted or lower end not reached: %v, %v, %+v", tabBefore, tabAfter, m.scroll)
	}
	tt.Scroll(ui.Point{X: 370, Y: 380}, 0, -10000)
	if m.scroll.Y() != 0 {
		t.Fatal("upper end not reached")
	}
	if !tt.HasText(groupFingerprint(fp)) {
		t.Fatal("the complete fingerprint is not present in the result")
	}

	// A normal Tab walk brings each copy action into view and Enter invokes it.
	for _, copy := range []struct{ label, value string }{
		{state.mailText("copy_primary_fingerprint"), primary},
		{state.tr("btn.copy_fingerprint"), fp},
	} {
		for i := 0; i < 24 && !tt.Focused(copy.label); i++ {
			tt.Key(0, ui.KeyTab)
		}
		if !tt.Focused(copy.label) {
			t.Fatalf("could not reach %q by keyboard", copy.label)
		}
		tt.Key(0, ui.KeyEnter)
		if tt.Clipboard() != copy.value {
			t.Fatalf("%q did not copy the complete, ungrouped fingerprint", copy.label)
		}
	}
}

func TestMailResultPanelsContainWrappedContent(t *testing.T) {
	state := &uiState{tab: 2, fileOp: studioOpMail}
	fp := strings.Repeat("01ABCDEF", 8)
	uid := strings.Repeat("中文 日本語 QA Long UID ", 8) + "<decrypt@example.test>"
	date := strings.Repeat("01 Dec 2026 00:15:00 ", 9) + "QA-DATE-END"
	state.mail.resultReady = true
	state.mail.result = mailpgp.Result{
		Protection: mailpgp.ProtectionEncryptedSigned,
		UsedKey:    &mailpgp.Key{PrimaryFingerprint: fp, UserID: uid},
		Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureValid}},
		Header: mailpgp.Header{Fields: mailpgp.HeaderFields{
			From: mailpgp.HeaderField{Value: "Sender <outside@example.test>", Origin: mailpgp.HeaderOriginOuter},
			To:   mailpgp.HeaderField{Value: "Recipient <covered@example.test>", Origin: mailpgp.HeaderOriginMessage, Covered: true},
			Date: mailpgp.HeaderField{Value: date, Origin: mailpgp.HeaderOriginOuter},
		}},
	}

	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		state.langIdx = LangIndex(lang)
		for _, width := range []float32{680, 1120} {
			for _, zoom := range []float32{1, 1.25, 1.5} {
				t.Run(fmt.Sprintf("%s/%g/%g", lang, width, zoom), func(t *testing.T) {
					// Leave room for wrapped workspace tabs at the largest zoom so
					// the scroll viewport does not clip the card edge being sampled.
					tt := ui.NewTester(state.view, width, 2060)
					setTesterPreferences(tt, ui.Preferences{HighContrast: zoom > 1, TextScale: 1.15})
					tt.SetZoom(zoom)
					find := func(label string) ui.Rect {
						t.Helper()
						box, ok := tt.Find(label)
						if !ok || box.W <= 0 || box.H <= 0 {
							t.Fatalf("no painted box for %q: %+v", label, box)
						}
						return box
					}
					checkCard := func(title string, content ui.Rect) {
						t.Helper()
						heading := find(state.mailText(title))
						// Sample the inner left padding along the height of the text.
						// AX/text box bounds alone still report content painted outside a card.
						x := int(heading.X - 4*zoom)
						start := int(heading.Y + heading.H/2)
						end := int(content.Y + content.H + 3*zoom)
						frame := tt.Image()
						if x < 0 || start < 0 || end >= frame.Bounds().Dy() || end <= start ||
							content.X < heading.X-1 || content.X+content.W > width-10*zoom {
							t.Fatalf("%s: content %+v outside the visible area of heading %+v", title, content, heading)
						}
						background := frame.RGBAAt(x, start)
						for y := start + 1; y <= end; y++ {
							if frame.RGBAAt(x, y) != background {
								t.Fatalf("%s: card ends at y=%d before content and padding at y=%d", title, y, end)
							}
						}
					}
					decrypt := find(state.mailText("decryption"))
					verify := find(state.mailText("signature"))
					used := find(groupFingerprint(fp))
					if verify.Y > decrypt.Y && used.Y+used.H >= verify.Y-8*zoom {
						t.Errorf("decryption fingerprint overlaps verification: %+v, %+v", used, verify)
					}
					checkCard("decryption", find(uid))
					checkCard("decryption", used)
					checkCard("header.outside", find("Sender <outside@example.test>"))
					checkCard("header.outside", find(date))
				})
			}
		}
	}
}

func TestMailResultLayerSwitchRetiresBodyAndIgnoresStaleCompletion(t *testing.T) {
	state := &uiState{tab: 2, fileOp: studioOpMail, workspace: t.TempDir()}
	defer state.resetMail()
	reqs := make(chan mailpgp.Request, 3)
	updates := make(chan func(), 3)
	responses := make(chan mailpgp.Result, 3)
	state.mail.processor = func(_ context.Context, req mailpgp.Request, _ mailpgp.Callbacks) (mailpgp.Result, error) {
		reqs <- req
		result := <-responses
		if req.Layer == nil {
			return result, mailpgp.ErrChooseLayer
		}
		return result, nil
	}
	state.mailDispatch = func(fn func()) {
		done := make(chan struct{})
		updates <- func() { fn(); close(done) }
		<-done
	}
	path := filepath.Join(state.workspace, "layers.msg")
	layers := []mailpgp.Layer{
		{Path: []int{0}, Subject: "Same subject", Protection: mailpgp.ProtectionPlain},
		{Path: []int{1}, Subject: "Same subject", Protection: mailpgp.ProtectionSigned},
	}
	state.openMail([]string{path})
	if req := awaitMailValue(t, reqs); req.Layer != nil {
		t.Fatal("initial load should enumerate layers")
	}
	responses <- mailpgp.Result{Layers: layers}
	awaitMailValue(t, updates)()
	tt := ui.NewTester(state.view, 1120, 780)
	selectLayer := func(i int) *mailJob {
		t.Helper()
		tt.Frame()
		current := state.mailText("layer_choose")
		if state.mail.layer > 0 {
			current = state.mailLayerLabel(layers[state.mail.layer-1], state.mail.layer)
		}
		if err := tt.Click(current); err != nil {
			t.Fatal(err)
		}
		if err := tt.Click(state.mailLayerLabel(layers[i], i+1)); err != nil {
			t.Fatal(err)
		}
		if err := tt.Click(state.mailText("layer_open")); err != nil {
			t.Fatal(err)
		}
		if req := awaitMailValue(t, reqs); !slices.Equal(req.Layer, layers[i].Path) {
			t.Fatalf("unexpected requested layer %+v", req.Layer)
		}
		return state.mail.job
	}
	selectLayer(0)
	body := []byte("outer body")
	attachment := []byte("outer attachment")
	responses <- mailpgp.Result{
		Header: mailpgp.Header{Subject: "Same subject"}, Protection: mailpgp.ProtectionPlain,
		PlainText: body, Attachments: []mailpgp.Attachment{{Name: "outer.txt", Bytes: attachment}},
	}
	awaitMailValue(t, updates)()
	if !state.mail.resultReady || state.mail.layer != 1 || len(state.mail.result.Layers) != 2 {
		t.Fatal("outer result lost the layer selector")
	}
	set := state.mail.attachments
	job := selectLayer(1)
	if state.mail.resultReady || state.mail.attachments != nil || set.ctx.Err() == nil || !bytes.Equal(attachment, make([]byte, len(attachment))) {
		t.Fatal("switching layer kept the previous attachment or body")
	}
	responses <- mailpgp.Result{
		Protection: mailpgp.ProtectionSigned, PlainText: []byte("inner body"),
		Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureInvalid}},
	}
	awaitMailValue(t, updates)()
	if !state.mail.resultReady || state.mail.layer != 2 || len(state.mail.result.Layers) != 2 || state.mail.job == job {
		t.Fatal("inner result lost the prior layer list")
	}
	job = selectLayer(0)
	responses <- mailpgp.Result{Protection: mailpgp.ProtectionPlain, PlainText: []byte("stale")}
	stale := awaitMailValue(t, updates)
	state.resetMail() // cancel after the UI callback was queued
	stale()
	if state.mail.resultReady || state.mail.attachments != nil || len(state.mail.body.plain) != 0 ||
		len(state.mail.result.Layers) != 0 || job.ctx.Err() == nil {
		t.Fatal("a canceled layer restored the old message")
	}
}

func TestMailDateUTC(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"Tue, 01 Dec 2026 08:15:00 +0800 (CST)", "2026-12-01 00:15:00 UTC"},
		{"Mon, 30 Nov 2026 19:15:00 EST", "2026-12-01 00:15:00 UTC"},
		{"Tue, 01 Dec 2026 00:15:00 GMT", "2026-12-01 00:15:00 UTC"},
		{"2026-12-01 00:15 UTC", "2026-12-01 00:15:00 UTC"},
		{"Tue, 01 Dec 2026 00:15:00 JST", ""},
		{"", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			if got, ok := mailDateUTC(tc.input); got != tc.want || ok != (tc.want != "") {
				t.Errorf("date = %q, %v; want %q", got, ok, tc.want)
			}
		})
	}
}
