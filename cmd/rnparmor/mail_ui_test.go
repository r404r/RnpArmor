package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"
	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// mailDragProbe counts attachment rows that receive a drag source and
// gestures that obtain a promise. An empty offer is the first, unconfirmed
// gesture. A non-empty offer is a real native drag.
type mailDragProbe struct {
	binds  int
	begins int
}

func (p *mailDragProbe) HoverFiles(ui.Element) ([]string, bool) { return nil, false }

func (p *mailDragProbe) BindAttachmentDrag(_ *mygo.Window, row ui.Element, source mailDragSource) {
	p.binds++
	row.DragDataFrom(func() transfer.Data {
		promise := source.Begin()
		if promise == nil {
			return transfer.Data{}
		}
		p.begins++
		promise.Release()
		return transfer.New(transfer.NewItem(transfer.Bytes("application/x-rnparmor-mail-drag", []byte("1"))))
	})
}

func TestMailDropHoverNames(t *testing.T) {
	state := &uiState{tab: 2, fileOp: studioOpMail}
	state.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		t.Fatal("a hover or a rejected drop started processing")
		return mailpgp.Result{}, nil
	}
	t.Cleanup(state.resetMail)
	screen := ui.NewTester(state.view, 1120, 780)
	zone, found := screen.Find(state.mailText("choose"))
	if !found {
		t.Fatal("drop zone not visible")
	}
	p := ui.Point{X: zone.X + zone.W/2, Y: zone.Y + zone.H/2}
	if !screen.DragFiles(p) {
		t.Fatal("zone did not take a file hover")
	}
	screen.Frame()
	texts := screen.Texts()
	if !slices.Contains(texts, state.mailText("drop_unknown")) || slices.Contains(texts, state.mailText("drop_ready")) || slices.Contains(texts, state.mailText("drop_invalid")) {
		t.Fatalf("unknown hover hint: %q", texts)
	}
	if !screen.DragFilePaths(p, "secret-hover.eml") {
		t.Fatal("zone did not take named hover")
	}
	screen.Frame()
	texts = screen.Texts()
	if !slices.Contains(texts, state.mailText("drop_ready")) || !slices.Contains(texts, "secret-hover.eml") {
		t.Fatalf("known mail hover: %q", texts)
	}
	if !screen.DragFilePaths(p, "secret-hover.dat") {
		t.Fatal("zone did not take a rejected name")
	}
	screen.Frame()
	if !slices.Contains(screen.Texts(), state.mailText("drop_invalid")) {
		t.Fatalf("bad suffix hover: %q", screen.Texts())
	}
	if !screen.DragFilePaths(p, "a.eml", "b.eml") {
		t.Fatal("zone did not take multiple names")
	}
	screen.Frame()
	if !slices.Contains(screen.Texts(), state.mailText("drop_invalid")) || slices.Contains(screen.Texts(), state.mailText("drop_ready")) {
		t.Fatalf("multiple-file hover: %q", screen.Texts())
	}
	if state.mail.req.Path != "" || state.mail.problem != "" {
		t.Fatalf("hover changed mail state: path %q problem %q", state.mail.req.Path, state.mail.problem)
	}
	screen.DragFilesOut()
	screen.Frame()
	if slices.Contains(screen.Texts(), state.mailText("drop_unknown")) || slices.Contains(screen.Texts(), state.mailText("drop_ready")) || slices.Contains(screen.Texts(), state.mailText("drop_invalid")) {
		t.Fatal("leave kept the hover hint")
	}
	if !screen.DropFiles(p, "secret-hover.dat") || state.mail.problem != "file_type" {
		t.Fatalf("drop did not recheck the path, problem %q", state.mail.problem)
	}
}

func TestMailHoverHint(t *testing.T) {
	if mailHoverHint(nil) != "unknown" || mailHoverHint([]string{"a.EML"}) != "ready" || mailHoverHint([]string{"a.msg"}) != "ready" {
		t.Fatal("ready and unknown names")
	}
	if mailHoverHint([]string{"a.dat"}) != "invalid" || mailHoverHint([]string{"a.eml", "b.eml"}) != "invalid" || mailHoverHint([]string{}) != "invalid" {
		t.Fatal("rejected names")
	}
}

func TestMailWorkbenchDropAndLanguage(t *testing.T) {
	type event struct {
		fn   func()
		done chan struct{}
	}
	events := make(chan event)
	fp := strings.Repeat("AB", 20)
	state := &uiState{tab: 2, fileOp: studioOpMail, mailDefaultFP: fp}
	state.mailDispatch = func(fn func()) {
		e := event{fn, make(chan struct{})}
		events <- e
		<-e.done
	}
	reqs := make(chan mailpgp.Request, 1)
	state.mail.processor = func(_ context.Context, req mailpgp.Request, _ mailpgp.Callbacks) (mailpgp.Result, error) {
		reqs <- req
		return mailpgp.Result{
			Header:     mailpgp.Header{Subject: "Sample message title"},
			Protection: mailpgp.ProtectionEncryptedSigned,
			PlainText:  []byte("Sample message body"),
			HTML:       []byte("<strong>Sample formatted body</strong>"),
			Signatures: []mailpgp.Signature{{Status: mailpgp.SignatureInvalid}},
			Attachments: []mailpgp.Attachment{
				{Name: "report.txt", Bytes: []byte("example")},
				{Name: "notes.txt", Bytes: []byte("example")},
				{Name: "summary.txt", Bytes: []byte("example")},
			},
		}, nil
	}
	t.Cleanup(state.resetMail)

	screen := ui.NewTester(state.view, 1120, 780)
	zone, found := screen.Find(state.mailText("choose"))
	if !found {
		t.Fatal("drop zone not visible")
	}
	x, y := zone.X+zone.W/2, zone.Y+zone.H/2
	if !screen.DropFiles(ui.Point{X: x, Y: y}, "wrong.ext") || state.mail.problem != "file_type" {
		t.Fatalf("unsupported drop did not produce the expected error")
	}
	if !screen.DropFiles(ui.Point{X: x, Y: y}, "example.EML") {
		t.Fatal("mail drop was not routed to the workbench")
	}
	req := awaitMailValue(t, reqs)
	if req.Path != "example.EML" || req.DefaultFingerprint != fp {
		t.Fatalf("unexpected request: %+v", req)
	}
	e := awaitMailValue(t, events)
	e.fn()
	close(e.done)
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		state.langIdx = LangIndex(lang)
		screen.Frame()
		texts := screen.Texts()
		signature := slices.Index(texts, "✕ "+state.mailText("sig.invalid"))
		body := slices.Index(texts, state.mailText("body"))
		if signature < 0 || body <= signature || !slices.Contains(texts, "⚠ "+state.mailText("body_warning")) {
			t.Errorf("%s: signature and body warning order is incorrect", lang)
		}
		if !slices.Contains(texts, state.mailText("save_all")) || !slices.Contains(texts, "Sample message body") {
			t.Errorf("%s: attachment action or message body is missing", lang)
		}
	}
	screen.Scroll(ui.Point{X: 500, Y: 650}, 0, 680)
	if err := screen.Click(state.mailText("select_all")); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(state.mail.checked, false) {
		t.Fatal("select all left attachments unselected")
	}
	if err := screen.Click(state.mailText("save_selected")); err != nil {
		t.Fatal(err)
	}
	if !state.mail.warnOpen || state.mail.save != nil || state.mail.picking {
		t.Fatal("the first save must wait for the plaintext warning")
	}
	screen.Key(0, ui.KeyEscape)
	if state.mail.warnOpen || state.mail.warnAccepted || state.mail.picking {
		t.Fatal("Escape did not cancel the warning")
	}
}

func TestMailPassphraseRetryAndWorkspaceChange(t *testing.T) {
	type event struct {
		fn   func()
		done chan struct{}
	}
	events := make(chan event)
	state := &uiState{workspace: "/before"}
	state.mailDispatch = func(fn func()) {
		e := event{fn, make(chan struct{})}
		events <- e
		<-e.done
	}
	cursor := func() {
		e := awaitMailValue(t, events)
		e.fn()
		close(e.done)
	}
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	expected := []byte(hex.EncodeToString(random[:]))
	clear(random[:])
	defer clear(expected)
	answered := make(chan bool, 1)
	signer := mailpgp.Key{PacketID: "1234567890ABCDEF"}
	state.mail.processor = func(ctx context.Context, _ mailpgp.Request, cb mailpgp.Callbacks) (mailpgp.Result, error) {
		pass, err := cb.Passphrase(ctx, signer)
		if err != nil {
			return mailpgp.Result{}, err
		}
		answered <- bytes.Equal(pass, expected)
		clear(pass)
		return mailpgp.Result{Recipients: []mailpgp.Key{signer}, PlainText: []byte("partial body")}, mailpgp.ErrBadPassphrase
	}
	state.openMail([]string{"sample.msg"})
	cursor()
	if state.mail.prompt == nil || state.mail.prompt.key.PacketID != signer.PacketID {
		t.Fatal("passphrase request was not displayed")
	}
	state.mail.pass.replace(string(expected))
	state.submitMailPassphrase(state.mail.prompt)
	cursor()
	if !awaitMailValue(t, answered) {
		t.Fatal("processor did not receive the entered bytes")
	}
	cursor()
	if state.mail.pass.bytes != nil || state.mail.problem != "bad_passphrase" ||
		state.mail.resultReady || len(state.mail.body.plain) != 0 {
		t.Fatal("passphrase or partial body survived the failed attempt")
	}
	state.startMail(state.mail.req)
	cursor()
	if state.mail.prompt == nil {
		t.Fatal("retry did not ask for the passphrase")
	}
	if !state.adoptWorkspace("/after") || state.mail.prompt != nil || state.mail.job != nil {
		t.Fatal("workspace change did not cancel the prompt and processing")
	}
	cursor() // delayed prompt teardown must leave the new workspace alone
	if state.mail.resultReady || state.mail.req.Path != "" || state.workspace != "/after" {
		t.Fatal("old workspace operation changed the new workspace")
	}
}

func TestMailDecryptFailureKeepsKeyChoice(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	job := &mailJob{ctx: ctx, cancel: cancel}
	state := &uiState{tab: 2, fileOp: studioOpMail}
	state.mail.job = job
	state.mail.req = mailpgp.Request{Path: "retry.eml", SelectedFingerprint: strings.Repeat("A", 40)}
	result := mailpgp.Result{
		Candidates: []mailpgp.Key{{PrimaryFingerprint: strings.Repeat("B", 40), UserID: "Other test key"}},
		PlainText:  []byte("partial plaintext"),
	}
	state.completeMail(job, &result, &mailBody{}, mailpgp.ErrDecrypt)
	if state.mail.resultReady || len(state.mail.result.PlainText) != 0 {
		t.Fatal("failed decryption retained partial plaintext")
	}
	screen := ui.NewTester(state.view, 1120, 780)
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		state.langIdx = LangIndex(lang)
		screen.Frame()
		if _, ok := screen.Find(state.mailText("decrypt_retry")); !ok {
			t.Errorf("%s: retry guidance is missing", lang)
		}
		if _, ok := screen.Find(state.mailText("retry")); !ok {
			t.Errorf("%s: retry action is missing", lang)
		}
	}
}

func TestMailClearDiscardsStaleResultAndCancels(t *testing.T) {
	cancelled := make(chan struct{})
	state := &uiState{}
	state.mail.processor = func(ctx context.Context, _ mailpgp.Request, cb mailpgp.Callbacks) (mailpgp.Result, error) {
		cb.Progress(mailpgp.Progress{Stage: mailpgp.StageAttachments, Done: 50 << 20, Total: 50 << 20})
		<-ctx.Done()
		close(cancelled)
		return mailpgp.Result{}, ctx.Err()
	}
	state.openMail([]string{"large.eml"})
	job := state.mail.job
	state.resetMail()
	awaitMailValue(t, cancelled)

	staleBody := mailBody{plain: [][]byte{[]byte("old content")}}
	stale := mailpgp.Result{Header: mailpgp.Header{Subject: "old subject"}}
	state.completeMail(job, &stale, &staleBody, nil)
	if state.mail.resultReady || state.mail.job != nil || state.mail.req.Path != "" {
		t.Fatal("stale result changed the idle workbench")
	}
	staleBody.clear()
}

func TestMailBodyIsInertFormattedAndPaginated(t *testing.T) {
	source := []byte(`<html><head><style>ignored-style</style></head><body>
	<h2>Heading</h2><p><a href="https://invalid.example/" onclick="ignored-event">visible link text</a>
	<strong>bold</strong> <em>italic</em> &amp; more<img src="https://invalid.example/tracker" alt="hidden-image">
	<iframe>ignored-frame</iframe><script>ignored-script</script></p>
	<ul><li>list item</li></ul></body></html>`)
	pages, err := formatMailHTML(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 {
		t.Fatalf("unexpected formatted page count: %d", len(pages))
	}
	var visible strings.Builder
	var bold, italic, heading bool
	for _, run := range pages[0] {
		visible.Write(run.text)
		bold = bold || (run.bold && bytes.Contains(run.text, []byte("bold")))
		italic = italic || (run.italic && bytes.Contains(run.text, []byte("italic")))
		heading = heading || (run.heading && bytes.Contains(run.text, []byte("Heading")))
	}
	got := visible.String()
	if strings.Contains(got, "ignored-") || strings.Contains(got, "invalid.example") ||
		strings.Contains(got, "hidden-image") || !strings.Contains(got, "& more\n• list item") ||
		!bold || !italic || !heading {
		t.Fatalf("bad restricted presentation: %q", got)
	}
	plain := []byte(strings.Repeat("文é🌍", 4800))
	formattedSource := bytes.Clone(plain)
	result := mailpgp.Result{PlainText: plain, HTML: formattedSource}
	body := prepareMailBody(context.Background(), &result)
	if len(body.plain) < 2 || len(body.formatted) < 2 || result.PlainText != nil {
		t.Fatal("large body was not paginated with transferred ownership")
	}
	for _, page := range body.plain {
		if len(page) > mailPageBytes || !utf8.Valid(page) {
			t.Fatal("plain-text page splits a UTF-8 character or exceeds the limit")
		}
	}
	owned := body.formatted[0][0].text
	body.clear()
	if !bytes.Equal(plain, make([]byte, len(plain))) || !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("body buffers were not cleared")
	}
	result.Clear()
}

func TestMailAttachmentsSaveSelectedAndAllWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	items := []mailpgp.Attachment{
		{Name: "../one.txt", Bytes: []byte("first")},
		{Name: "test.txt", Bytes: []byte("second")},
		{Name: "test.txt", Bytes: []byte("third")},
	}
	if err := os.WriteFile(filepath.Join(dir, "test.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	job := &mailSaveJob{total: 2}
	report := saveMailItems(context.Background(), dir, items, []int{1, 2}, job.advance)
	if report.canceled || job.completed() != 2 || len(report.entries) != 2 ||
		report.entries[0] != (mailSaveEntry{name: "test (2).txt"}) ||
		report.entries[1] != (mailSaveEntry{name: "test (3).txt"}) {
		t.Fatalf("selected save: %+v", report)
	}
	job = &mailSaveJob{total: 3}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	report = saveMailItems(ctx, dir, items, []int{0, 1, 2}, func() {
		job.advance()
		cancel()
	})
	if !report.canceled || job.completed() != 1 || len(report.entries) != 1 || report.entries[0].problem != "" {
		t.Fatalf("canceled batch: %+v", report)
	}
	for name, want := range map[string]string{
		"test.txt": "keep", "test (2).txt": "second", "test (3).txt": "third", report.entries[0].name: "first",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Fatalf("after cancellation, %s = %q, %v", name, got, err)
		}
	}
	report = saveMailItems(context.Background(), dir, items, []int{0, 1, 2}, func() {})
	if len(report.entries) != 3 || report.entries[1].name != "test (4).txt" || report.entries[2].name != "test (5).txt" {
		t.Fatalf("all-attachment save did not number repeated names: %+v", report)
	}
	report = saveMailItems(context.Background(), filepath.Join(dir, "nonexistent"), items, []int{0, 2}, func() {})
	if len(report.entries) != 2 || report.entries[0].problem != "save_directory" || report.entries[1].problem != "save_directory" {
		t.Fatalf("missing directory did not account for both failed attachments: %+v", report)
	}
}

func TestMailAttachmentPromiseDefersDeliveryAndWipesAfterRelease(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("sample attachment")
	state := &uiState{}
	state.mail.attachments = newMailAttachmentSet([]mailpgp.Attachment{
		{Name: "CON.txt", Bytes: secret},
	})
	source := state.makeMailDragSource(0, state.mail.attachments.items[0])
	if p := source.Begin(); p != nil || !state.mail.warnOpen {
		t.Fatal("the first drag did not show the plaintext warning")
	}
	state.mail.warnOpen, state.mail.warnAccepted = false, true
	p := source.Begin()
	if p == nil {
		t.Fatal("could not acquire file promise")
	}
	defer p.Release()
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("gesture staged a plaintext path: %v, %v", files, err)
	}
	name, err := p.WriteAtDrop(context.Background(), dir)
	if err != nil || name != "_CON.txt" {
		t.Fatalf("delivery did not save the safe basename: %s, %v", name, err)
	}
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("delivery did not write the attachment bytes")
	}
	state.resetMail()
	if _, err := p.WriteAtDrop(context.Background(), dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("retired source allowed file delivery: %v", err)
	}
	p.Release()
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("retired attachment was not wiped after release")
	}
}

func newMailDragConfirmState(t *testing.T) (*uiState, *mailDragProbe) {
	t.Helper()
	probe := &mailDragProbe{}
	state := &uiState{tab: 2, fileOp: studioOpMail}
	state.mail.platform = probe
	state.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		t.Fatal("a confirmation drag started mail processing")
		return mailpgp.Result{}, nil
	}
	state.mail.attachments = newMailAttachmentSet([]mailpgp.Attachment{{
		Name: "report.txt", Bytes: []byte("012345"),
	}})
	t.Cleanup(state.resetMail)
	return state, probe
}

func mailDragFrom(t *testing.T, screen *ui.Tester, label string) ui.Point {
	t.Helper()
	box, ok := screen.Find(label)
	if !ok {
		screen.Scroll(ui.Point{X: 400, Y: 400}, 0, 480)
		box, ok = screen.Find(label)
	}
	if !ok {
		t.Fatalf("missing %q among %q", label, screen.Texts())
	}
	from := box.Center()
	screen.PressButton(from, 0, 1)
	to := ui.Point{X: from.X + 24, Y: from.Y}
	screen.MoveTo(to)
	return to
}

func endMailDrag(screen *ui.Tester, at ui.Point) {
	screen.ReleaseButton(at, 0)
	screen.FinishDataDrag(transfer.Result{Canceled: true})
}

func TestMailConfirmRestoresDragAndSave(t *testing.T) {
	t.Run("continue", func(t *testing.T) {
		state, probe := newMailDragConfirmState(t)
		screen := ui.NewTester(state.view, 1120, 900)
		if probe.binds != 1 {
			t.Fatalf("first view bound %d drag sources", probe.binds)
		}
		at := mailDragFrom(t, screen, "report.txt")
		if probe.begins != 0 || !state.mail.warnOpen || screen.DataDrag() == nil {
			t.Fatalf("first gesture begins=%d warning=%v drag=%v", probe.begins, state.mail.warnOpen, screen.DataDrag() != nil)
		}
		endMailDrag(screen, at)
		if err := screen.Click(state.mailText("continue")); err != nil {
			t.Fatal(err)
		}
		if armed := state.mail.dragArmed.Peek(); !state.mail.warnAccepted || state.mail.warnOpen || armed != 1 || probe.binds != 2 {
			t.Fatalf("after continue accepted=%v warning=%v armed=%d binds=%d", state.mail.warnAccepted, state.mail.warnOpen, armed, probe.binds)
		}
		if !slices.Contains(screen.Texts(), state.mailText("drag_again")) {
			t.Fatalf("second-drag hint missing: %q", screen.Texts())
		}
		at = mailDragFrom(t, screen, "report.txt")
		drag := screen.DataDrag()
		if probe.begins != 1 || drag == nil || len(drag.Data.Formats()) == 0 {
			t.Fatalf("second gesture begins=%d formats=%v", probe.begins, drag)
		}
		endMailDrag(screen, at)
		if slices.Contains(screen.Texts(), state.mailText("drag_again")) {
			t.Fatalf("second-drag hint remained after the native gesture: %q", screen.Texts())
		}
		if probe.binds != 2 {
			t.Fatalf("clearing the hint rebound the drag source %d times", probe.binds)
		}
		if err := screen.Click(state.mailText("save")); err != nil {
			t.Fatal(err)
		}
		if !state.mail.picking || state.mail.warnOpen {
			t.Fatal("Save stayed disabled after confirmation")
		}
	})
	t.Run("escape", func(t *testing.T) {
		assertMailCancelRestoresSave(t, func(screen *ui.Tester, state *uiState) {
			screen.Key(0, ui.KeyEscape)
		})
	})
	t.Run("cancel", func(t *testing.T) {
		assertMailCancelRestoresSave(t, func(screen *ui.Tester, state *uiState) {
			if err := screen.Click(state.tr("btn.cancel")); err != nil {
				t.Fatal(err)
			}
		})
	})
}

func assertMailCancelRestoresSave(t *testing.T, dismiss func(*ui.Tester, *uiState)) {
	t.Helper()
	state, probe := newMailDragConfirmState(t)
	screen := ui.NewTester(state.view, 1120, 900)
	at := mailDragFrom(t, screen, "report.txt")
	if probe.begins != 0 || !state.mail.warnOpen {
		t.Fatalf("first gesture begins=%d warning=%v", probe.begins, state.mail.warnOpen)
	}
	endMailDrag(screen, at)
	dismiss(screen, state)
	if armed := state.mail.dragArmed.Peek(); state.mail.warnOpen || state.mail.warnAccepted || armed != 0 || probe.binds != 2 {
		t.Fatalf("after dismiss warning=%v accepted=%v armed=%d binds=%d", state.mail.warnOpen, state.mail.warnAccepted, armed, probe.binds)
	}
	if err := screen.Click(state.mailText("save")); err != nil {
		t.Fatal(err)
	}
	if !state.mail.warnOpen || state.mail.picking || state.mail.warnAccepted {
		t.Fatal("Save did not ask for confirmation again")
	}
}

func TestMailDefaultFingerprintPersistsWithoutMailState(t *testing.T) {
	state := &uiState{}
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	state.applyUserConfig(userConfig{MailDefaultFingerprint: "raw-data"}, false)
	if state.mailDefaultFP != "" {
		t.Fatal("invalid fingerprint was accepted")
	}
	fp := strings.Repeat("a1", 20)
	state.applyUserConfig(userConfig{MailDefaultFingerprint: fp}, false)
	state.mail.req.Path = "private-message.eml"
	if err := writeUserConfig(config, state.snapshotUserConfig()); err != nil {
		t.Fatal(err)
	}
	loaded := loadUserConfig(config)
	if loaded.MailDefaultFingerprint != strings.ToUpper(fp) {
		t.Fatal("full default fingerprint was not restored")
	}
	data, err := os.ReadFile(config)
	if err != nil || bytes.Contains(data, []byte(state.mail.req.Path)) {
		t.Fatal("mail request leaked to preferences")
	}
	for _, key := range []string{"tab", "layer_choose", "drop_invalid", "sig.revoked-key", "save_summary"} {
		for _, lang := range langOrder {
			if Tr(lang, "mail."+key) == "mail."+key {
				t.Fatalf("missing translation %s/%s", lang, key)
			}
		}
	}
}

func awaitMailValue[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mail operation")
		var zero T
		return zero
	}
}
