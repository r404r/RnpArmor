package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func decPair(pair string, n int) string { return strings.Repeat(pair, n) }

func decSecretKey(name, pair string, sub bool) rnp.KeySummary {
	return rnp.KeySummary{
		PrimaryUID: name, Fingerprint: decPair(pair, 20), KeyID: decPair(pair, 8),
		IsPrimary: !sub, IsSub: sub, HasSecret: true, KeyMaterialValid: true,
		SecretProtection: "None", CanEncrypt: true,
	}
}

func decryptFixtureKeys() (alpha, beta, gamma rnp.KeySummary) {
	alpha = decSecretKey("Synthetic Alpha", "A1", false)
	sub := decSecretKey("", "B2", true)
	alpha.Subkeys = []rnp.KeySummary{sub}
	beta = decSecretKey("Synthetic Beta", "C3", false)
	gamma = decSecretKey("Synthetic Gamma", "D4", false)
	gamma.SecretProtection = "Encrypted"
	gamma.IsProtected = true
	gamma.IsLocked = true
	return alpha, beta, gamma
}

func newDecryptStudio(lang Lang, tab int) *uiState {
	s := secretKeyTableFixture(lang)
	s.tab = tab
	s.textOp = studioOpDecrypt
	s.fileOp = studioOpDecrypt
	alpha, beta, gamma := decryptFixtureKeys()
	s.keys = []rnp.KeySummary{alpha, beta, gamma}
	s.workspace = "/demo/synthetic-workspace"
	s.statusKey = "status.ready"
	s.textSplitPct = studioSplitDefault
	s.fileSplitPct = studioSplitDefault
	return s
}

func plantTextDecrypt(s *uiState, body string, insp rnp.Inspection) {
	s.textDecryptInput = body
	s.textDec.inputID = decryptInputKey(body)
	s.textDec.insp = insp
	s.textDec.ready = true
	s.textDec.checking = false
	s.textDec.readErr = ""
	s.textDec.applyClassDefaults()
}

func plantFileDecrypt(s *uiState, path string, insp rnp.Inspection) {
	s.fileSrc = path
	s.fileDec.inputID = path
	s.fileDec.insp = insp
	s.fileDec.ready = true
	s.fileDec.checking = false
	s.fileDec.readErr = ""
	s.fileDec.applyClassDefaults()
}

func renderDecrypt(s *uiState, w, h int) *ui.Tester {
	tt := ui.NewTester(s.view, float32(w), float32(h))
	setTesterPreferences(tt, ui.Preferences{TextScale: 1.25})
	return tt
}

func saveDecryptShot(t *testing.T, tt *ui.Tester, name string) {
	t.Helper()
	dir := t.TempDir()
	if explicit := os.Getenv("RNPARMOR_DECRYPT_SHOTS"); explicit != "" {
		dir = explicit
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, tt.Image()); err != nil {
		t.Fatal(err)
	}
}

func subkeyFilterFocused(tt *ui.Tester) bool {
	for _, item := range tt.AccessAll() {
		if item.Focused && item.Role == ui.RoleTextField && !item.Search {
			return true
		}
	}
	return false
}

func accessExact(tt *ui.Tester, name string) (ui.AccessInfo, bool) {
	for _, item := range tt.AccessAll() {
		if item.Name == name {
			return item, true
		}
	}
	return ui.AccessInfo{}, false
}

func TestDecryptFormClassification(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	s.textDecryptInput = ""
	tt := renderDecrypt(s, 1120, 780)
	if !tt.HasText(s.tr("note.decrypt_empty")) || tt.HasText(s.tr("btn.decrypt_text")) {
		t.Fatal("empty decrypt form")
	}
	saveDecryptShot(t, tt, "text-empty-1120-en.png")

	s.textDecryptInput = "not-openpgp"
	s.syncTextDecrypt()
	tt.Frame()
	if s.textDec.insp.Class != rnp.ClassNotPGP || !tt.HasText(s.tr("badge.not_pgp")) {
		t.Fatalf("not pgp class %v", s.textDec.insp.Class)
	}
	if tt.HasText(s.tr("note.decrypt_nomatch")) {
		t.Fatal("plain text was treated as a missing key")
	}

	s.textDecryptInput = "-----BEGIN PGP MESSAGE-----\n\n"
	s.syncTextDecrypt()
	tt.Frame()
	if s.textDec.insp.Class != rnp.ClassPending || !tt.HasText(s.tr("note.type_unknown")) {
		t.Fatalf("truncated class %v", s.textDec.insp.Class)
	}
	if tt.HasText(s.tr("note.decrypt_nomatch")) || tt.HasText(s.tr("btn.choose_key")) {
		t.Fatal("truncated input offered key selection")
	}

	alpha, _, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{
		Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.Subkeys[0].KeyID},
	})
	tt.Frame()
	if s.textDec.chosenFP != alpha.Fingerprint || !tt.HasText("Synthetic Alpha") || !tt.HasText(alpha.Fingerprint) {
		t.Fatalf("unique match fp=%s", s.textDec.chosenFP)
	}
	if tt.HasText("Synthetic Beta") || tt.HasText("Synthetic Gamma") {
		t.Fatal("unrelated keys were offered as the automatic match")
	}
	btn, ok := accessExact(tt, s.tr("btn.decrypt_text"))
	if !ok || btn.Disabled {
		t.Fatal("unique match did not enable decrypt")
	}
	saveDecryptShot(t, tt, "text-auto-1120-en.png")
}

func TestDecryptWrongKeyStaysPut(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	alpha, beta, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{
		Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.Subkeys[0].KeyID},
	})
	s.textDec.mode = decModeSpecify
	s.textDec.chosenFP = beta.Fingerprint
	s.textDec.mismatch = true
	tt := renderDecrypt(s, 680, 780)
	if s.textDec.chosenFP != beta.Fingerprint {
		t.Fatal("wrong key was replaced")
	}
	warn, ok := tt.Find(s.tr("note.decrypt_mismatch"))
	fp, okFP := tt.Find(beta.Fingerprint)
	change, okBtn := accessExact(tt, s.tr("btn.change_key"))
	if !ok || !okFP || !okBtn || !(warn.Y < change.Bounds.Y && change.Bounds.Y < fp.Y) {
		t.Fatalf("reselect order warn=%v btn=%v fp=%v ok=%v %v %v", warn.Y, change.Bounds.Y, fp.Y, ok, okFP, okBtn)
	}
	dec, ok := accessExact(tt, s.tr("btn.decrypt_text"))
	if !ok || !dec.Disabled {
		t.Fatal("wrong key still allowed decrypt")
	}
	saveDecryptShot(t, tt, "text-wrong-680-en.png")

	if err := tt.Click(s.tr("btn.change_key")); err != nil {
		t.Fatal(err)
	}
	if !s.textDec.picker || !s.textDec.pickerAll || !tt.HasText(s.tr("dlg.choose_key_hint")) {
		t.Fatal("specify picker did not list workspace decrypt keys")
	}
	if s.textDec.chosenFP != beta.Fingerprint {
		t.Fatal("opening the picker changed the key")
	}
	tt.Key(0, ui.KeyEscape)
	if s.textDec.picker || s.textDec.chosenFP != beta.Fingerprint {
		t.Fatal("escape committed or cleared the key")
	}
}

func TestDecryptPickerConfirmAndAnonymous(t *testing.T) {
	s := newDecryptStudio(LangZH, 1)
	alpha, beta, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{
		Class:       rnp.ClassEncrypted,
		NamedKeyIDs: []string{alpha.Subkeys[0].KeyID, beta.KeyID},
	})
	tt := renderDecrypt(s, 680, 780)
	if s.textDec.chosenFP != "" || !tt.HasText("2") {
		t.Fatalf("several matches chosen=%s", s.textDec.chosenFP)
	}
	if err := tt.Click(s.tr("btn.choose_match")); err != nil {
		t.Fatal(err)
	}
	if s.textDec.pickerAll || !tt.HasText(s.tr("dlg.choose_match_hint")) || tt.HasText("Synthetic Gamma") {
		t.Fatal("automatic picker listed a key that does not match")
	}
	focused := false
	for _, item := range tt.AccessAll() {
		if item.Search && item.Focused {
			focused = true
		}
	}
	if !focused {
		t.Fatal("picker did not focus the filter")
	}
	saveDecryptShot(t, tt, "text-picker-680-zh.png")
	label := "Synthetic Beta " + beta.Fingerprint
	if err := tt.Click(label); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click(s.tr("btn.confirm")); err != nil {
		t.Fatal(err)
	}
	if s.textDec.picker || s.textDec.chosenFP != beta.Fingerprint || s.textDec.mode != decModeAuto {
		t.Fatalf("confirm fp=%s mode=%d open=%v", s.textDec.chosenFP, s.textDec.mode, s.textDec.picker)
	}

	s.invalidateDecrypt(false)
	plantTextDecrypt(s, "SYNTHETIC-HIDDEN", rnp.Inspection{Class: rnp.ClassEncrypted, Anonymous: 1})
	tt.Frame()
	if s.textDec.mode != decModeSpecify || s.textDec.chosenFP != "" || !tt.HasText(s.tr("note.decrypt_hidden")) {
		t.Fatal("hidden recipient was auto-matched")
	}
	if tt.HasText("Synthetic Alpha") {
		t.Fatal("hidden recipient scanned workspace keys into the form")
	}
}

func TestDecryptPasswordSwitchClearsUnused(t *testing.T) {
	s := newDecryptStudio(LangZH, 1)
	alpha, _, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{
		Class: rnp.ClassEncrypted, SKESK: 1,
	})
	tt := renderDecrypt(s, 680, 780)
	if tt.HasText(s.tr("mode.decrypt_private")) || !tt.HasText(s.tr("label.decrypt_message")) {
		t.Fatal("password-only input offered a private key")
	}
	saveDecryptShot(t, tt, "text-password-680-zh.png")

	plantTextDecrypt(s, "SYNTHETIC-MIXED", rnp.Inspection{
		Class: rnp.ClassEncrypted, SKESK: 1, NamedKeyIDs: []string{alpha.Subkeys[0].KeyID},
	})
	tt.Frame()
	if s.textDec.method != decMethodPrivate || !tt.HasText(s.tr("mode.decrypt_private")) {
		t.Fatal("switching to mixed input did not show the private-key option with empty passphrases")
	}

	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	fixture := hex.EncodeToString(raw[:])
	clear(raw[:])
	s.textDecryptPass.replace(fixture)
	s.textDec.unlockPass.replace(fixture)
	if s.textDecryptPass.blank() || s.textDec.unlockPass.blank() {
		t.Fatal("the two passphrase fields must be filled before switching methods")
	}
	tt.Frame()
	if err := tt.Click(s.tr("mode.decrypt_message")); err != nil {
		t.Fatal(err)
	}
	if s.textDec.method != decMethodMessage || !s.textDec.unlockPass.blank() {
		t.Fatal("switching to the message password kept the key passphrase")
	}
	if err := tt.Click(s.tr("mode.decrypt_private")); err != nil {
		t.Fatal(err)
	}
	if !s.textDecryptPass.blank() {
		t.Fatal("switching back to the private key kept the message password")
	}
}

func TestDecryptSignatureRouting(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	plantTextDecrypt(s, "SYNTHETIC-SIGNED", rnp.Inspection{Class: rnp.ClassClearSigned})
	tt := renderDecrypt(s, 1120, 780)
	if !tt.HasText(s.tr("note.signed_text")) || !tt.HasText(s.tr("btn.verify_text")) {
		t.Fatal("signed text did not offer verify")
	}
	if tt.HasText(s.tr("label.decrypt_with")) {
		t.Fatal("signed text asked for a decrypt method")
	}

	plantTextDecrypt(s, "SYNTHETIC-DETACHED", rnp.Inspection{Class: rnp.ClassDetached})
	tt.Frame()
	if err := tt.Click(s.tr("btn.goto_verify")); err != nil {
		t.Fatal(err)
	}
	if s.textOp != studioOpVerify || s.textVerifyInput != "" || s.textVerifyDetached != "SYNTHETIC-DETACHED" {
		t.Fatalf("detached text op=%d input=%q sig=%q", s.textOp, s.textVerifyInput, s.textVerifyDetached)
	}
	focused := false
	for _, item := range tt.AccessAll() {
		if item.Multiline && item.Focused && item.Value == "" {
			focused = true
		}
	}
	if !focused {
		t.Fatal("detached text did not focus the empty original")
	}

	s = newDecryptStudio(LangEN, 2)
	s.fileDst = "/demo/synthetic-out.bin"
	plantFileDecrypt(s, "/demo/synthetic-signed.asc", rnp.Inspection{Class: rnp.ClassClearSigned})
	tt = renderDecrypt(s, 1120, 780)
	if !tt.HasText(s.tr("label.destination")) || !tt.HasText(s.tr("note.signed_file")) || !tt.HasText(s.tr("btn.extract_original")) || !tt.HasText(s.tr("note.extract_unverified")) || !tt.HasText(s.tr("btn.goto_verify")) {
		t.Fatal("signed file hid extract, the unverified mark, or verify")
	}
	saveDecryptShot(t, tt, "file-signed-1120-en.png")
	narrow := renderDecrypt(s, 680, 780)
	saveDecryptShot(t, narrow, "file-signed-680-en.png")
	s.fileDst = ""
	tt.Frame()
	extract, found := accessExact(tt, s.tr("btn.extract_original"))
	if !found || !extract.Disabled {
		t.Fatal("empty destination enabled extract")
	}
	s.fileDst = "/demo/synthetic-out.bin"
	tt.Frame()
	if err := tt.Click(s.tr("btn.goto_verify")); err != nil {
		t.Fatal(err)
	}
	if s.fileOp != studioOpVerify || s.fileDetached || s.fileSrc != "/demo/synthetic-signed.asc" || s.fileDst != "/demo/synthetic-out.bin" {
		t.Fatalf("signed file route src=%q dst=%q detached=%v op=%d", s.fileSrc, s.fileDst, s.fileDetached, s.fileOp)
	}

	s = newDecryptStudio(LangJA, 2)
	s.fileDst = "/demo/synthetic-out.bin"
	plantFileDecrypt(s, "/demo/synthetic-detached.sig", rnp.Inspection{Class: rnp.ClassDetached})
	tt = renderDecrypt(s, 680, 780)
	if tt.HasText(s.tr("label.destination")) {
		t.Fatal("detached file showed save")
	}
	saveDecryptShot(t, tt, "file-detached-680-ja.png")
	if err := tt.Click(s.tr("btn.goto_verify")); err != nil {
		t.Fatal(err)
	}
	if s.fileSig != "/demo/synthetic-detached.sig" || s.fileSrc != "" || !s.fileDetached || s.fileOp != studioOpVerify || s.fileDst != "/demo/synthetic-out.bin" {
		t.Fatalf("detached file route src=%q sig=%q dst=%q", s.fileSrc, s.fileSig, s.fileDst)
	}
}

func TestDecryptInvalidateCancelAndPublish(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{Class: rnp.ClassEncrypted, SKESK: 1})
	s.textOutput = "synthetic-body"
	s.textDec.result.kind = "pass"
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	s.textDecryptPass.replace(string(raw[:]))
	s.textDecryptInput = "OTHER-LABEL"
	s.syncTextDecrypt()
	if s.textOutput != "" || s.textDec.result.kind != "" || !s.textDecryptPass.blank() {
		t.Fatal("editing the input kept the old result or password")
	}

	s.textOutput = "synthetic-body"
	s.textDec.chosenFP = "A1"
	next := t.TempDir()
	if !s.adoptWorkspace(next) || s.textOutput != "" || s.textDec.chosenFP != "" || s.workspace != next {
		t.Fatal("workspace change kept decrypt state")
	}

	s.textDec.epoch = 4
	s.textOutput = "synthetic-body"
	s.cancelDecrypt(false)
	if s.textOutput != "" || s.textDec.epoch == 4 || !s.textDec.canceled {
		t.Fatal("cancel did not drop the plaintext")
	}

	s.textDec.epoch = 2
	s.textDec.inputID = "id"
	s.finishDecrypt(decryptJob{epoch: 1, inputID: "id", lang: s.langIdx}, decryptDone{plain: []byte("synthetic-body")})
	if s.textOutput != "" {
		t.Fatal("stale result published plaintext")
	}
	s.mainClosed = true
	s.textDec.epoch = 3
	s.finishDecrypt(decryptJob{epoch: 3, inputID: "id", lang: s.langIdx}, decryptDone{plain: []byte("synthetic-body")})
	if s.textOutput != "" {
		t.Fatal("closed window published plaintext")
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	dirID, err := rnp.DirectoryID(dir)
	if err != nil {
		t.Fatal(err)
	}
	fileUI := &uiState{fileSrc: src, fileDst: dst}
	fileUI.fileDec.epoch = 3
	fileUI.fileDec.inputID = src
	job := decryptJob{
		file: true, act: decActDecrypt, epoch: 3, inputID: src,
		srcPath: src, dest: dst, srcDigest: sum, srcID: id, hasSrc: true,
		dirID: dirID, hasDir: true,
	}
	fileUI.mainClosed = true
	done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("closed publish %v", done.err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("closed window left an output file")
	}

	fileUI.mainClosed = false
	if err := os.WriteFile(dst, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	done = finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, rnp.ErrExists) {
		t.Fatalf("existing dest %v", done.err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "keep-me" {
		t.Fatal("existing destination was replaced")
	}
	os.Remove(dst)
	done = finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if done.err != nil || done.published != dst {
		t.Fatalf("publish %v", done.err)
	}
	got, err = os.ReadFile(dst)
	if err != nil || string(got) != "synthetic-body" {
		t.Fatal("published output mismatch")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if len(matches) != 0 {
		t.Fatalf("temp files left: %v", matches)
	}

	fresh := filepath.Join(dir, "fresh")
	if err := os.Mkdir(fresh, 0o700); err != nil {
		t.Fatal(err)
	}
	dirJob := job
	dirJob.dest = filepath.Join(fresh, "out.bin")
	done = finishPlain(context.Background(), dirJob, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("replaced directory %v", done.err)
	}
	if _, err := os.Stat(dirJob.dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("plaintext landed in the replacement directory")
	}
	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := bytes.Repeat([]byte{'Z'}, len(data))
	if err := os.WriteFile(src, rewritten, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(src, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	os.Remove(dst)
	done = finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("equal-length rewrite %v", done.err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rewritten source was published")
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	// A replacement created immediately can reuse the freed inode on overlay
	// filesystems. The spacer takes that inode so the new source is distinct.
	if err := os.WriteFile(filepath.Join(dir, "inode-spacer"), []byte("spacer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(src, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	done = finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("replaced inode %v", done.err)
	}
	fileUI.fileDec.epoch = job.epoch + 1
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	held, hid, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	job.srcDigest = sha256.Sum256(held)
	job.srcID = hid
	job.hasSrc = true
	job.epoch = fileUI.fileDec.epoch
	job.dest = filepath.Join(dir, "late.bin")
	pre := job
	fileUI.fileSrc = src
	fileUI.fileDst = pre.dest
	fileUI.fileDec.epoch++
	done = finishPlain(context.Background(), pre, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("cancel before publish %v", done.err)
	}
	if _, err := os.Stat(pre.dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancel before publish created a file")
	}
	fileUI.fileDec.epoch = pre.epoch
	done = finishPlain(context.Background(), pre, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if done.err != nil || done.published == "" {
		t.Fatalf("publish before cancel %v", done.err)
	}
	fileUI.finishDecrypt(pre, done)
	if !fileUI.fileDec.committed || fileUI.fileDec.receipt != done.published || !strings.Contains(fileUI.fileOutput, done.published) {
		t.Fatal("publish receipt missing")
	}
	fileUI.cancelDecrypt(true)
	if !fileUI.fileDec.committed || fileUI.fileDec.canceled || fileUI.fileDec.receipt != done.published || !strings.Contains(fileUI.fileOutput, done.published) {
		t.Fatal("cancel after commit replaced the success receipt")
	}
	if strings.Contains(fileUI.fileOutput, fileUI.tr("status.decrypt_canceled")) {
		t.Fatal("success receipt also said canceled")
	}
	got, err = os.ReadFile(done.published)
	if err != nil || string(got) != "synthetic-body" {
		t.Fatal("published bytes missing after a later cancel")
	}
	fileUI.fileDec.epoch++
	fileUI.finishDecrypt(pre, done)
	if fileUI.fileDec.receipt != "" || fileUI.fileDec.committed || strings.Contains(fileUI.fileOutput, done.published) {
		t.Fatal("a new request generation restored the old receipt")
	}
}

func TestDecryptUnlockCancel(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	alpha, _, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{
		Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.Subkeys[0].KeyID},
	})
	s.textDec.chosenFP = alpha.Fingerprint
	s.textDec.unlock = true
	s.textDec.unlockFP = alpha.Subkeys[0].Fingerprint
	s.textDec.unlockSub = true
	tt := renderDecrypt(s, 1120, 780)
	ok, found := accessExact(tt, s.tr("btn.ok"))
	if !found || !ok.Disabled || !tt.HasText(s.tr("label.unlock_sub")) {
		t.Fatal("empty unlock passphrase was acceptable")
	}
	s.decryptFocus = "unlock-pass"
	tt.Frame()
	focused := false
	for _, item := range tt.AccessAll() {
		if item.Focused && item.Role == ui.RoleTextField {
			focused = true
		}
	}
	if !focused {
		t.Fatal("unlock dialog did not focus the masked field")
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	const abc = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	secretBytes := make([]byte, len(raw))
	for i, b := range raw {
		secretBytes[i] = abc[int(b)%len(abc)]
	}
	secret := string(secretBytes)
	s.textDec.unlockPass.replace(secret)
	tt.Frame()
	for _, item := range tt.AccessAll() {
		if strings.Contains(item.Value, secret) || strings.Contains(item.Name, secret) {
			t.Fatal("unlock field exposed the passphrase")
		}
	}
	ok, found = accessExact(tt, s.tr("btn.ok"))
	if !found || ok.Disabled {
		t.Fatal("unlock OK stayed disabled after a passphrase")
	}
	if err := tt.Click(s.tr("btn.cancel")); err != nil {
		t.Fatal(err)
	}
	if s.textDec.unlock || !s.textDec.unlockPass.blank() || !s.textDec.canceled {
		t.Fatal("unlock cancel kept the passphrase")
	}
}

func TestDecryptSubkeyChooser(t *testing.T) {
	s := newDecryptStudio(LangZH, 1)
	alpha, _, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-HIDDEN", rnp.Inspection{
		Class: rnp.ClassEncrypted, Anonymous: 1,
	})
	s.textDec.chosenFP = alpha.Fingerprint
	s.textDec.mode = decModeSpecify
	a := alpha.Subkeys[0].Fingerprint
	b := decPair("E5", 20)
	s.textDec.subPick = true
	s.textDec.subHold = true
	s.textDec.subFPs = []string{a, b}
	s.decryptFocus = "sub-filter"
	tt := renderDecrypt(s, 680, 780)
	if !tt.HasText(s.tr("btn.choose_subkey")) || !tt.HasText(s.tr("note.subkey_candidates")) || !tt.HasText(s.tr("label.needs_passphrase")) {
		t.Fatal("subkey chooser did not explain the hidden recipient")
	}
	if !subkeyFilterFocused(tt) {
		t.Fatal("subkey chooser did not focus the plain filter")
	}
	for _, item := range tt.AccessAll() {
		if !strings.Contains(item.Name, a) && !strings.Contains(item.Name, b) {
			continue
		}
		if strings.Contains(item.Name, "匹配") || strings.Contains(item.Name, alpha.PrimaryUID) {
			t.Fatalf("subkey list used a match mark: %s", item.Name)
		}
	}
	saveDecryptShot(t, tt, "text-subkey-680-zh.png")
	confirm, found := accessExact(tt, s.tr("btn.unlock_subkey"))
	if !found || !confirm.Disabled {
		t.Fatal("empty subkey confirmation was accepted")
	}
	if _, found = accessExact(tt, s.tr("btn.confirm")); found {
		t.Fatal("subkey chooser used the generic confirm button")
	}
	if err := tt.Click(a); err != nil {
		t.Fatal(err)
	}
	tt.Key(0, ui.KeyDown)
	tt.Frame()
	if s.textDec.subSel != b && s.textDec.subSel != a {
		t.Fatalf("arrow left selection %q", s.textDec.subSel)
	}
	if s.textDec.subSel == a {
		tt.Key(0, ui.KeyDown)
		tt.Frame()
	}
	if s.textDec.subSel != b {
		t.Fatalf("arrow did not move to the next subkey, selection %q", s.textDec.subSel)
	}
	s.textDec.subSel = a
	s.textDec.subQ = b[:8]
	tt.Frame()
	confirm, found = accessExact(tt, s.tr("btn.unlock_subkey"))
	if !found || !confirm.Disabled || s.textDec.unlock {
		t.Fatal("filtered-out subkey stayed confirmable")
	}
	s.textDec.subQ = ""
	tt.Frame()
	if err := tt.Click(s.tr("btn.unlock_subkey")); err != nil {
		t.Fatal(err)
	}
	if !s.textDec.unlock || s.textDec.unlockFP != a || s.decryptFocus != "unlock-pass" || s.textDec.chosenFP != alpha.Fingerprint || s.textDec.method != decMethodPrivate {
		t.Fatalf("confirm fp=%q primary=%q unlock=%v focus=%s", s.textDec.unlockFP, s.textDec.chosenFP, s.textDec.unlock, s.decryptFocus)
	}
	if err := tt.Click(s.tr("btn.cancel")); err != nil {
		t.Fatal(err)
	}
	if !s.textDec.subPick || s.textDec.unlock || s.textDec.chosenFP != alpha.Fingerprint || s.decryptFocus != "sub-filter" {
		t.Fatal("passphrase cancel did not return to the subkey list")
	}
	tt.Frame()
	tt.Key(0, ui.KeyEscape)
	if s.textDec.subPick || s.decryptFocus != "key-trigger" {
		t.Fatal("escape did not return focus to the key button")
	}
}

func TestDecryptSubkeyButtonLanguages(t *testing.T) {
	alpha, _, _ := decryptFixtureKeys()
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		s := newDecryptStudio(lang, 1)
		plantTextDecrypt(s, "SYNTHETIC-HIDDEN", rnp.Inspection{Class: rnp.ClassEncrypted, Anonymous: 1})
		s.textDec.chosenFP = alpha.Fingerprint
		s.textDec.mode = decModeSpecify
		s.textDec.subPick = true
		s.textDec.subFPs = []string{alpha.Subkeys[0].Fingerprint, decPair("E5", 20)}
		s.decryptFocus = "sub-filter"
		tt := renderDecrypt(s, 680, 780)
		if _, found := accessExact(tt, s.tr("btn.unlock_subkey")); !found {
			t.Fatalf("%v missing the subkey button", lang)
		}
		if !subkeyFilterFocused(tt) {
			t.Fatalf("%v filter was not focused", lang)
		}
	}
}

func TestDecryptSubmitLive(t *testing.T) {
	if strings.TrimSpace(os.Getenv("RNPARMOR_LIBRNP")) == "" {
		t.Skip("RNPARMOR_LIBRNP is not set")
	}
	lib := testLib(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	alpha, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Synthetic Alpha <alpha@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Synthetic Beta <beta@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	recip := encryptFPOf(t, keys, alpha.Fingerprint)
	other := encryptFPOf(t, keys, beta.Fingerprint)
	plain := "synthetic-body"
	armor, err := sess.EncryptText(ctx, plain, rnp.EncryptOptions{RecipientFprints: []string{recip}, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	inline, err := sess.SignText(ctx, plain, alpha.Fingerprint, rnp.SignModeInline, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	msgPass := hex.EncodeToString(raw[:])
	sym, err := sess.EncryptText(ctx, plain, rnp.EncryptOptions{Password: msgPass, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}

	s := &uiState{libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN), statusKey: "status.ready"}
	s.textDecryptInput = armor
	s.syncTextDecrypt()
	if s.textDec.insp.Class != rnp.ClassEncrypted {
		t.Fatalf("class %v", s.textDec.insp.Class)
	}
	matches := s.decryptMatches(&s.textDec)
	if len(matches) != 1 || matches[0].PrimaryFP != strings.ToUpper(alpha.Fingerprint) && matches[0].PrimaryFP != alpha.Fingerprint {
		t.Fatalf("matches %d", len(matches))
	}
	s.textDec.chosenFP = matches[0].PrimaryFP
	s.submitDecrypt(false, decActDecrypt)
	if s.textOutput != plain || s.textDec.result.kind != "key" || s.textDec.result.primary == "" {
		t.Fatalf("key decrypt kind=%s err=%s out=%d", s.textDec.result.kind, s.textFormErr, len(s.textOutput))
	}
	if s.textDec.result.hasSub && s.textDec.result.sub == "" {
		t.Fatal("confirmed subkey had no fingerprint")
	}

	s.textDec.mode = decModeSpecify
	s.textDec.chosenFP = strings.ToUpper(beta.Fingerprint)
	s.textDec.mismatch = false
	s.textOutput = ""
	if s.decryptCanRun(false) || !knownKeyMismatch(&s.textDec, s.decryptMatches(&s.textDec)) {
		t.Fatal("named mismatch was still allowed to decrypt")
	}
	s.submitDecrypt(false, decActDecrypt)
	if s.textOutput != "" || !strings.EqualFold(s.textDec.chosenFP, beta.Fingerprint) || s.textDec.method != decMethodPrivate {
		t.Fatalf("wrong key switched or published out=%d method=%d", len(s.textOutput), s.textDec.method)
	}
	_ = other

	s.textDecryptInput = inline
	s.syncTextDecrypt()
	if s.textDec.insp.Class != rnp.ClassInlineSigned {
		t.Fatalf("inline class %v", s.textDec.insp.Class)
	}
	s.submitDecrypt(false, decActVerify)
	if s.textOutput != plain || !s.textDec.result.extract {
		t.Fatalf("verify extract err=%s out=%d", s.textFormErr, len(s.textOutput))
	}

	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "secring.gpg"), []byte("not-a-keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	passUI := &uiState{libPath: lib, workspace: bad, langIdx: LangIndex(LangEN), statusKey: "status.ready"}
	passUI.textDecryptInput = sym
	passUI.syncTextDecrypt()
	if passUI.textDec.insp.Class != rnp.ClassEncrypted || passUI.textDec.insp.SKESK == 0 {
		t.Fatalf("password class %v skesk %d", passUI.textDec.insp.Class, passUI.textDec.insp.SKESK)
	}
	passUI.textDec.method = decMethodMessage
	passUI.textDecryptPass.replace(msgPass)
	passUI.submitDecrypt(false, decActDecrypt)
	if passUI.textOutput != plain || passUI.textDec.result.kind != "pass" || !passUI.textDecryptPass.blank() {
		t.Fatalf("password decrypt kind=%s err=%s out=%d", passUI.textDec.result.kind, passUI.textFormErr, len(passUI.textOutput))
	}

	src := filepath.Join(ws, "cipher.asc")
	dst := filepath.Join(ws, "plain.out")
	if err := os.WriteFile(src, []byte(armor), 0o600); err != nil {
		t.Fatal(err)
	}
	fileUI := &uiState{libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN), statusKey: "status.ready", fileSrc: src, fileDst: dst}
	fileUI.syncFileDecrypt()
	waitDecryptReady(t, fileUI, true)
	fileMatches := fileUI.decryptMatches(&fileUI.fileDec)
	if len(fileMatches) != 1 {
		t.Fatalf("file matches %d class %v", len(fileMatches), fileUI.fileDec.insp.Class)
	}
	fileUI.fileDec.chosenFP = fileMatches[0].PrimaryFP
	fileUI.submitDecrypt(true, decActDecrypt)
	body, err := os.ReadFile(dst)
	if err != nil || string(body) != plain || strings.Contains(fileUI.fileOutput, plain) {
		t.Fatalf("file publish err=%v form=%s", err, fileUI.fileFormErr)
	}
}

func encryptFPOf(t *testing.T, keys []rnp.KeySummary, primary string) string {
	t.Helper()
	for _, key := range keys {
		if !strings.EqualFold(key.Fingerprint, primary) {
			continue
		}
		for _, sub := range key.Subkeys {
			if sub.CanEncrypt && sub.Fingerprint != "" {
				return sub.Fingerprint
			}
		}
		if key.CanEncrypt {
			return key.Fingerprint
		}
	}
	t.Fatal("no encrypt fingerprint")
	return ""
}

func waitDecryptReady(t *testing.T, s *uiState, file bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		p := s.decryptPane(file)
		ready := p.ready && !p.checking
		s.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("decrypt inspect did not finish")
}

func TestDecryptNamedMismatchDisablesFirstClick(t *testing.T) {
	s := newDecryptStudio(LangZH, 1)
	alpha, beta, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-NAMED", rnp.Inspection{
		Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.Subkeys[0].KeyID},
	})
	s.textDec.mode = decModeSpecify
	s.textDec.chosenFP = beta.Fingerprint
	tt := renderDecrypt(s, 1120, 780)
	if !tt.HasText(s.tr("note.decrypt_mismatch")) {
		t.Fatal("known mismatch waited for a click")
	}
	btn, found := accessExact(tt, s.tr("btn.decrypt_text"))
	if !found || !btn.Disabled || s.decryptCanRun(false) {
		t.Fatal("known mismatch left decrypt enabled")
	}
	plantTextDecrypt(s, "SYNTHETIC-HIDDEN", rnp.Inspection{
		Class: rnp.ClassEncrypted, Anonymous: 1,
	})
	s.textDec.mode = decModeSpecify
	s.textDec.chosenFP = alpha.Fingerprint
	tt.Frame()
	if tt.HasText(s.tr("note.decrypt_mismatch")) || !s.decryptCanRun(false) {
		t.Fatal("hidden recipient was treated as a known mismatch")
	}
}

func TestDecryptLeaveClearsPlaintext(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	s.textOutput = "synthetic-body"
	s.textDec.result.kind = "key"
	s.textDec.committed = true
	s.textDec.receipt = "kept"
	s.textOp = studioOpSign
	s.noteTextOpChanged()
	if s.textOutput != "" || s.textDec.result.kind != "" || s.textDec.committed || s.textDec.receipt != "" {
		t.Fatal("leaving decrypt restored the plaintext")
	}
	s.textOp = studioOpDecrypt
	s.textOutput = "synthetic-body"
	s.noteTextOpChanged()
	if s.textOutput != "synthetic-body" {
		t.Fatal("staying on decrypt cleared the result")
	}
}

func TestDecryptMessagePlaceholder(t *testing.T) {
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		s := newDecryptStudio(lang, 1)
		plantTextDecrypt(s, "SYNTHETIC-PASS", rnp.Inspection{Class: rnp.ClassEncrypted, SKESK: 1})
		tt := renderDecrypt(s, 680, 780)
		if !tt.HasText(s.tr("placeholder.decrypt_message")) || tt.HasText(s.tr("placeholder.unlock_pass")) {
			t.Fatalf("%v message field reused the key passphrase placeholder", lang)
		}
	}
}

func TestDecryptFailureClearsCredentials(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	plantTextDecrypt(s, "SYNTHETIC-LABEL", rnp.Inspection{Class: rnp.ClassEncrypted, SKESK: 1})
	s.textDec.epoch = 4
	s.textDec.inputID = decryptInputKey(s.textDecryptInput)
	secret := "synthetic-field"
	s.textDecryptPass.replace(secret)
	s.textDec.unlockPass.replace(secret)
	s.textDec.unlock = true
	s.textDec.unlockFP = "FINGER"
	s.finishDecrypt(decryptJob{epoch: 4, inputID: s.textDec.inputID, lang: s.langIdx}, decryptDone{err: rnp.ErrDecryptMismatch})
	if !s.textDecryptPass.blank() || !s.textDec.unlockPass.blank() || s.textDec.unlock || s.textOutput != "" {
		t.Fatal("mismatch kept a credential or plaintext")
	}
	s.textDecryptPass.replace(secret)
	method := s.textDec.method
	s.textDec.mismatch = true
	s.finishDecrypt(decryptJob{epoch: 4, inputID: s.textDec.inputID, lang: s.langIdx}, decryptDone{err: rnp.ErrDecryptIntegrity})
	if !s.textDecryptPass.blank() || s.textOutput != "" || s.textFormErr != s.tr("err.decrypt_integrity") || s.textDec.method != method || s.textDec.mismatch {
		t.Fatal("integrity failure was classified as a password or key error")
	}
	s.textDec.method = decMethodMessage
	s.textDecryptPass.replace(secret)
	s.finishDecrypt(decryptJob{epoch: 4, inputID: s.textDec.inputID, lang: s.langIdx, method: decMethodMessage}, decryptDone{err: rnp.ErrDecryptUndetermined})
	if !s.textDecryptPass.blank() || !s.textDec.mismatch || s.textFormErr != s.tr("note.decrypt_undetermined") {
		t.Fatal("undetermined failure left the method or the password")
	}
	s.textDec.method = decMethodMessage
	s.textDecryptPass.replace(secret)
	s.finishDecrypt(decryptJob{epoch: 4, inputID: s.textDec.inputID, lang: s.langIdx}, decryptDone{err: rnp.ErrMessagePassword})
	if !s.textDecryptPass.blank() || s.textFormErr != s.tr("err.decrypt_message_pass") || s.textDec.method != decMethodMessage {
		t.Fatal("message password failure changed method or kept the field")
	}
	s.textDec.unlockFP = "FINGER"
	s.textDec.unlockSub = true
	s.textDec.unlockPass.replace(secret)
	s.finishDecrypt(decryptJob{epoch: 4, inputID: s.textDec.inputID, lang: s.langIdx}, decryptDone{badPass: true})
	if !s.textDec.unlock || !s.textDec.unlockBad || s.textDec.unlockFP != "FINGER" || !s.textDec.unlockPass.blank() || !s.textDecryptPass.blank() {
		t.Fatal("rejected key passphrase kept the field or dropped the key")
	}
}

func TestDecryptPickerGenerationClearsReceipt(t *testing.T) {
	s := newDecryptStudio(LangEN, 2)
	s.fileOp = studioOpDecrypt
	s.fileDst = "/demo/old-out.bin"
	s.fileDec.receipt = s.fileDst
	s.fileDec.committed = true
	s.fileOutput = "receipt " + s.fileDst
	s.fileDec.epoch = 7
	ws, pick, op := s.capturePathPick()
	s.fileDec.epoch++
	s.applyPickedPath(&s.fileDst, "/demo/new-out.bin", ws, pick, op)
	if s.fileDst != "/demo/old-out.bin" || s.fileDec.receipt == "" {
		t.Fatal("stale picker return changed the destination")
	}
	s.wsGen++
	s.applyPickedPath(&s.fileDst, "/demo/other-out.bin", ws, pick, s.fileDec.epoch)
	if s.fileDst != "/demo/old-out.bin" {
		t.Fatal("stale workspace return changed the destination")
	}
	s.wsGen = ws
	s.applyPickedPath(&s.fileDst, "/demo/new-out.bin", ws, pick, s.fileDec.epoch)
	if s.fileDst != "/demo/new-out.bin" || s.fileDec.receipt != "" || s.fileDec.committed || s.fileOutput != "" {
		t.Fatal("picker destination kept the old receipt")
	}
}

func TestExplicitAnonymousGroupStaysSelected(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	alpha, beta, _ := decryptFixtureKeys()
	plantTextDecrypt(s, "SYNTHETIC-MIXED", rnp.Inspection{
		Class:       rnp.ClassEncrypted,
		NamedKeyIDs: []string{alpha.Subkeys[0].KeyID},
		Anonymous:   1,
	})
	s.textDec.mode = decModeSpecify
	s.textDec.chosenFP = beta.Fingerprint
	renderDecrypt(s, 1120, 780)
	if s.textDec.chosenFP != beta.Fingerprint {
		t.Fatal("named match replaced the anonymous group")
	}
	if !s.decryptCanRun(false) || knownKeyMismatch(&s.textDec, s.decryptMatches(&s.textDec)) {
		t.Fatal("explicit anonymous group was disabled")
	}
	matches := s.decryptMatches(&s.textDec)
	if len(matches) != 1 || matches[0].PrimaryFP != alpha.Fingerprint {
		t.Fatalf("automatic matches %d", len(matches))
	}
	s.textDec.mode = decModeAuto
	s.textDec.chosenFP = ""
	renderDecrypt(s, 1120, 780)
	if s.textDec.chosenFP != alpha.Fingerprint {
		t.Fatalf("auto chose %s", s.textDec.chosenFP)
	}
}

func TestDecryptNewSourceDropsStagedPublish(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	other := filepath.Join(dir, "other.bin")
	if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("other-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	dirID, err := rnp.DirectoryID(dir)
	if err != nil {
		t.Fatal(err)
	}
	fileUI := &uiState{fileSrc: src, fileDst: dst, fileOp: studioOpDecrypt}
	fileUI.fileDec.epoch = 1
	fileUI.fileDec.inputID = src
	ws, pick, op := fileUI.capturePathPick()
	job := decryptJob{
		file: true, act: decActDecrypt, epoch: 1, inputID: src, wsGen: ws,
		srcPath: src, dest: dst, srcDigest: sha256.Sum256(data), srcID: id, hasSrc: true,
		dirID: dirID, hasDir: true,
	}
	decryptBeforePublishLock = func() {
		fileUI.applyPickedPath(&fileUI.fileSrc, other, ws, pick, op)
	}
	t.Cleanup(func() { decryptBeforePublishLock = nil })
	done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("source change during stage %v", done.err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old source still published plaintext")
	}
}

func TestDecryptLateSuccessLeavesNewDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	dirID, err := rnp.DirectoryID(dir)
	if err != nil {
		t.Fatal(err)
	}
	fileUI := &uiState{fileSrc: src, fileDst: dst, fileOp: studioOpDecrypt}
	fileUI.fileDec.epoch = 1
	fileUI.fileDec.inputID = src
	job := decryptJob{
		file: true, act: decActDecrypt, epoch: 1, inputID: src,
		srcPath: src, dest: dst, srcDigest: sha256.Sum256(data), srcID: id, hasSrc: true,
		dirID: dirID, hasDir: true,
	}
	done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if done.err != nil || done.published == "" {
		t.Fatalf("publish %v", done.err)
	}
	ws, pick, op := fileUI.capturePathPick()
	next := filepath.Join(dir, "other-out.bin")
	fileUI.applyPickedPath(&fileUI.fileDst, next, ws, pick, op)
	fileUI.finishDecrypt(job, done)
	if fileUI.fileDec.receipt != "" || strings.Contains(fileUI.fileOutput, done.published) || fileUI.fileDst != next {
		t.Fatal("late success rewrote the new destination")
	}
	if _, err := os.Stat(next); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("new destination was created by the old receipt")
	}
	got, err := os.ReadFile(done.published)
	if err != nil || string(got) != "synthetic-body" {
		t.Fatal("original publish missing")
	}
}

func TestDecryptRedrawDuringPublish(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	dirID, err := rnp.DirectoryID(dir)
	if err != nil {
		t.Fatal(err)
	}
	fileUI := newDecryptStudio(LangEN, 2)
	alpha, _, _ := decryptFixtureKeys()
	fileUI.fileSrc = src
	fileUI.fileDst = dst
	fileUI.fileOp = studioOpDecrypt
	fileUI.busy = true
	fileUI.fileDec.epoch = 1
	fileUI.fileDec.inputID = src
	fileUI.fileDec.ready = true
	fileUI.fileDec.chosenFP = alpha.Fingerprint
	fileUI.fileDec.mode = decModeAuto
	fileUI.fileDec.insp = rnp.Inspection{Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.KeyID}}
	job := decryptJob{
		file: true, act: decActDecrypt, epoch: 1, inputID: src,
		srcPath: src, dest: dst, srcDigest: sha256.Sum256(data), srcID: id, hasSrc: true,
		dirID: dirID, hasDir: true,
	}
	var wg sync.WaitGroup
	started := false
	decryptBeforePublishLock = func() {
		started = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				renderDecrypt(fileUI, 1120, 780)
			}
		}()
		time.Sleep(200 * time.Millisecond)
	}
	t.Cleanup(func() { decryptBeforePublishLock = nil })
	done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if started {
		wg.Wait()
	}
	if done.err != nil || done.published == "" {
		t.Fatalf("publish during redraw %v", done.err)
	}
}

func TestDecryptPostStageRewrite(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	body := []byte("synthetic-input")
	if err := os.WriteFile(src, body, 0o600); err != nil {
		t.Fatal(err)
	}
	data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	dirID, err := rnp.DirectoryID(dir)
	if err != nil {
		t.Fatal(err)
	}
	fileUI := &uiState{fileSrc: src, fileDst: dst}
	fileUI.fileDec.epoch = 1
	fileUI.fileDec.inputID = src
	job := decryptJob{
		file: true, act: decActDecrypt, epoch: 1, inputID: src,
		srcPath: src, dest: dst, srcDigest: sha256.Sum256(data), srcID: id, hasSrc: true,
		dirID: dirID, hasDir: true,
	}
	decryptBeforePublishLock = func() {
		f, err := os.OpenFile(src, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = f.Write([]byte("changed-after-stage"))
		_ = f.Close()
	}
	t.Cleanup(func() { decryptBeforePublishLock = nil })
	done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", decPair("A1", 20))
	if !errors.Is(done.err, errDecryptStale) {
		t.Fatalf("post-stage rewrite %v", done.err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("post-stage rewrite published plaintext")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if len(matches) != 0 {
		t.Fatalf("temp left %v", matches)
	}
}

func TestExtractFailureIsVisible(t *testing.T) {
	s := newDecryptStudio(LangEN, 2)
	s.fileDst = "/demo/synthetic-out.bin"
	plantFileDecrypt(s, "/demo/synthetic-clear.asc", rnp.Inspection{Class: rnp.ClassClearSigned})
	s.fileFormErr = "synthetic extract failed"
	tt := renderDecrypt(s, 1120, 780)
	if !tt.HasText("synthetic extract failed") || !tt.HasText(s.tr("note.extract_unverified")) {
		t.Fatal("extract failure was not shown")
	}
}

func TestFormatVerifyMissingSigner(t *testing.T) {
	in := actionInput{langIdx: LangIndex(LangEN)}
	missing := formatVerify(in, rnp.VerifyResult{Status: 0x12000005})
	if !strings.Contains(missing, "[Signer key: MISSING]") || strings.Contains(missing, "[Math: INVALID]") {
		t.Fatal(missing)
	}
	bad := formatVerify(in, rnp.VerifyResult{Status: 0x12000002})
	if !strings.Contains(bad, "[Math: INVALID]") || strings.Contains(bad, "MISSING") {
		t.Fatal(bad)
	}
}

func TestDecryptSameFrameEditsRetirePublish(t *testing.T) {
	alpha, _, _ := decryptFixtureKeys()
	prep := func(t *testing.T) (dir, src, dst string, fileUI *uiState, job decryptJob) {
		t.Helper()
		dir = t.TempDir()
		src = filepath.Join(dir, "src.bin")
		dst = filepath.Join(dir, "out.bin")
		if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
			t.Fatal(err)
		}
		data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
		if err != nil {
			t.Fatal(err)
		}
		dirID, err := rnp.DirectoryID(dir)
		if err != nil {
			t.Fatal(err)
		}
		fileUI = newDecryptStudio(LangEN, 2)
		fileUI.fileSrc = src
		fileUI.fileDst = dst
		fileUI.fileOp = studioOpDecrypt
		fileUI.busy = true
		fileUI.fileDec.epoch = 1
		fileUI.fileDec.inputID = src
		fileUI.fileDec.ready = true
		fileUI.fileDec.chosenFP = alpha.Fingerprint
		fileUI.fileDec.mode = decModeAuto
		fileUI.fileDec.insp = rnp.Inspection{Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.KeyID}}
		job = decryptJob{
			file: true, act: decActDecrypt, epoch: 1, inputID: src,
			srcPath: src, dest: dst, srcDigest: sha256.Sum256(data), srcID: id, hasSrc: true,
			dirID: dirID, hasDir: true,
		}
		return dir, src, dst, fileUI, job
	}
	run := func(t *testing.T, mutate func(fileUI *uiState, src, dst string)) {
		t.Helper()
		_, src, dst, fileUI, job := prep(t)
		decryptBeforePublishLock = func() { mutate(fileUI, src, dst) }
		t.Cleanup(func() { decryptBeforePublishLock = nil })
		done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", alpha.Fingerprint)
		if !errors.Is(done.err, errDecryptStale) {
			t.Fatalf("publish %v", done.err)
		}
		if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("old destination received plaintext")
		}
	}
	t.Run("type-source", func(t *testing.T) {
		run(t, func(fileUI *uiState, src, _ string) {
			fileUI.decryptFocus = "file-source"
			tt := renderDecrypt(fileUI, 1120, 780)
			tt.Type("x")
			tt.Frame()
			if fileUI.fileSrc == src {
				t.Error("source field did not accept the key")
			}
		})
	})
	t.Run("paste-source", func(t *testing.T) {
		run(t, func(fileUI *uiState, src, _ string) {
			fileUI.decryptFocus = "file-source"
			tt := renderDecrypt(fileUI, 1120, 780)
			tt.SetClipboard("pasted-synthetic")
			tt.Command("paste")
			tt.Frame()
			if fileUI.fileSrc == src || !strings.Contains(fileUI.fileSrc, "pasted-synthetic") {
				t.Error("source field did not accept the paste")
			}
		})
	})
	t.Run("type-destination", func(t *testing.T) {
		run(t, func(fileUI *uiState, _, dst string) {
			fileUI.decryptFocus = "file-dest"
			tt := renderDecrypt(fileUI, 1120, 780)
			tt.Type("x")
			tt.Frame()
			if fileUI.fileDst == dst {
				t.Error("destination field did not accept the key")
			}
		})
	})
	t.Run("selection", func(t *testing.T) {
		run(t, func(fileUI *uiState, _, _ string) {
			tt := renderDecrypt(fileUI, 1120, 780)
			if err := tt.Click(fileUI.tr("label.decrypt_specify")); err != nil {
				t.Error(err)
				return
			}
			tt.Frame()
			if fileUI.fileDec.mode != decModeSpecify {
				t.Error("selection did not change before the next frame")
			}
		})
	})
}

func TestFileClassWaitsForFrame(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newDecryptStudio(LangEN, 2)
	s.fileSrc = src
	s.fileOp = studioOpDecrypt
	var once sync.Once
	during := false
	headlessFrameHook = func() {
		once.Do(func() {
			during = s.fileDec.checking && !s.fileDec.ready
		})
	}
	t.Cleanup(func() { headlessFrameHook = nil })
	renderDecrypt(s, 1120, 780)
	if !during {
		t.Fatal("classification wrote the form before the frame returned")
	}
	waitDecryptReady(t, s, true)
	if !s.fileDec.ready || s.fileDec.checking || s.fileDec.insp.Class == rnp.ClassEmpty {
		t.Fatal("queued classification was dropped")
	}
}

func TestDecryptSameFrameTextRetiresResult(t *testing.T) {
	s := newDecryptStudio(LangEN, 1)
	alpha, _, _ := decryptFixtureKeys()
	body := "SYNTHETIC-LABEL"
	plantTextDecrypt(s, body, rnp.Inspection{Class: rnp.ClassEncrypted, NamedKeyIDs: []string{alpha.KeyID}})
	s.textDec.epoch = 1
	s.textDec.chosenFP = alpha.Fingerprint
	s.decryptFocus = "text-input"
	job := decryptJob{epoch: 1, inputID: decryptInputKey(body), lang: s.langIdx, act: decActDecrypt}
	tt := renderDecrypt(s, 1120, 780)
	tt.Type("Z")
	tt.Frame()
	s.finishDecrypt(job, decryptDone{plain: []byte("synthetic-body")})
	if s.textOutput != "" {
		t.Fatal("late text result followed an input that had already changed")
	}
}

func TestDecryptRoundTripAndMethodDropLateReceipt(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(src, []byte("synthetic-input"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, id, err := rnp.ReadRegularIdent(context.Background(), src, rnp.MaxInput)
	if err != nil {
		t.Fatal(err)
	}
	dirID, err := rnp.DirectoryID(dir)
	if err != nil {
		t.Fatal(err)
	}
	alpha, beta, _ := decryptFixtureKeys()
	fileUI := newDecryptStudio(LangEN, 2)
	fileUI.fileSrc = src
	fileUI.fileDst = dst
	fileUI.fileOp = studioOpDecrypt
	fileUI.fileDec.epoch = 1
	fileUI.fileDec.inputID = src
	fileUI.fileDec.ready = true
	fileUI.fileDec.chosenFP = alpha.Fingerprint
	fileUI.fileDec.mode = decModeSpecify
	fileUI.fileDec.method = decMethodPrivate
	fileUI.fileDec.insp = rnp.Inspection{Class: rnp.ClassEncrypted, Anonymous: 1}
	job := decryptJob{
		file: true, act: decActDecrypt, epoch: 1, inputID: src, method: decMethodPrivate,
		srcPath: src, dest: dst, srcDigest: sha256.Sum256(data), srcID: id, hasSrc: true,
		dirID: dirID, hasDir: true, chosenFP: alpha.Fingerprint,
	}
	done := finishPlain(context.Background(), job, fileUI, rnp.AttemptResult{Plain: []byte("synthetic-body")}, "Synthetic Alpha", alpha.Fingerprint)
	if done.err != nil || done.published == "" {
		t.Fatalf("publish %v", done.err)
	}
	fileUI.finishDecrypt(job, done)
	ws, pick, op := fileUI.capturePathPick()
	other := filepath.Join(dir, "other-out.bin")
	fileUI.applyPickedPath(&fileUI.fileDst, other, ws, pick, op)
	ws, pick, op = fileUI.capturePathPick()
	fileUI.applyPickedPath(&fileUI.fileDst, dst, ws, pick, op)
	if fileUI.fileDst != job.dest || fileUI.fileSrc != job.srcPath {
		t.Fatal("round trip did not land on the original paths")
	}
	fileUI.finishDecrypt(job, done)
	if fileUI.fileDec.receipt != "" || strings.Contains(fileUI.fileOutput, done.published) {
		t.Fatal("path round trip restored the old receipt")
	}
	fileUI.fileDec.epoch = job.epoch
	fileUI.fileDec.receipt = ""
	fileUI.fileOutput = ""
	fileUI.finishDecrypt(job, done)
	if fileUI.fileDec.receipt != done.published {
		t.Fatal("matching generation lost the receipt")
	}
	prev := fileUI.fileDec.method
	fileUI.fileDec.method = decMethodMessage
	fileUI.noteDecryptMethod(true, prev)
	fileUI.finishDecrypt(job, done)
	if fileUI.fileDec.receipt != "" || strings.Contains(fileUI.fileOutput, done.published) {
		t.Fatal("switching to the message password restored the private-key receipt")
	}
	fileUI.fileDec.epoch = job.epoch
	fileUI.fileDec.method = decMethodPrivate
	fileUI.finishDecrypt(job, done)
	fileUI.fileDec.picker = true
	fileUI.fileDec.pickerAll = true
	fileUI.decryptFocus = "picker-filter"
	tt := renderDecrypt(fileUI, 1120, 780)
	if err := tt.Click("Synthetic Beta " + beta.Fingerprint); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click(fileUI.tr("btn.confirm")); err != nil {
		t.Fatal(err)
	}
	fileUI.finishDecrypt(job, done)
	if fileUI.fileDec.chosenFP != beta.Fingerprint || fileUI.fileDec.receipt != "" || strings.Contains(fileUI.fileOutput, done.published) {
		t.Fatal("changing the key restored the old receipt")
	}
}

func TestDecryptSubkeyFilledFilterEscape(t *testing.T) {
	alpha, _, _ := decryptFixtureKeys()
	fp := alpha.Subkeys[0].Fingerprint
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		for _, file := range []bool{false, true} {
			tab := 1
			if file {
				tab = 2
			}
			s := newDecryptStudio(lang, tab)
			p := s.decryptPane(file)
			if file {
				plantFileDecrypt(s, "/demo/synthetic-hidden.asc", rnp.Inspection{Class: rnp.ClassEncrypted, Anonymous: 1})
			} else {
				plantTextDecrypt(s, "SYNTHETIC-HIDDEN", rnp.Inspection{Class: rnp.ClassEncrypted, Anonymous: 1})
			}
			p.chosenFP = alpha.Fingerprint
			p.mode = decModeSpecify
			p.subPick = true
			p.subHold = true
			p.subFPs = []string{fp, decPair("E5", 20)}
			p.subSel = fp
			s.decryptFocus = "sub-filter"
			tt := renderDecrypt(s, 680, 780)
			if !subkeyFilterFocused(tt) {
				t.Fatalf("%v file=%v filter was not focused", lang, file)
			}
			tt.SetClipboard(fp)
			tt.Command("paste")
			tt.Frame()
			if p.subQ != fp {
				t.Fatalf("%v file=%v paste was not accepted", lang, file)
			}
			tt.Key(0, ui.KeyEscape)
			if p.subPick || p.subSel != "" || p.subQ != "" || s.decryptFocus != "key-trigger" {
				t.Fatalf("%v file=%v first escape left the chooser open", lang, file)
			}
			tt.Frame()
			tt.Key(0, ui.KeyEnter)
			if !p.picker {
				t.Fatalf("%v file=%v enter did not reopen the key button", lang, file)
			}
		}
	}
}
