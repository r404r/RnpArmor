package mailpgp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

type openedKey struct {
	sess  *rnp.Session
	sum   rnp.KeySummary
	armor string
	bin   []byte
}

func mustOpenKey(t *testing.T, ctx context.Context, uid string) openedKey {
	t.Helper()
	sess, err := rnp.OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	sum, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: uid, PrimaryAlg: "EDDSA", PrimaryCurve: "Ed25519",
		SubkeyAlg: "ECDH", SubkeyCurve: "Curve25519",
		HashAlg: "SHA256", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	armor, err := sess.ExportKey(ctx, sum.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	bin, err := sess.ExportKeyBinary(ctx, sum.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return openedKey{sess: sess, sum: sum, armor: armor, bin: bin}
}

func textPart(body string) []byte {
	return []byte("Content-Type: text/plain; charset=utf-8\r\n\r\n" + body)
}

func keyPart(filename, media string, raw []byte, asBase64 bool) []byte {
	var b bytes.Buffer
	b.WriteString("Content-Type: " + media + "\r\n")
	if filename != "" {
		b.WriteString("Content-Disposition: attachment; filename=\"" + filename + "\"\r\n")
	}
	if asBase64 {
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		b.WriteString(base64.StdEncoding.EncodeToString(raw))
		return b.Bytes()
	}
	b.WriteString("\r\n")
	b.Write(raw)
	return b.Bytes()
}

func mixedPart(parts ...[]byte) []byte {
	var b bytes.Buffer
	b.WriteString("Content-Type: multipart/mixed; boundary=MX\r\n\r\n")
	for _, p := range parts {
		b.WriteString("--MX\r\n")
		b.Write(p)
		b.WriteString("\r\n")
	}
	b.WriteString("--MX--")
	return b.Bytes()
}

func detachedMail(headers string, part []byte, sig string) []byte {
	var b bytes.Buffer
	b.WriteString(headers)
	if !strings.HasSuffix(headers, "\r\n") {
		b.WriteString("\r\n")
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=SG\r\n\r\n")
	b.WriteString("--SG\r\n")
	b.Write(part)
	b.WriteString("\r\n--SG\r\nContent-Type: application/pgp-signature\r\n\r\n")
	b.WriteString(sig)
	b.WriteString("\r\n--SG--\r\n")
	return b.Bytes()
}

func signPart(t *testing.T, ctx context.Context, key openedKey, fp string, part []byte) string {
	t.Helper()
	sig, err := key.sess.SignText(ctx, string(part), fp, rnp.SignModeDetached, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func putFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func previewMail(t *testing.T, ctx context.Context, ws, path string, layer []int) KeyPreview {
	t.Helper()
	return previewBound(t, ctx, ws, path, layer, "", "", "mail", nil)
}

func previewBound(t *testing.T, ctx context.Context, ws, path string, layer []int, source, layerSHA, origin string, file []byte) KeyPreview {
	t.Helper()
	if source == "" {
		source = shaHex(mustRead(t, path))
	}
	prev, err := RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{
			Path: path, Workspace: ws, LibraryPath: libPath(t), Layer: append([]int(nil), layer...),
			SourceSHA: source, LayerSHA: layerSHA,
		},
		Origin: origin, File: file,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prev.Clear)
	return prev
}

func applyCandidate(t *testing.T, ctx context.Context, ws, path string, prev KeyPreview, index int) (KeyApplyResult, error) {
	t.Helper()
	if index < 0 || index >= len(prev.Candidates) {
		t.Fatalf("candidate %d of %d", index, len(prev.Candidates))
	}
	cand := prev.Candidates[index]
	return RunKeyApply(ctx, os.Args[0], keyApplyOf(t, ws, path, prev, cand.PrimaryFingerprint, cand.Packets))
}

func applyUsable(t *testing.T, ctx context.Context, ws, path string, prev KeyPreview) KeyApplyResult {
	t.Helper()
	index := -1
	for i := range prev.Candidates {
		if keyUsable(prev.Trials, i) && len(prev.Candidates[i].Packets) > 0 {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("no key trial-checked the signature")
	}
	res, err := applyCandidate(t, ctx, ws, path, prev, index)
	if err != nil || !res.Written {
		t.Fatalf("apply %v %+v", err, res)
	}
	return res
}

func keyApplyOf(t *testing.T, ws, path string, prev KeyPreview, selected string, packets []byte) KeyApply {
	t.Helper()
	return KeyApply{
		Request: Request{
			Path: path, Workspace: ws, LibraryPath: libPath(t),
			Layer:     append([]int(nil), prev.Binding.Layer...),
			SourceSHA: prev.Binding.MailSHA, LayerSHA: prev.Binding.LayerSHA,
		},
		Binding: prev.Binding, Packets: append([]byte(nil), packets...), Selected: selected,
	}
}

func assertNoPub(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, "pubring.gpg")); !os.IsNotExist(err) {
		t.Fatalf("pubring exists or cannot be stated: %v", err)
	}
}

func assertCode(t *testing.T, err error, code ErrorCode) {
	t.Helper()
	if !errors.Is(err, code) || err.Error() != string(code) {
		t.Fatalf("error %v, want %s", err, code)
	}
}

func TestWorkerArmorAndBinaryPublicKeys(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: armor\r\n"
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "armor.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	if len(prev.Candidates) != 1 || prev.Candidates[0].Source != KeySourceMIME {
		t.Fatalf("armor candidates %+v", prev.Candidates)
	}
	if len(prev.Trials) != 1 || prev.Trials[0].Outcome != TrialReverify {
		t.Fatalf("armor trials %+v", prev.Trials)
	}
	if !strings.EqualFold(prev.Trials[0].PrimaryFingerprint, alice.sum.Fingerprint) {
		t.Fatalf("primary %s", prev.Trials[0].PrimaryFingerprint)
	}
	assertNoPub(t, ws)

	binPart := mixedPart(textPart("hello-phase3-body"), keyPart("alice.gpg", "application/octet-stream", alice.bin, true))
	binSig := signPart(t, ctx, alice, alice.sum.Fingerprint, binPart)
	ws2 := t.TempDir()
	path2 := putFile(t, t.TempDir(), "bin.eml", detachedMail(headers, binPart, binSig))
	prev2 := previewMail(t, ctx, ws2, path2, nil)
	if len(prev2.Candidates) != 1 || prev2.Candidates[0].Source != KeySourceAttachment || prev2.Trials[0].Outcome != TrialReverify {
		t.Fatalf("binary candidate %+v trial %+v", prev2.Candidates, prev2.Trials)
	}
	assertNoPub(t, ws2)
}

func TestWorkerFileWithoutPublicKey(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := textPart("hello-phase3-body")
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: file\r\n"
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "file.eml", detachedMail(headers, part, sig))
	empty := putFile(t, t.TempDir(), "note.txt", []byte("not a key\n"))
	_, err := RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request:  Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: shaHex(mustRead(t, path))},
		Origin:   "file",
		FilePath: empty,
	})
	assertCode(t, err, ErrNoPublicKey)
	assertNoPub(t, ws)
}

func TestWorkerCorrectKeyAndSameEmailWrongKey(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	other := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: match\r\n"
	ws := t.TempDir()
	mailDir := t.TempDir()
	path := putFile(t, mailDir, "ok.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	if prev.Trials[0].Outcome != TrialReverify || prev.Trials[0].Candidate != 0 {
		t.Fatalf("correct trial %+v", prev.Trials)
	}
	applyUsable(t, ctx, ws, path, prev)
	info, err := os.Stat(filepath.Join(ws, "pubring.gpg"))
	wantMode := os.FileMode(0o600)
	if runtime.GOOS == "windows" {
		// Windows FileMode reports a writable file as 0666, independent of its ACL.
		wantMode = 0o666
	}
	if err != nil || info.Mode().Perm() != wantMode {
		t.Fatalf("pub mode %v %v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(ws, "secring.gpg")); !os.IsNotExist(err) {
		t.Fatal("secret ring was created")
	}
	checked, err := Process(ctx, Request{Path: path, Workspace: ws, LibraryPath: libPath(t)}, Callbacks{})
	if err != nil || !sigStatus(checked, SignatureValid) {
		t.Fatalf("recheck %v %+v", err, checked.Signatures)
	}
	checked.Clear()

	wrongPart := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(other.armor), false))
	wrongSig := signPart(t, ctx, alice, alice.sum.Fingerprint, wrongPart)
	wsWrong := t.TempDir()
	wrongPath := putFile(t, t.TempDir(), "wrong.eml", detachedMail(headers, wrongPart, wrongSig))
	wrong := previewMail(t, ctx, wsWrong, wrongPath, nil)
	if len(wrong.Trials) != 1 || wrong.Trials[0].Outcome != TrialMismatch {
		t.Fatalf("mismatch trial %+v cands %+v", wrong.Trials, wrong.Candidates)
	}
	assertNoPub(t, wsWrong)
}

func TestWorkerSigningSubkeyFingerprint(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	sub, err := alice.sess.AddSubkey(ctx, alice.sum.Fingerprint, rnp.SubkeyGenRequest{
		Usage: "sign", Algorithm: "EDDSA", Curve: "Ed25519", HashAlg: "SHA256", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	armor, err := alice.sess.ExportKey(ctx, alice.sum.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(armor), false))
	sig := signPart(t, ctx, alice, sub.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: sub\r\n"
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "sub.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	if len(prev.Trials) != 1 || prev.Trials[0].Outcome != TrialReverify {
		t.Fatalf("sub trial %+v", prev.Trials)
	}
	if !strings.EqualFold(prev.Trials[0].SigningFingerprint, sub.Fingerprint) {
		t.Fatalf("signing fp %s want %s", prev.Trials[0].SigningFingerprint, sub.Fingerprint)
	}
	if !strings.EqualFold(prev.Trials[0].PrimaryFingerprint, alice.sum.Fingerprint) {
		t.Fatalf("primary %s", prev.Trials[0].PrimaryFingerprint)
	}
	found := false
	for _, fp := range prev.Candidates[prev.Trials[0].Candidate].Subkeys {
		if strings.EqualFold(fp, sub.Fingerprint) {
			found = true
		}
	}
	if !found {
		t.Fatalf("subkeys %+v", prev.Candidates)
	}
	assertNoPub(t, ws)
}

func TestWorkerMultipleCandidatesAndDedup(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	carol := mustOpenKey(t, ctx, "Carol <carol@example.test>")
	part := mixedPart(
		textPart("hello-phase3-body"),
		keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false),
		keyPart("alice.asc", "application/pgp-keys", []byte(carol.armor), false),
	)
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: many\r\n" +
		"Autocrypt: addr=alice@example.test; prefer-encrypt=mutual; keydata=" +
		base64.StdEncoding.EncodeToString(alice.bin) + "\r\n"
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "many.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	if len(prev.Candidates) != 2 {
		t.Fatalf("candidates %d %+v", len(prev.Candidates), prev.Candidates)
	}
	if prev.Trials[0].Outcome != TrialReverify || prev.Trials[0].Candidate < 0 {
		t.Fatalf("trial %+v", prev.Trials)
	}
	chosen := prev.Candidates[prev.Trials[0].Candidate]
	if !strings.EqualFold(chosen.PrimaryFingerprint, alice.sum.Fingerprint) {
		t.Fatalf("chosen %+v", chosen)
	}
	var sawAuto, sawMIME bool
	for _, clue := range chosen.Clues {
		switch clue.Source {
		case KeySourceAutocrypt:
			sawAuto = true
		case KeySourceMIME:
			sawMIME = true
			if clue.Text != "alice.asc" {
				t.Fatalf("clue %q", clue.Text)
			}
		}
	}
	if !sawAuto || !sawMIME {
		t.Fatalf("clues %+v", chosen.Clues)
	}
	assertNoPub(t, ws)
	_, err := RunKeyApply(ctx, os.Args[0], keyApplyOf(t, ws, path, prev, chosen.PrimaryFingerprint, prev.Packets))
	assertCode(t, err, ErrKeyMaterial)
	assertNoPub(t, ws)
	applyUsable(t, ctx, ws, path, prev)
	loaded, err := rnp.OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	if err := loaded.LoadFrom(ctx, ws); err != nil {
		t.Fatal(err)
	}
	keys, err := loaded.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sawAlice, sawCarol bool
	for _, key := range keys {
		if !key.IsPrimary {
			continue
		}
		if strings.EqualFold(key.Fingerprint, alice.sum.Fingerprint) {
			sawAlice = true
		}
		if strings.EqualFold(key.Fingerprint, carol.sum.Fingerprint) {
			sawCarol = true
		}
	}
	if !sawAlice || sawCarol {
		t.Fatalf("written alice %v carol %v", sawAlice, sawCarol)
	}
}

func TestWorkerBadSignatureStillFails(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: bad\r\n"
	raw := detachedMail(headers, part, sig)
	raw = bytes.Replace(raw, []byte("hello-phase3-body"), []byte("hello-phase3-bady"), 1)
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "bad.eml", raw)
	prev := previewMail(t, ctx, ws, path, nil)
	if prev.Trials[0].Outcome != TrialBad {
		t.Fatalf("trial %+v", prev.Trials)
	}
	index := prev.Trials[0].Candidate
	if index < 0 {
		index = 0
	}
	_, err := applyCandidate(t, ctx, ws, path, prev, index)
	assertCode(t, err, ErrKeyMaterial)
	assertNoPub(t, ws)
}

func TestWorkerApplyPreservesOtherKeyAndSecretRing(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	other := mustOpenKey(t, ctx, "Other <other@example.test>")
	ws := t.TempDir()
	if err := other.sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	secBefore, err := os.ReadFile(filepath.Join(ws, "secring.gpg"))
	if err != nil || len(secBefore) == 0 {
		t.Fatal(err)
	}
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: keep\r\n"
	path := putFile(t, t.TempDir(), "keep.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	pubBefore, err := os.ReadFile(filepath.Join(ws, "pubring.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	applyUsable(t, ctx, ws, path, prev)
	secAfter, err := os.ReadFile(filepath.Join(ws, "secring.gpg"))
	if err != nil || !bytes.Equal(secBefore, secAfter) {
		t.Fatal("secret ring changed")
	}
	loaded, err := rnp.OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	if err := loaded.LoadFrom(ctx, ws); err != nil {
		t.Fatal(err)
	}
	keys, err := loaded.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sawAlice, sawOther bool
	for _, key := range keys {
		if !key.IsPrimary {
			continue
		}
		if strings.EqualFold(key.Fingerprint, alice.sum.Fingerprint) {
			sawAlice = true
		}
		if strings.EqualFold(key.Fingerprint, other.sum.Fingerprint) {
			sawOther = true
		}
	}
	if !sawAlice || !sawOther {
		t.Fatalf("keys alice %v other %v", sawAlice, sawOther)
	}
	if bytes.Equal(pubBefore, mustRead(t, filepath.Join(ws, "pubring.gpg"))) {
		t.Fatal("public ring was not updated")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWorkerStalePreviewDoesNotWrite(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	other := mustOpenKey(t, ctx, "Other <other@example.test>")
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: stale\r\n"
	raw := detachedMail(headers, part, sig)
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "stale.eml", raw)
	prev := previewMail(t, ctx, ws, path, nil)
	if err := os.WriteFile(path, append(append([]byte{}, raw...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := applyCandidate(t, ctx, ws, path, prev, 0)
	assertCode(t, err, ErrSourceChanged)
	assertNoPub(t, ws)

	held := t.TempDir()
	if err := other.sess.SaveTo(ctx, held); err != nil {
		t.Fatal(err)
	}
	secBefore := mustRead(t, filepath.Join(held, "secring.gpg"))
	path2 := putFile(t, t.TempDir(), "held.eml", raw)
	heldPrev := previewMail(t, ctx, held, path2, nil)
	pub := mustRead(t, filepath.Join(held, "pubring.gpg"))
	pub[len(pub)-1] ^= 0x01
	if err := os.WriteFile(filepath.Join(held, "pubring.gpg"), pub, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = applyCandidate(t, ctx, held, path2, heldPrev, 0)
	assertCode(t, err, ErrKeyStale)
	if !bytes.Equal(pub, mustRead(t, filepath.Join(held, "pubring.gpg"))) {
		t.Fatal("public ring changed after a stale preview")
	}
	if !bytes.Equal(secBefore, mustRead(t, filepath.Join(held, "secring.gpg"))) {
		t.Fatal("secret ring changed after a stale preview")
	}
}

func TestWorkerRejectsSecretAndInflatedKey(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	secret, err := alice.sess.ExportKey(ctx, alice.sum.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(secret), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: secret\r\n"
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "secret.eml", detachedMail(headers, part, sig))
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: shaHex(mustRead(t, path))}, Origin: "mail",
	})
	assertCode(t, err, ErrKeyMaterial)
	assertNoPub(t, ws)

	big := bytes.Repeat([]byte("A"), maxKeyBlob+1)
	bigPart := mixedPart(textPart("hello-phase3-body"), keyPart("big.asc", "application/pgp-keys", big, false))
	bigSig := signPart(t, ctx, alice, alice.sum.Fingerprint, bigPart)
	wsBig := t.TempDir()
	bigPath := putFile(t, t.TempDir(), "big.eml", detachedMail(headers, bigPart, bigSig))
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: bigPath, Workspace: wsBig, LibraryPath: libPath(t), SourceSHA: shaHex(mustRead(t, bigPath))}, Origin: "mail",
	})
	assertCode(t, err, ErrKeyMaterial)
	assertNoPub(t, wsBig)
}

func TestWorkerCancelAndAutocryptRules(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := textPart("hello-phase3-body")
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	auto := "Autocrypt: addr=alice@example.test; prefer-encrypt=mutual; keydata=" +
		base64.StdEncoding.EncodeToString(alice.bin) + "\r\n"
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: auto\r\n" + auto
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "auto.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	if len(prev.Candidates) != 1 || prev.Candidates[0].Source != KeySourceAutocrypt || prev.Trials[0].Outcome != TrialReverify {
		t.Fatalf("autocrypt %+v %+v", prev.Candidates, prev.Trials)
	}
	cancel, stop := context.WithCancel(ctx)
	stop()
	_, err := ApplyMailKeys(cancel, keyApplyOf(t, ws, path, prev, prev.Candidates[0].PrimaryFingerprint, prev.Candidates[0].Packets))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}
	assertNoPub(t, ws)

	mismatch := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: addr\r\n" +
		"Autocrypt: addr=other@example.test; prefer-encrypt=mutual; keydata=" +
		base64.StdEncoding.EncodeToString(alice.bin) + "\r\n"
	ws2 := t.TempDir()
	path2 := putFile(t, t.TempDir(), "addr.eml", detachedMail(mismatch, part, sig))
	none := previewMail(t, ctx, ws2, path2, nil)
	if len(none.Candidates) != 0 {
		t.Fatalf("addr mismatch accepted %+v", none.Candidates)
	}
	assertNoPub(t, ws2)

	rawSecret := []byte{0x95, 0x00, 0x06, 4, 0, 0, 0, 1, 22}
	secHeader := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: sec\r\n" +
		"Autocrypt: addr=alice@example.test; prefer-encrypt=mutual; keydata=" +
		base64.StdEncoding.EncodeToString(rawSecret) + "\r\n"
	ws3 := t.TempDir()
	path3 := putFile(t, t.TempDir(), "sec.eml", detachedMail(secHeader, part, sig))
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path3, Workspace: ws3, LibraryPath: libPath(t), SourceSHA: shaHex(mustRead(t, path3))}, Origin: "mail",
	})
	assertCode(t, err, ErrKeyMaterial)
	assertNoPub(t, ws3)
}

func TestWorkerMSGAttachmentAndTransportAutocrypt(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: inner\r\n"
	eml := detachedMail(headers, part, sig)
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "inner.msg", msgSigned(eml, "outer"))
	res, err := Process(ctx, Request{Path: path, LibraryPath: libPath(t)}, Callbacks{})
	var layer []int
	if errors.Is(err, ErrChooseLayer) {
		for _, item := range res.Layers {
			if item.Protection == ProtectionSigned {
				layer = append([]int(nil), item.Path...)
			}
		}
		if layer == nil {
			t.Fatalf("no signed layer in %+v", res.Layers)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	res.Clear()
	prev := previewMail(t, ctx, ws, path, layer)
	if len(prev.Candidates) != 1 || prev.Trials[0].Outcome != TrialReverify {
		t.Fatalf("msg %+v %+v", prev.Candidates, prev.Trials)
	}
	assertNoPub(t, ws)

	transport := "From: Alice <alice@example.test>\r\nSubject: transport\r\n" +
		"Autocrypt: addr=alice@example.test; prefer-encrypt=mutual; keydata=" +
		base64.StdEncoding.EncodeToString(alice.bin) + "\r\n\r\n"
	tree := newCFB()
	tree.add(0, "__substg1.0_007D001F", 2, utf16Prop(transport))
	tree.add(0, "__substg1.0_0037001F", 2, utf16Prop("mapi-subject"))
	tree.add(0, "__substg1.0_0042001F", 2, utf16Prop("Other Person"))
	raw, err := encodeCFB(tree.ents)
	if err != nil {
		t.Fatal(err)
	}
	wsT := t.TempDir()
	tpath := putFile(t, t.TempDir(), "transport.msg", raw)
	tprev := previewMail(t, ctx, wsT, tpath, nil)
	if len(tprev.Candidates) != 1 || tprev.Candidates[0].Source != KeySourceAutocrypt {
		t.Fatalf("transport %+v", tprev.Candidates)
	}
	if tprev.Trials[0].Outcome != TrialUnchecked {
		t.Fatalf("unsigned transport trial %+v", tprev.Trials)
	}
	assertNoPub(t, wsT)
}

func TestDedupRejectsSameFingerprintDifferentBytes(t *testing.T) {
	_, err := dedupHits([]keyHit{
		{view: rnp.PublicKeyView{Fingerprint: "AA", Packets: []byte{1}}},
		{view: rnp.PublicKeyView{Fingerprint: "aa", Packets: []byte{2}}},
	})
	assertCode(t, err, ErrKeyMaterial)
}
