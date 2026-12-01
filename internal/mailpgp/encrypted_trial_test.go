package mailpgp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func importPublic(t *testing.T, ctx context.Context, dst *rnp.Session, src openedKey) {
	t.Helper()
	armor, err := src.sess.ExportKey(ctx, src.sum.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dst.ImportKeys(ctx, []byte(armor)); err != nil {
		t.Fatal(err)
	}
}

func encryptTo(t *testing.T, ctx context.Context, signer openedKey, recipient string, plain []byte, sign bool) []byte {
	t.Helper()
	opts := rnp.EncryptOptions{RecipientFprints: []string{recipient}, Armor: true, Cipher: "AES256"}
	if sign {
		opts.SignerFprint = signer.sum.Fingerprint
	}
	cipher, err := signer.sess.MailEncrypt(ctx, plain, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wipe(cipher) })
	return cipher
}

func mimeSignedInner(t *testing.T, ctx context.Context, alice openedKey) []byte {
	t.Helper()
	part := mixedPart(textPart("enc-mime-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: enc-mime\r\n"
	return detachedMail(headers, part, sig)
}

func packetSignedInner(alice openedKey) []byte {
	part := mixedPart(textPart("enc-packet-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	head := []byte("From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: enc-packet\r\nMIME-Version: 1.0\r\n")
	return append(head, part...)
}

func encryptedEML(cipher []byte) []byte {
	var b bytes.Buffer
	b.WriteString("From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: outer\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=EN\r\n\r\n")
	b.WriteString("--EN\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n")
	b.WriteString("--EN\r\nContent-Type: application/octet-stream\r\n\r\n")
	b.Write(cipher)
	b.WriteString("\r\n--EN--\r\n")
	return b.Bytes()
}

func cloneRing(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	for _, name := range []string{"pubring.gpg", "secring.gpg"} {
		from := filepath.Join(src, name)
		info, err := os.Stat(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), mustRead(t, from), info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func openEncrypted(t *testing.T, ctx context.Context, ws, path, body string) (Result, []int) {
	t.Helper()
	lib := libPath(t)
	res, err := Process(ctx, Request{Path: path, Workspace: ws, LibraryPath: lib}, Callbacks{})
	var layer []int
	if errors.Is(err, ErrChooseLayer) {
		for _, item := range res.Layers {
			if item.Protection == ProtectionEncrypted || item.Protection == ProtectionEncryptedSigned {
				layer = append([]int(nil), item.Path...)
				break
			}
		}
		res.Clear()
		if layer == nil {
			t.Fatal("no encrypted layer")
		}
		res, err = Process(ctx, Request{Path: path, Workspace: ws, LibraryPath: lib, Layer: layer}, Callbacks{})
	}
	if err != nil || !bytes.Contains(res.PlainText, []byte(body)) || sigStatus(res, SignatureValid) || !sigStatus(res, SignatureMissingKey) {
		t.Fatalf("open err %v body %q sig %+v", err, res.PlainText, res.Signatures)
	}
	return res, layer
}

func assertRingHas(t *testing.T, ctx context.Context, ws, fp string, want bool) {
	t.Helper()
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
	saw := false
	for _, key := range keys {
		if key.IsPrimary && strings.EqualFold(key.Fingerprint, fp) {
			saw = true
		}
	}
	if saw != want {
		t.Fatalf("fingerprint %s present %v want %v", fp, saw, want)
	}
}

func assertNoMarker(t *testing.T, dir, marker string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(marker)) || bytes.Contains(bytes.ToUpper(b), []byte("BEGIN PGP PRIVATE KEY BLOCK")) {
			t.Fatalf("%s kept plaintext or a private key", entry.Name())
		}
	}
}

func trialEncrypted(t *testing.T, ctx context.Context, srcWS, path, body string, alice, wrong openedKey) {
	t.Helper()
	ws := cloneRing(t, srcWS)
	secBefore := mustRead(t, filepath.Join(ws, "secring.gpg"))
	res, layer := openEncrypted(t, ctx, ws, path, body)
	source, layerSHA := res.SourceSHA, res.LayerSHA
	res.Clear()
	if source == "" || layerSHA == "" {
		t.Fatal("process did not return source and layer digests")
	}

	prev := previewBound(t, ctx, ws, path, layer, source, layerSHA, "mail", nil)
	if len(prev.Candidates) != 1 || !strings.EqualFold(prev.Candidates[0].PrimaryFingerprint, alice.sum.Fingerprint) || prev.Trials[0].Outcome != TrialReverify {
		t.Fatalf("ciphertext key %+v trial %+v", prev.Candidates, prev.Trials)
	}
	if len(prev.Binding.Allowed) != 1 || !strings.EqualFold(prev.Binding.Allowed[0].Fingerprint, alice.sum.Fingerprint) {
		t.Fatalf("allowed %+v", prev.Binding.Allowed)
	}
	pubBefore := mustRead(t, filepath.Join(ws, "pubring.gpg"))

	filePrev := previewBound(t, ctx, ws, path, layer, source, layerSHA, "file", []byte(alice.armor))
	if len(filePrev.Candidates) != 1 || filePrev.Trials[0].Outcome != TrialReverify || !strings.EqualFold(filePrev.Candidates[0].PrimaryFingerprint, alice.sum.Fingerprint) {
		t.Fatalf("file key %+v trial %+v", filePrev.Candidates, filePrev.Trials)
	}
	wrongPrev := previewBound(t, ctx, ws, path, layer, source, layerSHA, "file", []byte(wrong.armor))
	if len(wrongPrev.Candidates) != 1 || len(wrongPrev.Trials) == 0 || wrongPrev.Trials[0].Outcome == TrialReverify || keyUsable(wrongPrev.Trials, 0) {
		t.Fatalf("wrong key %+v trial %+v", wrongPrev.Candidates, wrongPrev.Trials)
	}
	if wrongPrev.Trials[0].Outcome != TrialMismatch {
		t.Fatalf("same-address wrong key %+v", wrongPrev.Trials)
	}
	_, err := applyCandidate(t, ctx, ws, path, wrongPrev, 0)
	assertCode(t, err, ErrKeyMaterial)
	if !bytes.Equal(pubBefore, mustRead(t, filepath.Join(ws, "pubring.gpg"))) || !bytes.Equal(secBefore, mustRead(t, filepath.Join(ws, "secring.gpg"))) {
		t.Fatal("rejected key changed a ring")
	}

	applyUsable(t, ctx, ws, path, prev)
	if !bytes.Equal(secBefore, mustRead(t, filepath.Join(ws, "secring.gpg"))) {
		t.Fatal("secret ring changed")
	}
	assertRingHas(t, ctx, ws, alice.sum.Fingerprint, true)
	assertRingHas(t, ctx, ws, wrong.sum.Fingerprint, false)
	checked, err := Process(ctx, Request{
		Path: path, Workspace: ws, LibraryPath: libPath(t), Layer: layer,
		SourceSHA: source, LayerSHA: layerSHA,
	}, Callbacks{})
	if err != nil || !sigStatus(checked, SignatureValid) || !bytes.Contains(checked.PlainText, []byte(body)) {
		t.Fatalf("recheck %v sig %+v body %q", err, checked.Signatures, checked.PlainText)
	}
	checked.Clear()
	assertNoMarker(t, ws, body)
}

func TestEncryptedSignatureTrialBeforeWrite(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	bob := mustOpenKey(t, ctx, "Bob <bob@example.test>")
	wrong := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	importPublic(t, ctx, alice.sess, bob)
	ws := t.TempDir()
	if err := bob.sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	mimeCipher := encryptTo(t, ctx, alice, bob.sum.Fingerprint, mimeSignedInner(t, ctx, alice), false)
	packetCipher := encryptTo(t, ctx, alice, bob.sum.Fingerprint, packetSignedInner(alice), true)
	skeleton := []byte(wrong.armor)

	cases := []struct {
		name, body string
		raw        []byte
	}{
		{"eml-mime", "enc-mime-body", encryptedEML(mimeCipher)},
		{"eml-packet", "enc-packet-body", encryptedEML(packetCipher)},
		{"msg-gpgol-mime", "enc-mime-body", msgGpgOL(skeleton, mimeCipher)},
		{"msg-gpgol-packet", "enc-packet-body", msgGpgOL(skeleton, packetCipher)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ext := ".eml"
			if strings.HasPrefix(tc.name, "msg-") {
				ext = ".msg"
			}
			path := putFile(t, t.TempDir(), tc.name+ext, tc.raw)
			trialEncrypted(t, ctx, ws, path, tc.body, alice, wrong)
		})
	}

	t.Run("outer-decoy", func(t *testing.T) {
		raw := msgWithParts("outer", "", []msgPart{
			{"application/pgp-encrypted", "version.txt", []byte("Version: 1\r\n")},
			{"application/octet-stream", "encrypted.pgp", mimeCipher},
			{"application/pgp-keys", "decoy.asc", []byte(wrong.armor)},
		})
		path := putFile(t, t.TempDir(), "decoy.msg", raw)
		box := cloneRing(t, ws)
		res, layer := openEncrypted(t, ctx, box, path, "enc-mime-body")
		prev := previewBound(t, ctx, box, path, layer, res.SourceSHA, res.LayerSHA, "mail", nil)
		res.Clear()
		if len(prev.Candidates) != 1 || !strings.EqualFold(prev.Candidates[0].PrimaryFingerprint, alice.sum.Fingerprint) {
			t.Fatalf("outer key leaked %+v", prev.Candidates)
		}
		for _, cand := range prev.Candidates {
			if strings.EqualFold(cand.PrimaryFingerprint, wrong.sum.Fingerprint) {
				t.Fatal("decoy key was a candidate")
			}
		}
		if prev.Trials[0].Outcome != TrialReverify {
			t.Fatalf("inner trial %+v", prev.Trials)
		}
	})
}

func TestEncryptedTrialWithoutSecretIsNotAMatch(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	bob := mustOpenKey(t, ctx, "Bob <bob@example.test>")
	importPublic(t, ctx, alice.sess, bob)
	cipher := encryptTo(t, ctx, alice, bob.sum.Fingerprint, mimeSignedInner(t, ctx, alice), false)
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "empty.eml", encryptedEML(cipher))
	_, err := RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: shaHex(mustRead(t, path))},
		Origin:  "mail",
	})
	assertCode(t, err, ErrMissingSecret)
	assertNoPub(t, ws)
	if _, statErr := os.Lstat(filepath.Join(ws, "secring.gpg")); !os.IsNotExist(statErr) {
		t.Fatal("empty workspace grew a secret ring")
	}
}

func TestTamperedCipherIsNotAMatch(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	bob := mustOpenKey(t, ctx, "Bob <bob@example.test>")
	importPublic(t, ctx, alice.sess, bob)
	ws := t.TempDir()
	if err := bob.sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	cipher := encryptTo(t, ctx, alice, bob.sum.Fingerprint, mimeSignedInner(t, ctx, alice), false)
	raw := encryptedEML(cipher)
	flipped := false
	for i := bytes.Index(raw, []byte("-----BEGIN PGP MESSAGE-----")); i >= 0 && i < len(raw)-1; i++ {
		if raw[i] == 'A' {
			raw[i] = 'B'
			flipped = true
			break
		}
	}
	if !flipped {
		t.Fatal("armor had no byte to flip")
	}
	path := putFile(t, t.TempDir(), "tamper.eml", raw)
	pubBefore := mustRead(t, filepath.Join(ws, "pubring.gpg"))
	_, err := RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: shaHex(raw)},
		Origin:  "mail",
	})
	if err == nil || errors.Is(err, ErrSourceChanged) {
		t.Fatalf("tampered mail preview %v", err)
	}
	filePrev, ferr := RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: shaHex(raw)},
		Origin:  "file", File: []byte(alice.armor),
	})
	if ferr == nil {
		t.Cleanup(filePrev.Clear)
		for _, trial := range filePrev.Trials {
			if trial.Outcome == TrialReverify {
				t.Fatalf("tampered file trial matched %+v", filePrev.Trials)
			}
		}
		if len(filePrev.Binding.Allowed) != 0 {
			t.Fatalf("tampered key was allowed %+v", filePrev.Binding.Allowed)
		}
	}
	if !bytes.Equal(pubBefore, mustRead(t, filepath.Join(ws, "pubring.gpg"))) {
		t.Fatal("tampered preview wrote the public ring")
	}
}

func TestSourceSwapBeforePreviewRequiresReopen(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	carol := mustOpenKey(t, ctx, "Carol <carol@example.test>")
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: swap\r\n"
	partA := mixedPart(textPart("body-a"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sigA := signPart(t, ctx, alice, alice.sum.Fingerprint, partA)
	partB := mixedPart(textPart("body-b"), keyPart("carol.asc", "application/pgp-keys", []byte(carol.armor), false))
	sigB := signPart(t, ctx, carol, carol.sum.Fingerprint, partB)
	ws := t.TempDir()
	path := putFile(t, t.TempDir(), "swap.eml", detachedMail(headers, partA, sigA))
	opened, err := Process(ctx, Request{Path: path, Workspace: ws, LibraryPath: libPath(t)}, Callbacks{})
	if err != nil || opened.SourceSHA == "" {
		t.Fatal(err)
	}
	source := opened.SourceSHA
	opened.Clear()
	if err := os.WriteFile(path, detachedMail(headers, partB, sigB), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: source},
		Origin:  "mail",
	})
	assertCode(t, err, ErrSourceChanged)
	_, err = Process(ctx, Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: source}, Callbacks{})
	assertCode(t, err, ErrSourceChanged)
	assertNoPub(t, ws)
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: libPath(t), SourceSHA: shaHex(mustRead(t, path)), LayerSHA: "not-the-layer"},
		Origin:  "mail",
	})
	assertCode(t, err, ErrSourceChanged)
	assertNoPub(t, ws)
}

func TestPublishReportsWrittenWhenLaterCheckFails(t *testing.T) {
	ctx := context.Background()
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	part := mixedPart(textPart("hello-phase3-body"), keyPart("alice.asc", "application/pgp-keys", []byte(alice.armor), false))
	sig := signPart(t, ctx, alice, alice.sum.Fingerprint, part)
	headers := "From: Alice <alice@example.test>\r\nTo: Bob <bob@example.test>\r\nSubject: after\r\n"
	other := mustOpenKey(t, ctx, "Other <other@example.test>")
	ws := t.TempDir()
	if err := other.sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	secBefore := mustRead(t, filepath.Join(ws, "secring.gpg"))
	path := putFile(t, t.TempDir(), "after.eml", detachedMail(headers, part, sig))
	prev := previewMail(t, ctx, ws, path, nil)
	old := publishAfterCommit
	publishAfterCommit = func(string) error { return fail(ErrKeyring, "secret ring could not be reread") }
	t.Cleanup(func() { publishAfterCommit = old })
	res, err := ApplyMailKeys(ctx, keyApplyOf(t, ws, path, prev, prev.Candidates[0].PrimaryFingerprint, prev.Candidates[0].Packets))
	if err != nil || !res.Written || res.After != string(ErrKeyring) || res.RingSHA == "" {
		t.Fatalf("apply err %v %+v", err, res)
	}
	if !bytes.Equal(secBefore, mustRead(t, filepath.Join(ws, "secring.gpg"))) {
		t.Fatal("secret ring changed after a public write")
	}
	assertRingHas(t, ctx, ws, alice.sum.Fingerprint, true)
	_, err = RunKeyApply(ctx, os.Args[0], keyApplyOf(t, ws, path, prev, prev.Candidates[0].PrimaryFingerprint, prev.Candidates[0].Packets))
	assertCode(t, err, ErrKeyStale)
}

func TestLostApplyReceiptReconcilesThePublicRing(t *testing.T) {
	dir := t.TempDir()
	req := workerRequest{Op: "key-apply", Workspace: dir}
	if _, ok := lostReceipt(req, "abc"); ok {
		t.Fatal("a missing public ring was treated as written")
	}
	body := []byte("public-ring-bytes")
	sum := shaHex(body)
	if err := os.WriteFile(filepath.Join(dir, "pubring.gpg"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	var got KeyApplyResult
	err := receiptOr(errors.New("worker died"), req, sum, func(payload []byte) error {
		return json.Unmarshal(payload, &got)
	})
	if err != nil || !got.Written || got.Pending || got.RingSHA != sum {
		t.Fatalf("receipt err %v %+v", err, got)
	}
	if err := os.Remove(filepath.Join(dir, "pubring.gpg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "pubring.gpg"), 0o700); err != nil {
		t.Fatal(err)
	}
	got = KeyApplyResult{}
	err = receiptOr(errors.New("worker died"), req, sum, func(payload []byte) error {
		return json.Unmarshal(payload, &got)
	})
	if err != nil || got.Written || !got.Pending || got.RingSHA != sum {
		t.Fatalf("pending err %v %+v", err, got)
	}
	req.Op = "key-preview"
	if _, ok := lostReceipt(req, sum); ok {
		t.Fatal("a preview reconciled a write")
	}
}

func TestEncryptedTrialPassphraseStaysInMemory(t *testing.T) {
	ctx := context.Background()
	lib := libPath(t)
	alice := mustOpenKey(t, ctx, "Alice <alice@example.test>")
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.SetPassphrase([]byte("pw-secret")); err != nil {
		t.Fatal(err)
	}
	bob, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Bob <bob@example.test>"})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sess.ExportKey(ctx, bob.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.sess.ImportKeys(ctx, []byte(pub)); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	pubBefore := mustRead(t, filepath.Join(ws, "pubring.gpg"))
	cipher := encryptTo(t, ctx, alice, bob.Fingerprint, mimeSignedInner(t, ctx, alice), false)
	path := putFile(t, t.TempDir(), "prot.eml", encryptedEML(cipher))
	var calls int
	prev, err := RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: lib, SourceSHA: shaHex(mustRead(t, path))},
		Origin:  "mail",
		Passphrase: func(context.Context, Key) ([]byte, error) {
			calls++
			return []byte("pw-secret"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prev.Clear)
	if calls != 1 || prev.Trials[0].Outcome != TrialReverify {
		t.Fatalf("calls %d trial %+v", calls, prev.Trials)
	}
	calls = 0
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: lib, SourceSHA: shaHex(mustRead(t, path))},
		Origin:  "mail",
		Passphrase: func(context.Context, Key) ([]byte, error) {
			calls++
			return []byte("wrong-pass"), nil
		},
	})
	assertCode(t, err, ErrBadPassphrase)
	if calls != 1 {
		t.Fatalf("wrong passphrase calls %d", calls)
	}
	_, err = RunKeyPreview(ctx, os.Args[0], KeyInspect{
		Request: Request{Path: path, Workspace: ws, LibraryPath: lib, SourceSHA: shaHex(mustRead(t, path))},
		Origin:  "mail",
	})
	assertCode(t, err, ErrBadPassphrase)
	if !bytes.Equal(pubBefore, mustRead(t, filepath.Join(ws, "pubring.gpg"))) {
		t.Fatal("passphrase trial wrote the public ring")
	}
	assertNoMarker(t, ws, "pw-secret")
	assertNoMarker(t, ws, "enc-mime-body")
}
