package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestSiblingHTMLStaysUncovered(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Sib <sib@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	clear, err := sess.SignText(ctx, "signed-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: S <sib@test.example>\r\nTo: S <sib@test.example>\r\nSubject: sibling\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=MX\r\n\r\n" +
		"--MX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + clear + "\r\n" +
		"--MX\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>sibling-html</p>\r\n" +
		"--MX--\r\n")
	path := writeFile(t, "sibling.eml", raw)
	res, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("choose %v layers %+v", err, res.Layers)
	}
	signed, plain := splitLayers(t, res.Layers)
	signedRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: signed.Path}, Callbacks{})
	if err != nil || !sigStatus(signedRes, SignatureValid) || !bytes.Contains(signedRes.PlainText, []byte("signed-body")) || bytes.Contains(signedRes.HTML, []byte("sibling-html")) {
		t.Fatalf("signed %v sig %+v body %q html %q", err, signedRes.Signatures, signedRes.PlainText, signedRes.HTML)
	}
	plainRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: plain.Path}, Callbacks{})
	if err != nil || len(plainRes.Signatures) != 0 || !bytes.Contains(plainRes.HTML, []byte("sibling-html")) || bytes.Contains(plainRes.PlainText, []byte("signed-body")) {
		t.Fatalf("plain %v sig %+v body %q html %q", err, plainRes.Signatures, plainRes.PlainText, plainRes.HTML)
	}
	signedRes.Clear()
	plainRes.Clear()
}

func TestReencryptedForwardKeepsAttachment(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Fwd <fwd@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	clear, err := sess.SignText(ctx, "forward-signed-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	inner := "From: I <i@test.example>\r\nTo: I <i@test.example>\r\nSubject: inner-subject\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + clear + "\r\n"
	outer := "From: O <o@test.example>\r\nTo: T <t@test.example>\r\nSubject: outer-subject\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=MX\r\n\r\n" +
		"--MX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nouter-explanation\r\n" +
		"--MX\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"forward.eml\"\r\n\r\n" + inner +
		"--MX--\r\n"
	cipher, err := sess.MailEncrypt(ctx, []byte(outer), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(cipher)
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, "forward-enc.eml", clearEML(string(cipher)))
	res, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) < 2 || res.UsedKey == nil {
		t.Fatalf("choose %v used %+v layers %+v", err, res.UsedKey, res.Layers)
	}
	signed, plain := splitLayers(t, res.Layers)
	plainRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: plain.Path}, Callbacks{})
	if err != nil || len(plainRes.Signatures) != 0 || !bytes.Contains(plainRes.PlainText, []byte("outer-explanation")) || bytes.Contains(plainRes.PlainText, []byte("forward-signed-body")) {
		t.Fatalf("outer %v sig %+v body %q atts %v", err, plainRes.Signatures, plainRes.PlainText, names(plainRes))
	}
	if plainRes.Header.Subject != "outer-subject" || !bytes.Contains([]byte(plainRes.Header.From), []byte("o@test.example")) {
		t.Fatalf("outer header %+v", plainRes.Header)
	}
	if !hasAttText(plainRes, "forward.eml", "inner-subject") {
		t.Fatalf("attached mail missing: %v", names(plainRes))
	}
	signedRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: signed.Path}, Callbacks{})
	if err != nil || !sigStatus(signedRes, SignatureValid) || !bytes.Contains(signedRes.PlainText, []byte("forward-signed-body")) || hasAttText(signedRes, "forward.eml", "inner-subject") {
		t.Fatalf("inner %v sig %+v body %q atts %v", err, signedRes.Signatures, signedRes.PlainText, names(signedRes))
	}
	if signedRes.Header.Subject != "inner-subject" || !bytes.Contains([]byte(signedRes.Header.From), []byte("i@test.example")) {
		t.Fatalf("inner header %+v", signedRes.Header)
	}
	plainRes.Clear()
	signedRes.Clear()
}

func TestMSGHTMLDoesNotInheritClearSign(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Msg <msg@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	clear, err := sess.SignText(ctx, "clear-signed-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, "clear-html.msg", msgClearAndHTML(clear, "<p>independent-html</p>"))
	res, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("choose %v layers %+v body %q html %q", err, res.Layers, res.PlainText, res.HTML)
	}
	signed, plain := splitLayers(t, res.Layers)
	signedRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: signed.Path}, Callbacks{})
	if err != nil || !sigStatus(signedRes, SignatureValid) || !bytes.Contains(signedRes.PlainText, []byte("clear-signed-body")) || bytes.Contains(signedRes.HTML, []byte("independent-html")) {
		t.Fatalf("signed %v sig %+v body %q html %q", err, signedRes.Signatures, signedRes.PlainText, signedRes.HTML)
	}
	plainRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: plain.Path}, Callbacks{})
	if err != nil || len(plainRes.Signatures) != 0 || !bytes.Contains(plainRes.HTML, []byte("independent-html")) || bytes.Contains(plainRes.PlainText, []byte("clear-signed-body")) {
		t.Fatalf("html %v sig %+v body %q html %q", err, plainRes.Signatures, plainRes.PlainText, plainRes.HTML)
	}
	signedRes.Clear()
	plainRes.Clear()
}

func TestEmbeddedMSGKeepsOuterText(t *testing.T) {
	lib := libPath(t)
	path := writeFile(t, "nested.msg", msgEmbeddedOuter())
	res, err := Process(context.Background(), Request{Path: path, LibraryPath: lib}, Callbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Header.Subject != "outer-subject" {
		t.Fatalf("subject %q", res.Header.Subject)
	}
	if !bytes.Contains(res.PlainText, []byte("outer-body")) || bytes.Contains(res.PlainText, []byte("inner-body")) || bytes.Contains(res.PlainText, []byte("nested-body")) {
		t.Fatalf("body %q", res.PlainText)
	}
	if len(res.Signatures) != 0 {
		t.Fatalf("sig %+v", res.Signatures)
	}
	res.Clear()
}

func TestMSGSignedKeepsSiblingAttachment(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Letter <letter@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	part := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\nletter-body")
	sig, err := sess.SignText(ctx, string(part), key.Fingerprint, rnp.SignModeDetached, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	letter := []byte("From: L <l@test.example>\r\nTo: L <l@test.example>\r\nSubject: letter\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=SG\r\n\r\n" +
		"--SG\r\n" + string(part) + "\r\n" +
		"--SG\r\nContent-Type: application/pgp-signature\r\n\r\n" + sig + "\r\n--SG--\r\n")
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, "letter.msg", msgSignedAndInvoice(letter))
	res, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) < 2 {
		t.Fatalf("choose %v layers %+v", err, res.Layers)
	}
	signed, plain := splitLayers(t, res.Layers)
	signedRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: signed.Path}, Callbacks{})
	if err != nil || !bytes.Contains(signedRes.PlainText, []byte("letter-body")) || hasAttText(signedRes, "invoice.txt", "invoice-body") {
		t.Fatalf("signed %v body %q atts %v sig %+v", err, signedRes.PlainText, names(signedRes), signedRes.Signatures)
	}
	if len(signedRes.Signatures) == 0 {
		t.Fatal("signed layer has no signature")
	}
	plainRes, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: plain.Path}, Callbacks{})
	if err != nil || len(plainRes.Signatures) != 0 || !hasAttText(plainRes, "invoice.txt", "invoice-body") {
		t.Fatalf("plain %v sig %+v atts %v", err, plainRes.Signatures, names(plainRes))
	}
	signedRes.Clear()
	plainRes.Clear()
}

func TestEmbeddedMSGAttachmentStaysInside(t *testing.T) {
	lib := libPath(t)
	path := writeFile(t, "emb.msg", msgEmbeddedWithFile())
	res, err := Process(context.Background(), Request{Path: path, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) < 2 {
		t.Fatalf("choose %v layers %+v", err, res.Layers)
	}
	var outerPath, innerPath []int
	for _, layer := range res.Layers {
		switch layer.Subject {
		case "outer-subject":
			outerPath = append([]int(nil), layer.Path...)
		case "inner-subject":
			innerPath = append([]int(nil), layer.Path...)
		}
	}
	if outerPath == nil || innerPath == nil {
		t.Fatalf("layers %+v", res.Layers)
	}
	outerRes, err := Process(context.Background(), Request{Path: path, LibraryPath: lib, Layer: outerPath}, Callbacks{})
	if err != nil || outerRes.Header.Subject != "outer-subject" || !bytes.Contains(outerRes.PlainText, []byte("outer-body")) || bytes.Contains(outerRes.PlainText, []byte("inner-body")) {
		t.Fatalf("outer %v header %+v body %q", err, outerRes.Header, outerRes.PlainText)
	}
	if !hasAttText(outerRes, "note.txt", "outer-note") || hasAttText(outerRes, "inner-only.txt", "inner-only-bytes") {
		t.Fatalf("outer atts %v", names(outerRes))
	}
	innerRes, err := Process(context.Background(), Request{Path: path, LibraryPath: lib, Layer: innerPath}, Callbacks{})
	if err != nil || !bytes.Contains(innerRes.PlainText, []byte("inner-body")) || !hasAttText(innerRes, "inner-only.txt", "inner-only-bytes") || hasAttText(innerRes, "note.txt", "outer-note") {
		t.Fatalf("inner %v body %q atts %v", err, innerRes.PlainText, names(innerRes))
	}
	outerRes.Clear()
	innerRes.Clear()
}

func TestMSGEncryptedTwoParts(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Pair <pair@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := sess.MailEncrypt(ctx, []byte("two-part-secret"), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(cipher)
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	version := msgPart{"application/pgp-encrypted", "version.txt", []byte("Version: 1\r\n")}
	octet := msgPart{"application/octet-stream", "encrypted.pgp", cipher}
	bare := writeFile(t, "bare.msg", msgWithParts("pair-subject", "Conversion display placeholder.", []msgPart{version, octet}))
	res, err := Process(ctx, Request{Path: bare, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || res.Protection != ProtectionEncrypted || !bytes.Contains(res.PlainText, []byte("two-part-secret")) || bytes.Contains(res.PlainText, []byte("placeholder")) {
		t.Fatalf("bare %v prot %s body %q atts %v", err, res.Protection, res.PlainText, names(res))
	}
	for _, name := range names(res) {
		if name == "version.txt" || name == "encrypted.pgp" {
			t.Fatalf("bare kept a protocol part %v", names(res))
		}
	}
	res.Clear()

	note := msgPart{"text/plain", "note.txt", []byte("ordinary-note")}
	path := writeFile(t, "pair.msg", msgWithParts("pair-subject", "Conversion display placeholder.", []msgPart{version, octet, note}))
	res, err = Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("pair choose %v layers %+v", err, res.Layers)
	}
	encLayer := layerByProtection(t, res.Layers, ProtectionEncrypted)
	plainLayer := layerByProtection(t, res.Layers, ProtectionPlain)
	inner, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: encLayer.Path}, Callbacks{})
	if err != nil || inner.Protection != ProtectionEncrypted || !bytes.Contains(inner.PlainText, []byte("two-part-secret")) || bytes.Contains(inner.PlainText, []byte("placeholder")) || hasAttText(inner, "note.txt", "ordinary-note") {
		t.Fatalf("pair inner %v prot %s body %q atts %v", err, inner.Protection, inner.PlainText, names(inner))
	}
	for _, name := range names(inner) {
		if name == "version.txt" || name == "encrypted.pgp" || name == "note.txt" {
			t.Fatalf("pair inner kept %s in %v", name, names(inner))
		}
	}
	outer, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: plainLayer.Path}, Callbacks{})
	if err != nil || outer.Protection != ProtectionPlain || len(outer.Signatures) != 0 || !hasAttText(outer, "note.txt", "ordinary-note") || bytes.Contains(outer.PlainText, []byte("two-part-secret")) || !bytes.Contains(outer.PlainText, []byte("placeholder")) {
		t.Fatalf("pair outer %v prot %s sig %d body %q atts %v", err, outer.Protection, len(outer.Signatures), outer.PlainText, names(outer))
	}
	inner.Clear()
	outer.Clear()

	plainPath := writeFile(t, "control-only.msg", msgWithParts("pair-subject", "Conversion display placeholder.", []msgPart{
		version, {"text/plain", "note.txt", []byte("ordinary-note")},
	}))
	res, err = Process(ctx, Request{Path: plainPath, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || res.Protection != ProtectionPlain || !bytes.Contains(res.PlainText, []byte("placeholder")) || !hasAttText(res, "note.txt", "ordinary-note") {
		t.Fatalf("control only %v prot %s body %q atts %v", err, res.Protection, res.PlainText, names(res))
	}
	res.Clear()

	loose := writeFile(t, "loose.msg", msgWithParts("pair-subject", "Conversion display placeholder.", []msgPart{
		{"text/plain", "version.txt", []byte("Version: 1\r\n")},
		octet,
	}))
	res, err = Process(ctx, Request{Path: loose, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || res.Protection != ProtectionPlain || !bytes.Contains(res.PlainText, []byte("placeholder")) || bytes.Contains(res.PlainText, []byte("two-part-secret")) {
		t.Fatalf("loose mime %v prot %s body %q", err, res.Protection, res.PlainText)
	}
	res.Clear()
}

func TestOversizedSecretDoesNotBlockVerify(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Pub <pub@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sess.SignText(ctx, "public-verify-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := sess.MailEncrypt(ctx, []byte("secret-body"), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(enc)
	pub, err := sess.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pubring.gpg"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeSize(filepath.Join(dir, "secring.gpg"), rnp.MaxInput+1); err != nil {
		t.Fatal(err)
	}
	res, err := Process(ctx, Request{Path: writeFile(t, "verify.eml", clearEML(signed)), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("public-verify-body")) {
		t.Fatalf("verify err %v sig %+v body %q", err, res.Signatures, res.PlainText)
	}
	res.Clear()
	decPath := writeFile(t, "decrypt.eml", clearEML(string(enc)))
	dec, err := Process(ctx, Request{Path: decPath, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrKeyringTooLarge) || errors.Is(err, ErrTooLarge) || errors.Is(err, ErrKeyring) || len(dec.PlainText) != 0 {
		t.Fatalf("decrypt %v plain %d", err, len(dec.PlainText))
	}
	dec.Clear()
	workerRes, werr := RunWorker(ctx, os.Args[0], Request{Path: decPath, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(werr, ErrKeyringTooLarge) || errors.Is(werr, ErrTooLarge) || len(workerRes.PlainText) != 0 {
		t.Fatalf("worker %v plain %d", werr, len(workerRes.PlainText))
	}
	workerRes.Clear()
	pubDir := t.TempDir()
	if err := writeSize(filepath.Join(pubDir, "pubring.gpg"), rnp.MaxInput+1); err != nil {
		t.Fatal(err)
	}
	pubRes, err := Process(ctx, Request{Path: writeFile(t, "verify-pub.eml", clearEML(signed)), Workspace: pubDir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrKeyringTooLarge) || errors.Is(err, ErrTooLarge) || errors.Is(err, ErrKeyring) || len(pubRes.PlainText) != 0 {
		t.Fatalf("public ring %v plain %d", err, len(pubRes.PlainText))
	}
	pubRes.Clear()
}

func layerByProtection(t *testing.T, layers []Layer, want Protection) Layer {
	t.Helper()
	for _, layer := range layers {
		if layer.Protection == want {
			return layer
		}
	}
	t.Fatalf("no %s layer in %+v", want, layers)
	return Layer{}
}

func splitLayers(t *testing.T, layers []Layer) (signed, plain Layer) {
	t.Helper()
	foundS, foundP := false, false
	for _, layer := range layers {
		if layer.Protection == ProtectionSigned || layer.Protection == ProtectionEncryptedSigned {
			signed = layer
			foundS = true
			continue
		}
		if !foundP {
			plain = layer
			foundP = true
		}
	}
	if !foundS || !foundP {
		t.Fatalf("layers %+v", layers)
	}
	return signed, plain
}

func msgClearAndHTML(clear, html string) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop("clear-subject"))
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop(clear))
	t.add(0, "__substg1.0_1013001F", 2, utf16Prop(html))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

type msgPart struct {
	media, name string
	data        []byte
}

func msgWithParts(subject, body string, parts []msgPart) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop(subject))
	if body != "" {
		t.add(0, "__substg1.0_1000001F", 2, utf16Prop(body))
	}
	ids := []string{
		"__attach_version1.0_#00000000",
		"__attach_version1.0_#00000001",
		"__attach_version1.0_#00000002",
	}
	for i, p := range parts {
		st := t.add(0, ids[i], 1, nil)
		t.add(st, "__substg1.0_37010102", 2, p.data)
		t.add(st, "__substg1.0_3707001F", 2, utf16Prop(p.name))
		t.add(st, "__substg1.0_370E001F", 2, utf16Prop(p.media))
		t.add(st, "__substg1.0_37050003", 2, u32prop(1))
	}
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgSignedAndInvoice(eml []byte) []byte {
	t := newCFB()
	a0 := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(a0, "__substg1.0_37010102", 2, eml)
	t.add(a0, "__substg1.0_3707001F", 2, utf16Prop("letter.eml"))
	t.add(a0, "__substg1.0_37050003", 2, u32prop(1))
	a1 := t.add(0, "__attach_version1.0_#00000001", 1, nil)
	t.add(a1, "__substg1.0_37010102", 2, []byte("invoice-body"))
	t.add(a1, "__substg1.0_3707001F", 2, utf16Prop("invoice.txt"))
	t.add(a1, "__substg1.0_37050003", 2, u32prop(1))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgEmbeddedWithFile() []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop("outer-subject"))
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop("outer-body"))
	note := t.add(0, "__attach_version1.0_#00000001", 1, nil)
	t.add(note, "__substg1.0_37010102", 2, []byte("outer-note"))
	t.add(note, "__substg1.0_3707001F", 2, utf16Prop("note.txt"))
	t.add(note, "__substg1.0_37050003", 2, u32prop(1))
	st := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(st, "__substg1.0_37050003", 2, u32prop(5))
	emb := t.add(st, "__substg1.0_3701000D", 1, nil)
	t.add(emb, "__substg1.0_0037001F", 2, utf16Prop("inner-subject"))
	t.add(emb, "__substg1.0_1000001F", 2, utf16Prop("inner-body"))
	inner := t.add(emb, "__attach_version1.0_#00000000", 1, nil)
	t.add(inner, "__substg1.0_37010102", 2, []byte("inner-only-bytes"))
	t.add(inner, "__substg1.0_3707001F", 2, utf16Prop("inner-only.txt"))
	t.add(inner, "__substg1.0_37050003", 2, u32prop(1))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgEmbeddedOuter() []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop("outer-subject"))
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop("outer-body"))
	st := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	emb := t.add(st, "__substg1.0_3701000D", 1, nil)
	t.add(emb, "__substg1.0_0037001F", 2, utf16Prop("inner-subject"))
	t.add(emb, "__substg1.0_1000001F", 2, utf16Prop("inner-body"))
	nest := t.add(0, "__nameid_version1.0", 1, nil)
	t.add(nest, "__substg1.0_0037001F", 2, utf16Prop("nested-subject"))
	t.add(nest, "__substg1.0_1000001F", 2, utf16Prop("nested-body"))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func writeSize(path string, n int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	buf := bytes.Repeat([]byte{0xA5}, 1<<20)
	left := n
	for left > 0 {
		chunk := buf
		if int64(len(chunk)) > left {
			chunk = chunk[:left]
		}
		if _, err := f.Write(chunk); err != nil {
			f.Close()
			return err
		}
		left -= int64(len(chunk))
	}
	return f.Close()
}
