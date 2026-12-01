package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestOpenPGPIsNotJPEG(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Jpeg <jpeg@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	armor, err := sess.MailEncrypt(ctx, []byte("jpeg-secret"), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(armor)
	bin, err := sess.MailEncrypt(ctx, []byte("jpeg-binary-secret"), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: false})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(bin)
	if !rnp.EncryptedMessage(armor) || !rnp.EncryptedMessage(bin) {
		t.Fatal("real ciphertext was rejected")
	}
	photo := tinyJPEG(t)
	if rnp.EncryptedMessage(photo) {
		t.Fatal("jpeg was classified as ciphertext")
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	version := msgPart{"application/pgp-encrypted", "version.txt", []byte("Version: 1\r\n")}
	jpg := msgPart{"application/octet-stream", "photo.jpg", photo}

	plainPath := writeFile(t, "jpg.msg", msgWithParts("jpeg-subject", "Conversion display placeholder.", []msgPart{version, jpg}))
	res, err := Process(ctx, Request{Path: plainPath, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || errors.Is(err, ErrMissingSecret) || res.Protection != ProtectionPlain || !bytes.Contains(res.PlainText, []byte("placeholder")) || !bytes.Equal(attNamed(res, "photo.jpg"), photo) || !bytes.Equal(attNamed(res, "version.txt"), []byte("Version: 1\r\n")) {
		t.Fatalf("jpeg msg %v prot %s body %q atts %v", err, res.Protection, res.PlainText, names(res))
	}
	res.Clear()

	both := writeFile(t, "both.msg", msgWithParts("jpeg-subject", "Conversion display placeholder.", []msgPart{
		version, {"application/octet-stream", "encrypted.pgp", armor}, jpg,
	}))
	res, err = Process(ctx, Request{Path: both, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("real+jpeg choose %v layers %+v", err, res.Layers)
	}
	enc := layerByProtection(t, res.Layers, ProtectionEncrypted)
	outerL := layerByProtection(t, res.Layers, ProtectionPlain)
	inner, err := Process(ctx, Request{Path: both, Workspace: dir, LibraryPath: lib, Layer: enc.Path}, Callbacks{})
	if err != nil || !bytes.Contains(inner.PlainText, []byte("jpeg-secret")) || bytes.Equal(attNamed(inner, "photo.jpg"), photo) {
		t.Fatalf("real+jpeg inner %v body %q atts %v", err, inner.PlainText, names(inner))
	}
	outer, err := Process(ctx, Request{Path: both, Workspace: dir, LibraryPath: lib, Layer: outerL.Path}, Callbacks{})
	if err != nil || outer.Protection != ProtectionPlain || len(outer.Signatures) != 0 || !bytes.Equal(attNamed(outer, "photo.jpg"), photo) || bytes.Contains(outer.PlainText, []byte("jpeg-secret")) {
		t.Fatalf("real+jpeg outer %v prot %s body %q atts %v", err, outer.Protection, outer.PlainText, names(outer))
	}
	inner.Clear()
	outer.Clear()

	second, err := sess.MailEncrypt(ctx, []byte("other-secret"), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(second)
	amb := writeFile(t, "amb.msg", msgWithParts("jpeg-subject", "Conversion display placeholder.", []msgPart{
		version,
		{"application/octet-stream", "one.pgp", armor},
		{"application/octet-stream", "two.pgp", second},
	}))
	res, err = Process(ctx, Request{Path: amb, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || res.Protection != ProtectionPlain || !bytes.Contains(res.PlainText, []byte("placeholder")) || bytes.Contains(res.PlainText, []byte("jpeg-secret")) || bytes.Contains(res.PlainText, []byte("other-secret")) {
		t.Fatalf("ambiguous %v prot %s body %q", err, res.Protection, res.PlainText)
	}
	if !bytes.Equal(attNamed(res, "version.txt"), []byte("Version: 1\r\n")) || !bytes.Equal(attNamed(res, "one.pgp"), armor) || !bytes.Equal(attNamed(res, "two.pgp"), second) {
		t.Fatalf("ambiguous atts changed %v", names(res))
	}
	res.Clear()

	binPath := writeFile(t, "bin.msg", msgWithParts("jpeg-subject", "Conversion display placeholder.", []msgPart{
		version, {"application/octet-stream", "encrypted.pgp", bin},
	}))
	res, err = Process(ctx, Request{Path: binPath, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("jpeg-binary-secret")) || bytes.Contains(res.PlainText, []byte("placeholder")) {
		t.Fatalf("binary %v body %q", err, res.PlainText)
	}
	res.Clear()
}

func TestSignedEncryptedNoteIsOuter(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Note <note@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	clear, err := sess.SignText(ctx, "signed-secret-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := sess.MailEncrypt(ctx, []byte(clear), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(cipher)
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	note := []byte("outer-note-not-signed")
	path := writeFile(t, "signed-note.msg", msgWithParts("note-subject", "Conversion display placeholder.", []msgPart{
		{"application/pgp-encrypted", "version.txt", []byte("Version: 1\r\n")},
		{"application/octet-stream", "encrypted.pgp", cipher},
		{"text/plain", "note.txt", note},
	}))
	res, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("choose %v layers %+v", err, res.Layers)
	}
	enc := layerByProtection(t, res.Layers, ProtectionEncrypted)
	plain := layerByProtection(t, res.Layers, ProtectionPlain)
	inner, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: enc.Path}, Callbacks{})
	if err != nil || !sigStatus(inner, SignatureValid) || !bytes.Contains(inner.PlainText, []byte("signed-secret-body")) || hasAttText(inner, "note.txt", "outer-note-not-signed") || bytes.Contains(inner.PlainText, []byte("placeholder")) {
		t.Fatalf("inner %v sig %+v body %q atts %v", err, inner.Signatures, inner.PlainText, names(inner))
	}
	outer, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, Layer: plain.Path}, Callbacks{})
	if err != nil || outer.Protection != ProtectionPlain || len(outer.Signatures) != 0 || !bytes.Equal(attNamed(outer, "note.txt"), note) || bytes.Contains(outer.PlainText, []byte("signed-secret-body")) {
		t.Fatalf("outer %v prot %s sig %d body %q atts %v", err, outer.Protection, len(outer.Signatures), outer.PlainText, names(outer))
	}
	inner.Clear()
	outer.Clear()
}

func tinyJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 3, 3))
	img.Set(1, 1, color.RGBA{R: 255, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if len(b) < 2 || b[0] != 0xFF || b[1] != 0xD8 {
		t.Fatalf("jpeg head %x", b)
	}
	return b
}

func attNamed(res Result, name string) []byte {
	for _, at := range res.Attachments {
		if at.Name == name {
			return at.Bytes
		}
	}
	return nil
}
