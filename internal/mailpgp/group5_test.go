package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestDecodedBudgetIsNotSwallowed(t *testing.T) {
	raw := []byte("From: a <a@test.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" +
		"--B\r\nContent-Type: text/plain\r\n\r\nsmall\r\n--B--\r\n")
	job := &jobLimit{decoded: maxMailBytes}
	doc, err := parseEMLDepth(raw, 0, &mimeTree{job: job}, true)
	if !errors.Is(err, ErrTooLarge) || len(doc.attachments) != 0 || len(doc.body) != 0 {
		t.Fatalf("parse err %v atts %d body %d", err, len(doc.attachments), len(doc.body))
	}
	layers, lerr := layersOf(parsed{nested: []nestedMsg{{raw: raw, subject: "nested"}}}, []byte("outer"), job)
	if !errors.Is(lerr, ErrTooLarge) || layers != nil {
		t.Fatalf("layers %v %+v", lerr, layers)
	}
}

func TestDecryptReentrySharesBudget(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Budget <budget@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	inner := []byte("From: I <i@test.example>\r\nSubject: in\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\ninner-body\r\n")
	cipher, err := sess.MailEncrypt(ctx, inner, rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(cipher)
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: O <o@test.example>\r\nTo: O <o@test.example>\r\nSubject: wrap\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=EN\r\n\r\n" +
		"--EN\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n" +
		"--EN\r\nContent-Type: application/octet-stream\r\n\r\n" + string(cipher) + "\r\n--EN--\r\n")
	okRes, err := processRaw(ctx, raw, Request{Workspace: dir, LibraryPath: lib}, Callbacks{}, lib, 0, false)
	if err != nil || !bytes.Contains(okRes.PlainText, []byte("inner-body")) {
		t.Fatalf("fresh err %v body %q", err, okRes.PlainText)
	}
	okRes.Clear()
	full := &jobLimit{decoded: maxMailBytes}
	res, err := processRaw(ctx, raw, Request{Workspace: dir, LibraryPath: lib, limits: full}, Callbacks{}, lib, 0, false)
	if !errors.Is(err, ErrTooLarge) || len(res.PlainText) != 0 {
		t.Fatalf("shared err %v plain %d", err, len(res.PlainText))
	}
	res.Clear()
}
