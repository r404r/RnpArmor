package mailpgp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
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
	okRes, err := processRaw(ctx, raw, Request{Workspace: dir, LibraryPath: lib}, Callbacks{}, lib, 0, false, false)
	if err != nil || !bytes.Contains(okRes.PlainText, []byte("inner-body")) {
		t.Fatalf("fresh err %v body %q", err, okRes.PlainText)
	}
	okRes.Clear()
	full := &jobLimit{decoded: maxMailBytes}
	res, err := processRaw(ctx, raw, Request{Workspace: dir, LibraryPath: lib, limits: full}, Callbacks{}, lib, 0, false, false)
	if !errors.Is(err, ErrTooLarge) || len(res.PlainText) != 0 {
		t.Fatalf("shared err %v plain %d", err, len(res.PlainText))
	}
	res.Clear()
}

func TestArmorTransportDoesNotUseDecodedBudget(t *testing.T) {
	raw := []byte("From: a <a@test.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nAA==\r\n-----END PGP MESSAGE-----\r\n")
	job := &jobLimit{decoded: maxMailBytes}
	doc, err := parseEMLDepth(raw, 0, &mimeTree{job: job}, true)
	if err != nil || doc.cipher == nil || job.decoded != maxMailBytes || job.transport == 0 {
		t.Fatalf("armor err %v cipher %d decoded %d transport %d", err, len(doc.cipher), job.decoded, job.transport)
	}
	full := &jobLimit{transport: maxMailBytes}
	_, err = parseEMLDepth(raw, 0, &mimeTree{job: full}, true)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("transport cap %v", err)
	}
	plain := []byte("From: a <a@test.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nnot armor\r\n")
	_, err = parseEMLDepth(plain, 0, &mimeTree{job: &jobLimit{decoded: maxMailBytes}}, true)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("plain text %v", err)
	}
}

func TestMSGSignedInnerSharesJobBudget(t *testing.T) {
	body := bytes.Repeat([]byte("B"), 4096)
	signed := []byte("MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=SG\r\n\r\n" +
		"--SG\r\nContent-Type: text/plain\r\n\r\n" + string(body) + "\r\n" +
		"--SG\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nAA==\r\n-----END PGP SIGNATURE-----\r\n--SG--\r\n")
	raw := msgWithParts("", "", []msgPart{{"message/rfc822", "letter.eml", signed}})
	fresh := &jobLimit{}
	if _, err := parseMSG(raw, fresh); err != nil || fresh.decoded == 0 {
		t.Fatalf("fresh err %v decoded %d", err, fresh.decoded)
	}
	tight := &jobLimit{decoded: maxMailBytes - (fresh.decoded - 100)}
	if _, err := parseMSG(raw, tight); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("shared err %v", err)
	}
}

func TestFiftyMiBAttachmentMIMEAndInline(t *testing.T) {
	const n = 50 << 20
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Big <big@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	data := incompressible(n)
	defer wipe(data)
	want := sha256.Sum256(data)
	mime := attachmentMIME("random.bin", data)
	defer wipe(mime)
	if len(mime) > maxMailBytes {
		t.Fatalf("inner mime %d", len(mime))
	}
	cipher, err := sess.MailEncrypt(ctx, mime, rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true, Cipher: "AES256"})
	if err != nil {
		t.Fatalf("encrypt mime %d: %v", len(mime), err)
	}
	defer wipe(cipher)
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	pgp := []byte("From: B <big@test.example>\r\nTo: B <big@test.example>\r\nSubject: big\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=BIG\r\n\r\n" +
		"--BIG\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n" +
		"--BIG\r\nContent-Type: application/octet-stream\r\n\r\n")
	pgp = append(pgp, cipher...)
	pgp = append(pgp, []byte("\r\n--BIG--\r\n")...)
	inline := []byte("From: B <big@test.example>\r\nTo: B <big@test.example>\r\nSubject: big\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	inline = append(inline, cipher...)
	inline = append(inline, '\r', '\n')
	if len(pgp) > maxMailBytes || len(inline) > maxMailBytes {
		t.Fatalf("wrappers pgp %d inline %d cap %d", len(pgp), len(inline), maxMailBytes)
	}
	pgpPath := writeFile(t, "big-mime.eml", pgp)
	inlinePath := writeFile(t, "big-inline.eml", inline)
	wipe(pgp)
	wipe(inline)
	for _, path := range []string{pgpPath, inlinePath} {
		res, err := RunWorker(ctx, os.Args[0], Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
		got := attNamed(res, "random.bin")
		sum := sha256.Sum256(got)
		if err != nil || len(got) != n || sum != want || res.Protection != ProtectionEncrypted {
			t.Fatalf("%s err %v prot %s att %d sum %x body %d", path, err, res.Protection, len(got), sum, len(res.PlainText))
		}
		res.Clear()
	}
}

func attachmentMIME(name string, data []byte) []byte {
	var b bytes.Buffer
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=ATT50\r\n\r\n")
	b.WriteString("--ATT50\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"")
	b.WriteString(name)
	b.WriteString("\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	b.Write(foldBase64(data))
	b.WriteString("--ATT50--\r\n")
	return b.Bytes()
}

func incompressible(n int) []byte {
	out := make([]byte, n)
	h := sha256.New()
	var counter uint64
	var buf [8]byte
	off := 0
	for off < n {
		h.Reset()
		binary.BigEndian.PutUint64(buf[:], counter)
		counter++
		_, _ = h.Write(buf[:])
		sum := h.Sum(nil)
		off += copy(out[off:], sum)
	}
	return out
}
