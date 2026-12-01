package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r404r/RnpArmor/internal/rnp"
	"github.com/richardlehane/mscfb"
)

const (
	aliceFP = "5E00E7FE601F865CC80CFF172936AC37A2654AE9"
	bobFP   = "3AB22C4F084C33E2031955DE1023F257FE6E5B6E"
	bobID   = "1023F257FE6E5B6E"
	subID   = "D49F819B2F11BDED"
)

func TestMain(m *testing.M) {
	for _, arg := range os.Args[1:] {
		if arg == "--rnparmor-mail-worker" {
			if err := ServeWorker(os.Stdin, os.Stdout); err != nil {
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func libPath(t *testing.T) string {
	t.Helper()
	p := os.Getenv("RNPARMOR_LIBRNP")
	if !filepath.IsAbs(p) {
		t.Fatal("RNPARMOR_LIBRNP must be an absolute path")
	}
	return p
}

// fixtureRoot is the explicit original-mail input. Tests that can build their
// own messages must not call it, so CI still runs them when it is unset.
func fixtureRoot(t *testing.T) string {
	t.Helper()
	p := os.Getenv("RNPARMOR_MAIL_FIXTURES")
	if p == "" {
		t.Skip("RNPARMOR_MAIL_FIXTURES is not set")
	}
	if !filepath.IsAbs(p) {
		t.Fatal("RNPARMOR_MAIL_FIXTURES must be an absolute path")
	}
	return p
}

func workspace(t *testing.T, files ...string) string {
	t.Helper()
	root := fixtureRoot(t)
	dir := t.TempDir()
	sess, err := rnp.OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	ctx := context.Background()
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sess.ImportKeys(ctx, b); err != nil {
			t.Fatalf("import %s: %v", name, err)
		}
		wipe(b)
	}
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func mustProcess(t *testing.T, path, dir string) (Result, error) {
	t.Helper()
	return Process(context.Background(), Request{
		Path: path, Workspace: dir, LibraryPath: libPath(t),
	}, Callbacks{})
}

func writeFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFixtures(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc", "bob-test-public.asc")
	cases := []struct {
		file string
		fn   func(t *testing.T, res Result, err error)
	}{
		{"01-pgp-mime-signed.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if res.Protection != ProtectionSigned || len(res.Signatures) == 0 || res.Signatures[0].Status != SignatureValid {
				t.Fatalf("prot %s sig %+v", res.Protection, res.Signatures)
			}
			if !strings.Contains(res.Signatures[0].Signer.Fingerprint, "A2654AE9") {
				t.Fatalf("signer %+v", res.Signatures[0].Signer)
			}
			if !strings.Contains(strings.ToLower(res.Signatures[0].Signer.UserID), "alice") {
				t.Fatalf("uid %q", res.Signatures[0].Signer.UserID)
			}
			if !bytes.Contains(res.PlainText, []byte("这是测试邮件正文")) {
				t.Fatalf("body %q", res.PlainText)
			}
		}},
		{"02-pgp-mime-encrypted.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if res.Protection != ProtectionEncrypted && res.Protection != ProtectionEncryptedSigned {
				t.Fatalf("prot %s", res.Protection)
			}
			if !bytes.Contains(res.PlainText, []byte("这是测试邮件正文。")) {
				t.Fatalf("body %q", res.PlainText)
			}
			if !hasAttText(res, "hello.txt", "Hello from the encrypted attachment.") {
				t.Fatalf("atts %+v", names(res))
			}
			if res.UsedKey == nil || !strings.Contains(res.UsedKey.PrimaryFingerprint, "A2654AE9") {
				t.Fatalf("used %+v", res.UsedKey)
			}
		}},
		{"03-pgp-mime-encrypted-signed.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if res.Protection != ProtectionEncryptedSigned {
				t.Fatalf("prot %s sig %+v", res.Protection, res.Signatures)
			}
			if !sigStatus(res, SignatureValid) {
				t.Fatalf("sigs %+v", res.Signatures)
			}
			if !bytes.Contains(res.PlainText, []byte("这是测试邮件正文。")) || !hasAttText(res, "hello.txt", "Hello from the encrypted attachment.") {
				t.Fatalf("body %q atts %v", res.PlainText, names(res))
			}
		}},
		{"04-inline-pgp-encrypted.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(res.PlainText, []byte("这是 inline PGP 加密正文。")) {
				t.Fatalf("body %q prot %s", res.PlainText, res.Protection)
			}
		}},
		{"05-inline-pgp-signed.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if res.Protection != ProtectionSigned || !sigStatus(res, SignatureValid) {
				t.Fatalf("prot %s sig %+v", res.Protection, res.Signatures)
			}
			if !bytes.Contains(res.PlainText, []byte("这是 inline PGP 明确签名正文。")) {
				t.Fatalf("body %q", res.PlainText)
			}
		}},
		{"06-plain-no-pgp.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if res.Protection != ProtectionPlain || len(res.Signatures) != 0 || len(res.PlainText) == 0 {
				t.Fatalf("prot %s sig %d body %d", res.Protection, len(res.Signatures), len(res.PlainText))
			}
			if bytes.Contains(bytes.ToUpper(res.PlainText), []byte("BEGIN PGP")) {
				t.Fatal("plain message was treated as OpenPGP")
			}
		}},
		{"07-pgp-mime-signed-tampered.eml", func(t *testing.T, res Result, err error) {
			if err != nil {
				t.Fatal(err)
			}
			if !sigStatus(res, SignatureInvalid) {
				t.Fatalf("sigs %+v", res.Signatures)
			}
			if len(res.PlainText) == 0 {
				t.Fatal("tampered body was dropped")
			}
		}},
		{"08-pgp-mime-encrypted-unknown-key.eml", func(t *testing.T, res Result, err error) {
			if !errors.Is(err, ErrMissingSecret) {
				t.Fatalf("err %v res %+v", err, res.Recipients)
			}
			if len(res.PlainText) != 0 {
				t.Fatal("08 returned plaintext")
			}
			var hit *Key
			for i := range res.Recipients {
				if strings.EqualFold(res.Recipients[i].PacketID, subID) {
					hit = &res.Recipients[i]
				}
			}
			if hit == nil {
				t.Fatalf("recipients %+v", res.Recipients)
			}
			if !strings.EqualFold(hit.PrimaryKeyID, bobID) || !strings.EqualFold(hit.PrimaryFingerprint, bobFP) {
				t.Fatalf("mapping %+v", hit)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			res, err := mustProcess(t, filepath.Join(fixtureRoot(t), tc.file), dir)
			tc.fn(t, res, err)
			res.Clear()
		})
	}
}

func TestFixture08WithoutBob(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc")
	res, err := mustProcess(t, filepath.Join(fixtureRoot(t), "08-pgp-mime-encrypted-unknown-key.eml"), dir)
	if !errors.Is(err, ErrMissingSecret) || len(res.PlainText) != 0 {
		t.Fatalf("err %v plain %d", err, len(res.PlainText))
	}
	var hit *Key
	for i := range res.Recipients {
		if strings.EqualFold(res.Recipients[i].PacketID, subID) {
			hit = &res.Recipients[i]
		}
	}
	if hit == nil {
		t.Fatalf("recipients %+v", res.Recipients)
	}
	if hit.PrimaryKeyID != "" || hit.PrimaryFingerprint != "" {
		t.Fatalf("mapped without the public key: %+v", hit)
	}
}

func TestBadInput(t *testing.T) {
	if _, err := Process(context.Background(), Request{Path: writeFile(t, "note.txt", []byte("hello"))}, Callbacks{}); !errors.Is(err, ErrFileType) {
		t.Fatalf("txt: %v", err)
	}
	if _, err := Process(context.Background(), Request{Path: writeFile(t, "empty.eml", nil)}, Callbacks{}); err == nil {
		t.Fatal("empty file was accepted")
	}
	if _, err := Process(context.Background(), Request{Path: writeFile(t, "bad.eml", []byte{0, 1, 2, 3, 4})}, Callbacks{}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("garbage: %v", err)
	}
	big := writeFile(t, "big.eml", []byte("x"))
	if err := os.Truncate(big, maxMailBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(context.Background(), Request{Path: big}, Callbacks{}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("too large: %v", err)
	}
}

func TestMSGLayouts(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc")
	raw01, err := os.ReadFile(filepath.Join(fixtureRoot(t), "01-pgp-mime-signed.eml"))
	if err != nil {
		t.Fatal(err)
	}
	raw07, err := os.ReadFile(filepath.Join(fixtureRoot(t), "07-pgp-mime-signed-tampered.eml"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := mustProcess(t, writeFile(t, "01.msg", msgSigned(raw01, "signed")), dir)
	if err != nil || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("01 msg err %v sig %+v body %q", err, res.Signatures, res.PlainText)
	}
	res, err = mustProcess(t, writeFile(t, "07.msg", msgSigned(raw07, "bad")), dir)
	if err != nil || !sigStatus(res, SignatureInvalid) {
		t.Fatalf("07 msg err %v sig %+v", err, res.Signatures)
	}
	eml02, err := os.ReadFile(filepath.Join(fixtureRoot(t), "02-pgp-mime-encrypted.eml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseEML(eml02)
	if err != nil || len(doc.cipher) == 0 {
		t.Fatalf("02 cipher %v %d", err, len(doc.cipher))
	}
	skeleton := []byte("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=NO\r\n\r\nnot the original entity\r\n")
	res, err = mustProcess(t, writeFile(t, "gpgol.msg", msgGpgOL(skeleton, doc.cipher)), dir)
	if err != nil || !bytes.Contains(res.PlainText, []byte("这是测试邮件正文。")) || !hasAttText(res, "hello.txt", "Hello from the encrypted attachment.") {
		t.Fatalf("gpgol err %v body %q atts %v", err, res.PlainText, names(res))
	}
	signed, err := parseEML(raw01)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mustProcess(t, writeFile(t, "lossy.msg", msgLossy("display", signed.sig)), dir)
	if !errors.Is(err, ErrLossyMSG) {
		t.Fatalf("lossy: %v", err)
	}
	round, err := mscfb.New(bytes.NewReader(msgPlain("hello msg")))
	if err != nil {
		t.Fatal(err)
	}
	_ = round
	res, err = mustProcess(t, writeFile(t, "plain.msg", msgPlain("hello msg")), dir)
	if err != nil || res.Protection != ProtectionPlain || !bytes.Contains(res.PlainText, []byte("hello msg")) {
		t.Fatalf("plain msg %v %q", err, res.PlainText)
	}
}

func TestKeyStates(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.SetTimestamp(ctx, 1_500_000_000); err != nil {
		t.Fatal(err)
	}
	expired, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Expire Test <expire@test.example>", Unprotected: true, ExpirationSec: 60})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sess.SignText(ctx, "expire-body\n", expired.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.SetTimestamp(ctx, 0); err != nil {
		t.Fatal(err)
	}
	rev, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Revoke Test <revoke@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	revSigned, err := sess.SignText(ctx, "revoke-body\n", rev.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RevokeKey(ctx, rev.Fingerprint, "compromised", "test"); err != nil {
		t.Fatal(err)
	}
	tampered := []byte(revSigned)
	if i := bytes.Index(tampered, []byte("revoke-body")); i < 0 {
		t.Fatal("signed text missing")
	} else {
		tampered[i] = 'R'
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	res, err := Process(ctx, Request{Path: writeFile(t, "exp.eml", clearEML(signed)), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureExpiredKey) {
		t.Fatalf("expired err %v sig %+v", err, res.Signatures)
	}
	res, err = Process(ctx, Request{Path: writeFile(t, "rev.eml", clearEML(revSigned)), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureRevokedKey) {
		t.Fatalf("revoked err %v sig %+v", err, res.Signatures)
	}
	res, err = Process(ctx, Request{Path: writeFile(t, "tamp.eml", clearEML(string(tampered))), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureInvalid) {
		t.Fatalf("tampered revoked err %v sig %+v", err, res.Signatures)
	}
	if sigStatus(res, SignatureRevokedKey) {
		t.Fatal("tampered text got the revoked-key label")
	}
}

func TestMultiKey(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	a, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "A <a@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "B <b@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	onlyB, err := sess.MailEncrypt(ctx, []byte("only-b"), rnp.EncryptOptions{RecipientFprints: []string{b.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	both, err := sess.MailEncrypt(ctx, []byte("both-keys"), rnp.EncryptOptions{RecipientFprints: []string{a.Fingerprint, b.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	res, err := Process(ctx, Request{Path: writeFile(t, "onlyb.eml", clearEML(string(onlyB))), Workspace: dir, LibraryPath: lib, DefaultFingerprint: a.Fingerprint}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("only-b")) || res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, b.Fingerprint) {
		t.Fatalf("fallback err %v used %+v body %q", err, res.UsedKey, res.PlainText)
	}
	res, err = Process(ctx, Request{Path: writeFile(t, "both.eml", clearEML(string(both))), Workspace: dir, LibraryPath: lib, DefaultFingerprint: a.Fingerprint}, Callbacks{})
	if err != nil || res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, a.Fingerprint) {
		t.Fatalf("default hit err %v used %+v", err, res.UsedKey)
	}
	res, err = Process(ctx, Request{Path: writeFile(t, "manual.eml", clearEML(string(both))), Workspace: dir, LibraryPath: lib, SelectedFingerprint: b.Fingerprint}, Callbacks{})
	if err != nil || res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, b.Fingerprint) {
		t.Fatalf("manual err %v used %+v", err, res.UsedKey)
	}
	_, err = Process(ctx, Request{Path: writeFile(t, "miss.eml", clearEML(string(onlyB))), Workspace: dir, LibraryPath: lib, SelectedFingerprint: a.Fingerprint}, Callbacks{})
	if !errors.Is(err, ErrMissingSecret) {
		t.Fatalf("manual miss: %v", err)
	}
}

func TestNestedChoose(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc")
	a, err := os.ReadFile(filepath.Join(fixtureRoot(t), "01-pgp-mime-signed.eml"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(fixtureRoot(t), "05-inline-pgp-signed.eml"))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: Nest <n@test.example>\r\nTo: Nest <n@test.example>\r\nSubject: forwards\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=MIX\r\n\r\n--MIX\r\nContent-Type: message/rfc822\r\n\r\n")
	raw = append(raw, a...)
	raw = append(raw, []byte("\r\n--MIX\r\nContent-Type: message/rfc822\r\n\r\n")...)
	raw = append(raw, b...)
	raw = append(raw, []byte("\r\n--MIX--\r\n")...)
	path := writeFile(t, "nest.eml", raw)
	res, err := mustProcess(t, path, dir)
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("choose %v layers %+v", err, res.Layers)
	}
	res, err = Process(context.Background(), Request{Path: path, Workspace: dir, LibraryPath: libPath(t), Layer: res.Layers[0].Path}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("layer0 %v sig %+v body %q", err, res.Signatures, res.PlainText)
	}
	res, err = Process(context.Background(), Request{Path: path, Workspace: dir, LibraryPath: libPath(t), Layer: []int{1}}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("这是 inline PGP 明确签名正文。")) {
		t.Fatalf("layer1 %v body %q", err, res.PlainText)
	}
}

func TestDropAndOriginalNames(t *testing.T) {
	if DropPhaseFor("a.txt", 0) != DropReject || DropPhaseFor("a.eml", 0) != DropHover || DropPhaseFor("a.MSG", 2) != DropChoose {
		t.Fatal("drop phase")
	}
	raw := []byte("From: A <a@test.example>\r\nTo: B <b@test.example>\r\nSubject: names\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=MIX\r\n\r\n" +
		"--MIX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n" +
		"--MIX\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>ok</p><script>alert(1)</script>\r\n" +
		"--MIX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"reports/q1.txt\"\r\n\r\nDATA\r\n" +
		"--MIX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"CON.txt\"\r\n\r\nX\r\n" +
		"--MIX--\r\n")
	res, err := Process(context.Background(), Request{Path: writeFile(t, "names.eml", raw), LibraryPath: libPath(t)}, Callbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(res.HTML, []byte("<script>alert(1)</script>")) || !bytes.Contains(res.HTML, []byte(">ok<")) {
		t.Fatalf("html changed before the UI tokenizer: %s", res.HTML)
	}
	if !hasAtt(res, "reports/q1.txt", "DATA") || !hasAtt(res, "CON.txt", "X") {
		t.Fatalf("names %v", names(res))
	}
}

func TestLargeAndCancel(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sum, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Large <large@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.SetPassphrase([]byte("pw-secret")); err != nil {
		t.Fatal(err)
	}
	prot, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Prot <prot@test.example>"})
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("Z"), 50<<20+1)
	cipher, err := sess.MailEncrypt(ctx, plain, rnp.EncryptOptions{
		RecipientFprints: []string{sum.Fingerprint}, Compression: "zip", CompressionLevel: 9, Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	small, err := sess.MailEncrypt(ctx, []byte("protected-body-marker"), rnp.EncryptOptions{
		RecipientFprints: []string{prot.Fingerprint}, Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	res, err := Process(ctx, Request{Path: writeFile(t, "big.eml", clearEML(string(cipher))), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || len(res.PlainText) != len(plain) || !bytes.Equal(res.PlainText[:1], []byte("Z")) {
		t.Fatalf("large err %v len %d", err, len(res.PlainText))
	}
	res.Clear()
	for _, ent := range dirEntries(t, dir) {
		if strings.Contains(ent, strings.Repeat("Z", 64)) {
			t.Fatal("plaintext landed on disk")
		}
	}
	path := writeFile(t, "prot.eml", clearEML(string(small)))
	cctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	_, err = RunWorker(cctx, os.Args[0], Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{
		Passphrase: func(ctx context.Context, key Key) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err == nil {
		t.Fatal("cancel returned success")
	}
	res, err = Process(context.Background(), Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{
		Passphrase: func(context.Context, Key) ([]byte, error) {
			return []byte("wrong"), nil
		},
	})
	if !errors.Is(err, ErrBadPassphrase) || len(res.PlainText) != 0 {
		t.Fatalf("bad pass %v plain %d", err, len(res.PlainText))
	}
	res, err = Process(context.Background(), Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{
		Passphrase: func(context.Context, Key) ([]byte, error) {
			return []byte("pw-secret"), nil
		},
	})
	if err != nil || !bytes.Contains(res.PlainText, []byte("protected-body-marker")) {
		t.Fatalf("good pass %v body %q", err, res.PlainText)
	}
	res.Clear()
}

func TestMDCFailure(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc")
	raw, err := os.ReadFile(filepath.Join(fixtureRoot(t), "02-pgp-mime-encrypted.eml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseEML(raw)
	if err != nil || len(doc.cipher) < 8 {
		t.Fatal(err)
	}
	bad := append([]byte(nil), doc.cipher...)
	bad[len(bad)-1] ^= 0xff
	eml := []byte("From: a\r\nTo: b\r\nSubject: mdc\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=MDCBOUND\r\n\r\n--MDCBOUND\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--MDCBOUND\r\nContent-Type: application/octet-stream\r\n\r\n")
	eml = append(eml, bad...)
	eml = append(eml, []byte("\r\n--MDCBOUND--\r\n")...)
	res, err := mustProcess(t, writeFile(t, "mdc.eml", eml), dir)
	if !errors.Is(err, ErrDecrypt) || len(res.PlainText) != 0 || bytes.Contains(res.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("mdc err %v plain %d", err, len(res.PlainText))
	}
}

func TestWorkerArgs(t *testing.T) {
	args := WorkerArgs("/bin/app")
	if len(args) != 2 || args[0] != "/bin/app" || args[1] != "--rnparmor-mail-worker" {
		t.Fatal(args)
	}
}

func clearEML(body string) []byte {
	return []byte("From: T <t@test.example>\r\nTo: T <t@test.example>\r\nSubject: t\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n")
}

func sigStatus(res Result, want SignatureStatus) bool {
	for _, sig := range res.Signatures {
		if sig.Status == want {
			return true
		}
	}
	return false
}

func hasAtt(res Result, name, text string) bool {
	for _, at := range res.Attachments {
		if at.Name == name && string(at.Bytes) == text {
			return true
		}
	}
	return false
}

func hasAttText(res Result, name, text string) bool {
	for _, at := range res.Attachments {
		if at.Name == name && bytes.Contains(at.Bytes, []byte(text)) {
			return true
		}
	}
	return false
}

func names(res Result) []string {
	var out []string
	for _, at := range res.Attachments {
		out = append(out, at.Name+":"+string(at.Bytes))
	}
	return out
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		b, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err == nil {
			out = append(out, string(b))
		}
	}
	return out
}
