package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestClassifyFutureSeparateFromExpiry(t *testing.T) {
	future := rnp.MailSig{Status: statusSigExpired, Errors: []uint32{sigFromFuture}, Hash: "SHA256", Alg: "EDDSA"}
	if classifySig(future) != SignatureNotYetValid {
		t.Fatalf("future class %s", classifySig(future))
	}
	got := signatureFrom(future)
	if got.Status != SignatureNotYetValid || got.SignatureExpiry {
		t.Fatalf("future sig %+v", got)
	}
	if got.Algorithm != "EDDSA SHA256" {
		t.Fatalf("algorithm %q", got.Algorithm)
	}

	lifetime := rnp.MailSig{Status: statusSigExpired, Errors: []uint32{sigExpired}, Hash: "SHA256"}
	if classifySig(lifetime) != SignatureValid || !signatureFrom(lifetime).SignatureExpiry {
		t.Fatalf("lifetime %+v class %s", signatureFrom(lifetime), classifySig(lifetime))
	}

	unknown := rnp.MailSig{Status: 0x12abcdef}
	if classifySig(unknown) != SignatureUnchecked {
		t.Fatalf("unknown %s", classifySig(unknown))
	}
	bad := rnp.MailSig{Status: statusInvalid, Errors: []uint32{sigHashAlg}}
	if classifySig(bad) != SignatureInvalid {
		t.Fatalf("tampered %s", classifySig(bad))
	}
}

func TestSignatureClassAndAlgorithm(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Alg <alg@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sess.SignText(ctx, "alg-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.SetTimestamp(ctx, uint64(time.Now().Unix()+7200)); err != nil {
		t.Fatal(err)
	}
	future, err := sess.SignText(ctx, "future-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}

	res, err := Process(ctx, Request{Path: writeFile(t, "alg.eml", clearEML(signed)), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureValid) || len(res.Signatures) == 0 {
		t.Fatalf("alg err %v sig %+v", err, res.Signatures)
	}
	alg := strings.ToUpper(res.Signatures[0].Algorithm)
	parts := strings.Fields(res.Signatures[0].Algorithm)
	if len(parts) < 2 || !strings.Contains(alg, "SHA256") {
		t.Fatalf("algorithm %q", res.Signatures[0].Algorithm)
	}

	res, err = Process(ctx, Request{Path: writeFile(t, "future.eml", clearEML(future)), Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureNotYetValid) || sigStatus(res, SignatureValid) {
		t.Fatalf("future err %v sig %+v", err, res.Signatures)
	}
	for _, sig := range res.Signatures {
		if sig.Status == SignatureNotYetValid && sig.SignatureExpiry {
			t.Fatalf("future labelled expiry %+v", sig)
		}
	}
}

func TestThirtyThirdRecipient(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	const n = 33
	made := make([]rnp.KeySummary, 0, n)
	fps := make([]string, 0, n)
	for i := 0; i < n; i++ {
		k, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
			UserID: fmt.Sprintf("R%02d <r%02d@test.example>", i, i), Unprotected: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, k)
		fps = append(fps, k.Fingerprint)
	}
	cipher, err := sess.MailEncrypt(ctx, []byte("thirty-third-body"), rnp.EncryptOptions{RecipientFprints: fps, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(cipher)
	recips, err := sess.MailPacketRecipients(ctx, cipher)
	if err != nil {
		t.Fatal(err)
	}
	if len(recips) != n {
		t.Fatalf("packet recipients %d", len(recips))
	}
	var target rnp.KeySummary
	found := false
	for _, k := range made {
		if keyOwnsID(k, recips[n-1].KeyID) {
			target = k
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("last recipient %s is not a generated key", recips[n-1].KeyID)
	}
	dir := savePublicAndOneSecret(t, sess, target.Fingerprint)
	path := writeFile(t, "wide.eml", clearEML(string(cipher)))

	res, err := Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	assertThird(t, res, err, target.Fingerprint)
	res, err = Process(ctx, Request{Path: path, Workspace: dir, LibraryPath: lib, SelectedFingerprint: target.Fingerprint}, Callbacks{})
	assertThird(t, res, err, target.Fingerprint)
}

func TestRecipientOverCap(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	const n = 65
	fps := make([]string, 0, n)
	for i := 0; i < n; i++ {
		k, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
			UserID: fmt.Sprintf("C%02d <c%02d@test.example>", i, i), Unprotected: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		fps = append(fps, k.Fingerprint)
	}
	cipher, err := sess.MailEncrypt(ctx, []byte("over-cap"), rnp.EncryptOptions{RecipientFprints: fps, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(cipher)
	recips, err := sess.MailPacketRecipients(ctx, cipher)
	if !errors.Is(err, rnp.ErrTooLarge) {
		t.Fatalf("packet cap err %v recipients %d", err, len(recips))
	}
	if rnp.RecipientListOverflow(recips) {
		t.Fatal("overflow marker escaped the packet scan")
	}
	res, err := Process(ctx, Request{Path: writeFile(t, "cap.eml", clearEML(string(cipher))), Workspace: t.TempDir(), LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("process cap %v", err)
	}
	for _, r := range res.Recipients {
		if r.PacketID == "*" || r.PrimaryKeyID == "*" {
			t.Fatalf("marker recipient %+v", r)
		}
	}
}

func TestRingErrorsStayDistinct(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Ring <ring@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sess.SignText(ctx, "ring-body\n", key.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := sess.MailEncrypt(ctx, []byte("ring-secret"), rnp.EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(enc)
	pub, err := sess.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	signedPath := writeFile(t, "signed.eml", clearEML(signed))
	encPath := writeFile(t, "enc.eml", clearEML(string(enc)))

	empty := t.TempDir()
	res, err := Process(ctx, Request{Path: signedPath, Workspace: empty, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureMissingKey) || !bytes.Contains(res.PlainText, []byte("ring-body")) {
		t.Fatalf("empty signed err %v sig %+v body %q", err, res.Signatures, res.PlainText)
	}
	_, err = Process(ctx, Request{Path: encPath, Workspace: empty, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrMissingSecret) || errors.Is(err, ErrMalformed) || errors.Is(err, ErrKeyring) {
		t.Fatalf("empty encrypted %v", err)
	}

	missing := filepath.Join(t.TempDir(), "absent")
	if _, err := Process(ctx, Request{Path: signedPath, Workspace: missing, LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrKeyring) || errors.Is(err, ErrMalformed) {
		t.Fatalf("missing dir %v", err)
	}

	zero := t.TempDir()
	if err := os.WriteFile(filepath.Join(zero, "pubring.gpg"), pub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zero, "secring.gpg"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = Process(ctx, Request{Path: signedPath, Workspace: zero, LibraryPath: lib}, Callbacks{})
	if err != nil || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("ring-body")) {
		t.Fatalf("pub-only signed err %v sig %+v body %q", err, res.Signatures, res.PlainText)
	}
	_, err = Process(ctx, Request{Path: encPath, Workspace: zero, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrKeyring) || errors.Is(err, ErrMalformed) || errors.Is(err, ErrMissingSecret) {
		t.Fatalf("pub-only encrypted %v", err)
	}

	damaged := t.TempDir()
	if err := os.WriteFile(filepath.Join(damaged, "pubring.gpg"), []byte("not-a-keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(ctx, Request{Path: signedPath, Workspace: damaged, LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrKeyring) || errors.Is(err, ErrMalformed) {
		t.Fatalf("damaged ring %v", err)
	}

	good := t.TempDir()
	if err := sess.SaveTo(ctx, good); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(ctx, Request{Path: writeFile(t, "bad.eml", []byte{0, 1, 2, 3, 4}), Workspace: good, LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrMalformed) || errors.Is(err, ErrKeyring) {
		t.Fatalf("damaged mail %v", err)
	}
	fileWS := writeFile(t, "notdir", []byte("x"))
	if _, err := Process(ctx, Request{Path: signedPath, Workspace: fileWS, LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrKeyring) {
		t.Fatalf("file workspace %v", err)
	}
}

func assertThird(t *testing.T, res Result, err error, fp string) {
	t.Helper()
	if err != nil || res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, fp) || !bytes.Contains(res.PlainText, []byte("thirty-third-body")) {
		t.Fatalf("err %v used %+v body %q", err, res.UsedKey, res.PlainText)
	}
	if len(res.Recipients) != 33 {
		t.Fatalf("recipients %d", len(res.Recipients))
	}
}

func keyOwnsID(k rnp.KeySummary, id string) bool {
	if sameID(k.KeyID, id) || sameID(k.Fingerprint, id) {
		return true
	}
	for _, sub := range k.Subkeys {
		if sameID(sub.KeyID, id) || sameID(sub.Fingerprint, id) {
			return true
		}
	}
	return false
}

func savePublicAndOneSecret(t *testing.T, src *rnp.Session, fp string) string {
	t.Helper()
	ctx := context.Background()
	pub, err := src.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	sec, err := src.MailSecretBytes(ctx, fp)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(sec)
	dst, err := rnp.OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err := dst.ImportKeys(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.ImportKeys(ctx, sec); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := dst.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	return dir
}
