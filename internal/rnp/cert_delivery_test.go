package rnp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCertDeliveryDiffAndPackets(t *testing.T) {
	if secretKeyMaterial([]byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n")) != true {
		t.Fatal("armored secret key was accepted")
	}
	if secretKeyMaterial([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n")) {
		t.Fatal("armored public key looked like a secret key")
	}
	if !secretKeyMaterial([]byte{0xC5, 1, 0}) {
		t.Fatal("binary secret-key packet was accepted")
	}
	if secretKeyMaterial([]byte{0xC6, 1, 0}) {
		t.Fatal("binary public-key packet was rejected")
	}
	groups := GroupIncomingCerts([]IncomingCert{
		{UserID: "one <a@ex>", Level: CertGeneric},
		{UserID: "two <b@ex>", Level: CertGeneric},
		{UserID: "one <a@ex>", Level: CertPersona},
	})
	if len(groups) != 2 || groups[0].UserID != "one <a@ex>" || len(groups[0].Certs) != 2 || groups[1].UserID != "two <b@ex>" {
		t.Fatalf("groups %+v", groups)
	}

	uid := "Target <target@example.com>"
	local := KeySummary{
		Fingerprint: "AAAA",
		IsPrimary:   true,
		Algorithm:   "EDDSA",
		CanCertify:  true,
		CanSign:     true,
		UserIDs:     []string{uid},
		Certifications: []UserIDCertification{{
			UserID: uid, SigKind: CertSigCertification, Level: CertPositive,
			CreatedUnix: 10, SignerFingerprint: "AAAA",
		}},
		Subkeys: []KeySummary{{Fingerprint: "CCCC", Algorithm: "ECDH", CanEncrypt: true}},
	}
	merged := local
	merged.Certifications = append([]UserIDCertification{}, local.Certifications...)
	merged.Certifications = append(merged.Certifications, UserIDCertification{
		UserID: uid, SigKind: CertSigCertification, Level: CertGeneric,
		CreatedUnix: 20, SignerFingerprint: "BBBB", SignerMissing: true,
	})
	certs, changes, err := diffCertifiedKey(local, merged)
	if err != nil || len(certs) != 1 || certs[0].UserID != uid || len(changes) != 0 {
		t.Fatalf("new cert err=%v certs=%+v changes=%+v", err, certs, changes)
	}
	if _, _, err := diffCertifiedKey(merged, merged); !errors.Is(err, ErrCertNone) {
		t.Fatalf("duplicate err=%v", err)
	}
	dropped := local
	dropped.UserIDs = nil
	if _, _, err := diffCertifiedKey(local, dropped); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("dropped uid err=%v", err)
	}
	withSub := merged
	withSub.Subkeys = append([]KeySummary{}, merged.Subkeys...)
	withSub.Subkeys = append(withSub.Subkeys, KeySummary{Fingerprint: "DDDD", Algorithm: "EDDSA", CanSign: true})
	_, changes, err = diffCertifiedKey(local, withSub)
	if err != nil || len(changes) != 1 || changes[0].Kind != CertChangeSubkey || changes[0].Fingerprint != "DDDD" {
		t.Fatalf("subkey change err=%v %+v", err, changes)
	}
	expired := merged
	expired.ExpiresUnix = 99
	_, changes, err = diffCertifiedKey(local, expired)
	if err != nil || len(changes) != 1 || changes[0].Kind != CertChangeExpiry || changes[0].AfterUnix != 99 {
		t.Fatalf("expiry change err=%v %+v", err, changes)
	}
	revoked := merged
	revoked.IsRevoked = true
	_, changes, err = diffCertifiedKey(local, revoked)
	if err != nil || len(changes) != 1 || changes[0].Kind != CertChangeRevoked {
		t.Fatalf("revocation change err=%v %+v", err, changes)
	}
}

func TestIncomingCertDelivery(t *testing.T) {
	ctx := context.Background()
	pass := newPass(t)
	origin := openSession(t, pass)
	signer, err := origin.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Signer <signer@example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := origin.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Target <target@example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	pubTarget, err := origin.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	secTarget, err := origin.ExportKey(ctx, target.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	pubSigner, err := origin.ExportKey(ctx, signer.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	secSigner, err := origin.ExportKey(ctx, signer.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pubTarget, "PRIVATE KEY") || strings.Contains(pubSigner, "PRIVATE KEY") {
		t.Fatal("public export contained a secret key")
	}

	work := openSession(t, pass)
	if _, err := work.ImportKeys(ctx, []byte(secSigner)); err != nil {
		t.Fatal(err)
	}
	if _, err := work.ImportKeys(ctx, []byte(pubTarget)); err != nil {
		t.Fatal(err)
	}
	imported, err := findKey(work, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if len(imported.UserIDs) == 0 {
		t.Fatal("target has no user id")
	}
	uid := imported.UserIDs[0]
	if err := work.CertifyUserIDs(ctx, CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: target.Fingerprint,
		UserIDs:           []string{uid, uid},
		Level:             CertGeneric,
	}); err != nil {
		t.Fatal(err)
	}
	certified, err := work.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(certified, "PRIVATE KEY") || strings.Contains(certified, "SECRET KEY") {
		t.Fatal("certified export contained a secret key")
	}
	dirA := t.TempDir()
	if err := work.SaveTo(ctx, dirA); err != nil {
		t.Fatal(err)
	}
	pubA, secA := readRing(t, dirA)

	hold := openSession(t, pass)
	if _, err := hold.ImportKeys(ctx, []byte(secTarget)); err != nil {
		t.Fatal(err)
	}
	dirB := t.TempDir()
	if err := hold.SaveTo(ctx, dirB); err != nil {
		t.Fatal(err)
	}
	pubB, secB := readRing(t, dirB)
	dirOther := t.TempDir()
	writeRing(t, dirOther, pubB, secB)

	preview, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(certified))
	if err != nil {
		t.Fatal(err)
	}
	pubNow, secNow := readRing(t, dirB)
	if !bytes.Equal(pubB, pubNow) || !bytes.Equal(secB, secNow) {
		t.Fatal("preview wrote a keyring")
	}
	if !fpEqual(preview.TargetFingerprint, target.Fingerprint) {
		t.Fatalf("target fingerprint %s", preview.TargetFingerprint)
	}
	groups := GroupIncomingCerts(preview.NewCerts)
	if len(groups) != 1 || groups[0].UserID != uid || len(groups[0].Certs) == 0 {
		t.Fatalf("uid groups %+v", groups)
	}
	for _, cert := range groups[0].Certs {
		if cert.UserID != uid || cert.Kind != CertSigCertification {
			t.Fatalf("cert %+v", cert)
		}
		if !cert.SignerMissing || cert.VerifiedFingerprint != "" {
			t.Fatalf("missing signer was treated as checked %+v", cert)
		}
	}
	if len(preview.Changes) != 0 {
		t.Fatalf("unexpected changes %+v", preview.Changes)
	}

	checkedRing := publicRingWith(t, ctx, pubB, []byte(pubSigner))
	checked, err := PreviewIncomingCerts(ctx, libPath(t), checkedRing, []byte(certified))
	if err != nil {
		t.Fatal(err)
	}
	sawVerified := false
	for _, cert := range checked.NewCerts {
		if cert.UserID == uid && !cert.SignerMissing && fpEqual(cert.VerifiedFingerprint, signer.Fingerprint) && len(stripFP(cert.VerifiedFingerprint)) == 40 {
			sawVerified = true
		}
	}
	if !sawVerified {
		t.Fatalf("verified fingerprint missing %+v", checked.NewCerts)
	}

	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(pubSigner)); !errors.Is(err, ErrCertAbsent) {
		t.Fatalf("wrong fingerprint err=%v", err)
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(certified+"\n"+pubSigner)); !errors.Is(err, ErrCertPrimary) {
		t.Fatalf("two primaries err=%v", err)
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte("not a key")); err == nil {
		t.Fatal("bad file was accepted")
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(secTarget)); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("secret file err=%v", err)
	}
	pubNow, secNow = readRing(t, dirB)
	if !bytes.Equal(pubB, pubNow) || !bytes.Equal(secB, secNow) {
		t.Fatal("rejected preview wrote a keyring")
	}

	bound, err := BindCertPreview(dirB, preview)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirOther, []byte(certified), bound); !errors.Is(err, ErrCertStale) {
		t.Fatalf("other workspace err=%v", err)
	}
	if pub, sec := readRing(t, dirOther); !bytes.Equal(pubB, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("other workspace changed")
	}

	dirStale := t.TempDir()
	writeRing(t, dirStale, pubB, secB)
	staleBound, err := BindCertPreview(dirStale, preview)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte{}, pubB...)
	flipped[len(flipped)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(dirStale, "pubring.gpg"), flipped, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirStale, []byte(certified), staleBound); !errors.Is(err, ErrCertStale) {
		t.Fatalf("changed pubring err=%v", err)
	}
	if pub, sec := readRing(t, dirStale); !bytes.Equal(flipped, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("stale apply replaced a keyring")
	}

	dirMoved := t.TempDir()
	writeRing(t, dirMoved, pubB, secB)
	movedBound, err := BindCertPreview(dirMoved, preview)
	if err != nil {
		t.Fatal(err)
	}
	movedTo := dirMoved + "-moved"
	if err := os.Rename(dirMoved, movedTo); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dirMoved, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRing(t, dirMoved, pubB, secB)
	if err := ApplyIncomingCerts(ctx, libPath(t), dirMoved, []byte(certified), movedBound); !errors.Is(err, ErrCertStale) {
		t.Fatalf("replaced directory err=%v", err)
	}
	if pub, sec := readRing(t, dirMoved); !bytes.Equal(pubB, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("replaced directory was written")
	}
	os.RemoveAll(movedTo)

	dirFail := t.TempDir()
	writeRing(t, dirFail, pubB, secB)
	failBound, err := BindCertPreview(dirFail, preview)
	if err != nil {
		t.Fatal(err)
	}
	prevPublish := publishExisting
	publishExisting = func(dst string, data []byte, mode os.FileMode) error {
		return errors.New("disk full")
	}
	t.Cleanup(func() { publishExisting = prevPublish })
	if err := ApplyIncomingCerts(ctx, libPath(t), dirFail, []byte(certified), failBound); err == nil || errors.Is(err, ErrCertStale) {
		t.Fatalf("forced publish failure err=%v", err)
	}
	if pub, sec := readRing(t, dirFail); !bytes.Equal(pubB, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("failed publish changed a keyring")
	}
	publishExisting = prevPublish

	dirLink := t.TempDir()
	writeRing(t, dirLink, pubB, secB)
	linkBound, err := BindCertPreview(dirLink, preview)
	if err != nil {
		t.Fatal(err)
	}
	realPub := filepath.Join(dirLink, "pubring-real.gpg")
	if err := os.Rename(filepath.Join(dirLink, "pubring.gpg"), realPub); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPub, filepath.Join(dirLink, "pubring.gpg")); err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirLink, []byte(certified), linkBound); !errors.Is(err, ErrCertRing) {
		t.Fatalf("symlink pubring err=%v", err)
	}
	gotReal, err := os.ReadFile(realPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotReal, pubB) {
		t.Fatal("symlink target changed")
	}

	if err := ApplyIncomingCerts(ctx, libPath(t), dirB, []byte(certified), bound); err != nil {
		t.Fatal(err)
	}
	if sec := mustRead(t, filepath.Join(dirB, "secring.gpg")); !bytes.Equal(sec, secB) {
		t.Fatal("secring changed")
	}
	reloaded := openSession(t, pass)
	if err := reloaded.LoadFrom(ctx, dirB); err != nil {
		t.Fatal(err)
	}
	held, err := findKey(reloaded, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if !held.HasSecret || !held.UsableSecret() {
		t.Fatalf("secret not usable after merge secret=%v protection=%s", held.HasSecret, held.SecretProtection)
	}
	if _, err := reloaded.SignText(ctx, "cert-delivery", target.Fingerprint, SignModeDetached, "SHA256"); err != nil {
		t.Fatal(err)
	}
	if countCert(held, signer.Fingerprint, uid, CertGeneric) != 1 {
		t.Fatalf("merged certs %+v", held.Certifications)
	}
	again, err := PreviewIncomingCerts(ctx, libPath(t), mustRead(t, filepath.Join(dirB, "pubring.gpg")), []byte(certified))
	if !errors.Is(err, ErrCertNone) {
		t.Fatalf("duplicate preview err=%v", err)
	}
	pubAfter, secAfter := readRing(t, dirB)
	if !errors.Is(err, ErrCertNone) {
		t.Fatal(err)
	}
	_ = again
	if !bytes.Equal(secAfter, secB) {
		t.Fatal("duplicate check changed secring")
	}
	if bytes.Equal(pubAfter, pubB) {
		t.Fatal("merge left pubring unchanged")
	}
	if pub, sec := readRing(t, dirA); !bytes.Equal(pub, pubA) || !bytes.Equal(sec, secA) {
		t.Fatal("signer workspace changed")
	}
	if pub, sec := readRing(t, dirOther); !bytes.Equal(pub, pubB) || !bytes.Equal(sec, secB) {
		t.Fatal("untouched workspace changed")
	}
	leftover, err := filepath.Glob(filepath.Join(dirB, ".rnparmor-cert-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftover) != 0 {
		t.Fatalf("temp files left behind %v", leftover)
	}
}

func publicRingWith(t *testing.T, ctx context.Context, pubRing, extra []byte) []byte {
	t.Helper()
	sess, err := OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.importPublicOnly(ctx, pubRing, extra); err != nil {
		t.Fatal(err)
	}
	out, err := sess.exportPublicPackets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wipe(out) })
	return out
}

func readRing(t *testing.T, dir string) (pub, sec []byte) {
	t.Helper()
	pub = mustRead(t, filepath.Join(dir, "pubring.gpg"))
	sec = mustRead(t, filepath.Join(dir, "secring.gpg"))
	return pub, sec
}

func writeRing(t *testing.T, dir string, pub, sec []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "pubring.gpg"), pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secring.gpg"), sec, 0o600); err != nil {
		t.Fatal(err)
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
