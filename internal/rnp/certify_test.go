package rnp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCertifyUserIDRoundTrip(t *testing.T) {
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
	if !signer.CanCertify || !signer.HasSecret || !signer.IsPrimary {
		t.Fatalf("signer cannot certify: %+v", signer)
	}
	if len(signer.UserIDs) == 0 || len(target.UserIDs) == 0 {
		t.Fatalf("user ids missing signer=%v target=%v", signer.UserIDs, target.UserIDs)
	}

	self := CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: signer.Fingerprint,
		UserIDs:           signer.UserIDs[:1],
		Level:             CertGeneric,
	}
	if err := origin.CertifyUserIDs(ctx, self); err == nil {
		t.Fatal("self certification was accepted")
	}
	if len(target.Subkeys) == 0 {
		t.Fatal("expected a subkey")
	}
	sub := CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: target.Subkeys[0].Fingerprint,
		UserIDs:           target.UserIDs[:1],
		Level:             CertGeneric,
	}
	if err := origin.CertifyUserIDs(ctx, sub); err == nil {
		t.Fatal("subkey certification was accepted")
	}
	secretTarget := CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: target.Fingerprint,
		UserIDs:           target.UserIDs[:1],
		Level:             CertPositive,
	}
	if err := origin.CertifyUserIDs(ctx, secretTarget); err == nil {
		t.Fatal("secret target was accepted")
	}
	if err := origin.CertifyUserIDs(ctx, CertifyRequest{Level: "trust"}); err == nil {
		t.Fatal("unknown level was accepted")
	}

	pubTarget, err := origin.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	secSigner, err := origin.ExportKey(ctx, signer.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	pubSigner, err := origin.ExportKey(ctx, signer.Fingerprint, false)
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
	if imported.HasSecret {
		t.Fatal("imported target still has a secret key")
	}
	if len(imported.UserIDs) == 0 {
		t.Fatal("imported target has no user id")
	}
	uid := imported.UserIDs[0]
	req := CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: target.Fingerprint,
		UserIDs:           []string{uid, uid},
		Level:             "",
	}
	if err := work.CertifyUserIDs(ctx, req); err != nil {
		t.Fatal(err)
	}
	signed, err := findKey(work, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if n := countCert(signed, signer.Fingerprint, uid, CertGeneric); n != 1 {
		t.Fatalf("in-session generic certs=%d %+v", n, signed.Certifications)
	}
	live := findCert(signed, signer.Fingerprint, uid, CertGeneric)
	if live == nil || !live.CertificationBadgeGreen(time.Now()) || live.SelfSigned || !live.SignerHasSecret ||
		live.Standing != CertStandingActive || !fpEqual(live.VerifiedFingerprint, signer.Fingerprint) ||
		len(stripFP(live.VerifiedFingerprint)) != 40 {
		t.Fatalf("in-workspace certification was not green %+v", live)
	}

	certified, err := work.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(certified, "PRIVATE KEY") {
		t.Fatal("certified export contained a secret key")
	}

	// Verification needs the signer's public key in the keyring.
	// The certified public key alone keeps the fingerprint and reports
	// the signer as missing.
	empty := openSession(t, pass)
	if _, err := empty.ImportKeys(ctx, []byte(pubSigner)); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.ImportKeys(ctx, []byte(certified)); err != nil {
		t.Fatal(err)
	}
	readBack, err := findKey(empty, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	got := findCert(readBack, signer.Fingerprint, uid, CertGeneric)
	if got == nil {
		t.Fatalf("cert missing after import: %+v", readBack.Certifications)
	}
	if !got.Valid || got.SignerMissing || got.CreatedUnix == 0 {
		t.Fatalf("cert did not verify: %+v", got)
	}
	if !fpEqual(got.SignerFingerprint, signer.Fingerprint) {
		t.Fatalf("signer fingerprint %q", got.SignerFingerprint)
	}
	if got.SignerHasSecret || got.SelfSigned || got.CertificationBadgeGreen(time.Now()) || got.Standing != CertStandingActive ||
		!fpEqual(got.VerifiedFingerprint, signer.Fingerprint) {
		t.Fatalf("public-only signer must stay ordinary %+v", got)
	}

	only := openSession(t, pass)
	if _, err := only.ImportKeys(ctx, []byte(certified)); err != nil {
		t.Fatal(err)
	}
	alone, err := findKey(only, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	missing := findCert(alone, signer.Fingerprint, uid, CertGeneric)
	if missing == nil {
		t.Fatalf("fingerprint missing when signer is absent: %+v", alone.Certifications)
	}
	if missing.Valid || !missing.SignerMissing {
		t.Fatalf("absent signer should not verify: %+v", missing)
	}
	if missing.CertificationBadgeGreen(time.Now()) || missing.VerifiedFingerprint != "" || missing.SignerHasSecret ||
		missing.Standing != CertStandingSignerMissing {
		t.Fatalf("absent signer looked confirmed %+v", missing)
	}
}

func findKey(s *Session, ctx context.Context, fp string) (KeySummary, error) {
	keys, err := s.ListKeys(ctx)
	if err != nil {
		return KeySummary{}, err
	}
	for _, k := range keys {
		if fpEqual(k.Fingerprint, fp) && k.IsPrimary {
			return k, nil
		}
	}
	return KeySummary{}, errorsNew("key not in list")
}

func findCert(k KeySummary, signer, uid, level string) *UserIDCertification {
	for i := range k.Certifications {
		c := &k.Certifications[i]
		if c.UserID == uid && c.Level == level && fpEqual(c.SignerFingerprint, signer) {
			return c
		}
	}
	return nil
}

func countCert(k KeySummary, signer, uid, level string) int {
	n := 0
	for i := range k.Certifications {
		c := &k.Certifications[i]
		if c.UserID == uid && c.Level == level && fpEqual(c.SignerFingerprint, signer) {
			n++
		}
	}
	return n
}
