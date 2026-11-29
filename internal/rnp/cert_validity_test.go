package rnp

import (
	"context"
	"testing"
	"time"
)

func TestPinnedKeyTillAndExpiredSignature(t *testing.T) {
	ctx := context.Background()
	pass := newPass(t)
	s := openSession(t, pass)
	const start uint64 = 1_700_000_000
	if err := s.SetTimestamp(ctx, start); err != nil {
		t.Fatal(err)
	}
	expiring, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Till <till@example.invalid>", ExpirationSec: 60, Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	unlimited, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Open <open@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if expiring.CreatedUnix != uint32(start) {
		t.Fatalf("creation %d, want %d", expiring.CreatedUnix, start)
	}
	const till uint64 = 1_700_000_060
	if !expiring.ValidTillKnown || expiring.ValidTillUnix != till {
		t.Fatalf("valid_till64 known %v end %d", expiring.ValidTillKnown, expiring.ValidTillUnix)
	}
	if !unlimited.ValidTillKnown || unlimited.ValidTillUnix != ^uint64(0) || !unlimited.KeyValidAt(time.Unix(int64(start), 0)) {
		t.Fatalf("unlimited till %+v", unlimited.ValidTillUnix)
	}
	const clock uint64 = 1_700_000_061
	if err := s.SetTimestamp(ctx, clock); err != nil {
		t.Fatal(err)
	}
	listed, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var again, open KeySummary
	for _, k := range listed {
		switch k.Fingerprint {
		case expiring.Fingerprint:
			again = k
		case unlimited.Fingerprint:
			open = k
		}
	}
	if again.Fingerprint == "" || open.Fingerprint == "" {
		t.Fatal("reloaded keys missing")
	}
	if !again.KeyMaterialValid {
		t.Fatal("rnp_key_is_valid became false at valid_till64+1")
	}
	if again.ValidTillUnix != till || again.KeyValidAt(time.Unix(int64(clock), 0)) {
		t.Fatalf("64-bit end did not exclude %d: till %d known %v", clock, again.ValidTillUnix, again.ValidTillKnown)
	}
	if !open.KeyMaterialValid || open.ValidTillUnix != ^uint64(0) || !open.KeyValidAt(time.Unix(int64(clock), 0)) {
		t.Fatalf("unlimited key changed %+v", open)
	}
	for _, cert := range again.Certifications {
		if cert.SigKind != CertSigCertification {
			continue
		}
		if !cert.Valid && !cert.SignatureExpired {
			t.Fatalf("reload past the key end reported a failed check: %+v", cert)
		}
		if cert.CertificationBadgeGreen(time.Unix(int64(clock), 0)) {
			t.Fatal("expired primary left a green certification")
		}
		if cert.Valid && !fullFingerprint(cert.VerifiedFingerprint) {
			t.Fatal("checked signature dropped its fingerprint")
		}
	}
	if err := s.RevokeKey(ctx, open.Fingerprint, "retired", ""); err != nil {
		t.Fatal(err)
	}
	listed, err = s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var revoked KeySummary
	for _, k := range listed {
		if k.Fingerprint == open.Fingerprint {
			revoked = k
			break
		}
	}
	if !revoked.IsRevoked || !revoked.ValidTillKnown || revoked.ValidTillUnix == ^uint64(0) {
		t.Fatalf("revoked sentinel %+v", revoked)
	}
	if revoked.KeyValidAt(time.Unix(int64(clock), 0)) || revoked.UsableSecret() {
		t.Fatalf("revoked key stayed eligible till %d", revoked.ValidTillUnix)
	}

	signer := openSession(t, newPass(t))
	if err := signer.SetTimestamp(ctx, start); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Signer <signer@example.invalid>", Unprotected: true,
	}); err != nil {
		t.Fatal(err)
	}
	var sig []byte
	err = signer.Do(ctx, func(context.Context) error {
		got, serr := signer.signWithMode([]byte("badge-expiry"), "", SignModeDetached, "SHA256", true, 60)
		sig = got
		return serr
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wipe(sig) })
	if err := signer.SetTimestamp(ctx, start+30); err != nil {
		t.Fatal(err)
	}
	fresh, err := signer.VerifyText(ctx, "badge-expiry", string(sig))
	if err != nil || fresh.Status != 0 || !fresh.MathValid {
		t.Fatalf("in-window status %x err %v", fresh.Status, err)
	}
	if ok, expired := signatureChecked(fresh.Status); !ok || expired {
		t.Fatal("in-window check")
	}
	if err := signer.SetTimestamp(ctx, start+61); err != nil {
		t.Fatal(err)
	}
	late, err := signer.VerifyText(ctx, "badge-expiry", string(sig))
	if late.Status != rnpErrorSignatureExpired || late.StatusText != "Expired signature" {
		t.Fatalf("reload expiry status %x %q err %v", late.Status, late.StatusText, err)
	}
	if ok, expired := signatureChecked(late.Status); !ok || !expired {
		t.Fatal("SIGNATURE_EXPIRED was not a checked signature")
	}
	bad := append([]byte(nil), sig...)
	if len(bad) < 8 {
		t.Fatal("signature too short")
	}
	bad[len(bad)/2] ^= 0x01
	broken, _ := signer.VerifyText(ctx, "badge-expiry", string(bad))
	if broken.Status == 0 || broken.Status == rnpErrorSignatureExpired {
		t.Fatalf("tampered signature status %x %q", broken.Status, broken.StatusText)
	}
	if ok, expired := signatureChecked(broken.Status); ok || expired {
		t.Fatal("unverifiable signature was treated as checked")
	}
}
