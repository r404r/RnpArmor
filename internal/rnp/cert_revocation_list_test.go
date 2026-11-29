package rnp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGnuPGCertificationRevocationRecognition(t *testing.T) {
	const (
		target  = "C01321F255168CA7444437D9FE8575F898CC49ED"
		issuerA = "6F4B3644472FB199911A7F0990C09E37AD3924A4"
		issuerB = "3AAA20CDC9F1ADFF5AA3DA0EF8A62F3121F6AFB4"
		one     = "Target One <one@example.invalid>"
		two     = "Target Two <two@example.invalid>"
	)
	ctx := context.Background()
	s := openSession(t, newPass(t))
	importPublic := func(filename string) {
		t.Helper()
		packet, err := os.ReadFile(filepath.Join("testdata", "cert-revocation", filename))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ImportKeys(ctx, packet); err != nil {
			t.Fatal(err)
		}
	}
	load := func() KeySummary {
		t.Helper()
		k, err := findKey(s, ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		if k.IsRevoked {
			t.Fatal("target primary key marked revoked")
		}
		return k
	}
	importPublic("target.asc")
	alone := load()
	if len(alone.Certifications) != 7 {
		t.Fatalf("target-only signatures %d", len(alone.Certifications))
	}
	for _, row := range alone.Certifications {
		if row.CertificationBadgeGreen(time.Now()) || row.Standing == CertStandingRevoked || row.Standing == CertStandingApplies {
			t.Fatalf("target-only row looked withdrawn %+v", row)
		}
		if fpEqual(row.SignerFingerprint, target) {
			if !row.Valid || !row.SelfSigned || !fpEqual(row.VerifiedFingerprint, target) || row.Standing != CertStandingActive {
				t.Fatalf("self-signature %+v", row)
			}
			continue
		}
		if !row.SignerMissing || row.VerifiedFingerprint != "" || row.Valid || row.Standing != CertStandingSignerMissing {
			t.Fatalf("third-party row without the issuer %+v", row)
		}
	}

	importPublic("issuers.asc")
	first := load()
	if got := standingAt(t, first, one, issuerA, CertSigCertification, 1735689720); got != CertStandingRevoked {
		t.Fatalf("first A certification %s", got)
	}
	if got := standingAt(t, first, one, issuerA, CertSigRevocation, 1735689840); got != CertStandingApplies {
		t.Fatalf("first A revocation %s", got)
	}
	if got := standingAt(t, first, two, issuerA, CertSigCertification, 1735689720); got != CertStandingActive {
		t.Fatalf("other uid certification %s", got)
	}
	assertVerified(t, first, one, issuerA, 1735689720)

	importPublic("later.asc")
	later := load()
	if len(later.Certifications) != 10 {
		t.Fatalf("later signatures %d", len(later.Certifications))
	}
	checks := []struct {
		uid, issuer, kind string
		at                uint32
		want              string
	}{
		{one, target, CertSigCertification, 1735689600, CertStandingActive},
		{two, target, CertSigCertification, 1735689660, CertStandingActive},
		{one, issuerA, CertSigCertification, 1735689720, CertStandingRevoked},
		{two, issuerA, CertSigCertification, 1735689720, CertStandingActive},
		{one, issuerB, CertSigCertification, 1735689780, CertStandingActive},
		{two, issuerB, CertSigCertification, 1735689780, CertStandingActive},
		{one, issuerA, CertSigRevocation, 1735689840, CertStandingApplies},
		{one, issuerA, CertSigCertification, 1735689840, CertStandingRevoked},
		{one, issuerA, CertSigCertification, 1735689900, CertStandingRevoked},
		{one, issuerA, CertSigRevocation, 1735689960, CertStandingApplies},
	}
	if len(checks) != 10 {
		t.Fatal("case count")
	}
	for _, tc := range checks {
		if got := standingAt(t, later, tc.uid, tc.issuer, tc.kind, tc.at); got != tc.want {
			t.Fatalf("%s %s %s %d = %s, want %s", tc.uid, tc.issuer, tc.kind, tc.at, got, tc.want)
		}
		row := findStanding(later, tc.uid, tc.issuer, tc.kind, tc.at)
		if row.CertificationBadgeGreen(time.Now()) {
			t.Fatalf("sample row was green %+v", row)
		}
		if tc.issuer == target {
			if !row.SelfSigned || row.SignerHasSecret {
				t.Fatalf("self row %+v", row)
			}
		} else if row.SelfSigned || row.SignerHasSecret || !fpEqual(row.VerifiedFingerprint, tc.issuer) {
			t.Fatalf("issuer row %+v", row)
		}
	}
}

func standingAt(t *testing.T, k KeySummary, uid, issuer, kind string, at uint32) string {
	t.Helper()
	row := findStanding(k, uid, issuer, kind, at)
	if row == nil {
		t.Fatalf("missing %s %s %s %d in %+v", uid, issuer, kind, at, k.Certifications)
	}
	return row.Standing
}

func findStanding(k KeySummary, uid, issuer, kind string, at uint32) *UserIDCertification {
	for i := range k.Certifications {
		row := &k.Certifications[i]
		if row.UserID == uid && row.SigKind == kind && row.CreatedUnix == at && fpEqual(row.SignerFingerprint, issuer) {
			return row
		}
	}
	return nil
}

func assertVerified(t *testing.T, k KeySummary, uid, issuer string, at uint32) {
	t.Helper()
	row := findStanding(k, uid, issuer, CertSigCertification, at)
	if row == nil || !row.Valid || !fpEqual(row.VerifiedFingerprint, issuer) || len(stripFP(row.VerifiedFingerprint)) != 40 {
		t.Fatalf("verified fingerprint %+v", row)
	}
}
