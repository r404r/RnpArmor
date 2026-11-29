package rnp

import "testing"

func TestCertificationStandingMerge(t *testing.T) {
	const (
		uid1 = "One <one@example.invalid>"
		uid2 = "Two <two@example.invalid>"
		fpA  = "6F4B3644472FB199911A7F0990C09E37AD3924A4"
		fpB  = "3AAA20CDC9F1ADFF5AA3DA0EF8A62F3121F6AFB4"
		fpR  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		self = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	)
	cert := func(uid, fp string, at uint32) UserIDCertification {
		return UserIDCertification{
			UserID: uid, SigKind: CertSigCertification, Level: CertGeneric,
			VerifiedFingerprint: fp, SignerFingerprint: fp,
			Valid: true, CreatedUnix: at,
		}
	}
	rev := func(uid, fp string, at uint32) UserIDCertification {
		return UserIDCertification{
			UserID: uid, SigKind: CertSigRevocation,
			VerifiedFingerprint: fp, SignerFingerprint: fp,
			Valid: true, CreatedUnix: at,
		}
	}
	rows := applyCertificationStandings([]UserIDCertification{
		cert(uid1, fpA, 10),
		cert(uid1, fpA, 20),
		rev(uid1, fpA, 20),
		cert(uid1, fpA, 30),
		rev(uid1, fpA, 40),
		cert(uid2, fpA, 10),
		cert(uid1, fpB, 10),
		func() UserIDCertification {
			c := cert(uid1, fpB, 50)
			c.NotRevocable = true
			return c
		}(),
		rev(uid1, fpB, 60),
		func() UserIDCertification {
			r := rev(uid1, fpA, 70)
			r.HasSignatureTarget = true
			return r
		}(),
		rev(uid2, "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", 10),
		func() UserIDCertification {
			r := rev(uid1, fpR, 15)
			return r
		}(),
		func() UserIDCertification {
			c := cert(uid1, self, 1)
			c.RevokerFingerprint = fpR
			c.SelfSigned = true
			return c
		}(),
		func() UserIDCertification {
			c := cert(uid1, fpA, 5)
			c.SignerMissing = true
			c.Valid = false
			c.VerifiedFingerprint = ""
			return c
		}(),
		func() UserIDCertification {
			c := cert(uid1, fpA, 6)
			c.Valid = false
			c.VerifiedFingerprint = ""
			return c
		}(),
	})
	want := []string{
		CertStandingRevoked,          // A at 10, later revs
		CertStandingRevoked,          // A at 20, later rev at 40; same-second does not leave it unknown
		CertStandingApplies,          // rev at 20 also covers the earlier cert
		CertStandingRevoked,          // A at 30
		CertStandingApplies,          // rev at 40
		CertStandingActive,           // other UID stays
		CertStandingRevoked,          // B at 10 is withdrawn by the later revocation
		CertStandingNotRevocable,     // B at 50 explicit
		CertStandingApplies,          // B rev covers the revocable cert at 10
		CertStandingTargetUnverified, // not applied
		CertStandingOutsider,
		CertStandingDelegated,
		CertStandingActive,
		CertStandingSignerMissing,
		CertStandingInvalid,
	}
	if len(rows) != len(want) {
		t.Fatalf("rows %d", len(rows))
	}
	for i, standing := range want {
		if rows[i].Standing != standing {
			t.Fatalf("row %d standing %s, want %s", i, rows[i].Standing, standing)
		}
	}
	if rows[5].Standing != CertStandingActive || rows[6].Standing != CertStandingRevoked {
		t.Fatalf("uid or signer mix %+v %+v", rows[5], rows[6])
	}
	onlySame := applyCertificationStandings([]UserIDCertification{
		cert(uid1, fpA, 20),
		rev(uid1, fpA, 20),
	})
	if onlySame[0].Standing != CertStandingOrderUnknown || onlySame[1].Standing != CertStandingOrderUnknown {
		t.Fatalf("same second %+v", onlySame)
	}
	other := applyCertificationStandings([]UserIDCertification{
		cert(uid1, fpA, 10),
		rev(uid2, fpA, 20),
	})
	if other[0].Standing != CertStandingActive || other[1].Standing != CertStandingOtherUID {
		t.Fatalf("other uid %+v", other)
	}
	green := cert(uid1, fpA, 10)
	green.SignerHasSecret = true
	green.Standing = CertStandingActive
	if !green.CertificationBadgeGreen() {
		t.Fatal("active third-party certification with a local secret was ordinary")
	}
	green.SelfSigned = true
	if green.CertificationBadgeGreen() {
		t.Fatal("self-signature was green")
	}
	green.SelfSigned = false
	green.SignerHasSecret = false
	if green.CertificationBadgeGreen() {
		t.Fatal("public-only signer was green")
	}
	green.SignerHasSecret = true
	green.Standing = CertStandingRevoked
	if green.CertificationBadgeGreen() {
		t.Fatal("withdrawn certification was green")
	}
	green.Standing = CertStandingOrderUnknown
	if green.CertificationBadgeGreen() {
		t.Fatal("ambiguous certification was green")
	}
	green.Standing = CertStandingActive
	green.VerifiedFingerprint = fpA[:16]
	if green.CertificationBadgeGreen() {
		t.Fatal("short fingerprint was green")
	}
	revocation := rev(uid1, fpA, 40)
	revocation.SignerHasSecret = true
	revocation.Standing = CertStandingApplies
	if revocation.CertificationBadgeGreen() {
		t.Fatal("revocation row was green")
	}
}
