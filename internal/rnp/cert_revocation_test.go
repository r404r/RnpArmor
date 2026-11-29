package rnp

import (
	"testing"
	"time"
)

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
		CertStandingWithdrawalUncertain, // designated revoker on the same user ID is pending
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
	targetedRevocation := rev(uid1, fpA, 20)
	targetedRevocation.HasSignatureTarget = true
	withTarget := applyCertificationStandings([]UserIDCertification{cert(uid1, fpA, 10), targetedRevocation})
	if withTarget[0].Standing != CertStandingWithdrawalUncertain {
		t.Fatalf("unresolved target should not leave the certification active: %+v", withTarget)
	}
	distinctUID := rev(uid1, fpA, 20)
	distinctUID.userIDRaw = uid1 + "\x00"
	differentPacket := applyCertificationStandings([]UserIDCertification{cert(uid1, fpA, 10), distinctUID})
	if differentPacket[0].Standing != CertStandingActive || differentPacket[1].Standing != CertStandingOtherUID {
		t.Fatalf("different UID packets must stay separate: %+v", differentPacket)
	}
	now := time.Unix(1_700_000_100, 0)
	green := cert(uid1, fpA, 10)
	green.SignerHasSecret = true
	green.Standing = CertStandingActive
	green.ExpireKnown = true
	if !green.CertificationBadgeGreen(now) {
		t.Fatal("active third-party certification with a local secret was ordinary")
	}
	green.SelfSigned = true
	if green.CertificationBadgeGreen(now) {
		t.Fatal("self-signature was green")
	}
	green.SelfSigned = false
	green.SignerHasSecret = false
	if green.CertificationBadgeGreen(now) {
		t.Fatal("public-only signer was green")
	}
	green.SignerHasSecret = true
	green.Standing = CertStandingRevoked
	if green.CertificationBadgeGreen(now) {
		t.Fatal("withdrawn certification was green")
	}
	green.Standing = CertStandingOrderUnknown
	if green.CertificationBadgeGreen(now) {
		t.Fatal("ambiguous certification was green")
	}
	green.Standing = CertStandingActive
	green.VerifiedFingerprint = fpA[:16]
	if green.CertificationBadgeGreen(now) {
		t.Fatal("short fingerprint was green")
	}
	revocation := rev(uid1, fpA, 40)
	revocation.SignerHasSecret = true
	revocation.Standing = CertStandingApplies
	revocation.ExpireKnown = true
	if revocation.CertificationBadgeGreen(now) {
		t.Fatal("revocation row was green")
	}
	green.VerifiedFingerprint = fpA
	green.CreatedUnix = 100
	green.ExpireSeconds = 50
	if !green.CertificationExpired(time.Unix(150, 0)) || green.CertificationBadgeGreen(time.Unix(150, 0)) {
		t.Fatal("expired certification was still in effect")
	}
	if green.CertificationExpired(time.Unix(149, 0)) || !green.CertificationBadgeGreen(time.Unix(149, 0)) {
		t.Fatal("certification before its lifetime ended was ordinary")
	}
	green.ExpireKnown = false
	if green.CertificationExpired(time.Unix(150, 0)) || green.CertificationBadgeGreen(now) {
		t.Fatal("unreadable expiration was treated as in effect")
	}
	green.ExpireKnown = true
	green.ExpireSeconds = 0
	green.CreatedUnix = ^uint32(0)
	if green.CertificationExpired(now) {
		t.Fatal("zero expiration was treated as expired")
	}
	green.ExpireSeconds = 10
	early := time.Unix(int64(^uint32(0))+5, 0)
	ended := time.Unix(int64(^uint32(0))+10, 0)
	if green.CertificationExpired(early) || !green.CertificationExpired(ended) {
		t.Fatal("expiration sum wrapped")
	}
}

func TestCertificationBoundaryFixes(t *testing.T) {
	const (
		uid1 = "One <one@example.invalid>"
		uid2 = "Two <two@example.invalid>"
		fpA  = "6F4B3644472FB199911A7F0990C09E37AD3924A4"
		fpB  = "3AAA20CDC9F1ADFF5AA3DA0EF8A62F3121F6AFB4"
		fpR  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		fpJ  = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	)
	cert := func(uid, fp string, at uint32) UserIDCertification {
		return UserIDCertification{
			UserID: uid, SigKind: CertSigCertification, Level: CertGeneric,
			VerifiedFingerprint: fp, SignerFingerprint: fp,
			Valid: true, CreatedUnix: at, ExpireKnown: true,
		}
	}
	rev := func(uid, fp string, at uint32) UserIDCertification {
		return UserIDCertification{
			UserID: uid, SigKind: CertSigRevocation,
			VerifiedFingerprint: fp, SignerFingerprint: fp,
			Valid: true, CreatedUnix: at, ExpireKnown: true,
		}
	}
	unknown := cert(uid1, fpA, 10)
	unknown.RevocableUnknown = true
	unknown.SignerHasSecret = true
	onlyUnknown := applyCertificationStandings([]UserIDCertification{unknown, rev(uid1, fpA, 20)})
	if onlyUnknown[0].Standing != CertStandingWithdrawalUncertain || onlyUnknown[1].Standing != CertStandingWithdrawalUncertain {
		t.Fatalf("unreadable revocable bit confirmed a withdrawal: %+v", onlyUnknown)
	}
	if onlyUnknown[0].CertificationBadgeGreen(time.Unix(30, 0)) {
		t.Fatal("pending certification was green")
	}
	known := cert(uid1, fpA, 5)
	withKnown := applyCertificationStandings([]UserIDCertification{known, unknown, rev(uid1, fpA, 20)})
	if withKnown[0].Standing != CertStandingRevoked || withKnown[1].Standing != CertStandingWithdrawalUncertain || withKnown[2].Standing != CertStandingApplies {
		t.Fatalf("known certification did not stay withdrawn: %+v", withKnown)
	}
	sameSecond := applyCertificationStandings([]UserIDCertification{unknown, rev(uid1, fpA, 10)})
	if sameSecond[0].Standing != CertStandingWithdrawalUncertain || sameSecond[1].Standing != CertStandingWithdrawalUncertain {
		t.Fatalf("unreadable revocable bit used same-second order: %+v", sameSecond)
	}

	base := cert(uid1, fpA, 10)
	base.RevokerFingerprint = fpR
	otherUID := cert(uid2, fpA, 10)
	sameUID := cert(uid1, fpB, 10)
	junk := rev(uid1, fpJ, 20)
	delegated := rev(uid1, fpR, 20)
	covered := applyCertificationStandings([]UserIDCertification{base, otherUID, sameUID, junk, delegated})
	if covered[0].Standing != CertStandingWithdrawalUncertain || covered[2].Standing != CertStandingWithdrawalUncertain {
		t.Fatalf("delegated revocation left a coverable certification active: %+v", covered)
	}
	if covered[1].Standing != CertStandingActive || covered[3].Standing != CertStandingOutsider || covered[4].Standing != CertStandingDelegated {
		t.Fatalf("delegated revocation changed an unrelated row: %+v", covered)
	}
	untouched := applyCertificationStandings([]UserIDCertification{cert(uid1, fpA, 10), junk})
	if untouched[0].Standing != CertStandingActive || untouched[1].Standing != CertStandingOutsider {
		t.Fatalf("junk revocation changed a certification: %+v", untouched)
	}
	newer := cert(uid1, fpA, 30)
	newer.RevokerFingerprint = fpR
	after := applyCertificationStandings([]UserIDCertification{newer, delegated})
	if after[0].Standing != CertStandingActive || after[1].Standing != CertStandingDelegated {
		t.Fatalf("older delegated revocation marked a newer certification: %+v", after)
	}
	laterWins := cert(uid1, fpA, 10)
	laterWins.RevokerFingerprint = fpR
	won := applyCertificationStandings([]UserIDCertification{laterWins, rev(uid1, fpA, 40), delegated})
	if won[0].Standing != CertStandingRevoked || won[1].Standing != CertStandingApplies || won[2].Standing != CertStandingDelegated {
		t.Fatalf("later same-signer revocation lost to a delegated one: %+v", won)
	}
	blocked := cert(uid1, fpA, 10)
	blocked.NotRevocable = true
	blocked.RevokerFingerprint = fpR
	kept := applyCertificationStandings([]UserIDCertification{blocked, rev(uid1, fpA, 40), delegated})
	if kept[0].Standing != CertStandingNotRevocable || kept[1].Standing != CertStandingNotRevocable {
		t.Fatalf("explicit not-revocable became pending: %+v", kept)
	}

	raw := cert(uid1, fpA, 10)
	raw.userIDRaw = uid1 + "\x00"
	if raw.RawUserID() != uid1+"\x00" || raw.VisibleUserID() != uid1 {
		t.Fatalf("raw user id %q visible %q", raw.RawUserID(), raw.VisibleUserID())
	}
	for _, protection := range []string{"None", "Encrypted", "Encrypted-Hashed"} {
		if !(KeySummary{HasSecret: true, KeyMaterialValid: true, SecretProtection: protection}).UsableSecret() {
			t.Fatalf("%s secret was unusable", protection)
		}
	}
	for _, protection := range []string{"", "GPG-None", "GPG-Smartcard", "Unknown"} {
		if (KeySummary{HasSecret: true, KeyMaterialValid: true, SecretProtection: protection}).UsableSecret() {
			t.Fatalf("%s secret was usable", protection)
		}
	}
	locked := KeySummary{HasSecret: true, KeyMaterialValid: true, SecretProtection: "Encrypted", IsLocked: true}
	if !locked.UsableSecret() {
		t.Fatal("passphrase-locked secret was unusable")
	}
	if (KeySummary{HasSecret: true, SecretProtection: "None"}).UsableSecret() {
		t.Fatal("invalid key was usable")
	}
	if (KeySummary{HasSecret: true, KeyMaterialValid: true, SecretProtection: "None", IsRevoked: true}).UsableSecret() {
		t.Fatal("revoked key was usable")
	}
}
