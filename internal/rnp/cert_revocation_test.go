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
	if covered[0].Standing != CertStandingWithdrawalUncertain || covered[2].Standing != CertStandingActive {
		t.Fatalf("delegated revocation did not stay on the certification that named the revoker: %+v", covered)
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

	alone := cert(uid1, fpA, 10)
	alone.RevocableUnknown = true
	alone.SignerHasSecret = true
	only := applyCertificationStandings([]UserIDCertification{alone})
	if only[0].Standing != CertStandingWithdrawalUncertain || only[0].CertificationBadgeGreen(time.Unix(30, 0)) {
		t.Fatalf("unreadable revocable bit with no revocation was active: %+v", only)
	}

	designated := cert(uid1, fpA, 10)
	designated.RevokerFingerprint = fpR
	designated.SignerHasSecret = true
	bystander := cert(uid1, fpB, 10)
	bystander.SignerHasSecret = true
	targeted := rev(uid1, fpR, 20)
	targeted.HasSignatureTarget = true
	narrowed := applyCertificationStandings([]UserIDCertification{designated, bystander, targeted})
	if narrowed[0].Standing != CertStandingWithdrawalUncertain || narrowed[0].CertificationBadgeGreen(time.Unix(30, 0)) {
		t.Fatalf("unverified signature target left the designating certification green: %+v", narrowed[0])
	}
	if narrowed[1].Standing != CertStandingActive || !narrowed[1].CertificationBadgeGreen(time.Unix(30, 0)) {
		t.Fatalf("same user ID without that revoker was changed: %+v", narrowed[1])
	}
	if narrowed[2].Standing != CertStandingTargetUnverified && narrowed[2].Standing != CertStandingDelegated {
		t.Fatalf("targeted delegated revocation was confirmed: %+v", narrowed[2])
	}
	if narrowed[2].Standing == CertStandingApplies || narrowed[0].Standing == CertStandingRevoked {
		t.Fatal("designated revoker confirmed a user ID withdrawal")
	}

	short := cert(uid1, fpA, 10)
	short.RevokerFingerprint = "AABBCCDDEEFF0011"
	if applyCertificationStandings([]UserIDCertification{short, rev(uid1, fpR, 20)})[0].Standing != CertStandingActive {
		t.Fatal("short revoker id changed a certification")
	}

	keyAuth := rev(uid1, fpR, 20)
	keyAuth.RevokerFingerprint = fpR
	untargeted := applyCertificationStandings([]UserIDCertification{cert(uid1, fpA, 10), keyAuth})
	if untargeted[0].Standing != CertStandingActive || untargeted[1].Standing == CertStandingApplies || untargeted[1].Standing == CertStandingRevoked {
		t.Fatalf("key revocation authority confirmed a user ID withdrawal: %+v", untargeted)
	}

	nowTill := time.Unix(1_700_000_061, 0)
	past := KeySummary{ValidTillKnown: true, ValidTillUnix: 1_700_000_060, KeyMaterialValid: true}
	if !past.KeyMaterialValid || past.KeyValidAt(nowTill) {
		t.Fatal("a key still reported valid after its 64-bit end stayed eligible")
	}
	unlimited := KeySummary{ValidTillKnown: true, ValidTillUnix: ^uint64(0), KeyMaterialValid: true}
	if !unlimited.KeyValidAt(nowTill) {
		t.Fatal("unlimited key was treated as expired")
	}
	never := KeySummary{ValidTillKnown: true, ValidTillUnix: 0, KeyMaterialValid: true}
	if never.KeyValidAt(nowTill) {
		t.Fatal("never-valid sentinel stayed eligible")
	}
	unread := KeySummary{KeyMaterialValid: true}
	if unread.KeyValidAt(nowTill) {
		t.Fatal("failed validity-end read stayed eligible")
	}
	revokedKey := KeySummary{ValidTillKnown: true, ValidTillUnix: 1_700_000_060, KeyMaterialValid: true, IsRevoked: true, HasSecret: true, SecretProtection: "Encrypted"}
	if revokedKey.UsableSecret() || revokedKey.KeyValidAt(nowTill) {
		t.Fatal("revoked key past its 64-bit end stayed eligible")
	}

	checked, timeProblem := signatureChecked(0)
	if !checked || timeProblem {
		t.Fatal("success was not a clean check")
	}
	checked, timeProblem = signatureChecked(rnpErrorSignatureExpired)
	if !checked || !timeProblem {
		t.Fatal("top-level time status was treated as a failed check")
	}
	checked, timeProblem = signatureChecked(0x1200000d)
	if checked || timeProblem {
		t.Fatal("verification failure was treated as a checked signature")
	}
	detailExpired, detailFuture, detailUnknown := classifySigErrorCodes([]uint32{rnpErrorSigExpired}, true)
	if !detailExpired || detailFuture || detailUnknown {
		t.Fatal("true expiry detail was not expired")
	}
	detailExpired, detailFuture, detailUnknown = classifySigErrorCodes([]uint32{rnpErrorSigFromFuture}, true)
	if detailExpired || !detailFuture || detailUnknown {
		t.Fatal("future detail was treated as expiry or a failed check")
	}
	detailExpired, detailFuture, detailUnknown = classifySigErrorCodes([]uint32{rnpErrorSigFromFuture, rnpErrorSigExpired}, true)
	if detailExpired || detailFuture || !detailUnknown {
		t.Fatal("mixed time details were treated as one class")
	}
	detailExpired, detailFuture, detailUnknown = classifySigErrorCodes(nil, false)
	if detailExpired || detailFuture || !detailUnknown {
		t.Fatal("unreadable time details were treated as a known class")
	}
	detailExpired, detailFuture, detailUnknown = classifySigErrorCodes([]uint32{0x1400000a}, true)
	if detailExpired || detailFuture || !detailUnknown {
		t.Fatal("an unrecognized detail was treated as expiry")
	}
	expiredRow := cert(uid1, fpA, 10)
	expiredRow.SignerHasSecret = true
	expiredRow.SignatureExpired = true
	expiredRow.Standing = CertStandingActive
	if expiredRow.CertificationBadgeGreen(time.Unix(30, 0)) || !expiredRow.Valid {
		t.Fatal("expired signature was green or lost its check")
	}
	futureRow := expiredRow
	futureRow.SignatureExpired = false
	futureRow.SignatureFuture = true
	if futureRow.CertificationBadgeGreen(time.Unix(30, 0)) || !futureRow.Valid {
		t.Fatal("future signature was green or lost its check")
	}
	unknownTime := futureRow
	unknownTime.SignatureFuture = false
	unknownTime.SignatureTimeUnknown = true
	if unknownTime.CertificationBadgeGreen(time.Unix(30, 0)) || !unknownTime.Valid {
		t.Fatal("unreadable signature time was green or lost its check")
	}
}
