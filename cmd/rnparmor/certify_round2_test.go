package main

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func openEndedKey(k rnp.KeySummary) rnp.KeySummary {
	k.ValidTillKnown = true
	k.ValidTillUnix = ^uint64(0)
	k.KeyMaterialValid = true
	return k
}

func TestBadgeRedrawAndRefreshPause(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	uid := "Ada <ada@example.invalid>"
	target := openEndedKey(sampleDetailKey(false))
	target.Subkeys = nil
	target.UserIDs = []string{uid}
	signer := openEndedKey(sampleDetailKey(true))
	signer.Fingerprint = strings.Repeat("ef", 20)
	signer.Subkeys = nil
	signer.SecretProtection = "Encrypted"
	signer.HasSecret = true
	certEnd := uint32(1_700_000_040)
	keyEnd := uint64(1_700_000_020)
	signer.ValidTillUnix = keyEnd
	active := rnp.UserIDCertification{
		UserID: uid, SigKind: rnp.CertSigCertification, Level: rnp.CertGeneric,
		Valid: true, Standing: rnp.CertStandingActive, SignerHasSecret: true,
		VerifiedFingerprint: signer.Fingerprint, SignerFingerprint: signer.Fingerprint,
		ExpireKnown: true, CreatedUnix: 1_700_000_000, ExpireSeconds: 40,
	}
	later := active
	later.ExpireSeconds = 90
	target.Certifications = []rnp.UserIDCertification{active, later}
	keys := []rnp.KeySummary{target, signer}
	deadline, ok := nextBadgeDeadline(keys, target.Fingerprint, now)
	if !ok || !deadline.Equal(time.Unix(int64(keyEnd), 0)) {
		t.Fatalf("deadline %v ok %v", deadline, ok)
	}
	signer.ValidTillUnix = ^uint64(0)
	keys[1] = signer
	deadline, ok = nextBadgeDeadline(keys, target.Fingerprint, now)
	if !ok || !deadline.Equal(time.Unix(int64(certEnd), 0)) {
		t.Fatalf("certification deadline %v ok %v", deadline, ok)
	}
	if _, ok = nextBadgeDeadline(keys, "missing", now); ok {
		t.Fatal("unselected key armed a redraw")
	}
	past := now.Add(100 * time.Second)
	if _, ok = nextBadgeDeadline(keys, target.Fingerprint, past); ok {
		t.Fatal("already expired badge armed another redraw")
	}

	s := &uiState{
		keys: keys, selected: target.Fingerprint, workspace: t.TempDir(),
		langIdx: LangIndex(LangZH), keySplitPct: 58,
	}
	if !s.ownActiveCertification(target, active, now) {
		t.Fatal("open-ended signing key lost the badge")
	}
	s.badgesSuspended = true
	if s.ownActiveCertification(target, active, now) {
		t.Fatal("paused badges stayed green")
	}
	s.syncBadgeTimer(now)
	if s.badgeTimer != nil {
		t.Fatal("headless state armed a timer")
	}

	when := time.Now().Add(time.Hour)
	s.armBadgeTimer("ws-a\x00key", when, true, time.Hour)
	first := s.badgeTimer
	s.armBadgeTimer("ws-a\x00key", when, true, time.Hour)
	if s.badgeTimer != first {
		t.Fatal("unchanged deadline replaced the timer")
	}
	s.armBadgeTimer("ws-b\x00key", when, true, time.Hour)
	if s.badgeTimer == nil || s.badgeTimer == first {
		t.Fatal("workspace change kept the old timer")
	}
	s.armBadgeTimer("ws-b\x00other", when, true, time.Hour)
	second := s.badgeTimer
	s.armBadgeTimer("ws-b\x00other", when, false, 0)
	if s.badgeTimer != nil || second == first {
		t.Fatal("cancel left a timer")
	}
	s.onBadgeDeadline()

	kept := []rnp.KeySummary{target}
	s.keys = kept
	s.badgesSuspended = false
	s.applyResult("action.certify_uids", actionOutcome{
		res:           actionResult{persist: persistUpdate},
		err:           errString("refresh failed"),
		suspendBadges: true,
	})
	if !s.badgesSuspended || len(s.keys) != 1 || s.keys[0].Fingerprint != target.Fingerprint {
		t.Fatalf("refresh failure dropped the list or left badges on: suspended %v keys %d", s.badgesSuspended, len(s.keys))
	}
	s.applyResult("action.list_keys", actionOutcome{err: errString("still down")})
	if !s.badgesSuspended || len(s.keys) != 1 {
		t.Fatal("unrelated failure cleared the pause or the list")
	}
	s.applyResult("action.list_keys", actionOutcome{haveKeys: true, keys: kept, selected: target.Fingerprint})
	if s.badgesSuspended {
		t.Fatal("successful refresh left badges paused")
	}

	plain := finishKeyRefresh(actionResult{}, "/tmp/ws", nil, "", "old", errString("refresh failed"))
	if plain.suspendBadges || plain.haveKeys {
		t.Fatal("refresh failure without a save paused badges")
	}
	saved := finishKeyRefresh(actionResult{persist: persistUpdate}, "/tmp/ws", nil, "new", "old", errString("refresh failed"))
	if !saved.suspendBadges || saved.haveKeys || saved.selected != "old" || saved.err == nil {
		t.Fatalf("save plus refresh failure: %+v", saved)
	}
	okRefresh := finishKeyRefresh(actionResult{persist: persistUpdate}, "/tmp/ws", kept, "new", "old", nil)
	if !okRefresh.haveKeys || okRefresh.suspendBadges || okRefresh.selected != "new" {
		t.Fatal("successful refresh did not restore keys")
	}

	label := "✓ " + s.tr("cert.badge.own_active")
	s.badgesSuspended = false
	s.keys = []rnp.KeySummary{target, signer}
	s.keys[0].Certifications = []rnp.UserIDCertification{active}
	s.keys[1].ValidTillUnix = ^uint64(0)
	view := func(c *ui.Context) { s.view(c) }
	texts := strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
	if strings.Contains(texts, label) {
		t.Fatal("in-place expiry kept the badge")
	}
	if !strings.Contains(texts, "签名通过校验") || !strings.Contains(texts, "这条认证已到期") || strings.Contains(texts, "签名未通过校验") {
		t.Fatalf("in-place expiry changed the check line: %s", texts)
	}
	top, _ := fingerprintLines(signer.Fingerprint)
	if !strings.Contains(texts, top) {
		t.Fatal("in-place expiry hid a fingerprint the check had confirmed")
	}

	live := active
	live.ExpireSeconds = 0
	live.SignatureExpired = true
	s.keys[0].Certifications = []rnp.UserIDCertification{live}
	texts = strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
	if strings.Contains(texts, label) || !strings.Contains(texts, "签名通过校验") || !strings.Contains(texts, "这条认证已到期") || !strings.Contains(texts, top) {
		t.Fatalf("expired signature was a failed check or stayed green: %s", texts)
	}
	failed := live
	failed.SignatureExpired = false
	failed.Valid = false
	failed.VerifiedFingerprint = ""
	failed.SignerFingerprint = "aabbccddeeff0011"
	s.keys[0].Certifications = []rnp.UserIDCertification{failed}
	texts = strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
	if strings.Contains(texts, label) || strings.Contains(texts, top) || !strings.Contains(texts, "签名未通过校验") {
		t.Fatalf("unconfirmed fingerprint stayed visible: %s", texts)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
