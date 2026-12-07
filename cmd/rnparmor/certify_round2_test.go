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
	gate := uiState{keys: keys}
	deadline, ok := gate.nextBadgeDeadline(target, now)
	if !ok || !deadline.Equal(time.Unix(int64(keyEnd), 0)) {
		t.Fatalf("deadline %v ok %v", deadline, ok)
	}
	signer.ValidTillUnix = ^uint64(0)
	keys[1] = signer
	deadline, ok = gate.nextBadgeDeadline(target, now)
	if !ok || !deadline.Equal(time.Unix(int64(certEnd), 0)) {
		t.Fatalf("certification deadline %v ok %v", deadline, ok)
	}
	past := now.Add(100 * time.Second)
	if _, ok = gate.nextBadgeDeadline(target, past); ok {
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
	// One drawing clock. A deadline still ahead is both green and scheduled.
	// The same instant one second later is expired and schedules nothing.
	// A second clock read must not be what decides the delay.
	edge := time.Unix(int64(certEnd), 0)
	drawAt := edge.Add(-time.Second)
	edgeCert := active
	edgeCert.CreatedUnix = uint32(now.Unix())
	edgeCert.ExpireSeconds = uint32(certEnd - uint32(now.Unix()))
	edgeKeys := []rnp.KeySummary{target, signer}
	edgeKeys[0].Certifications = []rnp.UserIDCertification{edgeCert}
	edgeKeys[1].ValidTillUnix = ^uint64(0)
	gate.keys = edgeKeys
	if !gate.ownActiveCertification(edgeKeys[0], edgeCert, drawAt) {
		t.Fatal("badge was already off at the drawing clock")
	}
	delay, delayOK := gate.badgeFrameDelay(edgeKeys[0], drawAt)
	if !delayOK || delay != time.Second {
		t.Fatalf("frame delay %v ok %v", delay, delayOK)
	}
	if gate.ownActiveCertification(edgeKeys[0], edgeCert, edge) {
		t.Fatal("badge stayed green at the deadline")
	}
	if _, laterOK := gate.badgeFrameDelay(edgeKeys[0], edge); laterOK {
		t.Fatal("a later clock scheduled a badge that was already off")
	}

	kept := []rnp.KeySummary{target}
	s.keys = kept
	s.badgesSuspended = false
	s.applyResult("action.certify_uids", actionOutcome{
		res:           actionResult{persist: persistUpdate},
		err:           errString("refresh failed"),
		suspendBadges: true,
		workspace:     s.workspace,
	})
	if !s.badgesSuspended || len(s.keys) != 1 || s.keys[0].Fingerprint != target.Fingerprint {
		t.Fatalf("refresh failure dropped the list or left badges on: suspended %v keys %d", s.badgesSuspended, len(s.keys))
	}
	s.applyResult("action.list_keys", actionOutcome{err: errString("still down")})
	if !s.badgesSuspended || len(s.keys) != 1 {
		t.Fatal("unrelated failure cleared the pause or the list")
	}
	s.applyResult("action.list_keys", actionOutcome{
		haveKeys: true, keys: kept, selected: target.Fingerprint, workspace: s.workspace,
	})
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
	view := func() { s.view() }
	// Certification deadlines are wall-clock instants. The 1.0 tester
	// clock starts in 1970 unless Now says otherwise, which would keep a
	// 2023 signature looking unexpired.
	open := func() *ui.Tester {
		return ui.NewTesterWith(view, 1120, 769, ui.TesterOptions{Now: time.Now()})
	}
	texts := strings.Join(open().Texts(), "\n")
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
	texts = strings.Join(open().Texts(), "\n")
	if strings.Contains(texts, label) || !strings.Contains(texts, "签名通过校验") || !strings.Contains(texts, "这条认证已到期") || !strings.Contains(texts, top) {
		t.Fatalf("expired signature was a failed check or stayed green: %s", texts)
	}
	failed := live
	failed.SignatureExpired = false
	failed.Valid = false
	failed.VerifiedFingerprint = ""
	failed.SignerFingerprint = "aabbccddeeff0011"
	s.keys[0].Certifications = []rnp.UserIDCertification{failed}
	texts = strings.Join(open().Texts(), "\n")
	if strings.Contains(texts, label) || strings.Contains(texts, top) || !strings.Contains(texts, "签名未通过校验") {
		t.Fatalf("unconfirmed fingerprint stayed visible: %s", texts)
	}

	future := live
	future.SignatureExpired = false
	future.SignatureFuture = true
	future.Valid = true
	future.VerifiedFingerprint = signer.Fingerprint
	s.keys[0].Certifications = []rnp.UserIDCertification{future}
	texts = strings.Join(open().Texts(), "\n")
	if strings.Contains(texts, label) || !strings.Contains(texts, "签名通过校验") || !strings.Contains(texts, "这条认证尚未到生效时间。") || strings.Contains(texts, "签名未通过校验") || strings.Contains(texts, "这条认证已到期") || !strings.Contains(texts, top) {
		t.Fatalf("future certification was a failed check or looked expired: %s", texts)
	}
	unknown := future
	unknown.SignatureFuture = false
	unknown.SignatureTimeUnknown = true
	s.keys[0].Certifications = []rnp.UserIDCertification{unknown}
	texts = strings.Join(open().Texts(), "\n")
	if strings.Contains(texts, label) || !strings.Contains(texts, "签名通过校验") || !strings.Contains(texts, "没能读出签名时间，不能当成当前有效。") || strings.Contains(texts, "签名未通过校验") || strings.Contains(texts, "这条认证已到期") || !strings.Contains(texts, top) {
		t.Fatalf("unreadable signature time was a failed check or looked expired: %s", texts)
	}
}

func TestBadgeDeadlineRequiresVisibleKeyDetail(t *testing.T) {
	target := openEndedKey(sampleDetailKey(false))
	target.Subkeys = nil
	target.UserIDs = []string{target.PrimaryUID}
	signer := openEndedKey(sampleDetailKey(true))
	signer.Fingerprint = strings.Repeat("ef", 20)
	signer.Subkeys = nil
	signer.SecretProtection = "Encrypted"
	signer.ValidTillUnix = uint64(time.Now().Add(40 * time.Second).Unix())
	target.Certifications = []rnp.UserIDCertification{{
		UserID: target.PrimaryUID, SigKind: rnp.CertSigCertification, Level: rnp.CertGeneric,
		Valid: true, Standing: rnp.CertStandingActive, SignerHasSecret: true,
		VerifiedFingerprint: signer.Fingerprint, SignerFingerprint: signer.Fingerprint,
		ExpireKnown: true,
	}}
	for _, tc := range []struct {
		name, search string
		wantFrames   int
	}{
		// MyGo 1.0 keeps the root view mounted, so expiry repaints inside it
		// and does not call the view function again. The badge text below
		// is the check that the deadline still fired once.
		{name: "visible detail", wantFrames: 0},
		{name: "filtered detail", search: "no matching keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &uiState{
				keys: []rnp.KeySummary{target, signer}, selected: target.Fingerprint,
				langIdx: LangIndex(LangEN), keySplitPct: 58,
			}
			frames := 0
			tester := ui.NewTesterWith(func() {
				frames++
				s.view()
			}, 1120, 769, ui.TesterOptions{Preferences: ui.Preferences{ReduceMotion: true}, Now: time.Now()})
			badge := "✓ " + s.tr("cert.badge.own_active")
			if !tester.HasText(badge) {
				t.Fatal("the visible certification did not show a badge")
			}
			if tc.search != "" {
				s.keySearch = tc.search
				tester.Frame()
				if tester.HasText(badge) {
					t.Fatal("the filter did not hide the detail")
				}
			}
			before := frames
			tester.Advance(45 * time.Second)
			if elapsed := frames - before; elapsed != tc.wantFrames {
				t.Fatalf("drew %d expiration frames, want %d", elapsed, tc.wantFrames)
			}
			if tester.HasText(badge) {
				t.Fatal("badge stayed green after expiry")
			}
		})
	}
}

func TestWorkspaceSwitchIgnoresLateResult(t *testing.T) {
	keyA := openEndedKey(sampleDetailKey(true))
	keyA.Fingerprint = strings.Repeat("aa", 20)
	keyA.Subkeys = nil
	keyB := openEndedKey(sampleDetailKey(false))
	keyB.Fingerprint = strings.Repeat("bb", 20)
	keyB.Subkeys = nil
	s := &uiState{
		keys:        []rnp.KeySummary{keyA},
		selected:    keyA.Fingerprint,
		workspace:   "/tmp/ws-a",
		langIdx:     LangIndex(LangZH),
		keySplitPct: 58,
	}
	s.busy = true
	s.badgesSuspended = true
	if s.adoptWorkspace("/tmp/ws-b") {
		t.Fatal("busy switch accepted a new workspace")
	}
	s.startRun("action.list_keys", s.reloadKeys, true)
	if s.workspace != "/tmp/ws-a" || !s.badgesSuspended || len(s.keys) != 1 || s.keys[0].Fingerprint != keyA.Fingerprint {
		t.Fatal("busy rejection changed the workspace, the pause, or the list")
	}
	s.busy = false
	if !s.adoptWorkspace("/tmp/ws-b") {
		t.Fatal("idle switch was rejected")
	}
	if s.workspace != "/tmp/ws-b" || !s.badgesSuspended || len(s.keys) != 0 {
		t.Fatal("switch did not drop the old keys before refresh")
	}
	failedB := finishKeyRefresh(actionResult{}, "/tmp/ws-b", nil, "", keyA.Fingerprint, errString("load failed"))
	s.applyResult("action.list_keys", failedB)
	if !s.badgesSuspended || s.workspace != "/tmp/ws-b" || len(s.keys) != 0 {
		t.Fatal("failed refresh of B restored badges or the old list")
	}
	s.applyResult("action.list_keys", actionOutcome{
		workspace: "/tmp/ws-a", haveKeys: true, keys: []rnp.KeySummary{keyA}, selected: keyA.Fingerprint,
	})
	if !s.badgesSuspended || s.workspace != "/tmp/ws-b" || len(s.keys) != 0 {
		t.Fatal("late success from A restored badges or replaced B")
	}
	s.applyResult("action.list_keys", actionOutcome{
		workspace: "/tmp/ws-b", haveKeys: true, keys: []rnp.KeySummary{keyB}, selected: keyB.Fingerprint,
	})
	if s.badgesSuspended || len(s.keys) != 1 || s.keys[0].Fingerprint != keyB.Fingerprint {
		t.Fatal("success for the current workspace did not restore badges")
	}
	if s.adoptWorkspace("/tmp/ws-b") && s.badgesSuspended {
		t.Fatal("choosing the current workspace paused badges")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
