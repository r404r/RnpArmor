package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestCertifyCopyAndValidation(t *testing.T) {
	if err := ValidateCatalog(); err != nil {
		t.Fatal(err)
	}
	checks := map[string]map[Lang]string{
		"btn.certify_uids": {
			LangZH: "为这个用户名签名",
			LangEN: "Certify User IDs",
			LangJA: "このユーザー ID に署名",
		},
		"check.cert_compared": {
			LangZH: "我已逐字核对完整指纹",
			LangEN: "I compared the full fingerprint character by character",
			LangJA: "完全な指紋を一文字ずつ照合しました",
		},
		"cert.signer_missing": {
			LangZH: "签名人公钥不在本地",
		},
		"cert.level.generic": {
			LangZH: "普通",
		},
		"cert.level.positive": {
			LangZH: "仔细核对",
		},
		"cert.level.persona": {
			LangZH: "只看过名字",
		},
		"cert.level.casual": {
			LangZH: "大致核对",
		},
	}
	for key, want := range checks {
		for lang, text := range want {
			if got := Tr(lang, key); got != text {
				t.Fatalf("%s/%s = %q", key, lang, got)
			}
		}
	}
	if Tr(LangZH, "placeholder.confirm_pass") != "再次输入口令，两项都留空则不设口令" {
		t.Fatal("new-key passphrase sentence changed")
	}
	if Tr(LangEN, "placeholder.pass_required") != "Required to unlock the primary secret key and protect the new subkey" {
		t.Fatal("subkey passphrase placeholder changed")
	}
	if Tr(LangEN, "placeholder.cert_pass_required") != "Required to unlock the signing key" ||
		Tr(LangZH, "placeholder.cert_pass_required") != "必填，用于解锁签名钥匙" ||
		Tr(LangJA, "placeholder.cert_pass_required") != "必須。署名鍵を解錠します" {
		t.Fatal("certify passphrase placeholder")
	}
	banned := []string{"subkey", "子密钥", "副鍵"}
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		cases := []struct {
			pass      string
			protected bool
			wantKey   string
		}{
			{"", true, "placeholder.cert_pass_required"},
			{"session", true, "placeholder.cert_pass_required"},
			{"", false, "placeholder.pass_optional_unprotected"},
		}
		for _, tc := range cases {
			got := certPassPlaceholder(&uiState{langIdx: LangIndex(lang), passphrase: tc.pass}, tc.protected)
			if got != Tr(lang, tc.wantKey) {
				t.Fatalf("%s placeholder %q, want %s", lang, got, tc.wantKey)
			}
			for _, word := range banned {
				if strings.Contains(got, word) {
					t.Fatalf("%s certify placeholder %q contains %q", lang, got, word)
				}
			}
		}
	}
	if certLevelIDs()[0] != rnp.CertGeneric {
		t.Fatal("default level is not generic")
	}
	for _, key := range []string{
		"cert.kind.revocation", "label.cert_verified_fp",
		"cert.standing.active", "cert.standing.revoked", "cert.standing.order_unknown",
		"cert.standing.not_revocable", "cert.standing.signer_missing", "cert.standing.invalid",
		"cert.standing.target_unverified", "cert.standing.outsider", "cert.standing.other_uid",
		"cert.standing.no_match", "cert.standing.delegated", "cert.standing.applies",
		"cert.standing.withdrawal_uncertain", "cert.badge.own_active",
		"label.cert_uid_raw", "cert.effect.none", "cert.effect.expired",
		"cert.effect.until", "cert.effect.unknown",
		"cert.effect.future", "cert.effect.time_unknown",
	} {
		for _, lang := range []Lang{LangEN, LangZH, LangJA} {
			if v := strings.TrimSpace(Tr(lang, key)); v == "" || v == key {
				t.Fatalf("missing %s/%s", key, lang)
			}
		}
		if strings.Contains(Tr(LangZH, key), "主键") || strings.Contains(Tr(LangZH, key), "副键") {
			t.Fatalf("term %s", key)
		}
	}
	if Tr(LangZH, "cert.standing.active") != "未撤回" || Tr(LangEN, "cert.standing.revoked") != "Withdrawn by a later revocation" || Tr(LangJA, "cert.kind.revocation") != "認証の撤回" {
		t.Fatal("revocation recognition copy")
	}
	uids := []string{"Alice <a@ex>", "Bob <b@ex>"}
	picks := []bool{true, false}
	got, errKey := validateCertifyDraft(uids, picks, "ABC", true, "typed", false, false)
	if errKey != "" || len(got) != 1 || got[0] != uids[0] {
		t.Fatalf("pick: %v %s", got, errKey)
	}
	if _, errKey = validateCertifyDraft(uids, []bool{false, false}, "ABC", false, "", false, false); errKey != "err.cert_no_uid" {
		t.Fatalf("uid error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "", false, "", false, false); errKey != "err.cert_no_signer" {
		t.Fatalf("signer error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "", false, false); errKey != "err.cert_pass" {
		t.Fatalf("pass error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "", true, true); errKey != "err.cert_pass" {
		t.Fatalf("session fallback still accepted: %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "typed", true, false); errKey != "err.cert_need_check" {
		t.Fatalf("check error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "typed", true, true); errKey != "" {
		t.Fatalf("confirm %s", errKey)
	}

	top, bottom := fingerprintLines(strings.Repeat("ab", 20))
	if top != "abab abab abab abab abab" || bottom != "abab abab abab abab abab" {
		t.Fatalf("fingerprint lines %q / %q", top, bottom)
	}

	s := &uiState{}
	s.certShowPass = true
	s.certErr = "stale"
	s.certPass = "secret-pass"
	s.pendingCloseCert = false
	s.workspace = "/tmp/ws-a"
	signer := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	target := "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	savedUIDs := []string{"One <one@ex>", "Two <two@ex>"}
	sigs := []string{"sig-one", "sig-two"}
	s.certReq = rnp.CertifyRequest{
		SignerFingerprint: signer,
		TargetFingerprint: target,
		UserIDs:           append([]string(nil), savedUIDs...),
	}
	saved := actionOutcome{
		workspace: s.workspace,
		haveKeys:  true,
		res: actionResult{
			certSigner: signer,
			certTarget: target,
			certUIDs:   append([]string(nil), savedUIDs...),
			certSigIDs: append([]string(nil), sigs...),
		},
	}
	s.applyResult("action.certify_uids", saved)
	if s.pendingCloseCert || s.certShowPass || s.certErr != "" || s.certStep != 2 || !s.certDelivery.canExport {
		t.Fatalf("saved page close=%v show=%v err=%q step=%d export=%v", s.pendingCloseCert, s.certShowPass, s.certErr, s.certStep, s.certDelivery.canExport)
	}
	if !boundCertExportOK(s.workspace, s.certDelivery.workspace, s.certDelivery.targetFP, s.certDelivery.ready, s.certDelivery.canExport) {
		t.Fatal("export binding rejected the saved workspace")
	}
	if boundCertExportOK("/tmp/ws-b", s.certDelivery.workspace, s.certDelivery.targetFP, true, true) {
		t.Fatal("a different workspace was allowed to export")
	}
	s.certReq.SignerFingerprint = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	s.certReq.UserIDs = []string{"Changed <changed@ex>"}
	if s.certDelivery.signerFP != signer || s.certDelivery.targetFP != target || len(s.certDelivery.uids) != 2 || s.certDelivery.uids[0] != savedUIDs[0] || len(s.certDelivery.sigIDs) != 2 || s.certDelivery.sigIDs[0] != sigs[0] {
		t.Fatalf("delivery followed a later request %+v", s.certDelivery)
	}
	stale := saved
	stale.wsGen = 9
	stale.res.certSigner = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	stale.res.certUIDs = []string{"Other <other@ex>"}
	stale.res.certSigIDs = []string{"other-sig"}
	s.applyResult("action.certify_uids", stale)
	if s.certDelivery.signerFP != signer || s.certStep != 2 || s.certDelivery.sigIDs[0] != sigs[0] {
		t.Fatalf("stale result changed the page %+v", s.certDelivery)
	}
	s.pendingCloseCert = false
	s.applyResult("action.certify_uids", actionOutcome{err: fmt.Errorf("bad pass"), workspace: s.workspace})
	if s.pendingCloseCert || s.certErr == "" || s.certDelivery.ready {
		t.Fatalf("failure close=%v err=%q ready=%v", s.pendingCloseCert, s.certErr, s.certDelivery.ready)
	}
	s.certReq.UserIDs = []string{"One <one@ex>"}
	s.applyResult("action.certify_uids", actionOutcome{
		res: actionResult{
			persist:    persistUpdate,
			certSigner: signer,
			certTarget: target,
			certUIDs:   []string{"One <one@ex>"},
			certSigIDs: []string{"sig-one"},
		},
		err:           fmt.Errorf("refresh failed"),
		suspendBadges: true,
		workspace:     s.workspace,
	})
	if !s.certDelivery.ready || s.certDelivery.canExport || !s.certDelivery.rereadFailed || s.certStep != 2 || s.certDelivery.signerFP != signer {
		t.Fatalf("reread delivery %+v step=%d", s.certDelivery, s.certStep)
	}

	pub := sampleDetailKey(false)
	pub.UserIDs = []string{"Alice Chen <alice@example.com>"}
	sec := sampleDetailKey(true)
	for _, tc := range []struct {
		name string
		key  rnp.KeySummary
		lang Lang
		want bool
		text string
	}{
		{"public-zh", pub, LangZH, true, "为这个用户名签名"},
		{"secret-en", sec, LangEN, false, "Certify User IDs"},
	} {
		st := &uiState{
			langIdx:     LangIndex(tc.lang),
			keys:        []rnp.KeySummary{tc.key},
			selected:    tc.key.Fingerprint,
			keySplitPct: 58,
			workspace:   t.TempDir(),
		}
		tt := ui.NewTester(func(c *ui.Context) { st.view(c) }, 1120, 769)
		_, ok := tt.AccessByRole(ui.RoleButton, tc.text)
		if ok != tc.want {
			t.Fatalf("%s present=%v texts=%v", tc.name, ok, tt.Texts())
		}
	}
}

func TestCertDeliveryGenerationAndMergeBlock(t *testing.T) {
	s := &uiState{workspace: "/tmp/ws-a"}
	if !s.adoptWorkspace("/tmp/ws-b") || s.wsGen != 1 || s.pickEpoch != 1 {
		t.Fatalf("first switch gen=%d pick=%d", s.wsGen, s.pickEpoch)
	}
	if !s.adoptWorkspace("/tmp/ws-a") || s.wsGen != 2 || s.pickEpoch != 2 || s.workspace != "/tmp/ws-a" {
		t.Fatalf("return switch gen=%d pick=%d ws=%s", s.wsGen, s.pickEpoch, s.workspace)
	}
	if !s.adoptWorkspace("/tmp/ws-a") || s.wsGen != 2 {
		t.Fatal("the same path changed the generation")
	}

	s.certFile = []byte("secret-bytes")
	s.certPreview = rnp.CertPreview{Dir: "/tmp/ws-a", TargetFingerprint: "AABB"}
	s.certMerging = true
	s.certBoundGen = s.wsGen
	s.applyResult("action.merge_certs", actionOutcome{
		res:           actionResult{saved: true},
		err:           fmt.Errorf("list failed"),
		suspendBadges: true,
		workspace:     s.workspace,
		wsGen:         s.wsGen,
	})
	if !s.certMergeBlocked || s.certMerging || s.certFile != nil || s.certMergeErr != s.tr("hint.cert_merged_list") || s.lastErr != "" || !s.statusDone {
		t.Fatalf("merged list failure blocked=%v merging=%v file=%d err=%q last=%q done=%v", s.certMergeBlocked, s.certMerging, len(s.certFile), s.certMergeErr, s.lastErr, s.statusDone)
	}
	if s.certPreview.TargetFingerprint == "" {
		t.Fatal("list failure closed the preview")
	}

	s.certMerging = false
	s.certMergeBlocked = false
	s.certMergeErr = ""
	s.certFile = []byte("keep")
	s.applyResult("action.merge_certs", actionOutcome{
		err:       fmt.Errorf("disk full"),
		workspace: s.workspace,
		wsGen:     s.wsGen,
	})
	if s.certMergeBlocked || s.certMerging || string(s.certFile) != "keep" || s.certMergeErr == "" {
		t.Fatalf("retry path blocked=%v merging=%v file=%q err=%q", s.certMergeBlocked, s.certMerging, s.certFile, s.certMergeErr)
	}
}

func TestCertificationDeliveryDocs(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	en := read("docs/USER_GUIDE.md")
	zh := read("docs/USER_GUIDE.zh-CN.md")
	for _, phrase := range []string{
		"does not replace an existing file",
		"will not write a file named pubring.gpg or secring.gpg",
		"no longer on the key",
		"one complete public key",
		"shown separately from a missing signer",
		"does not read secring.gpg",
		"v4 primary keys",
		"does not promise to keep the original access control list",
		"not shown as a failed export",
		"this page cannot export it",
		"Cancel is unavailable",
		"does not ask to merge that file again",
		"ordinary import does not use it",
		"These rules apply only to this review",
	} {
		if !strings.Contains(en, phrase) {
			t.Fatalf("english guide missing %q", phrase)
		}
	}
	for _, phrase := range []string{
		"不会覆盖已有文件",
		"一份完整的公钥",
		"分开显示",
		"用同一目录里的临时文件替换 `pubring.gpg`",
		"不读取 `secring.gpg`",
		"v4 主钥",
		"不承诺保留原来的访问控制列表",
		"不会显示成导出失败",
		"此页不能导出",
		"不能取消",
		"不再要求合并这个文件",
		"普通导入也不使用它",
		"这些规则只适用于这次查看",
	} {
		if !strings.Contains(zh, phrase) {
			t.Fatalf("chinese guide missing %q", phrase)
		}
	}
	if strings.Contains(zh, "把 pubring.gpg 替换成临时文件") || strings.Contains(zh, "主键") || strings.Contains(zh, "副键") {
		t.Fatal("chinese guide uses a reversed replace phrase or the wrong key term")
	}
	readmeEN := read("README.md")
	readmeZH := read("README.zh-CN.md")
	if !strings.Contains(readmeEN, "without replacing an existing file") || !strings.Contains(readmeEN, "only place these preview rules apply") {
		t.Fatal("english readme")
	}
	if !strings.Contains(readmeZH, "不会覆盖已有文件") || !strings.Contains(readmeZH, "这些预览规则只用于这一次查看") {
		t.Fatal("chinese readme")
	}
	todo := read("docs/FEATURE_TODO.md")
	if !strings.Contains(todo, "这些保证只适用于这次查看") || !strings.Contains(todo, "不读取私钥环") {
		t.Fatal("feature todo")
	}
	if strings.Contains(todo, "专项实现版本**：v") {
		t.Fatal("feature todo assigned a version")
	}
}

func TestCertificationRevocationDetail(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	short := strings.Repeat("cd", 8)
	uid := "Alice Chen <alice@example.com>"
	key := sampleDetailKey(false)
	key.UserIDs = []string{uid}
	key.Certifications = []rnp.UserIDCertification{
		{
			UserID:              uid,
			SigKind:             rnp.CertSigCertification,
			Level:               rnp.CertGeneric,
			VerifiedFingerprint: fp,
			SignerFingerprint:   fp,
			CreatedUnix:         1700000000,
			Valid:               true,
			SignerHasSecret:     true,
			Standing:            rnp.CertStandingActive,
			ExpireKnown:         true,
		},
		{
			UserID:            uid,
			SigKind:           rnp.CertSigRevocation,
			SignerFingerprint: short,
			CreatedUnix:       1700000100,
			SignerMissing:     true,
			Standing:          rnp.CertStandingApplies,
		},
		{
			UserID:              uid,
			SigKind:             rnp.CertSigCertification,
			Level:               rnp.CertGeneric,
			VerifiedFingerprint: fp,
			SignerFingerprint:   fp,
			CreatedUnix:         1700000200,
			Valid:               true,
			Standing:            rnp.CertStandingOrderUnknown,
		},
	}
	if !key.Certifications[0].CertificationBadgeGreen(time.Unix(1700000300, 0)) || key.Certifications[1].CertificationBadgeGreen(time.Unix(1700000300, 0)) || key.Certifications[2].CertificationBadgeGreen(time.Unix(1700000300, 0)) {
		t.Fatal("green gate")
	}
	st := &uiState{
		langIdx:     LangIndex(LangZH),
		keys:        []rnp.KeySummary{key},
		selected:    key.Fingerprint,
		keySplitPct: 58,
		workspace:   t.TempDir(),
	}
	tt := ui.NewTester(func(c *ui.Context) { st.view(c) }, 1120, 769)
	texts := strings.Join(tt.Texts(), "\n")
	top, _ := fingerprintLines(fp)
	for _, want := range []string{top, "验签得到的完整指纹", "未撤回", "认证撤回", "这条撤回覆盖了这个用户名上较早的认证。", "先后不能确定", "签名通过校验", "签名人公钥不在本地"} {
		if !strings.Contains(texts, want) {
			t.Fatalf("missing %q in %s", want, texts)
		}
	}
	if strings.Contains(texts, short) && !strings.Contains(texts, groupFingerprint(short)) {
		t.Fatal("short issuer was not shown as packet text")
	}
	if !strings.Contains(texts, groupFingerprint(short)) {
		t.Fatalf("packet issuer missing %s", texts)
	}
}

func TestCertificationBadgeOnlyMarksOwnActiveCertification(t *testing.T) {
	uid := "Bob Tanaka <bob@example.org>"
	target := sampleDetailKey(false)
	target.Subkeys = nil
	target.UserIDs = []string{uid}
	signer := sampleDetailKey(true)
	signer.Fingerprint = strings.Repeat("ef", 20)
	signer.Subkeys = nil
	active := rnp.UserIDCertification{
		UserID: uid, SigKind: rnp.CertSigCertification, Level: rnp.CertGeneric,
		Valid: true, Standing: rnp.CertStandingActive, SignerHasSecret: true,
		VerifiedFingerprint: signer.Fingerprint, SignerFingerprint: signer.Fingerprint,
		ExpireKnown: true,
	}
	target.KeyMaterialValid = true
	target.ValidTillKnown = true
	target.ValidTillUnix = ^uint64(0)
	signer.KeyMaterialValid = true
	signer.ValidTillKnown = true
	signer.ValidTillUnix = ^uint64(0)
	signer.SecretProtection = "Encrypted"
	withdrawn := active
	withdrawn.Standing = rnp.CertStandingRevoked
	uncertain := active
	uncertain.Standing = rnp.CertStandingWithdrawalUncertain
	other := active
	other.SignerHasSecret = false
	target.Certifications = []rnp.UserIDCertification{active, withdrawn, uncertain, other}
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		s := &uiState{
			langIdx: LangIndex(lang), keys: []rnp.KeySummary{target, signer},
			selected: target.Fingerprint, keySplitPct: 58, workspace: t.TempDir(),
		}
		view := func(c *ui.Context) { s.view(c) }
		label := "✓ " + s.tr("cert.badge.own_active")
		visible := strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
		if strings.Count(visible, label) != 1 {
			t.Fatalf("%s: want one badge for %q", lang, label)
		}
		s.keys[1].IsRevoked = true
		visible = strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
		if strings.Contains(visible, label) {
			t.Fatalf("%s: a revoked signing key must not produce a badge", lang)
		}
	}
}

func TestCertificationBadgeRejectsPlaceholderSecretsAndExpiry(t *testing.T) {
	uid := "Bob Tanaka <bob@example.org>"
	target := sampleDetailKey(false)
	target.Subkeys = nil
	target.UserIDs = []string{uid}
	target.KeyMaterialValid = true
	target.ValidTillKnown = true
	target.ValidTillUnix = ^uint64(0)
	signer := sampleDetailKey(true)
	signer.Fingerprint = strings.Repeat("ef", 20)
	signer.Subkeys = nil
	signer.KeyMaterialValid = true
	signer.ValidTillKnown = true
	signer.ValidTillUnix = ^uint64(0)
	signer.SecretProtection = "Encrypted"
	active := rnp.UserIDCertification{
		UserID: uid, SigKind: rnp.CertSigCertification, Level: rnp.CertGeneric,
		Valid: true, Standing: rnp.CertStandingActive, SignerHasSecret: true,
		VerifiedFingerprint: signer.Fingerprint, SignerFingerprint: signer.Fingerprint,
		ExpireKnown: true, CreatedUnix: 1_700_000_000,
	}
	target.Certifications = []rnp.UserIDCertification{active}
	s := &uiState{
		langIdx: LangIndex(LangZH), keys: []rnp.KeySummary{target, signer},
		selected: target.Fingerprint, keySplitPct: 58, workspace: t.TempDir(),
	}
	view := func(c *ui.Context) { s.view(c) }
	label := "✓ " + s.tr("cert.badge.own_active")
	count := func() int {
		t.Helper()
		visible := strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
		return strings.Count(visible, label)
	}
	if count() != 1 {
		t.Fatal("encrypted secret did not show one badge")
	}
	for _, protection := range []string{"None", "Encrypted-Hashed"} {
		s.keys[1].SecretProtection = protection
		if count() != 1 {
			t.Fatalf("%s secret did not show one badge", protection)
		}
	}
	for _, protection := range []string{"", "GPG-None", "GPG-Smartcard", "Unknown"} {
		s.keys[1].SecretProtection = protection
		if count() != 0 {
			t.Fatalf("%s secret showed a badge", protection)
		}
	}
	s.keys[1].SecretProtection = "Encrypted"
	s.keys[0].KeyMaterialValid = false
	if count() != 0 {
		t.Fatal("invalid target showed a badge")
	}
	s.keys[0].KeyMaterialValid = true
	s.keys[0].Certifications[0].ExpireKnown = false
	visible := strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
	if strings.Contains(visible, label) || !strings.Contains(visible, "签名通过校验") || !strings.Contains(visible, "没能读出认证期限") {
		t.Fatal("unreadable expiration was treated as in effect")
	}
	s.keys[0].Certifications[0].ExpireKnown = true
	s.keys[0].Certifications[0].ExpireSeconds = 10
	s.keys[0].Certifications[0].CreatedUnix = 1000
	visible = strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
	if strings.Contains(visible, label) || !strings.Contains(visible, "签名通过校验") || !strings.Contains(visible, "这条认证已到期") {
		t.Fatal("expired certification was still marked")
	}
	s.keys[0].Certifications[0].ExpireSeconds = 0
	s.keys[0].Certifications[0].CreatedUnix = 1_700_000_000
	visible = strings.Join(ui.NewTester(view, 1120, 769).Texts(), "\n")
	if !strings.Contains(visible, label) || !strings.Contains(visible, "没有到期时间") {
		t.Fatal("certification without an expiration lost its badge")
	}
}

func TestCertificationGroupsUseRawUserID(t *testing.T) {
	visibleName := "Ada <ada@example.invalid>"
	rawA := visibleName + "\x00"
	rawB := visibleName + "\x00\x00"
	unique := "Bea <bea@example.invalid>"
	target := sampleDetailKey(false)
	target.Subkeys = nil
	target.KeyMaterialValid = true
	target.ValidTillKnown = true
	target.ValidTillUnix = ^uint64(0)
	target.UserIDs = []string{rawA, rawB, unique}
	signer := sampleDetailKey(true)
	signer.Fingerprint = strings.Repeat("ef", 20)
	signer.Subkeys = nil
	signer.KeyMaterialValid = true
	signer.ValidTillKnown = true
	signer.ValidTillUnix = ^uint64(0)
	signer.SecretProtection = "None"
	target.Certifications = []rnp.UserIDCertification{{
		UserID: rawA, SigKind: rnp.CertSigCertification, Level: rnp.CertGeneric,
		Valid: true, Standing: rnp.CertStandingActive, SignerHasSecret: true,
		VerifiedFingerprint: signer.Fingerprint, SignerFingerprint: signer.Fingerprint,
		ExpireKnown: true,
	}}
	s := &uiState{
		langIdx: LangIndex(LangZH), keys: []rnp.KeySummary{target, signer},
		selected: target.Fingerprint, keySplitPct: 58, workspace: t.TempDir(),
	}
	texts := strings.Join(ui.NewTester(func(c *ui.Context) { s.view(c) }, 1120, 769).Texts(), "\n")
	rawLabel := s.tr("label.cert_uid_raw")
	if strings.Count(texts, rawLabel) != 2 {
		t.Fatalf("collision notes %d\n%s", strings.Count(texts, rawLabel), texts)
	}
	if !strings.Contains(texts, hex.EncodeToString([]byte(rawA))) || !strings.Contains(texts, hex.EncodeToString([]byte(rawB))) {
		t.Fatal("colliding user IDs were not distinguished")
	}
	if strings.Contains(texts, unique+" ·") || strings.Contains(texts, unique+" 1") || strings.Contains(texts, unique+" 2") {
		t.Fatal("unique user ID was numbered")
	}
	if !strings.Contains(texts, unique) || !strings.Contains(texts, "这个用户名还没有认证") {
		t.Fatal("unsigned user ID was dropped")
	}
	if strings.Count(texts, "✓ "+s.tr("cert.badge.own_active")) != 1 {
		t.Fatal("colliding user IDs shared one badge")
	}
}
