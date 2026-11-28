package main

import (
	"fmt"
	"strings"
	"testing"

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
	if certLevelIDs()[0] != rnp.CertGeneric {
		t.Fatal("default level is not generic")
	}

	uids := []string{"Alice <a@ex>", "Bob <b@ex>"}
	picks := []bool{true, false}
	got, errKey := validateCertifyDraft(uids, picks, "ABC", true, "", "session", false, false)
	if errKey != "" || len(got) != 1 || got[0] != uids[0] {
		t.Fatalf("pick: %v %s", got, errKey)
	}
	if _, errKey = validateCertifyDraft(uids, []bool{false, false}, "ABC", false, "", "", false, false); errKey != "err.cert_no_uid" {
		t.Fatalf("uid error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "", false, "", "", false, false); errKey != "err.cert_no_signer" {
		t.Fatalf("signer error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "", "", false, false); errKey != "err.cert_pass" {
		t.Fatalf("pass error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "", "session", true, false); errKey != "err.cert_need_check" {
		t.Fatalf("check error %s", errKey)
	}
	if _, errKey = validateCertifyDraft(uids, picks, "ABC", true, "", "session", true, true); errKey != "" {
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
	s.applyResult("action.certify_uids", actionOutcome{})
	if !s.pendingCloseCert || s.certShowPass || s.certErr != "" {
		t.Fatalf("success close=%v show=%v err=%q", s.pendingCloseCert, s.certShowPass, s.certErr)
	}
	s.pendingCloseCert = false
	s.applyResult("action.certify_uids", actionOutcome{err: fmt.Errorf("bad pass")})
	if s.pendingCloseCert || s.certErr == "" {
		t.Fatalf("failure close=%v err=%q", s.pendingCloseCert, s.certErr)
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
