package main

import (
	"context"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestPortablePageHasNoPassphraseAndHelp(t *testing.T) {
	const en = "https://github.com/r404r/RnpArmor/blob/main/docs/USER_GUIDE.md#portable-keyring"
	const zh = "https://github.com/r404r/RnpArmor/blob/main/docs/USER_GUIDE.zh-CN.md#portable-keyring"
	if pageGuideURL(LangEN, "portable-keyring") != en || pageGuideURL(LangJA, "portable-keyring") != en {
		t.Fatalf("en/ja guide %q %q", pageGuideURL(LangEN, "portable-keyring"), pageGuideURL(LangJA, "portable-keyring"))
	}
	if pageGuideURL(LangZH, "portable-keyring") != zh {
		t.Fatalf("zh guide %q", pageGuideURL(LangZH, "portable-keyring"))
	}
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		s := &uiState{langIdx: LangIndex(lang), workspace: "/tmp/keys"}
		tt := ui.NewTester(func(c *ui.Context) { s.viewPortable(c) }, 900, 420)
		for _, info := range tt.AccessAll() {
			if info.Role == ui.RoleTextField && info.Password {
				t.Fatalf("%s still has a passphrase field", lang)
			}
		}
		help, ok := tt.AccessByRole(ui.RoleButton, "?")
		if !ok {
			t.Fatalf("%s missing help; texts=%v", lang, tt.Texts())
		}
		open, ok := tt.AccessByRole(ui.RoleButton, s.tr("btn.open_load"))
		if !ok {
			t.Fatalf("%s missing open; texts=%v", lang, tt.Texts())
		}
		if help.Bounds.Y >= open.Bounds.Y {
			t.Fatalf("%s help is not above the actions: help=%v open=%v", lang, help.Bounds, open.Bounds)
		}
		if help.Bounds.X < 400 {
			t.Fatalf("%s help is not on the right: %v", lang, help.Bounds)
		}
		if !tt.HasText(s.tr("note.portable_pass")) {
			t.Fatalf("%s missing note %q", lang, s.tr("note.portable_pass"))
		}
	}
}

func TestOpPassWindowIsModal(t *testing.T) {
	s := &uiState{langIdx: LangIndex(LangEN)}
	opts := s.opPassWindowOptions()
	if !opts.Modal {
		t.Fatal("passphrase window is not modal")
	}
	if opts.Parent != nil {
		t.Fatal("headless passphrase window has a parent")
	}
	if opts.Title != "Passphrase for this secret key" {
		t.Fatalf("title %q", opts.Title)
	}
	child := s.childWindowOptions("child", 320, 240, func(*ui.Context) {})
	if child.Modal {
		t.Fatal("shared openChild became modal")
	}
	for _, lang := range []Lang{LangEN, LangZH, LangJA} {
		s.langIdx = LangIndex(lang)
		if s.opPassWindowOptions().Title != Tr(lang, "title.op_pass") {
			t.Fatalf("%s title %q", lang, s.opPassWindowOptions().Title)
		}
	}
}

func TestOpPassBlankStaysClosed(t *testing.T) {
	s := &uiState{langIdx: LangIndex(LangEN), opPass: "  ", opPassFn: func(string) {
		t.Fatal("blank passphrase ran the action")
	}}
	s.acceptOpPass()
	if s.opPassErr != Tr(LangEN, "err.pass_empty") || s.opPassFn == nil {
		t.Fatalf("blank err=%q fn=%v", s.opPassErr, s.opPassFn != nil)
	}
	ran := false
	s.opPass = "once"
	s.opPassFn = func(pass string) {
		ran = true
		if pass != "once" {
			t.Fatalf("pass %q", pass)
		}
	}
	s.acceptOpPass()
	if !ran || s.opPass != "" || s.opPassFn != nil || s.opPassShow {
		t.Fatalf("accept ran=%v pass=%q fn=%v show=%v", ran, s.opPass, s.opPassFn != nil, s.opPassShow)
	}
	s.opPass = "secret"
	s.opPassFn = func(string) { t.Fatal("cancel ran") }
	s.cancelOpPass()
	if s.opPass != "" || s.opPassFn != nil {
		t.Fatal("cancel kept the passphrase")
	}
}

func TestProtectedSecretExportRequiresThisPass(t *testing.T) {
	ctx := context.Background()
	protected := actionInput{selected: "ABC", selectedProtected: true, langIdx: LangIndex(LangEN)}
	if _, err := exportSelected(nil, ctx, protected, true); err == nil || !strings.Contains(err.Error(), "Passphrase is required.") {
		t.Fatalf("secret export err %v", err)
	}
	if _, err := copySelectedKey(nil, ctx, protected, true); err == nil || !strings.Contains(err.Error(), "Passphrase is required.") {
		t.Fatalf("secret copy err %v", err)
	}
	if _, err := writeKeyExport(nil, ctx, protected, true, false); err == nil {
		t.Fatal("secret file export ran")
	}
	if _, err := writeKeyExport(nil, ctx, protected, false, true); err == nil {
		t.Fatal("revocation export ran")
	}
	open := actionInput{selected: "ABC", selectedProtected: false, langIdx: LangIndex(LangEN)}
	if err := blockedWithoutPass(open.selectedProtected, open.opPassphrase, "no"); err != nil {
		t.Fatalf("unprotected secret was blocked: %v", err)
	}
	if err := blockedWithoutPass(true, "typed", "no"); err != nil {
		t.Fatalf("typed passphrase was blocked: %v", err)
	}
	if err := blockedWithoutPass(false, "", "no"); err != nil {
		t.Fatal("unprotected copy or export requires a passphrase")
	}
	pub := actionInput{selected: "ABC", selectedProtected: true}
	if err := blockedWithoutPass(false, pub.opPassphrase, "no"); err != nil {
		t.Fatal("public export was treated as a secret")
	}
}

func TestNewKeyPassphraseIsNotTheNextDefault(t *testing.T) {
	s := &uiState{newKeyPass: "fresh", newKeyPass2: "fresh", passphrase: "stale"}
	s.takeNewKeyPassphrase()
	if s.passphrase != "stale" || s.pendingOpPass != "fresh" || s.newKeyPass != "" {
		t.Fatalf("stored %q pending %q field %q", s.passphrase, s.pendingOpPass, s.newKeyPass)
	}
	first := s.snapshot()
	if first.opPassphrase != "fresh" || first.passphrase != "" {
		t.Fatalf("snapshot pass=%q op=%q", first.passphrase, first.opPassphrase)
	}
	second := s.snapshot()
	if second.opPassphrase != "" || second.passphrase != "" || s.passphrase != "stale" {
		t.Fatalf("next default op=%q pass=%q stored=%q", second.opPassphrase, second.passphrase, s.passphrase)
	}
	open := &uiState{
		selected: "P",
		keys: []rnp.KeySummary{{
			Fingerprint: "P", HasSecret: true, IsProtected: false,
		}},
	}
	if keyringSecretProtected(open.keys, open.selected) {
		t.Fatal("unprotected key requires a passphrase")
	}
	open.keys[0].IsProtected = true
	in := open.snapshot()
	if !in.selectedProtected || in.opPassphrase != "" || in.passphrase != "" {
		t.Fatalf("protected snapshot %+v", in.selectedProtected)
	}
}
