package main

import (
	"context"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// The studios start on Encrypt. These tests click and key the controls
// from that default. They do not assign fileOp or textOp first.
func TestStudioSegmentsFollowClicksAndKeys(t *testing.T) {
	s := secretKeyTableFixture(LangEN)
	if s.fileOp != studioOpEncrypt || s.textOp != studioOpEncrypt {
		t.Fatalf("fixture is not the default studios: file %d text %d", s.fileOp, s.textOp)
	}
	// The mail form paints its chooser only when a processor is installed.
	// The fixture starts without one, which is the unavailable placeholder.
	s.mail.processor = func(context.Context, mailpgp.Request, mailpgp.Callbacks) (mailpgp.Result, error) {
		t.Fatal("segment navigation started mail processing")
		return mailpgp.Result{}, nil
	}
	tt := ui.NewTester(s.view, 1120, 769)

	clickKeyControl(t, tt, s.tr("tab.text"))
	clickRole(t, tt, ui.RoleRadio, s.tr("op.decrypt"))
	if s.textOp != studioOpDecrypt || !tt.HasText(s.tr("label.openpgp_input")) {
		t.Fatalf("text decrypt click stayed on %d", s.textOp)
	}
	s.textDecryptPass.replace("secret-pass")
	s.showTextDecPass = true
	s.encPassword = "encrypt-secret"
	s.showTextEncPass = true
	clickRole(t, tt, ui.RoleRadio, s.tr("op.sign"))
	if s.textOp != studioOpSign || !s.textDecryptPass.blank() || s.showTextDecPass || s.showTextEncPass {
		t.Fatalf("leaving decrypt kept a secret: blank=%v showDec=%v showEnc=%v op=%d",
			s.textDecryptPass.blank(), s.showTextDecPass, s.showTextEncPass, s.textOp)
	}
	if s.encPassword != "encrypt-secret" {
		t.Fatal("switching studios wiped the encrypt passphrase")
	}
	clickRole(t, tt, ui.RoleRadio, s.tr("op.decrypt"))
	if s.textOp != studioOpDecrypt || !s.textDecryptPass.blank() || !tt.HasText(s.tr("label.openpgp_input")) {
		t.Fatal("decrypt did not return with an empty passphrase")
	}
	if err := tt.Focus(s.tr("op.decrypt")); err != nil {
		t.Fatal(err)
	}
	tt.Key(0, ui.KeyRight)
	if s.textOp != studioOpSign {
		t.Fatalf("text arrow did not reach sign: %d", s.textOp)
	}
	tt.Key(0, ui.KeyHome)
	if s.textOp != studioOpEncrypt || !tt.HasText(s.tr("label.encrypt_input")) {
		t.Fatalf("text Home did not restore encrypt: %d", s.textOp)
	}
	tt.Key(0, ui.KeyEnd)
	if s.textOp != studioOpVerify || !tt.HasText(s.tr("label.verify_input")) {
		t.Fatalf("text End did not open verify: %d", s.textOp)
	}

	clickKeyControl(t, tt, s.tr("tab.file"))
	if s.fileOp != studioOpEncrypt || !tt.HasText(s.tr("label.source")) || !tt.HasText(s.tr("label.destination")) {
		t.Fatalf("file studio did not open on encrypt: %d", s.fileOp)
	}
	s.fileEncPassword = "file-secret"
	s.showFileEncPass = true
	clickRole(t, tt, ui.RoleRadio, s.mailText("tab"))
	if s.fileOp != studioOpMail || !tt.HasText(s.mailText("choose")) || tt.HasText(s.tr("label.destination")) || s.showFileEncPass {
		t.Fatalf("mail click stayed on encrypt: op=%d show=%v choose=%v destination=%v",
			s.fileOp, s.showFileEncPass, tt.HasText(s.mailText("choose")), tt.HasText(s.tr("label.destination")))
	}
	if s.fileEncPassword != "file-secret" {
		t.Fatal("opening mail wiped the file passphrase")
	}
	clickRole(t, tt, ui.RoleRadio, s.tr("op.encrypt"))
	if s.fileOp != studioOpEncrypt || !tt.HasText(s.tr("label.destination")) {
		t.Fatalf("file encrypt did not return: %d", s.fileOp)
	}
	clickRole(t, tt, ui.RoleRadio, s.tr("mode.password"))
	if !s.fileEncModeTouched || s.fileEncMode != encModePassword || !tt.HasText(s.tr("hint.mode_password")) {
		t.Fatalf("password mode did not stick: mode=%d touched=%v", s.fileEncMode, s.fileEncModeTouched)
	}
	clickRole(t, tt, ui.RoleRadio, s.tr("mode.pubkey"))
	if s.fileEncMode != encModePubKey || !tt.HasText(s.tr("hint.mode_pubkey")) {
		t.Fatalf("public-key mode did not return: %d", s.fileEncMode)
	}
	s.fileDecryptPass.replace("file-decrypt")
	s.showFileDecPass = true
	clickRole(t, tt, ui.RoleRadio, s.tr("op.decrypt"))
	if s.fileOp != studioOpDecrypt {
		t.Fatalf("file decrypt click stayed on %d", s.fileOp)
	}
	clickRole(t, tt, ui.RoleRadio, s.tr("op.verify"))
	if s.fileOp != studioOpVerify || !s.fileDecryptPass.blank() || s.showFileDecPass {
		t.Fatal("leaving file decrypt kept its passphrase")
	}
	if err := tt.Focus(s.tr("op.verify")); err != nil {
		t.Fatal(err)
	}
	tt.Key(0, ui.KeyEnd)
	if s.fileOp != studioOpMail || !tt.HasText(s.mailText("choose")) {
		t.Fatalf("file End did not open mail: %d", s.fileOp)
	}
	tt.Key(0, ui.KeyHome)
	if s.fileOp != studioOpEncrypt || !tt.HasText(s.tr("label.destination")) {
		t.Fatalf("file Home did not restore encrypt: %d", s.fileOp)
	}
}

func clickRole(t *testing.T, tt *ui.Tester, role ui.AccessRole, name string) {
	t.Helper()
	for _, item := range tt.AccessAll() {
		if item.Role == role && item.Name == name {
			tt.ClickAt(item.Bounds.Center())
			return
		}
	}
	t.Fatalf("missing %v %q", role, name)
}
