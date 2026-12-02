package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// TestDecryptPassphraseAttributionUsesSubmit checks the real submit path.
// The correct passphrase of a key that is not a recipient asks for another
// key. It does not reopen the passphrase prompt. A wrong passphrase of the
// real recipient only clears and allows a retry. A file writes nothing.
func TestDecryptPassphraseAttributionUsesSubmit(t *testing.T) {
	if strings.TrimSpace(os.Getenv("RNPARMOR_LIBRNP")) == "" {
		t.Skip("RNPARMOR_LIBRNP is not set")
	}
	lib := testLib(t)
	pass := syntheticFieldPass(t)
	sess, err := rnp.Open(lib, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	ctx := context.Background()
	alpha, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: "Alpha <alpha@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: "Beta <beta@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddSubkey(ctx, alpha.Fingerprint, rnp.SubkeyGenRequest{
		Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddSubkey(ctx, beta.Fingerprint, rnp.SubkeyGenRequest{
		Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false,
	}); err != nil {
		t.Fatal(err)
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, alphaLocked := encryptSubsOf(t, keys, alpha.Fingerprint)
	_, betaLocked := encryptSubsOf(t, keys, beta.Fingerprint)
	if len(alphaLocked) == 0 || len(betaLocked) == 0 {
		t.Fatal("protected encrypt subkeys missing")
	}
	ws := t.TempDir()
	if err := sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	plain := "synthetic-body"
	mixed, err := sess.EncryptText(ctx, plain, rnp.EncryptOptions{
		RecipientFprints: []string{alphaLocked[0].Fingerprint},
		Password:         string(pass), Cipher: "AES256", Armor: false,
		SignerFprint: alpha.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	hidden, ok := hideOuterPKESK(dearmorMessage([]byte(mixed)), alphaLocked[0].KeyID)
	if !ok {
		t.Fatal("could not hide the recipient")
	}
	named, err := sess.EncryptText(ctx, plain, rnp.EncryptOptions{
		RecipientFprints: []string{alphaLocked[0].Fingerprint},
		Cipher:           "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	anonOnly, ok := hideOuterPKESK(dearmorMessage([]byte(named)), alphaLocked[0].KeyID)
	if !ok {
		t.Fatal("could not hide the named recipient")
	}

	check := func(t *testing.T, data []byte, chosen string, keyPass []byte, wantPlain bool, wantBad bool) {
		t.Helper()
		s := &uiState{
			libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN),
			statusKey: "status.ready", textDecryptInput: string(data),
		}
		s.syncTextDecrypt()
		s.textDec.mode = decModeSpecify
		s.textDec.chosenFP = chosen
		s.textDec.method = decMethodPrivate
		s.submitDecrypt(false, decActDecrypt)
		if !s.textDec.unlock || s.textDec.unlockBad || s.textOutput != "" {
			t.Fatalf("first submit unlock=%v bad=%v out=%d err=%s", s.textDec.unlock, s.textDec.unlockBad, len(s.textOutput), s.textFormErr)
		}
		s.textDec.unlockPass.replace(string(keyPass))
		s.submitDecrypt(false, decActDecrypt)
		if wantPlain {
			if s.textOutput != plain || s.textDec.result.kind != "key" || s.textDec.unlock || s.textDec.unlockBad {
				t.Fatalf("recipient result kind=%s unlock=%v out=%d err=%s", s.textDec.result.kind, s.textDec.unlock, len(s.textOutput), s.textFormErr)
			}
			return
		}
		if s.textOutput != "" || s.textDec.result.kind != "" || s.textDec.unlock || s.textDec.unlockBad {
			t.Fatalf("non-recipient reopened unlock=%v bad=%v kind=%s out=%d err=%s", s.textDec.unlock, s.textDec.unlockBad, s.textDec.result.kind, len(s.textOutput), s.textFormErr)
		}
		if s.textFormErr != s.tr("note.decrypt_mismatch") && s.textFormErr != s.tr("note.decrypt_undetermined") {
			t.Fatalf("form %q", s.textFormErr)
		}
		if wantBad {
			t.Fatal("wrong-key case was marked as a passphrase retry")
		}
	}
	check(t, hidden, strings.ToUpper(beta.Fingerprint), pass, false, false)
	check(t, hidden, strings.ToUpper(alpha.Fingerprint), pass, true, false)
	check(t, anonOnly, strings.ToUpper(beta.Fingerprint), pass, false, false)
	check(t, anonOnly, strings.ToUpper(alpha.Fingerprint), pass, true, false)

	wrong := syntheticFieldPass(t)
	s := &uiState{
		libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN),
		statusKey: "status.ready", textDecryptInput: string(anonOnly),
	}
	s.syncTextDecrypt()
	s.textDec.mode = decModeSpecify
	s.textDec.chosenFP = strings.ToUpper(alpha.Fingerprint)
	s.textDec.method = decMethodPrivate
	s.submitDecrypt(false, decActDecrypt)
	if !s.textDec.unlock || s.textOutput != "" {
		t.Fatal("wrong-passphrase setup did not ask")
	}
	s.textDec.unlockPass.replace(string(wrong))
	s.submitDecrypt(false, decActDecrypt)
	if !s.textDec.unlock || !s.textDec.unlockBad || s.textOutput != "" || !s.textDec.unlockPass.blank() {
		t.Fatalf("wrong passphrase unlock=%v bad=%v blank=%v out=%d", s.textDec.unlock, s.textDec.unlockBad, s.textDec.unlockPass.blank(), len(s.textOutput))
	}

	namedUI := &uiState{
		libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN),
		statusKey: "status.ready", textDecryptInput: named,
	}
	namedUI.syncTextDecrypt()
	namedUI.textDec.mode = decModeSpecify
	namedUI.textDec.chosenFP = strings.ToUpper(beta.Fingerprint)
	if namedUI.decryptCanRun(false) {
		t.Fatal("named mismatch was still runnable")
	}
	namedUI.submitDecrypt(false, decActDecrypt)
	if namedUI.textDec.unlock || namedUI.textOutput != "" {
		t.Fatal("named mismatch asked for a passphrase")
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(src, hidden, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(hidden)
	fileUI := &uiState{
		libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN),
		statusKey: "status.ready", fileSrc: src, fileDst: dst, fileOp: studioOpDecrypt,
	}
	fileUI.syncFileDecrypt()
	waitDecryptReady(t, fileUI, true)
	fileUI.fileDec.mode = decModeSpecify
	fileUI.fileDec.chosenFP = strings.ToUpper(beta.Fingerprint)
	fileUI.fileDec.method = decMethodPrivate
	fileUI.submitDecrypt(true, decActDecrypt)
	if !fileUI.fileDec.unlock {
		t.Fatal("file decrypt did not ask")
	}
	fileUI.fileDec.unlockPass.replace(string(pass))
	fileUI.submitDecrypt(true, decActDecrypt)
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("wrong group wrote a destination")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if len(matches) != 0 || fileUI.fileOutput != "" || fileUI.fileDec.unlock || fileUI.fileDec.result.kind != "" {
		t.Fatalf("file leftover %v out=%q unlock=%v", matches, fileUI.fileOutput, fileUI.fileDec.unlock)
	}
	body, err := os.ReadFile(src)
	if err != nil || sha256.Sum256(body) != sum {
		t.Fatal("source digest changed")
	}
}

// hideOuterPKESK clears one v3 key id. A password packet or a marker may
// sit before that public-key packet, so those tags are skipped.
func hideOuterPKESK(msg []byte, keyID string) ([]byte, bool) {
	want := strings.ToUpper(strings.TrimSpace(keyID))
	out := append([]byte(nil), msg...)
	end := 0
	for end < len(out) {
		hdr, body, ok := testPacketFrame(out, end)
		if !ok || hdr <= 0 || body < 0 || end+hdr+body > len(out) {
			break
		}
		tag := testPacketTag(out[end])
		if tag == 3 || tag == 10 {
			end += hdr + body
			continue
		}
		if tag != 1 {
			break
		}
		if body >= 9 && out[end+hdr] == 3 {
			id := strings.ToUpper(hex.EncodeToString(out[end+hdr+1 : end+hdr+9]))
			if id == want {
				for i := 0; i < 8; i++ {
					out[end+hdr+1+i] = 0
				}
				return out, true
			}
		}
		end += hdr + body
	}
	return out, false
}
