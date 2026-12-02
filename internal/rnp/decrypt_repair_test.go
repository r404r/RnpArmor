package rnp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRevokedEncryptSubkeyStillDecrypts(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	primary, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Revoked <revoked@example.invalid>", Unprotected: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	enc := repairEncryptSub(t, repairPrimary(t, before, primary.Fingerprint))
	plain := "historical-body"
	cipher, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{enc.Fingerprint}, Cipher: "AES256", Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeKey(ctx, enc.Fingerprint, "retired", "synthetic"); err != nil {
		t.Fatal(err)
	}
	after, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := repairEncryptSub(t, repairPrimary(t, after, primary.Fingerprint))
	if !rev.IsRevoked || rev.KeyMaterialValid || !rev.HasSecret || !rev.CanEncrypt {
		t.Fatalf("revoked material valid=%v revoked=%v secret=%v encrypt=%v",
			rev.KeyMaterialValid, rev.IsRevoked, rev.HasSecret, rev.CanEncrypt)
	}
	if rev.UsableSecret() {
		t.Fatal("revocation still counts as a usable secret")
	}
	groups := DecryptGroups(after)
	g, ok := GroupByFP(groups, primary.Fingerprint)
	if !ok {
		t.Fatal("revoked encrypt secret dropped the group")
	}
	m, ok := g.MemberByFP(rev.Fingerprint)
	if !ok || !m.Revoked {
		t.Fatal("revoked fingerprint was not listed")
	}
	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	sec, err := s.MailSecretBytes(ctx, primary.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(sec)
	res, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(cipher), Mode: AttemptKey, Public: pub, Secret: sec,
		UnlockFP: rev.Fingerprint, UnlockPass: pass, TextStrict: true,
	})
	if err != nil || string(res.Plain) != plain {
		t.Fatalf("historical decrypt %v", err)
	}
	wipe(res.Plain)
}

func TestHiddenTwoSubkeysEachOrder(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	primary, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Hidden <hidden@example.invalid>", Unprotected: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSubkey(ctx, primary.Fingerprint, SubkeyGenRequest{
		Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false,
	}); err != nil {
		t.Fatal(err)
	}
	outsider, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Outsider <outsider@example.invalid>", Unprotected: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	group := repairPrimary(t, keys, primary.Fingerprint)
	var enc []KeySummary
	for _, sub := range group.Subkeys {
		if sub.CanEncrypt && sub.HasSecret {
			enc = append(enc, sub)
		}
	}
	if len(enc) < 2 {
		t.Fatalf("encrypt subkeys %d", len(enc))
	}
	first, second := enc[0], enc[1]
	other := repairEncryptSub(t, repairPrimary(t, keys, outsider.Fingerprint))
	plain := "hidden-two"
	cipher, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{first.Fingerprint, second.Fingerprint},
		Cipher:           "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(cipher)
	hidden := append([]byte(nil), raw...)
	for _, sub := range enc {
		next, ok := zeroPKESKKeyID(hidden, sub.KeyID)
		if !ok {
			t.Fatal("could not hide a recipient")
		}
		hidden = next
	}
	insp := Inspect(hidden)
	if insp.Class != ClassEncrypted || insp.Anonymous != 2 || len(insp.NamedKeyIDs) != 0 || len(insp.NamedFPs) != 0 {
		t.Fatalf("hidden class=%v anon=%d named=%d", insp.Class, insp.Anonymous, len(insp.NamedKeyIDs)+len(insp.NamedFPs))
	}
	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	secAll, err := s.MailSecretBytes(ctx, primary.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(secAll)
	secFirst, err := s.MailSecretOne(ctx, first.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(secFirst)
	secSecond, err := s.MailSecretOne(ctx, second.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(secSecond)
	secOther, err := s.MailSecretOne(ctx, other.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(secOther)
	swapped := swapLeadingPKESK(t, hidden)
	cases := []struct {
		name string
		data []byte
		sec  []byte
		fp   string
	}{
		{"all-second", hidden, secAll, second.Fingerprint},
		{"all-first", hidden, secAll, first.Fingerprint},
		{"one-second", hidden, secSecond, second.Fingerprint},
		{"one-first", hidden, secFirst, first.Fingerprint},
		{"named-second", raw, secSecond, second.Fingerprint},
		{"named-first", raw, secFirst, first.Fingerprint},
		{"swapped-second", swapped, secSecond, second.Fingerprint},
		{"swapped-first", swapped, secFirst, first.Fingerprint},
	}
	for _, tc := range cases {
		res, err := AttemptDecrypt(ctx, lib, AttemptRequest{
			Data: tc.data, Mode: AttemptKey, Public: pub, Secret: tc.sec,
			AllowHidden: true, UnlockFP: tc.fp, UnlockPass: pass, TextStrict: true,
		})
		if err != nil || string(res.Plain) != plain {
			t.Fatalf("%s %v", tc.name, err)
		}
		wipe(res.Plain)
	}
	wrong := newPass(t)
	bad, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: hidden, Mode: AttemptKey, Public: pub, Secret: secSecond,
		AllowHidden: true, UnlockFP: second.Fingerprint, UnlockPass: wrong, TextStrict: true,
	})
	if !errors.Is(err, ErrBadKeyPass) || len(bad.Plain) != 0 {
		t.Fatalf("wrong passphrase %v", err)
	}
	miss, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: hidden, Mode: AttemptKey, Public: pub, Secret: secOther,
		AllowHidden: true, UnlockFP: other.Fingerprint, UnlockPass: pass, TextStrict: true,
	})
	if err == nil || len(miss.Plain) != 0 || errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("non-recipient %v", err)
	}
	if !errors.Is(err, ErrDecryptMismatch) && !errors.Is(err, ErrDecryptUndetermined) {
		t.Fatalf("non-recipient class %v", err)
	}
	only, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{first.Fingerprint}, Cipher: "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	onlyHidden, ok := zeroPKESKKeyID([]byte(only), first.KeyID)
	if !ok {
		t.Fatal("could not hide the only recipient")
	}
	wrongSub, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: onlyHidden, Mode: AttemptKey, Public: pub, Secret: secSecond,
		AllowHidden: true, UnlockFP: second.Fingerprint, UnlockPass: pass, TextStrict: true,
	})
	if err == nil || len(wrongSub.Plain) != 0 || errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("wrong subkey %v", err)
	}
	damaged := flipSeipd(t, hidden)
	dmg, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: damaged, Mode: AttemptKey, Public: pub, Secret: secFirst,
		AllowHidden: true, UnlockFP: first.Fingerprint, UnlockPass: pass, TextStrict: true,
	})
	if err == nil || len(dmg.Plain) != 0 || !errors.Is(err, ErrDecryptIntegrity) || errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("damaged hidden ciphertext %v", err)
	}
}

func TestOutsiderAnonymousThenUnlockedSubkey(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	selected, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Selected <selected@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSubkey(ctx, selected.Fingerprint, SubkeyGenRequest{
		Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false,
	}); err != nil {
		t.Fatal(err)
	}
	outsider, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Outsider <outsider@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	group := repairPrimary(t, keys, selected.Fingerprint)
	var unlocked KeySummary
	locked := 0
	for _, sub := range group.Subkeys {
		if !sub.CanEncrypt || !sub.HasSecret {
			continue
		}
		if sub.SecretProtection == "None" && unlocked.Fingerprint == "" {
			unlocked = sub
			continue
		}
		locked++
	}
	if unlocked.Fingerprint == "" || locked == 0 {
		t.Fatalf("unlocked=%q locked=%d", unlocked.Fingerprint, locked)
	}
	other := repairEncryptSub(t, repairPrimary(t, keys, outsider.Fingerprint))
	plain := "outsider-then-unlocked"
	cipher, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{other.Fingerprint, unlocked.Fingerprint},
		Cipher:           "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	hidden, ok := zeroPKESKKeyID([]byte(cipher), other.KeyID)
	if !ok {
		t.Fatal("could not hide the outsider")
	}
	insp := Inspect(hidden)
	if insp.Anonymous < 1 || len(insp.NamedKeyIDs)+len(insp.NamedFPs) < 1 {
		t.Fatalf("mixed recipients %+v", insp)
	}
	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	sec, err := s.MailSecretBytes(ctx, selected.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(sec)
	orders := [][]byte{hidden, swapLeadingPKESK(t, hidden)}
	for i, data := range orders {
		res, err := AttemptDecrypt(ctx, lib, AttemptRequest{
			Data: data, Mode: AttemptKey, Public: pub, Secret: sec,
			AllowHidden: true, TextStrict: true,
		})
		if err != nil || string(res.Plain) != plain {
			t.Fatalf("order %d %v", i, err)
		}
		wipe(res.Plain)
	}
}

func TestExtractAndPasswordVerifyUsePublic(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	key, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Extract <extract@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	plain := "extract-body"
	clear, err := s.SignText(ctx, plain, key.Fingerprint, SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	inline, err := s.SignText(ctx, plain, key.Fingerprint, SignModeInline, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	detached, err := s.SignText(ctx, plain, key.Fingerprint, SignModeDetached, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	bare := openOptional(t, lib, nil)
	if _, err := bare.ExtractLiteral(ctx, []byte(clear)); err == nil {
		t.Fatal("clear extract succeeded without the signer public key")
	}
	if _, err := bare.ExtractLiteral(ctx, []byte(inline)); err == nil {
		t.Fatal("inline extract succeeded without the signer public key")
	}
	if plain, err := bare.ExtractLiteral(ctx, []byte(detached)); err == nil || len(plain) != 0 {
		t.Fatal("detached extract returned bytes")
	}
	withPub := openOptional(t, lib, nil)
	if _, err := withPub.ImportKeys(ctx, pub); err != nil {
		t.Fatal(err)
	}
	got, err := withPub.ExtractLiteral(ctx, []byte(clear))
	if err != nil || len(got) == 0 {
		t.Fatalf("clear extract with public %v", err)
	}
	wipe(got)
	got, err = withPub.ExtractLiteral(ctx, []byte(inline))
	if err != nil || string(got) != plain {
		t.Fatalf("inline extract with public %v", err)
	}
	wipe(got)
	ws := t.TempDir()
	if err := s.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	disk := openOptional(t, lib, nil)
	if err := disk.LoadFrom(ctx, ws); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(ws, "clear.txt")
	src := filepath.Join(ws, "clear.asc")
	if err := os.WriteFile(src, []byte(clear), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := disk.DecryptFile(ctx, src, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatal(err)
	}
	msg := newPass(t)
	signed := encryptSignedSample(t, s, []byte(plain), string(msg), "OCB", key.Fingerprint, "", false, false)
	loose, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: signed, Mode: AttemptPassword, Public: pub, UnlockPass: msg, TextStrict: false,
	})
	if err != nil || string(loose.Plain) != plain || !loose.Verify.MathValid {
		t.Fatalf("password file with signer %v math=%v", err, loose.Verify.MathValid)
	}
	wipe(loose.Plain)
	missing, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: signed, Mode: AttemptPassword, UnlockPass: msg, TextStrict: false,
	})
	if err != nil || string(missing.Plain) != plain || missing.Verify.MathValid || missing.Verify.Status != 0x12000005 {
		t.Fatalf("missing signer %v status=%#x math=%v", err, missing.Verify.Status, missing.Verify.MathValid)
	}
	wipe(missing.Plain)
	strict, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: signed, Mode: AttemptPassword, UnlockPass: msg, TextStrict: true,
	})
	if err == nil || len(strict.Plain) != 0 {
		t.Fatal("text strict kept plaintext without the signer")
	}
}

func repairPrimary(t *testing.T, keys []KeySummary, fp string) KeySummary {
	t.Helper()
	for _, k := range keys {
		if normalizeFP(k.Fingerprint) == normalizeFP(fp) {
			return k
		}
	}
	t.Fatal("primary missing")
	return KeySummary{}
}

func repairEncryptSub(t *testing.T, key KeySummary) KeySummary {
	t.Helper()
	for _, sub := range key.Subkeys {
		if sub.CanEncrypt && sub.HasSecret && sub.Fingerprint != "" {
			return sub
		}
	}
	if key.CanEncrypt && key.HasSecret {
		return key
	}
	t.Fatal("no encrypt secret")
	return KeySummary{}
}

func swapLeadingPKESK(t *testing.T, msg []byte) []byte {
	t.Helper()
	var spans [][2]int
	end := 0
	for end < len(msg) {
		hdr, body, stop, ok := packetFrame(msg, end)
		if !ok || stop || hdr <= 0 || body < 0 || end+hdr+body > len(msg) {
			break
		}
		if packetTag(msg[end]) != 1 {
			break
		}
		spans = append(spans, [2]int{end, end + hdr + body})
		end += hdr + body
	}
	if len(spans) < 2 {
		t.Fatalf("pkesk count %d", len(spans))
	}
	out := append([]byte{}, msg[spans[1][0]:spans[1][1]]...)
	out = append(out, msg[spans[0][0]:spans[0][1]]...)
	return append(out, msg[end:]...)
}
