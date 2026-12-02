package rnp

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestInspectShapes(t *testing.T) {
	if got := Inspect(nil); got.Class != ClassEmpty {
		t.Fatalf("empty class %v", got.Class)
	}
	if got := Inspect([]byte("   \n")); got.Class != ClassEmpty {
		t.Fatalf("blank class %v", got.Class)
	}
	if got := Inspect([]byte("hello")); got.Class != ClassNotPGP {
		t.Fatalf("text class %v", got.Class)
	}

	lit := literalPacket([]byte("plain-body"))
	if got := Inspect(lit); got.Class != ClassOther || got.Other != OtherLiteral {
		t.Fatalf("literal %+v", got)
	}
	if got := Inspect(ArmorBytes("PGP MESSAGE", lit)); got.Class != ClassOther || got.Other != OtherLiteral {
		t.Fatalf("armored literal %+v", got)
	}
	wrapped := zlibPacket(lit)
	if got := Inspect(ArmorBytes("PGP MESSAGE", wrapped)); got.Class != ClassOther || got.Other != OtherLiteral {
		t.Fatalf("compressed literal %+v", got)
	}

	inline := append(append(newPacket(4, []byte{3, 0}), lit...), newPacket(2, []byte{4, 0})...)
	if got := Inspect(ArmorBytes("PGP MESSAGE", inline)); got.Class != ClassInlineSigned {
		t.Fatalf("inline %+v", got)
	}
	if got := Inspect(ArmorBytes("PGP MESSAGE", zlibPacket(inline))); got.Class != ClassInlineSigned {
		t.Fatalf("compressed inline %+v", got)
	}

	clear := []byte("-----BEGIN PGP SIGNED MESSAGE-----\n\nhello\n-----BEGIN PGP SIGNATURE-----\n\nYQ==\n-----END PGP SIGNATURE-----\n")
	if got := Inspect(clear); got.Class != ClassClearSigned {
		t.Fatalf("clear %+v", got)
	}
	sig := ArmorBytes("PGP SIGNATURE", newPacket(2, []byte{4, 1, 2, 3}))
	if got := Inspect(sig); got.Class != ClassDetached {
		t.Fatalf("detached %+v", got)
	}

	id := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkesk := pkeskV3(id)
	msg := append(append([]byte{}, pkesk...), newPacket(18, []byte{1, 9, 9, 9})...)
	got := Inspect(msg)
	if got.Class != ClassEncrypted || len(got.NamedKeyIDs) != 1 || got.NamedKeyIDs[0] != "0102030405060708" || got.Anonymous != 0 || got.SKESK != 0 {
		t.Fatalf("named %+v", got)
	}
	anon := append(pkeskV3(make([]byte, 8)), newPacket(18, []byte{1, 1})...)
	got = Inspect(anon)
	if got.Class != ClassEncrypted || got.Anonymous != 1 || len(got.NamedKeyIDs) != 0 {
		t.Fatalf("anon %+v", got)
	}
	both := append(append(pkesk, pkeskV3(make([]byte, 8))...), newPacket(3, []byte{4, 1, 2, 3, 4})...)
	both = append(both, newPacket(18, []byte{1, 2})...)
	got = Inspect(both)
	if got.Class != ClassEncrypted || len(got.NamedKeyIDs) != 1 || got.Anonymous != 1 || got.SKESK != 1 {
		t.Fatalf("mixed %+v", got)
	}

	var many []byte
	for i := 0; i < maxDecryptRecips+1; i++ {
		id := []byte{1, 2, 3, 4, 5, 6, 7, byte(i)}
		many = append(many, pkeskV3(id)...)
	}
	many = append(many, newPacket(18, []byte{1})...)
	if got := Inspect(many); got.Class != ClassPending || got.Reason != ReasonOverLimit {
		t.Fatalf("over %+v", got)
	}

	cut := ArmorBytes("PGP MESSAGE", pkeskV3(id))
	cut = cut[:len(cut)/2]
	if got := Inspect(cut); got.Class != ClassPending || got.Reason != ReasonTruncated {
		t.Fatalf("cut armor %+v", got)
	}
	short := []byte{0xC1, 0x20, 3, 1, 2}
	if got := Inspect(short); got.Class != ClassPending {
		t.Fatalf("short packet %+v", got)
	}

	fp := bytes.Repeat([]byte{0xAB}, 20)
	v6 := []byte{6, 7, byte(1 + len(fp)), 4}
	v6 = append(v6, fp...)
	v6 = append(v6, 1, 2, 3, 4)
	got = Inspect(append(newPacket(1, v6), newPacket(18, []byte{1})...))
	if got.Class != ClassEncrypted || len(got.NamedFPs) != 1 || got.NamedFPs[0] != hexUpper(fp) {
		t.Fatalf("v6 %+v", got)
	}
	anon6 := append(newPacket(1, []byte{6, 7, 0, 1, 2, 3}), newPacket(18, []byte{1})...)
	got = Inspect(anon6)
	if got.Class != ClassEncrypted || got.Anonymous != 1 || len(got.NamedFPs) != 0 {
		t.Fatalf("v6 anon %+v", got)
	}
}

func TestDecryptGroupsMatch(t *testing.T) {
	subA := KeySummary{Fingerprint: "aa11", KeyID: "AAAA", CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "None", IsSub: true}
	subB := KeySummary{Fingerprint: "bb11", KeyID: "BBBB", CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "Encrypted", IsLocked: true, IsProtected: true, IsSub: true}
	signOnly := KeySummary{Fingerprint: "cc11", KeyID: "CCCC", CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "GPG-None", IsSub: true}
	a := KeySummary{Fingerprint: "AA", KeyID: "A1", PrimaryUID: "Alpha", IsPrimary: true, Subkeys: []KeySummary{subA}}
	b := KeySummary{Fingerprint: "bb", KeyID: "B1", PrimaryUID: "Beta", IsPrimary: true, CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "None", Subkeys: []KeySummary{subB, signOnly}}
	bare := KeySummary{Fingerprint: "DD", KeyID: "DDDD", IsSub: true, CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "None"}
	groups := DecryptGroups([]KeySummary{a, b, bare, a})
	if len(groups) != 2 {
		t.Fatalf("groups %d", len(groups))
	}
	if groups[0].PrimaryFP != "AA" || len(groups[0].Members) != 1 || groups[0].Members[0].IsSub != true {
		t.Fatalf("group A %+v", groups[0])
	}
	if groups[1].PrimaryFP != "BB" || len(groups[1].Members) != 2 {
		t.Fatalf("group B %+v", groups[1])
	}
	matched := MatchGroups(groups, []string{"bbbb", "0000000000000000"}, nil)
	if len(matched) != 1 || matched[0].PrimaryFP != "BB" {
		t.Fatalf("anon must not add a group, got %+v", matched)
	}
	if _, ok := GroupByFP(groups, "aa"); !ok {
		t.Fatal("missing A")
	}
	if m, ok := groups[1].MemberByFP("bb11"); !ok || m.Fingerprint != "BB11" {
		t.Fatalf("member %+v %v", m, ok)
	}
}

func TestCommitDecryptNoReplace(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	if err := CommitDecrypt(dst, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := CommitDecrypt(dst, []byte("two")); !errors.Is(err, ErrExists) {
		t.Fatalf("second = %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "one" {
		t.Fatalf("overwritten %q", got)
	}
	if err := CommitDecrypt("relative.bin", []byte("x")); !errors.Is(err, ErrRelative) {
		t.Fatalf("relative = %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if len(matches) != 0 {
		t.Fatalf("temp left behind %v", matches)
	}
}

func TestFileSignatureBaseline(t *testing.T) {
	pass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	key, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "File Baseline <baseline@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "in.txt")
	body := []byte("file-body")
	if err := os.WriteFile(src, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mode SignMode
	}{
		{"clear", SignModeCleartext},
		{"inline", SignModeInline},
		{"detached", SignModeDetached},
	}
	for _, tc := range cases {
		out := filepath.Join(dir, tc.name+".pgp")
		if err := s.SignFileWithOpts(ctx, src, out, key.Fingerprint, tc.mode, true, "SHA256"); err != nil {
			t.Fatalf("%s sign: %v", tc.name, err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		got := Inspect(raw)
		wantClass := ClassInlineSigned
		if tc.mode == SignModeCleartext {
			wantClass = ClassClearSigned
		}
		if tc.mode == SignModeDetached {
			wantClass = ClassDetached
		}
		if got.Class != wantClass {
			t.Fatalf("%s inspect %+v", tc.name, got)
		}
		dst := filepath.Join(dir, tc.name+"-dec.txt")
		decErr := s.DecryptFile(ctx, out, dst)
		decRaw, statErr := os.ReadFile(dst)
		// Measured on librnp 0.18.1: DecryptFile writes cleartext with a
		// CRLF added, writes an inline signature's original bytes, and
		// refuses a detached signature without leaving a file. That extract
		// does not check the signature. The studio routes these to Verify.
		switch tc.mode {
		case SignModeDetached:
			if decErr == nil || statErr == nil {
				t.Fatalf("detached decrypt err=%v stat=%v", decErr, statErr)
			}
		case SignModeCleartext:
			want := append(append([]byte{}, body...), '\r', '\n')
			if decErr != nil || statErr != nil || string(decRaw) != string(want) {
				t.Fatalf("clear decrypt err=%v stat=%v got=%q", decErr, statErr, decRaw)
			}
		default:
			if decErr != nil || statErr != nil || string(decRaw) != string(body) {
				t.Fatalf("%s decrypt err=%v stat=%v got=%q", tc.name, decErr, statErr, decRaw)
			}
		}
		if tc.mode == SignModeDetached {
			vr, err := s.VerifyFileWithOpts(ctx, src, out, true)
			if err != nil || !vr.MathValid {
				t.Fatalf("detached verify %v %+v", err, vr)
			}
			continue
		}
		vr, err := s.VerifyFileWithOpts(ctx, out, "", false)
		if err != nil || !vr.MathValid {
			t.Fatalf("%s verify %v %+v", tc.name, err, vr)
		}
	}

	enc := filepath.Join(dir, "enc.pgp")
	if err := s.EncryptFileWithOpts(ctx, src, enc, EncryptOptions{RecipientFprints: []string{key.Fingerprint}, Armor: true}); err != nil {
		t.Fatal(err)
	}
	encRaw, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect(encRaw); got.Class != ClassEncrypted || len(got.NamedKeyIDs) == 0 {
		t.Fatalf("encrypted file inspect %+v", got)
	}
	cut := encRaw[:len(encRaw)/2]
	cutPath := filepath.Join(dir, "cut.pgp")
	if err := os.WriteFile(cutPath, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Inspect(cut); got.Class != ClassPending {
		t.Fatalf("truncated file class %+v", got)
	}
	badDst := filepath.Join(dir, "cut-out.txt")
	if err := s.DecryptFile(ctx, cutPath, badDst); err == nil {
		t.Fatal("truncated decrypt succeeded")
	}
	if _, err := os.Stat(badDst); !os.IsNotExist(err) {
		t.Fatalf("truncated dest stat %v", err)
	}
}

func TestAttemptDecryptPaths(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	alpha, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Alpha <alpha@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Beta <beta@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	gamma, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Gamma <gamma@example.invalid>", Unprotected: false})
	if err != nil {
		t.Fatal(err)
	}
	locked, err := s.AddSubkey(ctx, alpha.Fingerprint, SubkeyGenRequest{Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	groups := DecryptGroups(keys)
	if len(groups) < 3 {
		t.Fatalf("groups %d", len(groups))
	}
	alphaSub := encryptFP(t, alpha)
	betaSub := encryptFP(t, beta)
	plain := "studio-body"

	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	secA, err := s.MailSecretBytes(ctx, alpha.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(secA)
	secB, err := s.MailSecretBytes(ctx, beta.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(secB)

	cipher, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{alphaSub}, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect([]byte(cipher)); got.Class != ClassEncrypted || len(got.NamedKeyIDs) == 0 {
		t.Fatalf("cipher inspect %+v", got)
	}
	okRes := attemptKey(t, lib, []byte(cipher), pub, secA, false, "", nil, true)
	if string(okRes.Plain) != plain {
		t.Fatal("unlocked decrypt mismatch")
	}
	wipe(okRes.Plain)
	if okRes.UsedSym {
		t.Fatal("key decrypt reported a password")
	}
	matched := MatchGroups(groups, Inspect([]byte(cipher)).NamedKeyIDs, nil)
	if len(matched) != 1 || matched[0].PrimaryFP != normalizeFP(alpha.Fingerprint) {
		t.Fatalf("auto match %+v", matched)
	}

	_, err = AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(cipher), Mode: AttemptKey, Public: pub, Secret: secB, TextStrict: true})
	if err != nil && !errors.Is(err, ErrDecryptMismatch) {
		t.Fatalf("wrong key %v", err)
	}
	if err == nil {
		t.Fatal("wrong key decrypted")
	}
	var unlock *UnlockError
	if errors.As(err, &unlock) {
		t.Fatalf("wrong key asked to unlock")
	}

	msgPass := newPass(t)
	sym, err := s.EncryptText(ctx, plain, EncryptOptions{Password: string(msgPass), Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	symIn := Inspect([]byte(sym))
	if symIn.Class != ClassEncrypted || symIn.SKESK < 1 || len(symIn.NamedKeyIDs) != 0 || symIn.Anonymous != 0 {
		t.Fatalf("password inspect %+v", symIn)
	}
	symRes, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(sym), Mode: AttemptPassword, UnlockPass: msgPass})
	if err != nil {
		t.Fatalf("password %v", err)
	}
	if string(symRes.Plain) != plain || !symRes.UsedSym {
		t.Fatal("password result")
	}
	wipe(symRes.Plain)
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(sym), Mode: AttemptPassword, UnlockPass: newPass(t)}); !errors.Is(err, ErrMessagePassword) {
		t.Fatalf("bad message password %v", err)
	}
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(sym), Mode: AttemptKey, Public: pub, Secret: secA, TextStrict: true}); err == nil {
		t.Fatal("key path accepted a password message")
	}

	mixed, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{alphaSub}, Password: string(msgPass), Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	mixIn := Inspect([]byte(mixed))
	if mixIn.Class != ClassEncrypted || mixIn.SKESK < 1 || len(mixIn.NamedKeyIDs) == 0 {
		t.Fatalf("mixed inspect %+v", mixIn)
	}
	mixKey, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(mixed), Mode: AttemptKey, Public: pub, Secret: secA, TextStrict: true})
	if err != nil {
		t.Fatalf("mixed key %v", err)
	}
	if string(mixKey.Plain) != plain || mixKey.UsedSym {
		t.Fatal("mixed key used the password")
	}
	wipe(mixKey.Plain)
	_, err = AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(mixed), Mode: AttemptKey, Public: pub, Secret: secB, TextStrict: true})
	if err == nil || errors.As(err, &unlock) {
		t.Fatalf("mixed wrong key %v", err)
	}
	mixPass, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(mixed), Mode: AttemptPassword, UnlockPass: msgPass})
	if err != nil || !mixPass.UsedSym || string(mixPass.Plain) != plain {
		t.Fatalf("mixed password %v", err)
	}
	wipe(mixPass.Plain)

	onlyLocked, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{locked.Fingerprint}, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(onlyLocked), Mode: AttemptKey, Public: pub, Secret: secA, TextStrict: true})
	if !errors.As(err, &unlock) || normalizeFP(unlock.Fingerprint) != normalizeFP(locked.Fingerprint) {
		t.Fatalf("locked prompt %v", err)
	}
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(onlyLocked), Mode: AttemptKey, Public: pub, Secret: secA, UnlockFP: locked.Fingerprint, UnlockPass: newPass(t), TextStrict: true}); !errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("bad key pass %v", err)
	}
	gotLocked, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(onlyLocked), Mode: AttemptKey, Public: pub, Secret: secA, UnlockFP: locked.Fingerprint, UnlockPass: pass, TextStrict: true})
	if err != nil || string(gotLocked.Plain) != plain {
		t.Fatalf("unlock retry %v", err)
	}
	wipe(gotLocked.Plain)

	bothSubs, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{locked.Fingerprint, alphaSub}, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	bothRes, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(bothSubs), Mode: AttemptKey, Public: pub, Secret: secA, TextStrict: true})
	if err != nil || string(bothRes.Plain) != plain {
		t.Fatalf("sibling success %v", err)
	}
	wipe(bothRes.Plain)

	_ = gamma
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(cipher), Mode: AttemptKey, Public: pub, Secret: secA, TextStrict: true}); err != nil {
		t.Fatalf("unrelated protected key changed the attempt %v", err)
	}

	bin, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{alphaSub, betaSub}, Cipher: "AES256", Armor: false})
	if err != nil {
		t.Fatal(err)
	}
	hidden, ok := zeroPKESKKeyID([]byte(bin), keyIDOf(t, beta))
	if !ok {
		head := []byte(bin)
		if len(head) > 32 {
			head = head[:32]
		}
		t.Fatalf("no beta pkesk id=%s head=%q packets=%s", keyIDOf(t, beta), head, packetIDs([]byte(bin)))
	}
	hid := Inspect(hidden)
	if hid.Class != ClassEncrypted || hid.Anonymous < 1 {
		t.Fatalf("hidden inspect %+v", hid)
	}
	auto := MatchGroups(groups, hid.NamedKeyIDs, hid.NamedFPs)
	for _, g := range auto {
		if g.PrimaryFP == normalizeFP(beta.Fingerprint) {
			t.Fatal("anonymous recipient became an automatic candidate")
		}
	}
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: hidden, Mode: AttemptKey, Public: pub, Secret: secB, AllowHidden: false, TextStrict: true}); err == nil {
		t.Fatal("hidden recipient decrypted without the flag")
	}
	hidRes, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: hidden, Mode: AttemptKey, Public: pub, Secret: secB, AllowHidden: true, TextStrict: true})
	if err != nil || string(hidRes.Plain) != plain {
		t.Fatalf("hidden %v", err)
	}
	wipe(hidRes.Plain)

	damaged := append([]byte(nil), []byte(cipher)...)
	damaged[len(damaged)-8] ^= 0x5A
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: damaged, Mode: AttemptKey, Public: pub, Secret: secA, TextStrict: true}); err == nil {
		t.Fatal("damaged ciphertext decrypted")
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := AttemptDecrypt(stop, lib, AttemptRequest{Data: []byte(cipher), Mode: AttemptKey, Public: pub, Secret: secA}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}

	clear, err := s.SignText(ctx, plain, alpha.Fingerprint, SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect([]byte(clear)); got.Class != ClassClearSigned {
		t.Fatalf("live clear %+v", got)
	}
	inline, err := s.SignText(ctx, plain, alpha.Fingerprint, SignModeInline, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect([]byte(inline)); got.Class != ClassInlineSigned {
		t.Fatalf("live inline %+v", got)
	}
	vr, extracted, err := s.VerifyInline(ctx, []byte(inline))
	if err != nil || !vr.MathValid || string(extracted) != plain {
		t.Fatalf("verify inline %v math=%v", err, vr.MathValid)
	}
	wipe(extracted)
	det, err := s.SignText(ctx, plain, alpha.Fingerprint, SignModeDetached, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect([]byte(det)); got.Class != ClassDetached {
		t.Fatalf("live detached %+v", got)
	}
	signed, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{betaSub}, SignerFprint: alpha.Fingerprint, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect([]byte(signed)); got.Class != ClassEncrypted {
		t.Fatalf("signed cipher %+v", got)
	}
	strict, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(signed), Mode: AttemptKey, Public: pub, Secret: secB, TextStrict: true})
	if err != nil || string(strict.Plain) != plain || strict.SigCount == 0 {
		t.Fatalf("signed decrypt %v sigs=%d", err, strict.SigCount)
	}
	wipe(strict.Plain)
	loose, err := AttemptDecrypt(ctx, lib, AttemptRequest{Data: []byte(signed), Mode: AttemptKey, Secret: secB, TextStrict: false})
	if err != nil || string(loose.Plain) != plain {
		t.Fatalf("file-style signed decrypt %v", err)
	}
	if loose.Verify.MathValid {
		t.Fatal("file-style decrypt trusted a signature without the signer public key")
	}
	wipe(loose.Plain)
}

func attemptKey(t *testing.T, lib string, data, pub, sec []byte, hidden bool, fp string, pass []byte, strict bool) AttemptResult {
	t.Helper()
	res, err := AttemptDecrypt(context.Background(), lib, AttemptRequest{
		Data: data, Mode: AttemptKey, Public: pub, Secret: sec,
		AllowHidden: hidden, UnlockFP: fp, UnlockPass: pass, TextStrict: strict,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func encryptFP(t *testing.T, key KeySummary) string {
	t.Helper()
	for _, sub := range key.Subkeys {
		if sub.CanEncrypt && sub.Fingerprint != "" {
			return sub.Fingerprint
		}
	}
	if key.CanEncrypt {
		return key.Fingerprint
	}
	t.Fatal("no encrypt key")
	return ""
}

func keyIDOf(t *testing.T, key KeySummary) string {
	t.Helper()
	for _, sub := range key.Subkeys {
		if sub.CanEncrypt && sub.KeyID != "" {
			return sub.KeyID
		}
	}
	t.Fatal("no key id")
	return ""
}

func packetIDs(msg []byte) string {
	msg = signaturePackets(msg)
	var b strings.Builder
	end := 0
	for n := 0; n < 8 && end < len(msg); n++ {
		hdr, body, stop, ok := packetFrame(msg, end)
		if !ok || stop || hdr <= 0 || body < 0 || hdr > len(msg)-end-body {
			fmtPacketStop(&b, end, ok, stop)
			break
		}
		tag := packetTag(msg[end])
		b.WriteString(strconv.Itoa(tag))
		if tag == 1 && body >= 10 {
			b.WriteByte(':')
			b.WriteString(hexUpper(msg[end+hdr+1 : end+hdr+9]))
			b.WriteByte('@')
			b.WriteByte(msg[end+hdr])
		}
		b.WriteByte(' ')
		end += hdr + body
	}
	return b.String()
}

func fmtPacketStop(b *strings.Builder, end int, ok, stop bool) {
	b.WriteString("stop=")
	if stop {
		b.WriteString("1")
	} else {
		b.WriteString("0")
	}
	b.WriteString(" ok=")
	if ok {
		b.WriteString("1")
	} else {
		b.WriteString("0")
	}
	b.WriteString(" at=")
	b.WriteString(strconv.Itoa(end))
}

func signaturePackets(msg []byte) []byte {
	if armoredPrefix(msg) {
		if raw := dearmorPrefix(msg, inspectBinLimit); len(raw) > 0 {
			return raw
		}
	}
	return msg
}

func zeroPKESKKeyID(msg []byte, keyID string) ([]byte, bool) {
	want := normalizeFP(keyID)
	raw := signaturePackets(msg)
	out := append([]byte(nil), raw...)
	if &raw[0] != &msg[0] && len(raw) > 0 {
		wipe(raw)
	}
	end := 0
	found := false
	for end < len(out) {
		hdr, body, stop, ok := packetFrame(out, end)
		if !ok || stop || hdr <= 0 {
			break
		}
		if packetTag(out[end]) == 1 && body >= 10 && out[end+hdr] == 3 {
			id := hexUpper(out[end+hdr+1 : end+hdr+9])
			if id == want {
				for i := 0; i < 8; i++ {
					out[end+hdr+1+i] = 0
				}
				found = true
				break
			}
		}
		if body < 0 || hdr > len(out)-end-body {
			break
		}
		end += hdr + body
	}
	return out, found
}

func newPacket(tag int, body []byte) []byte {
	n := len(body)
	var hdr []byte
	switch {
	case n < 192:
		hdr = []byte{0xC0 | byte(tag), byte(n)}
	case n < 8384:
		n -= 192
		hdr = []byte{0xC0 | byte(tag), byte(192 + (n >> 8)), byte(n)}
	default:
		hdr = []byte{0xC0 | byte(tag), 255, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(hdr, body...)
}

func literalPacket(data []byte) []byte {
	body := []byte{'b', 0, 0, 0, 0, 0}
	body = append(body, data...)
	return newPacket(11, body)
}

func zlibPacket(inner []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, _ = w.Write(inner)
	_ = w.Close()
	body := append([]byte{2}, buf.Bytes()...)
	return newPacket(8, body)
}

func pkeskV3(keyID []byte) []byte {
	body := []byte{3}
	id := make([]byte, 8)
	copy(id, keyID)
	body = append(body, id...)
	body = append(body, 7)
	body = append(body, bytes.Repeat([]byte{0x11}, 16)...)
	return newPacket(1, body)
}

func TestPassPolicyDoesNotChangeLegacy(t *testing.T) {
	pass := newPass(t)
	s := openSession(t, pass)
	if err := s.RequestPassword(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassPolicy(PassPolicyObserve, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPassword(context.Background()); err == nil {
		t.Fatal("observe supplied a passphrase")
	}
	if err := s.SetPassPolicy(PassPolicyLegacy, nil, pass); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPassword(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s.ProbePass().AskedFP, " ") {
		t.Fatal("fingerprint kept spaces")
	}
}
