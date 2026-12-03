package rnp

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

	// RFC 9580 §5.1.2 field order, built by hand: version, size of
	// (key version || fingerprint), those bytes, then the algorithm.
	fp := bytes.Repeat([]byte{0xAB}, 32)
	v6 := []byte{6, byte(1 + len(fp)), 6}
	v6 = append(v6, fp...)
	v6 = append(v6, 25, 1, 2, 3)
	got = Inspect(append(newPacket(1, v6), newPacket(18, []byte{1})...))
	if got.Class != ClassEncrypted || len(got.NamedFPs) != 1 || got.NamedFPs[0] != hexUpper(fp) {
		t.Fatalf("v6 %+v", got)
	}
	anon6 := append(newPacket(1, []byte{6, 0, 25, 1, 2, 3}), newPacket(18, []byte{1})...)
	got = Inspect(anon6)
	if got.Class != ClassEncrypted || got.Anonymous != 1 || len(got.NamedFPs) != 0 {
		t.Fatalf("v6 anon %+v", got)
	}
}

func TestDecryptGroupsMatch(t *testing.T) {
	subA := KeySummary{Fingerprint: "aa11", KeyID: "AAAA", CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "None", IsSub: true}
	subB := KeySummary{Fingerprint: "bb11", KeyID: "BBBB", CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "Encrypted", IsLocked: true, IsProtected: true, IsSub: true}
	signOnly := KeySummary{Fingerprint: "cc11", KeyID: "CCCC", CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "GPG-None", IsSub: true}
	revoked := KeySummary{Fingerprint: "ee11", KeyID: "EEEE", CanEncrypt: true, HasSecret: true, KeyMaterialValid: false, SecretProtection: "Encrypted", IsLocked: true, IsProtected: true, IsSub: true, IsRevoked: true}
	a := KeySummary{Fingerprint: "AA", KeyID: "A1", PrimaryUID: "Alpha", IsPrimary: true, Subkeys: []KeySummary{subA}}
	b := KeySummary{Fingerprint: "bb", KeyID: "B1", PrimaryUID: "Beta", IsPrimary: true, CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "None", Subkeys: []KeySummary{subB, signOnly, revoked}}
	bare := KeySummary{Fingerprint: "DD", KeyID: "DDDD", IsSub: true, CanEncrypt: true, HasSecret: true, KeyMaterialValid: true, SecretProtection: "None"}
	groups := DecryptGroups([]KeySummary{a, b, bare, a})
	if len(groups) != 2 {
		t.Fatalf("groups %d", len(groups))
	}
	if groups[0].PrimaryFP != "AA" || len(groups[0].Members) != 1 || groups[0].Members[0].IsSub != true {
		t.Fatalf("group A %+v", groups[0])
	}
	if groups[1].PrimaryFP != "BB" || len(groups[1].Members) != 3 {
		t.Fatalf("group B %+v", groups[1])
	}
	if m, ok := groups[1].MemberByFP("ee11"); !ok || !m.Revoked {
		t.Fatalf("revoked decrypt secret %+v %v", m, ok)
	}
	if (KeySummary{HasSecret: true, KeyMaterialValid: true, SecretProtection: "Encrypted", IsRevoked: true}).UsableSecret() {
		t.Fatal("revocation changed UsableSecret")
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

func TestPublishDecryptRefusesDestCreatedAfterStage(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	st, err := StageDecrypt(dst, []byte("plain-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("keep-me!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = st.Publish()
	if !errors.Is(err, ErrExists) {
		st.Abort()
		t.Fatalf("publish = %v", err)
	}
	got, rerr := os.ReadFile(dst)
	if rerr != nil || string(got) != "keep-me!!" {
		t.Fatalf("destination changed %q %v", got, rerr)
	}
	st.Abort()
	matches, _ := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if len(matches) != 0 {
		t.Fatalf("temp left %v", matches)
	}
}

func TestStageAbortAfterDirectoryRename(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "dest")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.bin")
	st, err := StageDecrypt(dst, []byte("staged-plain"))
	if err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if len(matches) != 1 {
		st.Abort()
		t.Fatalf("staged names %v", matches)
	}
	leaf := filepath.Base(matches[0])
	renamed := filepath.Join(parent, "renamed")
	if err := os.Rename(dir, renamed); err != nil {
		// Windows can deny a directory rename while the staged file is open.
		// In that case abort must still delete the file and release the handles.
		if runtime.GOOS != "windows" || !errors.Is(err, os.ErrPermission) {
			st.Abort()
			t.Fatal(err)
		}
		if err := st.Abort(); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(dir, renamed); err != nil {
			t.Fatalf("rename after abort: %v", err)
		}
		entries, err := os.ReadDir(renamed)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("unexpected files after abort: %v", entries)
		}
		return
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		st.Abort()
		t.Fatal(err)
	}
	unrelated := filepath.Join(dir, leaf)
	if err := os.WriteFile(unrelated, []byte("keep-unrelated"), 0o600); err != nil {
		st.Abort()
		t.Fatal(err)
	}
	if err := st.Abort(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(unrelated)
	if err != nil || string(got) != "keep-unrelated" {
		t.Fatalf("replacement file %q %v", got, err)
	}
	entries, err := os.ReadDir(renamed)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rnparmor-") {
			t.Fatalf("staged plaintext left in renamed directory: %s", e.Name())
		}
	}
}

func TestInspectPartialAndV6Sample(t *testing.T) {
	one := newPacket(4, []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	sig := newPacket(2, []byte{4, 1, 2, 3})
	body := bytes.Repeat([]byte{0x61}, 32769)
	raw := append(append(one, partialPacket(11, body, 32768)...), sig...)
	if got := Inspect(raw); got.Class != ClassInlineSigned {
		t.Fatalf("partial 32769 %+v", got)
	}
	wide := bytes.Repeat([]byte{0x62}, 300003)
	raw = append(append(one, newPacket(11, wide)...), sig...)
	if got := Inspect(raw); got.Class != ClassInlineSigned {
		t.Fatalf("literal 300003 %+v", got)
	}
	const sample = "-----BEGIN PGP MESSAGE-----\n" +
		"\n" +
		"wV0GIQYSyD8ecG9jCP4VGkF3Q6HwM3kOk+mXhIjR2zeNqZMIhRmHzxjV8bU/gXzO\n" +
		"WgBM85PMiVi93AZfJfhK9QmxfdNnZBjeo1VDeVZheQHgaVf7yopqR6W1FT6NOrfS\n" +
		"aQIHAgZhZBZTW+CwcW1g4FKlbExAf56zaw76/prQoN+bAzxpohup69LA7JW/Vp0l\n" +
		"yZnuSj3hcFj0DfqLTGgr4/u717J+sPWbtQBfgMfG9AOIwwrUBqsFE9zW+f1zdlYo\n" +
		"bhF30A+IitsxxA==\n" +
		"-----END PGP MESSAGE-----\n"
	got := Inspect([]byte(sample))
	const fp = "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885"
	if got.Class != ClassEncrypted || len(got.NamedFPs) != 1 || got.NamedFPs[0] != fp {
		t.Fatalf("rfc sample %+v", got)
	}
}

func partialPacket(tag int, body []byte, chunk int) []byte {
	out := []byte{0xC0 | byte(tag)}
	for len(body) >= chunk {
		shift := 0
		for n := chunk; n > 1; n >>= 1 {
			shift++
		}
		out = append(out, byte(224+shift))
		out = append(out, body[:chunk]...)
		body = body[chunk:]
	}
	out = append(out, byte(len(body)))
	return append(out, body...)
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

func TestTextSignatureMatchesDecryptText(t *testing.T) {
	lib := libPath(t)
	keyPass := newPass(t)
	msgPass := newPass(t)
	s := openSession(t, keyPass)
	ctx := context.Background()
	signer, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Signer <signer@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	sec, err := s.MailSecretBytes(ctx, signer.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(sec)
	plain := "studio-body"
	good, err := s.EncryptText(ctx, plain, EncryptOptions{Password: string(msgPass), SignerFprint: signer.Fingerprint, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	withPub := openOptional(t, lib, msgPass)
	if _, err := withPub.ImportKeys(ctx, pub); err != nil {
		t.Fatal(err)
	}
	dt, err := withPub.DecryptText(ctx, good)
	if err != nil || dt.Plaintext != plain {
		t.Fatalf("decrypt text with signer %v", err)
	}
	att, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(good), Mode: AttemptPassword, Public: pub, UnlockPass: msgPass, TextStrict: true,
	})
	if err != nil || string(att.Plain) != dt.Plaintext {
		t.Fatalf("password strict %v", err)
	}
	wipe(att.Plain)
	if _, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(good), Mode: AttemptPassword, Public: pub, Secret: sec, UnlockPass: msgPass, TextStrict: true,
	}); err == nil {
		t.Fatal("password mode accepted a secret key")
	}
	missing, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(good), Mode: AttemptPassword, UnlockPass: msgPass, TextStrict: true,
	})
	if err == nil || len(missing.Plain) != 0 {
		t.Fatal("password strict succeeded without the signer key")
	}
	bare := openOptional(t, lib, msgPass)
	if _, err := bare.DecryptText(ctx, good); err == nil {
		t.Fatal("DecryptText succeeded without the signer key")
	}
	recipient, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Recipient <recipient@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	recSub := encryptFP(t, recipient)
	recSec, err := s.MailSecretBytes(ctx, recipient.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(recSec)
	signerPub, err := s.ExportKeyBinary(ctx, signer.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(signerPub)
	keyed, err := s.EncryptText(ctx, plain, EncryptOptions{RecipientFprints: []string{recSub}, SignerFprint: signer.Fingerprint, Cipher: "AES256", Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	keySess := openOptional(t, lib, nil)
	if _, err := keySess.ImportKeys(ctx, signerPub); err != nil {
		t.Fatal(err)
	}
	if _, err := keySess.ImportKeys(ctx, recSec); err != nil {
		t.Fatal(err)
	}
	kdt, err := keySess.DecryptText(ctx, keyed)
	if err != nil || kdt.Plaintext != plain {
		t.Fatalf("key DecryptText %v", err)
	}
	katt, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(keyed), Mode: AttemptKey, Public: signerPub, Secret: recSec, TextStrict: true,
	})
	if err != nil || string(katt.Plain) != kdt.Plaintext {
		t.Fatalf("key strict %v", err)
	}
	wipe(katt.Plain)
	noPub := openOptional(t, lib, nil)
	if _, err := noPub.ImportKeys(ctx, recSec); err != nil {
		t.Fatal(err)
	}
	if _, err := noPub.DecryptText(ctx, keyed); err == nil {
		t.Fatal("DecryptText succeeded without the signer public key")
	}
	noKey, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(keyed), Mode: AttemptKey, Secret: recSec, TextStrict: true,
	})
	if err == nil || len(noKey.Plain) != 0 {
		t.Fatal("key strict succeeded without the signer public key")
	}
	keyExpired := encryptSignedSample(t, s, []byte(plain), "", "", signer.Fingerprint, recSub, true, true)
	if _, err := keySess.DecryptText(ctx, string(keyExpired)); err == nil {
		t.Fatal("DecryptText accepted an expired key signature")
	}
	keyBad, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: keyExpired, Mode: AttemptKey, Public: signerPub, Secret: recSec, TextStrict: true,
	})
	if err == nil || len(keyBad.Plain) != 0 {
		t.Fatal("key strict accepted an expired signature")
	}
	keyLoose, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: keyExpired, Mode: AttemptKey, Public: signerPub, Secret: recSec, TextStrict: false,
	})
	if err != nil || string(keyLoose.Plain) != plain || keyLoose.Verify.MathValid {
		t.Fatalf("file-style key decrypt %v math=%v", err, keyLoose.Verify.MathValid)
	}
	wipe(keyLoose.Plain)
	expired := encryptSignedSample(t, s, []byte(plain), string(msgPass), "", signer.Fingerprint, "", true, true)
	expSess := openOptional(t, lib, msgPass)
	if _, err := expSess.ImportKeys(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := expSess.DecryptText(ctx, string(expired)); err == nil {
		t.Fatal("DecryptText accepted an expired signature")
	}
	bad, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: expired, Mode: AttemptPassword, Public: pub, UnlockPass: msgPass, TextStrict: true,
	})
	if err == nil || len(bad.Plain) != 0 {
		t.Fatal("password strict accepted an expired signature")
	}
	fileStyle, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: expired, Mode: AttemptPassword, UnlockPass: msgPass, TextStrict: false,
	})
	if err != nil || string(fileStyle.Plain) != plain || fileStyle.Verify.MathValid {
		t.Fatalf("file-style password decrypt %v math=%v", err, fileStyle.Verify.MathValid)
	}
	wipe(fileStyle.Plain)
	rawGood := encryptSignedSample(t, s, []byte(plain), string(msgPass), "OCB", signer.Fingerprint, "", false, false)
	damaged := flipSeipd(t, rawGood)
	dmg, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: damaged, Mode: AttemptPassword, Public: pub, UnlockPass: msgPass, TextStrict: true,
	})
	if err == nil || len(dmg.Plain) != 0 || !errors.Is(err, ErrDecryptIntegrity) || errors.Is(err, ErrDecryptMismatch) || errors.Is(err, ErrMessagePassword) {
		t.Fatalf("damaged password result %v len %d", err, len(dmg.Plain))
	}
}

// flipSeipd changes one byte inside a SEIPD body. The packet stays framed
// so the library still uses the password and then fails the integrity check.
func flipSeipd(t *testing.T, raw []byte) []byte {
	t.Helper()
	out := append([]byte(nil), raw...)
	i := 0
	for i+2 < len(out) {
		if out[i]&0xC0 != 0xC0 {
			t.Fatalf("old-format packet at %d", i)
		}
		tag := int(out[i] & 0x3F)
		l0 := int(out[i+1])
		hdr := 2
		var n int
		switch {
		case l0 < 192:
			n = l0
		case l0 < 224:
			if i+3 > len(out) {
				t.Fatal("truncated packet length")
			}
			n = ((l0 - 192) << 8) + int(out[i+2]) + 192
			hdr = 3
		case l0 == 255:
			if i+6 > len(out) {
				t.Fatal("truncated packet length")
			}
			n = int(out[i+2])<<24 | int(out[i+3])<<16 | int(out[i+4])<<8 | int(out[i+5])
			hdr = 6
		default:
			t.Fatalf("partial packet at %d", i)
		}
		if i+hdr+n > len(out) {
			t.Fatal("packet exceeds message")
		}
		if (tag == 18 || tag == 20) && n > 8 {
			out[i+hdr+n/2] ^= 0x5A
			return out
		}
		i += hdr + n
	}
	t.Fatal("no encrypted data packet")
	return nil
}

func TestInspectAEADSKESK(t *testing.T) {
	pass := newPass(t)
	s := openSession(t, pass)
	msg := newPass(t)
	out := encryptSignedSample(t, s, []byte("aead-body"), string(msg), "OCB", "", "", false, true)
	got := Inspect(out)
	if got.Class != ClassEncrypted || got.SKESK < 1 || len(got.NamedKeyIDs) != 0 {
		t.Fatalf("aead inspect %+v", got)
	}
}

func encryptSignedSample(t *testing.T, s *Session, plain []byte, pass, aead, signer, recipient string, expire, armor bool) []byte {
	t.Helper()
	var out []byte
	err := s.Do(context.Background(), func(context.Context) error {
		in, err := memInput(plain)
		if err != nil {
			return err
		}
		defer bound.inDestroy(in)
		var output uintptr
		if err := bound.check("output", bound.outMem(&output, MaxOutput)); err != nil {
			return err
		}
		defer bound.outDestroy(output)
		var op uintptr
		if err := bound.check("encrypt", bound.encCreate(&op, s.ffi, in, output)); err != nil {
			return err
		}
		defer bound.encDestroy(op)
		if aead != "" {
			if bound.encAEAD == nil {
				return errors.New("aead binding missing")
			}
			if err := bound.check("aead", bound.encAEAD(op, aead)); err != nil {
				return err
			}
		}
		if recipient != "" {
			key, err := s.locateKeyHandle("fingerprint", recipient)
			if err != nil {
				return err
			}
			err = bound.check("encrypt", bound.encRecipient(op, key))
			bound.keyDestroy(key)
			if err != nil {
				return err
			}
		}
		if pass != "" {
			if err := bound.check("encrypt", bound.encPassword(op, pass, "SHA256", 0, "AES256")); err != nil {
				return err
			}
		}
		if signer != "" {
			key, err := s.locateKeyHandle("fingerprint", signer)
			if err != nil {
				return err
			}
			var sig uintptr
			err = bound.check("encrypt", bound.encSign(op, key, &sig))
			bound.keyDestroy(key)
			if err != nil {
				return err
			}
			if expire && sig != 0 {
				if bound.signSigCreated != nil {
					_ = bound.signSigCreated(sig, 1)
				}
				if bound.signSigExpire != nil {
					if err := bound.check("expire", bound.signSigExpire(sig, 30)); err != nil {
						return err
					}
				}
			}
		}
		if err := bound.check("encrypt", bound.encCipher(op, "AES256")); err != nil {
			return err
		}
		if err := bound.check("encrypt", bound.encArmor(op, armor)); err != nil {
			return err
		}
		if err := bound.check("encrypt", bound.encExec(op)); err != nil {
			return err
		}
		b, err := takeOutput(output)
		if err != nil {
			return err
		}
		out = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func openOptional(t *testing.T, lib string, pass []byte) *Session {
	t.Helper()
	s, err := OpenOptionalPass(lib, pass)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
