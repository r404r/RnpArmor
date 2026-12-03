package rnp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// TestArmorDecodeUsesLibrary is the regression for truncated ASCII armor.
// The same generated message is armored once. A cut checksum, a short
// checksum, a missing end line, and a mismatched end label produce no
// plaintext and are not passphrase errors. A checksum number the library
// accepts still decrypts. A damaged body is an integrity failure.
func TestArmorDecodeUsesLibrary(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	msgPass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	owner, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Armor <armor@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sub KeySummary
	for _, key := range keys {
		if !strings.EqualFold(key.Fingerprint, owner.Fingerprint) {
			continue
		}
		for _, sk := range key.Subkeys {
			if sk.CanEncrypt && sk.HasSecret {
				sub = sk
				break
			}
		}
	}
	if sub.Fingerprint == "" {
		t.Fatal("encrypt subkey missing")
	}
	plain := "armor-gate-body"
	bin, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{sub.Fingerprint},
		Password:         string(msgPass), Cipher: "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.dearmorLibrary(ctx, []byte(bin))
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(raw)
	marked := append([]byte{0xCA, 0x03, 'P', 'G', 'P'}, raw...)
	pub, err := s.MailPublicBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pub)
	sec, err := s.MailSecretBytes(ctx, owner.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(sec)
	live, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{sub.Fingerprint},
		Password:         string(msgPass), Cipher: "AES256", Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	type shape struct {
		name    string
		data    []byte
		accept  bool
		damaged bool
	}
	bodies := []struct {
		name string
		raw  []byte
	}{
		{"plain", raw},
		{"marker", marked},
	}
	for _, body := range bodies {
		full := armorMessage(body.raw)
		damagedRaw := flipSeipd(t, body.raw)
		shapes := []shape{
			{"complete", full, true, false},
			{"crc-cut", cutCRCLine(t, full), false, false},
			{"crc-short", shortCRCLine(t, full), false, false},
			{"no-end", dropEndLine(t, full), false, false},
			{"bad-end", wrongEndLabel(full), false, false},
			{"crc-value", flipCRCValue(t, full), true, false},
			{"damaged", armorMessage(damagedRaw), false, true},
		}
		if body.name == "plain" {
			shapes = append(shapes, shape{"library", []byte(live), true, false})
		}
		for _, sh := range shapes {
			for _, mode := range []AttemptMode{AttemptKey, AttemptPassword} {
				before := append([]byte(nil), sh.data...)
				req := AttemptRequest{Data: sh.data, Mode: mode, Public: pub, TextStrict: true}
				if mode == AttemptKey {
					req.Secret = sec
				} else {
					req.UnlockPass = msgPass
				}
				res, err := AttemptDecrypt(ctx, lib, req)
				if !bytes.Equal(sh.data, before) {
					t.Fatalf("%s %s mode %d mutated the input", body.name, sh.name, mode)
				}
				if sh.accept {
					if err != nil || string(res.Plain) != plain {
						t.Fatalf("%s %s mode %d %v", body.name, sh.name, mode, err)
					}
					if mode == AttemptKey && res.UsedSym {
						t.Fatalf("%s %s used the password", body.name, sh.name)
					}
					if mode == AttemptPassword && !res.UsedSym {
						t.Fatalf("%s %s did not use the password", body.name, sh.name)
					}
					wipe(res.Plain)
					continue
				}
				if err == nil || len(res.Plain) != 0 || errors.Is(err, ErrBadKeyPass) || errors.Is(err, ErrMessagePassword) {
					t.Fatalf("%s %s mode %d err=%v plain=%d", body.name, sh.name, mode, err, len(res.Plain))
				}
				if sh.damaged {
					if !errors.Is(err, ErrDecryptIntegrity) {
						t.Fatalf("%s damaged mode %d %v", body.name, mode, err)
					}
					continue
				}
				var code *CodeError
				if !errors.As(err, &code) || code.Code != 0x10000000 {
					t.Fatalf("%s %s mode %d code %v", body.name, sh.name, mode, err)
				}
			}
		}
	}

	stop, cancel := context.WithCancel(ctx)
	cancel()
	full := armorMessage(raw)
	for _, mode := range []AttemptMode{AttemptKey, AttemptPassword} {
		req := AttemptRequest{Data: full, Mode: mode, Public: pub, TextStrict: true}
		if mode == AttemptKey {
			req.Secret = sec
		} else {
			req.UnlockPass = msgPass
		}
		if _, err := AttemptDecrypt(stop, lib, req); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel mode %d %v", mode, err)
		}
	}

	var before, after runtime.MemStats
	warm := AttemptRequest{Data: full, Mode: AttemptKey, Public: pub, Secret: sec, TextStrict: true}
	got, err := AttemptDecrypt(ctx, lib, warm)
	if err != nil {
		t.Fatal(err)
	}
	wipe(got.Plain)
	runtime.GC()
	runtime.ReadMemStats(&before)
	const rounds = 5
	for i := 0; i < rounds; i++ {
		got, err = AttemptDecrypt(ctx, lib, warm)
		if err != nil || string(got.Plain) != plain {
			t.Fatalf("alloc round %d %v", i, err)
		}
		wipe(got.Plain)
	}
	runtime.ReadMemStats(&after)
	per := (after.TotalAlloc - before.TotalAlloc) / rounds
	if per > 1<<20 {
		t.Fatalf("short armor allocated %d bytes", per)
	}
}

func armorMessage(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("-----BEGIN PGP MESSAGE-----\n\n")
	for len(enc) > 64 {
		b.WriteString(enc[:64])
		b.WriteByte('\n')
		enc = enc[64:]
	}
	if enc != "" {
		b.WriteString(enc)
		b.WriteByte('\n')
	}
	sum := crc24(raw)
	chk := []byte{byte(sum >> 16), byte(sum >> 8), byte(sum)}
	b.WriteByte('=')
	b.WriteString(base64.StdEncoding.EncodeToString(chk))
	b.WriteByte('\n')
	b.WriteString("-----END PGP MESSAGE-----\n")
	return []byte(b.String())
}

func cutCRCLine(t *testing.T, armor []byte) []byte {
	t.Helper()
	i := bytes.Index(armor, []byte("\n="))
	if i < 0 {
		t.Fatal("checksum line missing")
	}
	line := armor[i+1:]
	nl := bytes.IndexByte(line, '\n')
	if nl < 4 {
		t.Fatal("checksum line too short to cut")
	}
	return append([]byte{}, armor[:i+1+nl/2]...)
}

func shortCRCLine(t *testing.T, armor []byte) []byte {
	t.Helper()
	i := bytes.Index(armor, []byte("\n="))
	if i < 0 {
		t.Fatal("checksum line missing")
	}
	nl := bytes.IndexByte(armor[i+1:], '\n')
	if nl < 0 {
		t.Fatal("checksum line has no end")
	}
	out := append([]byte{}, armor[:i+1]...)
	out = append(out, []byte("=A")...)
	out = append(out, armor[i+1+nl:]...)
	return out
}

func dropEndLine(t *testing.T, armor []byte) []byte {
	t.Helper()
	i := bytes.Index(armor, []byte("-----END "))
	if i < 0 {
		t.Fatal("end line missing")
	}
	return append([]byte{}, armor[:i]...)
}

func wrongEndLabel(armor []byte) []byte {
	return bytes.Replace(armor, []byte("-----END PGP MESSAGE-----"), []byte("-----END PGP SIGNATURE-----"), 1)
}

func flipCRCValue(t *testing.T, armor []byte) []byte {
	t.Helper()
	out := append([]byte(nil), armor...)
	i := bytes.Index(out, []byte("\n="))
	if i < 0 || i+2 >= len(out) {
		t.Fatal("checksum line missing")
	}
	if out[i+2] == 'A' {
		out[i+2] = 'B'
	} else {
		out[i+2] = 'A'
	}
	return out
}
