package rnp

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestOuterMarkerScanStopsAtClassifierCap(t *testing.T) {
	marker := []byte{0xA8, 0x03, 'P', 'G', 'P'}
	illegal := []byte{0xA8, 0x03, 'X', 'X', 'X'}
	var raw []byte
	for i := 0; i < maxDecryptRecips+8; i++ {
		raw = append(raw, marker...)
	}
	raw = append(raw, marker...)
	src := append([]byte(nil), raw...)
	out, changed := outerSessionForLibrary(raw, true)
	if !changed || !bytes.Equal(raw, src) || !bytes.Equal(out, marker) {
		t.Fatalf("cap changed=%v out=%d", changed, len(out))
	}
	mixed := append(append([]byte{}, marker...), illegal...)
	mixed = append(mixed, 0xC1, 0x01, 0x03)
	out, changed = outerSessionForLibrary(mixed, false)
	if !changed || !bytes.Equal(out, mixed[len(marker):]) || !bytes.Equal(mixed[:len(marker)], marker) {
		t.Fatal("illegal marker was treated as valid")
	}
}

func TestOuterMarkersAndPassphraseAttribution(t *testing.T) {
	lib := libPath(t)
	pass := newPass(t)
	msgPass := newPass(t)
	s := openSession(t, pass)
	ctx := context.Background()
	selected, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Selected <selected@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.AddSubkey(ctx, selected.Fingerprint, SubkeyGenRequest{
			Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false,
		}); err != nil {
			t.Fatal(err)
		}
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
	var locked []KeySummary
	for _, sub := range group.Subkeys {
		if !sub.CanEncrypt || !sub.HasSecret {
			continue
		}
		if sub.SecretProtection == "None" && unlocked.Fingerprint == "" {
			unlocked = sub
			continue
		}
		locked = append(locked, sub)
	}
	if unlocked.Fingerprint == "" || len(locked) < 2 {
		t.Fatalf("unlocked missing or protected subkeys %d", len(locked))
	}
	other := repairEncryptSub(t, repairPrimary(t, keys, outsider.Fingerprint))
	plain := "marker-layout"
	cipher, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{other.Fingerprint, unlocked.Fingerprint},
		Password:         string(msgPass), Cipher: "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	hidden := []byte(cipher)
	for _, id := range []string{other.KeyID, unlocked.KeyID} {
		next, ok := zeroPKESKKeyID(hidden, id)
		if !ok {
			t.Fatal("could not hide a recipient")
		}
		hidden = next
	}
	packets, tail := splitSessionPackets(t, hidden)
	if len(packets) != 3 || len(tail) == 0 {
		t.Fatalf("packets %d tail %d", len(packets), len(tail))
	}
	oldM := []byte{0xA8, 0x03, 'P', 'G', 'P'}
	newM := []byte{0xCA, 0x03, 'P', 'G', 'P'}
	orders := [][]int{{0, 1, 2}, {1, 0, 2}, {0, 2, 1}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	var layouts [][]byte
	for _, order := range orders {
		layouts = append(layouts, joinPackets(packets, order, nil, tail))
	}
	// Marker before, between, and immediately before the encrypted body.
	base := []int{0, 1, 2}
	for gap := 0; gap <= len(base); gap++ {
		layouts = append(layouts, joinPackets(packets, base, map[int][]byte{gap: oldM}, tail))
	}
	layouts = append(layouts,
		joinPackets(packets, []int{0, 2, 1}, map[int][]byte{1: newM}, tail),
		joinPackets(packets, []int{2, 0, 1}, map[int][]byte{2: oldM}, tail),
		joinPackets(packets, base, map[int][]byte{0: oldM, 2: newM, 3: oldM}, tail),
		ArmorBytes("PGP MESSAGE", joinPackets(packets, []int{0, 2, 1}, map[int][]byte{1: oldM}, tail)),
	)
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
	for i, data := range layouts {
		before := append([]byte(nil), data...)
		res, err := AttemptDecrypt(ctx, lib, AttemptRequest{
			Data: data, Mode: AttemptKey, Public: pub, Secret: sec,
			AllowHidden: true, TextStrict: true,
		})
		if err != nil || string(res.Plain) != plain || res.UsedSym || !bytes.Equal(data, before) {
			t.Fatalf("key layout %d err=%v sym=%v", i, err, res.UsedSym)
		}
		wipe(res.Plain)
		res, err = AttemptDecrypt(ctx, lib, AttemptRequest{
			Data: data, Mode: AttemptPassword, UnlockPass: msgPass, TextStrict: true,
		})
		if err != nil || string(res.Plain) != plain || !res.UsedSym {
			t.Fatalf("password layout %d %v sym=%v", i, err, res.UsedSym)
		}
		wipe(res.Plain)
	}
	marked := joinPackets(packets, []int{0, 2, 1}, map[int][]byte{1: newM}, tail)
	wrongPass := newPass(t)
	bad, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: marked, Mode: AttemptPassword, Public: pub, UnlockPass: wrongPass, TextStrict: true,
	})
	if !errors.Is(err, ErrMessagePassword) || len(bad.Plain) != 0 || errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("wrong message password %v", err)
	}
	withSecret, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: marked, Mode: AttemptPassword, Public: pub, Secret: sec, UnlockPass: wrongPass, TextStrict: true,
	})
	if err == nil || len(withSecret.Plain) != 0 {
		t.Fatal("password mode fell back to the private key")
	}
	wrongSec, err := s.MailSecretOne(ctx, locked[0].Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(wrongSec)
	borrow, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: marked, Mode: AttemptKey, Public: pub, Secret: wrongSec,
		AllowHidden: true, UnlockFP: locked[0].Fingerprint, UnlockPass: msgPass, TextStrict: true,
	})
	if err == nil || len(borrow.Plain) != 0 {
		t.Fatal("wrong subkey borrowed the message password")
	}
	matched, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: marked, Mode: AttemptKey, Public: pub, Secret: wrongSec,
		AllowHidden: true, UnlockFP: locked[0].Fingerprint, UnlockPass: pass, TextStrict: true,
	})
	if err == nil || len(matched.Plain) != 0 || errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("correct passphrase of a non-recipient was %v", err)
	}
	only, err := s.EncryptText(ctx, plain, EncryptOptions{
		RecipientFprints: []string{locked[0].Fingerprint}, Cipher: "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(only), Mode: AttemptKey, Public: pub, Secret: wrongSec,
		UnlockFP: locked[0].Fingerprint, UnlockPass: pass, TextStrict: true,
	})
	if err != nil || string(got.Plain) != plain {
		t.Fatalf("recipient passphrase %v", err)
	}
	wipe(got.Plain)
	miss, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: []byte(only), Mode: AttemptKey, Public: pub, Secret: wrongSec,
		UnlockFP: locked[0].Fingerprint, UnlockPass: wrongPass, TextStrict: true,
	})
	if !errors.Is(err, ErrBadKeyPass) || len(miss.Plain) != 0 {
		t.Fatalf("wrong key passphrase %v", err)
	}
	damaged := flipSeipd(t, marked)
	for _, mode := range []AttemptMode{AttemptKey, AttemptPassword} {
		req := AttemptRequest{Data: damaged, Mode: mode, Public: pub, TextStrict: true}
		if mode == AttemptKey {
			req.Secret = sec
			req.AllowHidden = true
		} else {
			req.UnlockPass = msgPass
		}
		dmg, err := AttemptDecrypt(ctx, lib, req)
		if err == nil || len(dmg.Plain) != 0 || !errors.Is(err, ErrDecryptIntegrity) {
			t.Fatalf("damaged mode %d %v", mode, err)
		}
	}
	illegal := joinPackets(packets, base, map[int][]byte{1: {0xA8, 0x03, 'X', 'X', 'X'}}, tail)
	insp := Inspect(illegal)
	if insp.Class == ClassEncrypted || insp.Reason != ReasonUnknown {
		t.Fatalf("illegal marker class %v %s", insp.Class, insp.Reason)
	}
	for _, mode := range []AttemptMode{AttemptKey, AttemptPassword} {
		req := AttemptRequest{Data: illegal, Mode: mode, Public: pub, AllowHidden: true, TextStrict: true}
		if mode == AttemptKey {
			req.Secret = sec
		} else {
			req.UnlockPass = msgPass
		}
		res, err := AttemptDecrypt(ctx, lib, req)
		if err == nil || len(res.Plain) != 0 {
			t.Fatalf("illegal marker mode %d decrypted", mode)
		}
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	visited, scanErr := walkSoloPKESK(stop, marked, func([]byte) bool {
		t.Fatal("canceled scan still tried a packet")
		return true
	})
	if visited != 0 || !errors.Is(scanErr, context.Canceled) {
		t.Fatalf("scan cancel visited=%d %v", visited, scanErr)
	}
}

func splitSessionPackets(t *testing.T, msg []byte) (packets [][]byte, tail []byte) {
	t.Helper()
	end := 0
	for end < len(msg) {
		hdr, body, stop, ok := packetFrame(msg, end)
		if !ok || stop || hdr <= 0 || body < 0 || end+hdr+body > len(msg) {
			break
		}
		tag := packetTag(msg[end])
		if tag != 1 && tag != 3 && tag != 10 {
			break
		}
		if tag == 1 || tag == 3 {
			packets = append(packets, append([]byte(nil), msg[end:end+hdr+body]...))
		}
		end += hdr + body
	}
	return packets, append([]byte(nil), msg[end:]...)
}

func joinPackets(packets [][]byte, order []int, at map[int][]byte, tail []byte) []byte {
	var out []byte
	if at != nil {
		out = append(out, at[0]...)
	}
	for i, n := range order {
		out = append(out, packets[n]...)
		if at != nil {
			out = append(out, at[i+1]...)
		}
	}
	return append(out, tail...)
}
