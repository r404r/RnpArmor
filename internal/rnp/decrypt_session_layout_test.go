package rnp

import (
	"context"
	"errors"
	"testing"
)

// TestSessionPacketsAroundPasswordAndMarker is the independent counterexample
// for a message-password packet or a leading Marker stopping the anonymous
// per-packet walk. The selected group has one unlocked recipient, the
// outsider packet before it, and two unrelated protected subkeys.
func TestSessionPacketsAroundPasswordAndMarker(t *testing.T) {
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
	plain := "session-layout"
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
	pkesk, skesk := sessionIndexes(t, hidden)
	if len(pkesk) < 2 || len(skesk) < 1 {
		t.Fatalf("pkesk %d skesk %d", len(pkesk), len(skesk))
	}
	leading := []int{pkesk[0], pkesk[1], skesk[0]}
	swapped := []int{pkesk[1], pkesk[0], skesk[0]}
	passFirst := []int{skesk[0], pkesk[0], pkesk[1]}
	passBetween := []int{pkesk[0], skesk[0], pkesk[1]}
	layouts := [][]byte{
		sessionOrder(t, hidden, leading, false),
		sessionOrder(t, hidden, swapped, false),
		sessionOrder(t, hidden, passFirst, false),
		sessionOrder(t, hidden, passBetween, false),
		sessionOrder(t, hidden, leading, true),
	}
	for i, data := range layouts {
		insp := Inspect(data)
		if insp.Class != ClassEncrypted || insp.Anonymous < 2 || insp.SKESK < 1 || len(insp.NamedKeyIDs)+len(insp.NamedFPs) != 0 {
			t.Fatalf("layout %d class=%v anon=%d skesk=%d named=%d", i, insp.Class, insp.Anonymous, insp.SKESK, len(insp.NamedKeyIDs)+len(insp.NamedFPs))
		}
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
	for i, data := range layouts {
		res, err := AttemptDecrypt(ctx, lib, AttemptRequest{
			Data: data, Mode: AttemptKey, Public: pub, Secret: sec,
			AllowHidden: true, TextStrict: true,
		})
		// The recipient ids were cleared, so the library reports a zero key id.
		// A password success would set UsedSym instead.
		if err != nil || string(res.Plain) != plain || res.UsedSym {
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
	wrongPass := newPass(t)
	bad, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: layouts[2], Mode: AttemptPassword, Public: pub, UnlockPass: wrongPass, TextStrict: true,
	})
	if !errors.Is(err, ErrMessagePassword) || len(bad.Plain) != 0 || errors.Is(err, ErrBadKeyPass) {
		t.Fatalf("wrong message password %v", err)
	}
	withSecret, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: layouts[2], Mode: AttemptPassword, Public: pub, Secret: sec, UnlockPass: wrongPass, TextStrict: true,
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
		Data: layouts[2], Mode: AttemptKey, Public: pub, Secret: wrongSec,
		AllowHidden: true, UnlockFP: locked[0].Fingerprint, UnlockPass: msgPass, TextStrict: true,
	})
	if err == nil || len(borrow.Plain) != 0 {
		t.Fatal("wrong subkey borrowed the message password")
	}
	damaged := flipSeipd(t, layouts[2])
	dmg, err := AttemptDecrypt(ctx, lib, AttemptRequest{
		Data: damaged, Mode: AttemptKey, Public: pub, Secret: sec,
		AllowHidden: true, TextStrict: true,
	})
	if err == nil || len(dmg.Plain) != 0 || !errors.Is(err, ErrDecryptIntegrity) {
		t.Fatalf("damaged session layout %v", err)
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	visited, scanErr := walkSoloPKESK(stop, layouts[2], func([]byte) bool {
		t.Fatal("canceled scan still tried a packet")
		return true
	})
	if visited != 0 || !errors.Is(scanErr, context.Canceled) {
		t.Fatalf("scan cancel visited=%d %v", visited, scanErr)
	}
	live, cancelAttempt := context.WithCancel(ctx)
	calls := 0
	visited, scanErr = walkSoloPKESK(live, layouts[2], func([]byte) bool {
		calls++
		cancelAttempt()
		return false
	})
	if calls != 1 || visited != 1 || !errors.Is(scanErr, context.Canceled) {
		t.Fatalf("attempt cancel calls=%d visited=%d %v", calls, visited, scanErr)
	}
}

func sessionIndexes(t *testing.T, msg []byte) (pkesk, skesk []int) {
	t.Helper()
	end := 0
	n := 0
	for end < len(msg) {
		hdr, body, stop, ok := packetFrame(msg, end)
		if !ok || stop || hdr <= 0 || body < 0 || end+hdr+body > len(msg) {
			break
		}
		tag := packetTag(msg[end])
		if tag != 10 && tag != 1 && tag != 3 {
			break
		}
		if tag == 1 {
			pkesk = append(pkesk, n)
		}
		if tag == 3 {
			skesk = append(skesk, n)
		}
		if tag == 1 || tag == 3 {
			n++
		}
		end += hdr + body
	}
	return pkesk, skesk
}

func sessionOrder(t *testing.T, msg []byte, order []int, marker bool) []byte {
	t.Helper()
	var spans [][2]int
	end := 0
	for end < len(msg) {
		hdr, body, stop, ok := packetFrame(msg, end)
		if !ok || stop || hdr <= 0 || body < 0 || end+hdr+body > len(msg) {
			break
		}
		tag := packetTag(msg[end])
		if tag != 10 && tag != 1 && tag != 3 {
			break
		}
		if tag == 1 || tag == 3 {
			spans = append(spans, [2]int{end, end + hdr + body})
		}
		end += hdr + body
	}
	var out []byte
	if marker {
		out = append(out, 0xA8, 0x03, 0x50, 0x47, 0x50)
	}
	for _, i := range order {
		if i < 0 || i >= len(spans) {
			t.Fatalf("session %d of %d", i, len(spans))
		}
		out = append(out, msg[spans[i][0]:spans[i][1]]...)
	}
	return append(out, msg[end:]...)
}
