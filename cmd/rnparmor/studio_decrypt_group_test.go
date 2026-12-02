package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// TestDecryptExplicitAnonymousAndRetryGroup is the librnp regression for a
// named recipient and an anonymous recipient. It calls the worker, not only
// the form. A hand-picked anonymous group decrypts. Automatic mode keeps the
// named group and does not decrypt through the anonymous group. A retry
// fingerprint from another primary is rejected before any secret bytes are
// returned.
func TestDecryptExplicitAnonymousAndRetryGroup(t *testing.T) {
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
	primary, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: "Named <named@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddSubkey(ctx, primary.Fingerprint, rnp.SubkeyGenRequest{
		Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519", Unprotected: false,
	}); err != nil {
		t.Fatal(err)
	}
	other, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: "Anon <anon@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unlocked, locked := encryptSubsOf(t, keys, primary.Fingerprint)
	if len(unlocked) == 0 || len(locked) == 0 {
		t.Fatalf("same-group unlocked=%d locked=%d", len(unlocked), len(locked))
	}
	namedSub := unlocked[0]
	lockedSub := locked[0]
	anonSubs, _ := encryptSubsOf(t, keys, other.Fingerprint)
	if len(anonSubs) == 0 {
		t.Fatal("anonymous group has no encrypt subkey")
	}
	anonSub := anonSubs[0]
	ws := t.TempDir()
	if err := sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}

	samePlain := "same-group-body"
	sameCipher, err := sess.EncryptText(ctx, samePlain, rnp.EncryptOptions{
		RecipientFprints: []string{namedSub.Fingerprint, lockedSub.Fingerprint},
		Cipher:           "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	same, ok := hidePKESKKeyID(dearmorMessage([]byte(sameCipher)), lockedSub.KeyID)
	if !ok {
		t.Fatal("could not hide the same-group subkey")
	}
	assertMixed(t, same, 1)
	groups := rnp.DecryptGroups(keys)
	sameMatches := rnp.MatchGroups(groups, rnp.Inspect(same).NamedKeyIDs, rnp.Inspect(same).NamedFPs)
	if len(sameMatches) != 1 || !strings.EqualFold(sameMatches[0].PrimaryFP, primary.Fingerprint) {
		t.Fatalf("same-group auto matches %d", len(sameMatches))
	}
	for i, data := range packetOrders(t, same) {
		got := runChosen(t, lib, ws, primary.Fingerprint, data, true, false, "", nil)
		expectPlain(t, got, samePlain, "same explicit")
		got = runChosen(t, lib, ws, primary.Fingerprint, data, false, false, "", nil)
		expectPlain(t, got, samePlain, "same auto named")
		got = runChosen(t, lib, ws, primary.Fingerprint, data, true, true, lockedSub.Fingerprint, pass)
		expectPlain(t, got, samePlain, "same retry")
		if i == 0 {
			got = runChosen(t, lib, ws, primary.Fingerprint, data, false, true, lockedSub.Fingerprint, pass)
			expectPlain(t, got, samePlain, "same auto retry")
		}
	}

	crossPlain := "cross-group-body"
	crossCipher, err := sess.EncryptText(ctx, crossPlain, rnp.EncryptOptions{
		RecipientFprints: []string{namedSub.Fingerprint, anonSub.Fingerprint},
		Cipher:           "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	cross, ok := hidePKESKKeyID(dearmorMessage([]byte(crossCipher)), anonSub.KeyID)
	if !ok {
		t.Fatal("could not hide the other group")
	}
	assertMixed(t, cross, 1)
	crossInsp := rnp.Inspect(cross)
	crossMatches := rnp.MatchGroups(groups, crossInsp.NamedKeyIDs, crossInsp.NamedFPs)
	if len(crossMatches) != 1 || !strings.EqualFold(crossMatches[0].PrimaryFP, primary.Fingerprint) {
		t.Fatalf("cross-group auto matches %d", len(crossMatches))
	}
	for _, g := range crossMatches {
		if strings.EqualFold(g.PrimaryFP, other.Fingerprint) {
			t.Fatal("anonymous group entered automatic matches")
		}
	}
	for _, data := range packetOrders(t, cross) {
		got := runChosen(t, lib, ws, other.Fingerprint, data, true, false, "", nil)
		expectPlain(t, got, crossPlain, "cross explicit")
		got = runChosen(t, lib, ws, primary.Fingerprint, data, false, false, "", nil)
		expectPlain(t, got, crossPlain, "cross auto named")
		got = runChosen(t, lib, ws, other.Fingerprint, data, false, false, "", nil)
		if got.err == nil || len(got.plain) != 0 || got.needUnlock || !errors.Is(got.err, rnp.ErrDecryptMismatch) {
			wipeBytes(got.plain)
			t.Fatalf("auto anonymous group %v", got.err)
		}
		wipeBytes(got.plain)
	}

	pub, sec, _, err := loadOneSecret(ctx, decryptJob{
		lib: lib, ws: ws, chosenFP: primary.Fingerprint,
		retry: true, unlockFP: anonSub.Fingerprint,
	})
	wipeBytes(pub)
	wipeBytes(sec)
	if !errors.Is(err, rnp.ErrDecryptMismatch) || len(pub) != 0 || len(sec) != 0 {
		t.Fatal("foreign retry fingerprint exported secret material")
	}
	pub, sec, group, err := loadOneSecret(ctx, decryptJob{
		lib: lib, ws: ws, chosenFP: primary.Fingerprint,
		retry: true, unlockFP: lockedSub.Fingerprint,
	})
	if err != nil || len(sec) == 0 || len(pub) == 0 {
		wipeBytes(pub)
		wipeBytes(sec)
		t.Fatal("in-group retry was rejected")
	}
	if _, ok := group.MemberByFP(lockedSub.Fingerprint); !ok {
		wipeBytes(pub)
		wipeBytes(sec)
		t.Fatal("retry fingerprint was not a member of the selected group")
	}
	wipeBytes(pub)
	wipeBytes(sec)
}

func syntheticFieldPass(t *testing.T) []byte {
	t.Helper()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	const abc = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, len(raw))
	for i := range out {
		out[i] = abc[int(raw[i])%len(abc)]
	}
	for i := range raw {
		raw[i] = 0
	}
	t.Cleanup(func() {
		for i := range out {
			out[i] = 0
		}
	})
	return out
}

func encryptSubsOf(t *testing.T, keys []rnp.KeySummary, primary string) (unlocked, locked []rnp.KeySummary) {
	t.Helper()
	for _, key := range keys {
		if !strings.EqualFold(key.Fingerprint, primary) {
			continue
		}
		for _, sub := range key.Subkeys {
			if !sub.CanEncrypt || !sub.HasSecret || sub.Fingerprint == "" {
				continue
			}
			if sub.SecretProtection == "None" {
				unlocked = append(unlocked, sub)
			} else {
				locked = append(locked, sub)
			}
		}
	}
	return unlocked, locked
}

func runChosen(t *testing.T, lib, ws, chosen string, data []byte, explicit, retry bool, unlock string, pass []byte) decryptDone {
	t.Helper()
	job := decryptJob{
		lib: lib, ws: ws, chosenFP: chosen, method: decMethodPrivate,
		data: append([]byte(nil), data...), insp: rnp.Inspect(data),
		explicit: explicit, retry: retry, unlockFP: unlock,
	}
	if retry {
		job.pass = append([]byte(nil), pass...)
	}
	done := runDecryptJob(context.Background(), job, &uiState{})
	for i := range job.pass {
		job.pass[i] = 0
	}
	for i := range job.data {
		job.data[i] = 0
	}
	return done
}

func expectPlain(t *testing.T, done decryptDone, plain, label string) {
	t.Helper()
	if done.err != nil || string(done.plain) != plain || done.needUnlock {
		wipeBytes(done.plain)
		t.Fatalf("%s %v", label, done.err)
	}
	wipeBytes(done.plain)
}

func assertMixed(t *testing.T, msg []byte, anon int) {
	t.Helper()
	insp := rnp.Inspect(msg)
	if insp.Class != rnp.ClassEncrypted || insp.Anonymous < anon || len(insp.NamedKeyIDs)+len(insp.NamedFPs) < 1 {
		t.Fatalf("mixed class=%v anon=%d named=%d", insp.Class, insp.Anonymous, len(insp.NamedKeyIDs)+len(insp.NamedFPs))
	}
}

func packetOrders(t *testing.T, msg []byte) [][]byte {
	t.Helper()
	spans, rest := leadingPKESKSpans(msg)
	if len(spans) < 2 {
		t.Fatalf("pkesk count %d", len(spans))
	}
	swapped := append([]byte{}, msg[spans[1][0]:spans[1][1]]...)
	swapped = append(swapped, msg[spans[0][0]:spans[0][1]]...)
	swapped = append(swapped, msg[rest:]...)
	return [][]byte{msg, swapped}
}

func dearmorMessage(msg []byte) []byte {
	trimmed := bytes.TrimSpace(msg)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return append([]byte(nil), msg...)
	}
	rest := trimmed
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		return append([]byte(nil), msg...)
	}
	rest = rest[nl+1:]
	for {
		if len(rest) == 0 {
			return append([]byte(nil), msg...)
		}
		if rest[0] == '\n' {
			rest = rest[1:]
			break
		}
		if rest[0] == '\r' && len(rest) > 1 && rest[1] == '\n' {
			rest = rest[2:]
			break
		}
		nl = bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return append([]byte(nil), msg...)
		}
		line := rest[:nl]
		rest = rest[nl+1:]
		if len(bytes.TrimSpace(line)) == 0 {
			break
		}
	}
	var b64 []byte
	for len(rest) > 0 {
		nl = bytes.IndexByte(rest, '\n')
		line := rest
		if nl >= 0 {
			line = rest[:nl]
			rest = rest[nl+1:]
		} else {
			rest = nil
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || bytes.HasPrefix(line, []byte("-----")) || line[0] == '=' {
			break
		}
		b64 = append(b64, line...)
	}
	raw, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil || len(raw) == 0 {
		return append([]byte(nil), msg...)
	}
	return raw
}

func hidePKESKKeyID(msg []byte, keyID string) ([]byte, bool) {
	want := strings.ToUpper(strings.TrimSpace(keyID))
	out := append([]byte(nil), msg...)
	end := 0
	for end < len(out) {
		hdr, body, ok := testPacketFrame(out, end)
		if !ok || hdr <= 0 || body < 10 || end+hdr+body > len(out) {
			break
		}
		if testPacketTag(out[end]) != 1 {
			break
		}
		if out[end+hdr] == 3 {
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

func leadingPKESKSpans(msg []byte) ([][2]int, int) {
	var spans [][2]int
	end := 0
	for end < len(msg) {
		hdr, body, ok := testPacketFrame(msg, end)
		if !ok || hdr <= 0 || body < 0 || end+hdr+body > len(msg) {
			break
		}
		if testPacketTag(msg[end]) != 1 {
			break
		}
		spans = append(spans, [2]int{end, end + hdr + body})
		end += hdr + body
	}
	return spans, end
}

func testPacketTag(b0 byte) int {
	if b0&0x40 != 0 {
		return int(b0 & 0x3f)
	}
	return int((b0 & 0x3c) >> 2)
}

func testPacketFrame(raw []byte, i int) (hdr, body int, ok bool) {
	if i >= len(raw) || raw[i]&0x80 == 0 {
		return 0, 0, false
	}
	if raw[i]&0x40 == 0 {
		switch raw[i] & 0x03 {
		case 0:
			if i+1 >= len(raw) {
				return 0, 0, false
			}
			return 2, int(raw[i+1]), true
		case 1:
			if i+2 >= len(raw) {
				return 0, 0, false
			}
			return 3, int(raw[i+1])<<8 | int(raw[i+2]), true
		default:
			return 0, 0, false
		}
	}
	if i+1 >= len(raw) {
		return 0, 0, false
	}
	l0 := int(raw[i+1])
	switch {
	case l0 < 192:
		return 2, l0, true
	case l0 < 224:
		if i+2 >= len(raw) {
			return 0, 0, false
		}
		return 3, ((l0 - 192) << 8) + int(raw[i+2]) + 192, true
	default:
		return 0, 0, false
	}
}
