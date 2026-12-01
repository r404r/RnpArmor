package rnp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func testPublicPacket(uid string, stamp byte) []byte {
	body := []byte{4, 0, 0, 0, stamp, 22}
	pkt := []byte{0x99, 0, byte(len(body))}
	pkt = append(pkt, body...)
	ub := []byte(uid)
	pkt = append(pkt, 0xB4, byte(len(ub)))
	pkt = append(pkt, ub...)
	return pkt
}

func testArmor(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n")
	for len(enc) > 64 {
		b.WriteString(enc[:64])
		b.WriteByte('\n')
		enc = enc[64:]
	}
	b.WriteString(enc)
	b.WriteString("\n-----END PGP PUBLIC KEY BLOCK-----\n")
	return []byte(b.String())
}

func TestSplitPublicKeysArmorAndBinary(t *testing.T) {
	one := testPublicPacket("Alice <alice@example.test>", 1)
	two := testPublicPacket("Alice <other@example.test>", 2)
	views, err := SplitPublicKeys(one, 8)
	if err != nil || len(views) != 1 || views[0].Fingerprint == "" || views[0].UIDs[0] != "Alice <alice@example.test>" {
		t.Fatalf("binary %+v %v", views, err)
	}
	armored, err := SplitPublicKeys(testArmor(one), 8)
	if err != nil || len(armored) != 1 || armored[0].Fingerprint != views[0].Fingerprint {
		t.Fatalf("armor %+v %v", armored, err)
	}
	both := append(append([]byte(nil), one...), two...)
	multi, err := SplitPublicKeys(both, 8)
	if err != nil || len(multi) != 2 || multi[0].Fingerprint == multi[1].Fingerprint {
		t.Fatalf("multi %+v %v", multi, err)
	}
	if _, err := SplitPublicKeys(both, 1); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit %v", err)
	}
	joined := append(append([]byte(nil), testArmor(one)...), testArmor(two)...)
	fromArmor, err := SplitPublicKeys(joined, 8)
	if err != nil || len(fromArmor) != 2 || fromArmor[1].UIDs[0] != "Alice <other@example.test>" {
		t.Fatalf("two armor %+v %v", fromArmor, err)
	}
}

func TestSplitPublicKeysRejectsSecretDamageAndEmpty(t *testing.T) {
	secret := []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAA==\n-----END PGP PRIVATE KEY BLOCK-----\n")
	if _, err := SplitPublicKeys(secret, 4); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("secret armor %v", err)
	}
	mixed := append(testPublicPacket("A <a@example.test>", 1), 0x95, 0, 6, 4, 0, 0, 0, 1, 22)
	if _, err := SplitPublicKeys(mixed, 4); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("mixed %v", err)
	}
	if _, err := SplitPublicKeys([]byte("not a key\n"), 4); !errors.Is(err, ErrEmpty) {
		t.Fatalf("text %v", err)
	}
	sig := []byte("-----BEGIN PGP SIGNATURE-----\n\nAA==\n-----END PGP SIGNATURE-----\n")
	if _, err := SplitPublicKeys(sig, 4); !errors.Is(err, ErrEmpty) {
		t.Fatalf("signature %v", err)
	}
	broken := append([]byte(nil), testPublicPacket("A <a@example.test>", 1)...)
	broken = broken[:len(broken)-3]
	if _, err := SplitPublicKeys(broken, 4); err == nil || errors.Is(err, ErrEmpty) {
		t.Fatalf("truncated %v", err)
	}
	if bytes.Equal(testPublicPacket("A <a@example.test>", 1), testPublicPacket("B <b@example.test>", 2)) {
		t.Fatal("fixture packets collided")
	}
}
