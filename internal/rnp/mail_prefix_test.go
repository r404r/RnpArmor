package rnp

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestDearmorSkipsHeaderPadding(t *testing.T) {
	raw := []byte{0xC1, 4, 1, 2, 3, 4}
	enc := base64.StdEncoding.EncodeToString(raw)
	armor := []byte("-----BEGIN PGP MESSAGE-----\n\n" + strings.Repeat("\n", 70<<10) + enc + "\n=ABCD\n-----END PGP MESSAGE-----\n")
	if bytes.Contains(armor[:64<<10], []byte(enc)) {
		t.Fatal("padding did not push the base64 past 64 KiB")
	}
	got := dearmorPrefix(armor, 64<<10)
	if !bytes.Equal(got, raw) {
		t.Fatalf("dearmor %x", got)
	}
	got = leadingPacketPrefix(armor, 64<<10)
	if !bytes.Equal(got, raw) {
		t.Fatalf("prefix %x", got)
	}
}

func TestCompletePacketPrefixStopsBeforePartial(t *testing.T) {
	pkesk := []byte{0xC1, 20}
	pkesk = append(pkesk, bytes.Repeat([]byte{0x11}, 20)...)
	// New-format tag 18, partial body length 224.
	partial := []byte{0xD2, 224}
	raw := append(append([]byte{}, pkesk...), partial...)
	raw = append(raw, bytes.Repeat([]byte{0xAB}, 1000)...)
	got := completePacketPrefix(raw, 64<<10)
	if !bytes.Equal(got, pkesk) {
		t.Fatalf("partial cut len %d want %d", len(got), len(pkesk))
	}

	old := []byte{0x84, 3, 9, 8, 7} // old-format tag 1, 1-byte length
	huge := []byte{0xC1, 255, 0x00, 0x01, 0x00, 0x00}
	huge = append(huge, bytes.Repeat([]byte{0x22}, 32)...)
	both := append(append([]byte{}, old...), huge...)
	got = completePacketPrefix(both, 8)
	if !bytes.Equal(got, old) {
		t.Fatalf("limit cut %x", got)
	}
}

func TestBinaryPrefixKeepsLeadingPacket(t *testing.T) {
	pkt := []byte{0xC1, 2, 0xAA, 0xBB}
	got := leadingPacketPrefix(pkt, 64<<10)
	if !bytes.Equal(got, pkt) {
		t.Fatalf("binary %x", got)
	}
}
