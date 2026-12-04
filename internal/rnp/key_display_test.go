package rnp

import (
	"context"
	"reflect"
	"testing"
)

func TestKeyDisplayDetailsOnSecretAndPublicRings(t *testing.T) {
	ctx := context.Background()
	pass := newPass(t)
	secret := openSession(t, pass)
	public := openSession(t, pass)
	cases := []struct {
		req     KeyGenRequest
		primary KeyDisplayDetails
		subkey  KeyDisplayDetails
	}{
		{
			req:     KeyGenRequest{UserID: "Modern display <modern@example.test>"},
			primary: KeyDisplayDetails{Curve: "Ed25519", Bits: 255, EncryptionCurve: "Curve25519"},
			subkey:  KeyDisplayDetails{Curve: "Curve25519", Bits: 255},
		},
		{
			req:     KeyGenRequest{UserID: "RSA display <rsa@example.test>", PrimaryAlg: "RSA", PrimaryBits: 3072, SubkeyAlg: "RSA", SubkeyBits: 3072},
			primary: KeyDisplayDetails{Bits: 3072},
			subkey:  KeyDisplayDetails{Bits: 3072},
		},
		{
			req:     KeyGenRequest{UserID: "P-384 display <p384@example.test>", PrimaryAlg: "ECDSA", PrimaryCurve: "NIST P-384", SubkeyAlg: "ECDH", SubkeyCurve: "NIST P-384"},
			primary: KeyDisplayDetails{Curve: "NIST P-384", Bits: 384, EncryptionCurve: "NIST P-384"},
			subkey:  KeyDisplayDetails{Curve: "NIST P-384", Bits: 384},
		},
	}
	want := make(map[string]KeyDisplayDetails)
	for _, tc := range cases {
		key, err := secret.GenerateKeyWithSpec(ctx, tc.req)
		if err != nil {
			t.Fatal(err)
		}
		if len(key.Subkeys) != 1 {
			t.Fatalf("key %s has %d subkeys, want 1", tc.req.UserID, len(key.Subkeys))
		}
		want[key.Fingerprint], want[key.Subkeys[0].Fingerprint] = tc.primary, tc.subkey
		armored, err := secret.ExportKey(ctx, key.Fingerprint, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := public.ImportKeys(ctx, []byte(armored)); err != nil {
			t.Fatal(err)
		}
	}
	for _, ring := range []struct {
		name string
		sess *Session
	}{{"secret", secret}, {"public", public}} {
		t.Run(ring.name, func(t *testing.T) {
			keys, details, err := ring.sess.ListKeysForDisplay(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for fp, expected := range want {
				if got := details[fp]; got != expected {
					t.Errorf("%s: got %+v, want %+v", fp, got, expected)
				}
			}
			normal, err := ring.sess.ListKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(normal, keys) {
				t.Fatal("display collection changed the key summaries")
			}
		})
	}
}

func TestKeyDisplayCombinationMatchesEncryptionRecipient(t *testing.T) {
	ctx := context.Background()
	s := openSession(t, newPass(t))
	key, err := s.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Multiple encryption subkeys <multiple@example.test>"})
	if err != nil {
		t.Fatal(err)
	}
	extra, err := s.AddSubkey(ctx, key.Fingerprint, SubkeyGenRequest{Usage: "encrypt", Algorithm: "ECDH", Curve: "NIST P-384"})
	if err != nil {
		t.Fatal(err)
	}
	checkRecipient := func(wantKeyID string) {
		t.Helper()
		keys, details, err := s.ListKeysForDisplay(ctx)
		if err != nil {
			t.Fatal(err)
		}
		cipher, err := s.EncryptText(ctx, "key display test", EncryptOptions{RecipientFprints: []string{key.Fingerprint}})
		if err != nil {
			t.Fatal(err)
		}
		recipients, err := s.MailPacketRecipients(ctx, []byte(cipher))
		if err != nil {
			t.Fatal(err)
		}
		if len(recipients) != 1 || (wantKeyID != "" && recipients[0].KeyID != wantKeyID) {
			t.Fatalf("unexpected encryption recipients: %+v", recipients)
		}
		primary, ok := primaryIn(keys, key.Fingerprint)
		if !ok {
			t.Fatal("missing primary")
		}
		for _, sub := range primary.Subkeys {
			if sub.KeyID == recipients[0].KeyID {
				curve := details[sub.Fingerprint].Curve
				if got := details[key.Fingerprint].EncryptionCurve; curve == "" || got != curve {
					t.Fatalf("displayed encryption curve %q, recipient curve %q", got, curve)
				}
				return
			}
		}
		t.Fatal("recipient missing from subkeys")
	}
	checkRecipient("")
	if err := s.RevokeKey(ctx, key.Subkeys[0].Fingerprint, "retired", ""); err != nil {
		t.Fatal(err)
	}
	checkRecipient(extra.KeyID)
}
