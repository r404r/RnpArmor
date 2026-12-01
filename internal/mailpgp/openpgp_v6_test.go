package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// The macOS package build supplies the public rnp#2520 interoperability
// fixtures from the exact checkout used to build librnp.
func TestRunWorkerOpenPGPV6(t *testing.T) {
	fixtures := os.Getenv("RNPARMOR_OPENPGP_V6_FIXTURES")
	if fixtures == "" {
		t.Skip("RNPARMOR_OPENPGP_V6_FIXTURES is not set")
	}
	lib := libPath(t)
	ctx := context.Background()
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(fixtures, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	secret := read("pkeskv6-ecdh/seckey.asc")
	_, err = sess.ImportKeys(ctx, secret)
	wipe(secret)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := listMailPrimaryKeys(ctx, sess)
	if err != nil || len(keys) != 1 {
		t.Fatalf("fixture key count %d: %v", len(keys), err)
	}
	right := keys[0].Fingerprint
	wrong, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: "Other <other@example.test>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, path, fp string) (Result, error) {
		t.Helper()
		return RunWorker(ctx, os.Args[0], Request{
			Path: path, Workspace: dir, LibraryPath: lib, SelectedFingerprint: fp,
		}, Callbacks{})
	}
	const signedBody = "hello from deltachat core"
	const ecdhSubkeyID = "9C5EECAF63C38506"
	tests := []struct {
		name, packet, body string
		hidden, signed     bool
	}{
		{"legacy anonymous", "pkeskv6-ecdh/seipdv1-anon.asc", signedBody, true, true},
		{"v6 anonymous", "pkeskv6-ecdh/seipdv2-anon.asc", signedBody, true, true},
		{"v6 visible", "pkeskv6-ecdh/seipdv2-fp.asc", "hello v2 visible", false, false},
		{"v6 second anonymous", "dc-anon-v6/msg-two-anon-second.pgp", signedBody, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeFile(t, "encrypted.eml", hiddenEncryptedEML(read(tt.packet)))
			fp := ""
			if tt.hidden {
				res, err := run(t, path, "")
				defer res.Clear()
				if !errors.Is(err, ErrMissingSecret) || len(res.PlainText) != 0 || res.UsedKey != nil {
					t.Fatalf("anonymous recipient without explicit selection: %v", err)
				}
				fp = right
			}
			res, err := run(t, path, fp)
			defer res.Clear()
			if err != nil || !bytes.Contains(res.PlainText, []byte(tt.body)) {
				t.Fatalf("decryption: %v (plaintext length %d)", err, len(res.PlainText))
			}
			if res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, right) {
				t.Fatalf("decryption used an unexpected key: %+v", res.UsedKey)
			}
			if !tt.hidden && !strings.EqualFold(res.UsedKey.PacketID, ecdhSubkeyID) {
				t.Fatalf("visible recipient was not mapped to the ECDH subkey: %+v", res.UsedKey)
			}
			if tt.signed && (res.Protection != ProtectionEncryptedSigned || !sigStatus(res, SignatureValid)) {
				t.Fatalf("expected authenticated plaintext with a valid signature: %+v", res.Signatures)
			}
		})
	}

	t.Run("v6 signed MIME attachment", func(t *testing.T) {
		// Generated from synthetic MIME with the same public upstream test key;
		// the v6 recipient's optional fingerprint was omitted for anonymity.
		path, err := filepath.Abs("testdata/v6-anon-signed-attachment.eml")
		if err != nil {
			t.Fatal(err)
		}
		res, err := run(t, path, ecdhSubkeyID)
		defer res.Clear()
		if err != nil || res.Protection != ProtectionEncryptedSigned ||
			!sigStatus(res, SignatureValid) ||
			!bytes.Contains(res.PlainText, []byte("v6 attachment message body")) ||
			!hasAttText(res, "proof.txt", "v6 attachment bytes") {
			t.Fatalf("signed MIME attachment did not decrypt and verify: %v", err)
		}
	})

	t.Run("wrong key and tampered v6 ciphertext", func(t *testing.T) {
		packet := read("dc-anon-v6/msg-one-anon.pgp")
		checkRejected := func(t *testing.T, packet []byte, fp string) {
			t.Helper()
			path := writeFile(t, "encrypted.eml", hiddenEncryptedEML(packet))
			res, err := run(t, path, fp)
			defer res.Clear()
			if !errors.Is(err, ErrDecrypt) || len(res.PlainText) != 0 || len(res.HTML) != 0 ||
				len(res.Attachments) != 0 || res.UsedKey != nil {
				t.Fatalf("rejected message exposed a result: %v", err)
			}
		}
		checkRejected(t, packet, wrong.Fingerprint)
		packet[len(packet)-1] ^= 1 // Final authentication tag, with packet framing intact.
		checkRejected(t, packet, right)
	})
}
