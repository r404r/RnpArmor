package mailpgp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Place alongside encrypted_trial_test.go. All three keys and both messages
// are synthesized per run. AUDIT_APP may name a freshly built rnparmor binary.
func TestSelectedEncryptedMessageTrialRegression(t *testing.T) {
	ctx := context.Background()
	exe := os.Getenv("AUDIT_APP")
	if exe == "" {
		exe = os.Args[0]
	}
	a := mustOpenKey(t, ctx, "Signer A <a@example.test>")
	b := mustOpenKey(t, ctx, "Signer B <b@example.test>")
	r := mustOpenKey(t, ctx, "Receiver <r@example.test>")
	importPublic(t, ctx, b.sess, r)
	part := mixedPart(textPart("inner-probe"), keyPart("a.asc", "application/pgp-keys", a.bin, true), keyPart("b.asc", "application/pgp-keys", b.bin, true))
	signed := detachedMail("From: Signer A <a@example.test>\r\nSubject: nested\r\n", part, signPart(t, ctx, a, a.sum.Fingerprint, part))
	headers := "From: Sender <b@example.test>\r\nSubject: forward\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=FWD\r\n\r\n"
	forward := []byte(headers + "--FWD\r\nContent-Type: text/plain\r\n\r\nouter-note\r\n--FWD\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"inner.eml\"\r\n\r\n" + string(signed) + "\r\n--FWD--\r\n")
	for _, tc := range []struct {
		name   string
		body   []byte
		packet bool
		want   openedKey
	}{
		{"selected-forward", forward, false, a},
		{"mime-plus-packet", signed, true, b},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			if err := r.sess.SaveTo(ctx, ws); err != nil {
				t.Fatal(err)
			}
			cipher := encryptTo(t, ctx, b, r.sum.Fingerprint, tc.body, tc.packet)
			req := Request{Path: putFile(t, t.TempDir(), "case.msg", msgGpgOL([]byte("Content-Type: text/plain\r\n\r\nskeleton"), cipher)), Workspace: ws, LibraryPath: libPath(t)}
			open, err := RunWorker(ctx, exe, req, Callbacks{})
			if !tc.packet {
				if !errors.Is(err, ErrChooseLayer) {
					t.Fatalf("no layer choice: %v", err)
				}
				req.Layer = layerByProtection(t, open.Layers, ProtectionSigned).Path
				open.Clear()
				open, err = RunWorker(ctx, exe, req, Callbacks{})
			}
			if err != nil || !bytes.Contains(open.PlainText, []byte("inner-probe")) || !sigStatus(open, SignatureMissingKey) {
				t.Fatalf("cannot open signed text: %v", err)
			}
			if tc.packet && len(open.Signatures) != 2 {
				t.Fatalf("opened %d signatures", len(open.Signatures))
			}
			req.SourceSHA, req.LayerSHA = open.SourceSHA, open.LayerSHA
			open.Clear()
			for _, origin := range []string{"mail", "file"} {
				in := KeyInspect{Request: req, Origin: origin}
				if origin == "file" {
					in.File = tc.want.bin
				}
				p, err := RunKeyPreview(ctx, exe, in)
				if err != nil {
					t.Fatal(err)
				}
				chosen := -1
				for i, c := range p.Candidates {
					if strings.EqualFold(c.PrimaryFingerprint, tc.want.sum.Fingerprint) && keyUsable(p.Trials, i) {
						chosen = i
					}
				}
				if chosen < 0 {
					t.Errorf("%s: expected usable signer, candidates=%d trials=%+v", origin, len(p.Candidates), p.Trials)
					p.Clear()
					continue
				}
				if origin == "mail" && tc.packet && len(p.Trials) != 2 {
					t.Errorf("expected both signature trials; got %d", len(p.Trials))
				}
				if origin == "file" {
					key := p.Candidates[chosen]
					got, err := RunKeyApply(ctx, exe, KeyApply{Request: req, Binding: p.Binding, Selected: key.PrimaryFingerprint, Packets: key.Packets})
					if err != nil || !got.Written {
						t.Fatalf("apply %v %+v", err, got)
					}
					check, err := RunWorker(ctx, exe, req, Callbacks{})
					if err != nil {
						t.Fatal(err)
					}
					verified := false
					for _, sig := range check.Signatures {
						if sig.Status == SignatureValid && strings.EqualFold(sig.Signer.PrimaryFingerprint, key.PrimaryFingerprint) {
							verified = true
						}
					}
					check.Clear()
					if !verified {
						t.Fatal("selected fingerprint did not verify on reopen")
					}
					if tc.packet {
						assertRingHas(t, ctx, ws, a.sum.Fingerprint, false)
					}
					if _, err := os.Stat(filepath.Join(ws, "pubring.gpg")); err != nil {
						t.Fatal(err)
					}
				}
				p.Clear()
			}
		})
	}
}
