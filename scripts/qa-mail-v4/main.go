//go:build linux

// qa-mail-v4 generates synthetic fixtures and checks their expected properties
// against the project's fixed librnp. It never invokes the mail feature.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	sampleClock = uint64(1_700_000_000)
	bobPacketID = "D49F819B2F11BDED"
	bobPrimary  = "1023F257FE6E5B6E"
	bobFP       = "3AB22C4F084C33E2031955DE1023F257FE6E5B6E"
)

type fixtureRun struct {
	ctx       context.Context
	lib       string
	out       string
	pass      []byte
	saveAbort bool
	data      manifest
}

type manifest struct {
	Recipients  map[string]recipient  `json:"recipients"`
	PacketOrder []string              `json:"two_recipient_packet_order"`
	Signers     map[string]keyCheck   `json:"signers"`
	Attachments map[string][]fileInfo `json:"attachments"`
}

type recipient struct {
	PrimaryFingerprint string `json:"primary_fingerprint"`
	PrimaryID          string `json:"primary_id"`
	EncryptionPacketID string `json:"encryption_packet_id"`
	Protected          bool   `json:"protected"`
}

type keyCheck struct {
	Fingerprint         string `json:"fingerprint"`
	SignedUTC           string `json:"signed_utc"`
	TransitionUTC       string `json:"transition_utc"`
	UpdatedLibrnpStatus uint32 `json:"updated_librnp_status"`
	UpdatedLibrnpText   string `json:"updated_librnp_status_text"`
}

func main() {
	out := flag.String("out", "", "new fixture directory under the system temporary directory")
	original := flag.String("original", "", "read-only path to the supplied fixture directory for the sample 08 check")
	saveAbort := flag.Bool("save-abort", false, "also generate the ordered small + 50 MiB attachment fixture")
	flag.Parse()
	if err := generate(*out, *original, *saveAbort); err != nil {
		fmt.Fprintln(os.Stderr, "qa-mail-v4:", err)
		os.Exit(1)
	}
	fmt.Println("Fixture checks passed. See qa-manifest.json in", *out)
}

func generate(out, original string, saveAbort bool) (err error) {
	if original == "" {
		return errors.New("-original is required")
	}
	pass := []byte(os.Getenv("RNPARMOR_QA_PASSPHRASE"))
	os.Unsetenv("RNPARMOR_QA_PASSPHRASE")
	defer clear(pass)
	if len(pass) < 8 || len(pass) > 128 {
		return errors.New("set a disposable RNPARMOR_QA_PASSPHRASE between 8 and 128 bytes")
	}
	lib := os.Getenv("RNPARMOR_LIBRNP")
	if !filepath.IsAbs(lib) {
		return errors.New("RNPARMOR_LIBRNP must be the absolute path to the fixed librnp")
	}
	if _, err := rnp.Probe(lib); err != nil {
		return fmt.Errorf("check fixed librnp: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(out))
	if err != nil || !filepath.IsAbs(out) || filepath.Clean(out) != out {
		return errors.New("-out must be a clean absolute path with an existing parent")
	}
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return err
	}
	relative, err := filepath.Rel(temp, parent)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("-out must be under the system temporary directory")
	}
	out = filepath.Join(parent, filepath.Base(out))
	if err := os.Mkdir(out, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(out))
		}
	}()
	qa := fixtureRun{
		ctx: context.Background(), lib: lib, out: out, pass: pass, saveAbort: saveAbort,
		data: manifest{
			Recipients: make(map[string]recipient), Signers: make(map[string]keyCheck),
			Attachments: make(map[string][]fileInfo),
		},
	}
	for _, step := range []struct {
		name string
		work func() error
	}{
		{"supplied sample 08", func() error { return qa.checkBob(original) }},
		{"case 8 and signed MSG", qa.signatures},
		{"case 9", qa.malformed},
		{"cases 10, 12, 13 and 14", qa.encryptedCases},
	} {
		if err := step.work(); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	value, err := json.MarshalIndent(qa.data, "", "  ")
	if err != nil {
		return err
	}
	return qa.write("qa-manifest.json", append(value, '\n'))
}

func (qa *fixtureRun) write(name string, contents []byte) error {
	return os.WriteFile(filepath.Join(qa.out, name), contents, 0o600)
}

func (qa *fixtureRun) session(pass []byte) (*rnp.Session, error) {
	return rnp.OpenOptionalPass(qa.lib, pass)
}

func (qa *fixtureRun) workspace(name string, sess *rnp.Session) error {
	path := filepath.Join(qa.out, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		return err
	}
	return sess.SaveTo(qa.ctx, path)
}

func (qa *fixtureRun) publicWorkspace(name string, imports ...string) error {
	sess, err := qa.session(nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	for _, key := range imports {
		if _, err := sess.ImportKeys(qa.ctx, []byte(key)); err != nil {
			return err
		}
	}
	return qa.workspace(name, sess)
}

func (qa *fixtureRun) newKey(sess *rnp.Session, name string, lifetime uint32, protected bool) (rnp.KeySummary, error) {
	return sess.GenerateKeyWithSpec(qa.ctx, rnp.KeyGenRequest{
		UserID:     name + " <" + strings.ToLower(strings.ReplaceAll(name, " ", "-")) + "@example.invalid>",
		PrimaryAlg: "EDDSA", PrimaryCurve: "Ed25519", SubkeyAlg: "ECDH", SubkeyCurve: "Curve25519",
		ExpirationSec: lifetime, Unprotected: !protected,
	})
}

func encryptionID(key rnp.KeySummary) (string, error) {
	for _, sub := range key.Subkeys {
		if sub.CanEncrypt && len(sub.KeyID) == 16 {
			return sub.KeyID, nil
		}
	}
	return "", fmt.Errorf("missing encryption subkey on %s", key.KeyID)
}

func (qa *fixtureRun) checkBob(original string) error {
	msg, err := os.ReadFile(filepath.Join(original, "08-pgp-mime-encrypted-unknown-key.eml"))
	if err != nil {
		return err
	}
	packet, err := readPGPMIME(msg)
	if err != nil {
		return err
	}
	sess, err := qa.session(nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	if err := qa.checkRecipientPackets(sess, packet, bobPacketID); err != nil {
		return err
	}
	bob, err := os.ReadFile(filepath.Join(original, "bob-test-public.asc"))
	if err != nil {
		return err
	}
	if _, err := sess.ImportKeys(qa.ctx, bob); err != nil {
		return err
	}
	keys, err := sess.ListKeys(qa.ctx)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key.Fingerprint != bobFP || key.KeyID != bobPrimary || key.HasSecret {
			continue
		}
		id, err := encryptionID(key)
		if err != nil {
			return err
		}
		if id == bobPacketID {
			qa.data.Recipients["supplied-08-bob"] = recipient{bobFP, bobPrimary, bobPacketID, false}
			return nil
		}
	}
	return errors.New("Bob public reference does not link packet subkey to stated primary")
}

func (qa *fixtureRun) signatures() error {
	signer, err := qa.session(nil)
	if err != nil {
		return err
	}
	defer signer.Close()
	if err := signer.SetTimestamp(qa.ctx, sampleClock); err != nil {
		return err
	}
	expired, err := qa.newKey(signer, "QA Expiring", 120, false)
	if err != nil {
		return err
	}
	revoked, err := qa.newKey(signer, "QA Retired", 0, false)
	if err != nil {
		return err
	}
	signedAt := sampleClock + 30
	if err := signer.SetTimestamp(qa.ctx, signedAt); err != nil {
		return err
	}
	entity := signedEntity()
	expSig, err := signer.SignText(qa.ctx, entity, expired.Fingerprint, rnp.SignModeDetached, "SHA256")
	if err != nil {
		return err
	}
	revSig, err := signer.SignText(qa.ctx, entity, revoked.Fingerprint, rnp.SignModeDetached, "SHA256")
	if err != nil {
		return err
	}
	revBefore, err := signer.ExportKey(qa.ctx, revoked.Fingerprint, false)
	if err != nil {
		return err
	}
	expPub, err := signer.ExportKey(qa.ctx, expired.Fingerprint, false)
	if err != nil {
		return err
	}
	if err := qa.publicWorkspace("keys-08-control", expPub, revBefore); err != nil {
		return err
	}
	revokedAt := sampleClock + 180
	if err := signer.SetTimestamp(qa.ctx, revokedAt); err != nil {
		return err
	}
	if err := signer.RevokeKey(qa.ctx, revoked.Fingerprint, "retired", "synthetic QA fixture"); err != nil {
		return err
	}
	revAfter, err := signer.ExportKey(qa.ctx, revoked.Fingerprint, false)
	if err != nil {
		return err
	}
	if err := qa.publicWorkspace("keys-08-status", expPub, revAfter); err != nil {
		return err
	}
	for _, item := range []struct {
		slug, title, sig, publicKey string
		key                         rnp.KeySummary
		transition                  uint64
		revoked                     bool
	}{
		{"expired", "QA 08 valid signature with expired key", expSig, expPub, expired, sampleClock + 120, false},
		{"revoked", "QA 08 valid signature with retired key", revSig, revAfter, revoked, revokedAt, true},
	} {
		status, err := qa.checkSignature(entity, item.sig, item.publicKey, item.key.Fingerprint, signedAt, item.transition, item.revoked)
		if err != nil {
			return fmt.Errorf("%s: %w", item.slug, err)
		}
		qa.data.Signers[item.slug] = status
		if err := qa.write("08-"+item.slug+".eml", []byte(mailHeaders(item.title)+signedMIME(entity, item.sig))); err != nil {
			return err
		}
		if err := qa.write("08-"+item.slug+".sig.asc", []byte(item.sig)); err != nil {
			return err
		}
	}
	if err := qa.write("08-signed-entity.mime", []byte(entity)); err != nil {
		return err
	}
	return qa.signedMSG(entity)
}

func (qa *fixtureRun) checkSignature(entity, sig, key, fp string, created, transition uint64, revoked bool) (keyCheck, error) {
	sess, err := qa.session(nil)
	if err != nil {
		return keyCheck{}, err
	}
	defer sess.Close()
	if _, err := sess.ImportKeys(qa.ctx, []byte(key)); err != nil {
		return keyCheck{}, err
	}
	if err := sess.SetTimestamp(qa.ctx, created+1); err != nil {
		return keyCheck{}, err
	}
	checked, err := sess.VerifyText(qa.ctx, entity, sig)
	if err != nil || !checked.MathValid || checked.IdentityTrusted || checked.SignerFingerprint != fp ||
		uint64(checked.CreatedUnix) != created || checked.ExpiresUnix != 0 {
		return keyCheck{}, fmt.Errorf("historical detached verification at signing time: %+v, %v", checked, err)
	}
	if err := sess.SetTimestamp(qa.ctx, transition+1); err != nil {
		return keyCheck{}, err
	}
	keys, err := sess.ListKeys(qa.ctx)
	if err != nil {
		return keyCheck{}, err
	}
	for _, summary := range keys {
		if summary.Fingerprint != fp {
			continue
		}
		if summary.IsRevoked != revoked || (!revoked && summary.ExpiresUnix != transition) ||
			summary.KeyValidAt(time.Unix(int64(transition+1), 0)) {
			return keyCheck{}, errors.New("post-transition key status is incorrect")
		}
		got, err := sess.VerifyText(qa.ctx, entity, sig)
		if err != nil || !got.MathValid || got.IdentityTrusted {
			return keyCheck{}, fmt.Errorf("valid signature with an unusable key was not distinguished: %+v, %v", got, err)
		}
		changed := strings.Replace(entity, "canonical", "Canonical", 1)
		altered, _ := sess.VerifyText(qa.ctx, changed, sig)
		if changed == entity || altered.MathValid || altered.IdentityTrusted {
			return keyCheck{}, errors.New("altered or trusted signed entity")
		}
		return keyCheck{fp, utc(created), utc(transition), got.Status, got.StatusText}, nil
	}
	return keyCheck{}, errors.New("signer is absent from verification ring")
}

func utc(unix uint64) string {
	return time.Unix(int64(unix), 0).UTC().Format(time.RFC3339)
}

func (qa *fixtureRun) signedMSG(entity string) error {
	sess, err := qa.session(nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	key, err := qa.newKey(sess, "QA MSG Signer", 0, false)
	if err != nil {
		return err
	}
	sig, err := sess.SignText(qa.ctx, entity, key.Fingerprint, rnp.SignModeDetached, "SHA256")
	if err != nil {
		return err
	}
	pub, err := sess.ExportKey(qa.ctx, key.Fingerprint, false)
	if err != nil {
		return err
	}
	if err := qa.publicWorkspace("keys-10-signed", pub); err != nil {
		return err
	}
	check, err := sess.VerifyText(qa.ctx, entity, sig)
	if err != nil || !check.MathValid || check.SignerFingerprint != key.Fingerprint {
		return errors.New("MSG source entity did not verify")
	}
	mime := signedMIME(entity, sig)
	head, _, _ := strings.Cut(mime, crlf+crlf)
	body := "QA canonical café.\r\nSecond synthetic line.\r\n"
	if result, _ := sess.VerifyText(qa.ctx, body, sig); result.MathValid {
		return errors.New("lossy display body unexpectedly verifies")
	}
	for _, item := range []struct{ name, title, media, filename, data string }{
		{"10-signed-preserved.msg", "QA 10 exact signed MIME", "multipart/signed", "signed.mime", mime},
		{"10-signed-lossy.msg", "QA 10 detached signature only", "application/pgp-signature", "signature.asc", sig},
	} {
		raw, err := outlookFixture(item.title, head, body, msgAttachment{item.media, item.filename, []byte(item.data)})
		if err != nil {
			return err
		}
		if err := qa.write(item.name, raw); err != nil {
			return err
		}
	}
	return qa.write("10-signed-source.eml", []byte(mailHeaders("QA 10 exact signed MIME")+mime))
}

func (qa *fixtureRun) malformed() error {
	bad := mailHeaders("QA 09 incomplete OpenPGP MIME") + encryptedHead +
		"--qa-encrypted\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n"
	if _, err := readPGPMIME([]byte(bad)); err == nil {
		return errors.New("incomplete fixture unexpectedly contains an encrypted payload")
	}
	if err := qa.write("09-truncated.eml", []byte(bad)); err != nil {
		return err
	}
	var nonMail bytes.Buffer
	archive := zip.NewWriter(&nonMail)
	if err := archive.Close(); err != nil {
		return err
	}
	if _, err := mail.ReadMessage(bytes.NewReader(nonMail.Bytes())); err == nil {
		return errors.New("ZIP fixture unexpectedly parsed as a mail message")
	}
	return qa.write("09-not-mail.eml", nonMail.Bytes())
}
