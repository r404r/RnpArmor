//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const crlf = "\r\n"

const encryptedHead = "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"qa-encrypted\"\r\n\r\n"

const encryptedParts = "--qa-encrypted\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n" +
	"--qa-encrypted\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n"

const encryptedEnd = "\r\n--qa-encrypted--\r\n"

const signedBoundary = "qa-signed"

type fileInfo struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func mailHeaders(subject string) string {
	return "From: QA Sender <sender@example.invalid>\r\nTo: QA Recipient <recipient@example.invalid>\r\n" +
		"Date: Tue, 14 Nov 2023 22:13:50 +0000\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\n"
}

func signedEntity() string {
	return "Content-Type: text/plain;\r\n charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"QA canonical caf=C3=A9.\r\nSecond synthetic line.\r\n"
}

func signedMIME(entity, signature string) string {
	signature = strings.ReplaceAll(strings.ReplaceAll(signature, crlf, "\n"), "\n", crlf)
	return "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=\"" + signedBoundary + "\"\r\n\r\n" +
		"--" + signedBoundary + crlf + entity + crlf +
		"--" + signedBoundary + "\r\nContent-Type: application/pgp-signature\r\n\r\n" +
		strings.TrimSuffix(signature, crlf) + crlf +
		"--" + signedBoundary + "--" + crlf
}

func writeEncrypted(w io.Writer, subject string, packet io.Reader) error {
	if _, err := io.WriteString(w, mailHeaders(subject)+encryptedHead+encryptedParts); err != nil {
		return err
	}
	if err := writeB64(w, packet); err != nil {
		return err
	}
	_, err := io.WriteString(w, encryptedEnd)
	return err
}

// A 57-byte input block becomes one 76-column MIME transfer-encoding line.
func writeB64(w io.Writer, src io.Reader) error {
	raw := make([]byte, 57*256)
	line := make([]byte, 76*256)
	folded := make([]byte, 0, 78*256)
	first := true
	for {
		n, err := io.ReadFull(src, raw)
		if err == io.EOF {
			return nil
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return err
		}
		size := base64.StdEncoding.EncodedLen(n)
		base64.StdEncoding.Encode(line[:size], raw[:n])
		folded = folded[:0]
		for start := 0; start < size; start += 76 {
			if !first {
				folded = append(folded, crlf...)
			}
			first = false
			folded = append(folded, line[start:min(start+76, size)]...)
		}
		if _, writeErr := w.Write(folded); writeErr != nil {
			return writeErr
		}
		if err == io.ErrUnexpectedEOF {
			return nil
		}
	}
}

func encryptedReader(raw io.Reader) (io.Reader, error) {
	msg, err := mail.ReadMessage(raw)
	if err != nil {
		return nil, err
	}
	media, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || media != "multipart/encrypted" || params["protocol"] != "application/pgp-encrypted" || params["boundary"] == "" {
		return nil, errors.New("not a PGP/MIME encrypted message")
	}
	parts := multipart.NewReader(msg.Body, params["boundary"])
	control, err := parts.NextPart()
	if err != nil || control.Header.Get("Content-Type") != "application/pgp-encrypted" {
		return nil, errors.New("missing OpenPGP MIME control part")
	}
	data, err := io.ReadAll(control)
	if err != nil || strings.TrimSpace(string(data)) != "Version: 1" {
		return nil, errors.New("incorrect OpenPGP MIME control")
	}
	payload, err := parts.NextPart()
	if err != nil {
		return nil, err
	}
	media, _, err = mime.ParseMediaType(payload.Header.Get("Content-Type"))
	if err != nil || media != "application/octet-stream" || payload.Header.Get("Content-Transfer-Encoding") != "base64" {
		return nil, errors.New("missing base64 OpenPGP payload")
	}
	return base64.NewDecoder(base64.StdEncoding, payload), nil
}

func readPGPMIME(raw []byte) ([]byte, error) {
	payload, err := encryptedReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(payload)
}

func armorPacket(armored string) ([]byte, error) {
	armored = strings.ReplaceAll(armored, crlf, "\n")
	_, data, ok := strings.Cut(armored, "\n\n")
	if !ok {
		return nil, errors.New("missing ASCII armor body")
	}
	var body strings.Builder
	for _, line := range strings.Split(data, "\n") {
		if strings.HasPrefix(line, "=") || strings.HasPrefix(line, "-----END ") {
			return base64.StdEncoding.DecodeString(body.String())
		}
		body.WriteString(line)
	}
	return nil, errors.New("missing ASCII armor tail")
}

func (qa *fixtureRun) checkRecipientPackets(sess *rnp.Session, payload []byte, ids ...string) error {
	dump, err := sess.DumpPackets(qa.ctx, payload, true)
	if err != nil {
		return err
	}
	var packets []struct {
		Header struct {
			Tag int `json:"tag"`
		} `json:"header"`
		KeyID string `json:"keyid"`
	}
	if err := json.Unmarshal([]byte(dump), &packets); err != nil {
		return err
	}
	var actual []string
	for _, packet := range packets {
		if packet.Header.Tag == 1 {
			actual = append(actual, strings.ToUpper(packet.KeyID))
		}
	}
	if !slices.Equal(actual, ids) {
		return fmt.Errorf("PKESK recipient order: got %v, want %v", actual, ids)
	}
	return nil
}

func (qa *fixtureRun) encryptedCases() error {
	sess, err := qa.session(qa.pass)
	if err != nil {
		return err
	}
	defer sess.Close()
	locked, err := qa.newKey(sess, "QA Locked Recipient", 0, true)
	if err != nil {
		return err
	}
	open, err := qa.newKey(sess, "QA Open Recipient", 0, false)
	if err != nil {
		return err
	}
	other, err := qa.newKey(sess, "QA Unrelated Key", 0, false)
	if err != nil {
		return err
	}
	if !locked.IsProtected || open.IsProtected || other.IsProtected {
		return errors.New("fixture recipient protection does not match its plan")
	}
	for label, key := range map[string]rnp.KeySummary{"locked": locked, "open": open, "unrelated": other} {
		id, err := encryptionID(key)
		if err != nil {
			return err
		}
		qa.data.Recipients[label] = recipient{key.Fingerprint, key.KeyID, id, key.IsProtected}
		if err := qa.recipientWorkspace("keys-14-"+label, sess, key.Fingerprint); err != nil {
			return err
		}
	}
	if err := qa.workspace("keys-14-all", sess); err != nil {
		return err
	}
	if err := qa.multiRecipient(sess, locked, open); err != nil {
		return err
	}
	if err := qa.multiAttachments(sess, open.Fingerprint); err != nil {
		return err
	}
	if err := qa.encryptedMSG(sess, open.Fingerprint); err != nil {
		return err
	}
	if err := qa.largeAttachment(open.Fingerprint, "13-large-attachment.eml", 50_000_000, false); err != nil {
		return err
	}
	if qa.saveAbort {
		return qa.largeAttachment(open.Fingerprint, "13-save-abort-50mib.eml", 50<<20, true)
	}
	return nil
}

func (qa *fixtureRun) recipientWorkspace(name string, origins *rnp.Session, fp string) error {
	secret, err := origins.ExportKey(qa.ctx, fp, true)
	if err != nil {
		return err
	}
	sess, err := qa.session(nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	key := []byte(secret)
	defer clear(key)
	if _, err := sess.ImportKeys(qa.ctx, key); err != nil {
		return err
	}
	return qa.workspace(name, sess)
}

func plainEntity(caseName string) string {
	return "Content-Type: text/plain; charset=utf-8\r\n\r\nSynthetic QA " + caseName + crlf
}

func (qa *fixtureRun) encrypt(sess *rnp.Session, inner string, recipients ...string) (string, []byte, error) {
	armor, err := sess.EncryptText(qa.ctx, inner, rnp.EncryptOptions{RecipientFprints: recipients})
	if err != nil {
		return "", nil, err
	}
	raw, err := armorPacket(armor)
	return armor, raw, err
}

func (qa *fixtureRun) writeEncrypted(name, subject string, packet []byte) error {
	var data bytes.Buffer
	if err := writeEncrypted(&data, subject, bytes.NewReader(packet)); err != nil {
		return err
	}
	recovered, err := readPGPMIME(data.Bytes())
	if err != nil || !bytes.Equal(recovered, packet) {
		return errors.New("MIME wrapping changed the ciphertext")
	}
	return qa.write(name, data.Bytes())
}

func (qa *fixtureRun) encryptedMSG(sess *rnp.Session, fp string) error {
	const subject = "QA 10 two OpenPGP MIME attachments"
	inner := plainEntity("10 encrypted message")
	armor, packet, err := qa.encrypt(sess, inner, fp)
	if err != nil {
		return err
	}
	got, err := sess.DecryptText(qa.ctx, armor)
	if err != nil || got.Plaintext != inner {
		return errors.New("encrypted MSG source packet did not decrypt byte-for-byte")
	}
	raw, err := outlookFixture(subject, strings.TrimSpace(encryptedHead), "Conversion display placeholder.\r\n",
		msgAttachment{"application/pgp-encrypted", "version.txt", []byte("Version: 1\r\n")},
		msgAttachment{"application/octet-stream", "encrypted.pgp", packet})
	if err != nil {
		return err
	}
	if err := qa.write("10-encrypted-two-parts.msg", raw); err != nil {
		return err
	}
	return qa.writeEncrypted("10-encrypted-source.eml", subject, packet)
}

func (qa *fixtureRun) multiAttachments(sess *rnp.Session, fp string) error {
	parts := []struct{ name, label string }{
		{"report.txt", "first"}, {"report.txt", "second"}, {"../notes\\safe.txt", "third"},
	}
	var inner bytes.Buffer
	builder := multipart.NewWriter(&inner)
	if err := builder.SetBoundary("qa-mixed"); err != nil {
		return err
	}
	fmt.Fprintf(&inner, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", builder.Boundary())
	body, err := builder.CreatePart(map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}})
	if err != nil {
		return err
	}
	fmt.Fprint(body, "Synthetic QA attachment set.")
	for _, part := range parts {
		name := mime.FormatMediaType("attachment", map[string]string{"filename": part.name})
		out, err := builder.CreatePart(map[string][]string{
			"Content-Type": {"text/plain; charset=utf-8"}, "Content-Disposition": {name},
			"Content-Transfer-Encoding": {"base64"},
		})
		if err != nil {
			return err
		}
		content := []byte("QA attachment " + part.label + crlf)
		if err := writeB64(out, bytes.NewReader(content)); err != nil {
			return err
		}
		digest := sha256.Sum256(content)
		qa.data.Attachments["12-three-attachments.eml"] = append(qa.data.Attachments["12-three-attachments.eml"],
			fileInfo{part.name, int64(len(content)), hex.EncodeToString(digest[:])})
	}
	if err := builder.Close(); err != nil {
		return err
	}
	armor, packet, err := qa.encrypt(sess, inner.String(), fp)
	if err != nil {
		return err
	}
	got, err := sess.DecryptText(qa.ctx, armor)
	if err != nil || got.Plaintext != inner.String() {
		return errors.New("three-attachment message did not decrypt byte-for-byte")
	}
	if err := qa.checkAttachments(strings.NewReader(got.Plaintext), "12-three-attachments.eml"); err != nil {
		return err
	}
	sentinel := []byte("Pre-existing QA destination file.\n")
	if err := os.Mkdir(filepath.Join(qa.out, "12-save-target"), 0o700); err != nil {
		return err
	}
	if err := qa.write("12-save-target/report.txt", sentinel); err != nil {
		return err
	}
	digest := sha256.Sum256(sentinel)
	qa.data.Attachments["12-preexisting-target"] = []fileInfo{{"report.txt", int64(len(sentinel)), hex.EncodeToString(digest[:])}}
	return qa.writeEncrypted("12-three-attachments.eml", "QA 12 three attachments including duplicate names", packet)
}

func (qa *fixtureRun) checkAttachments(input io.Reader, fixture string) error {
	msg, err := mail.ReadMessage(input)
	if err != nil {
		return err
	}
	media, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || media != "multipart/mixed" || params["boundary"] == "" {
		return errors.New("incorrect inner attachment MIME type")
	}
	parts := multipart.NewReader(msg.Body, params["boundary"])
	if _, err := parts.NextPart(); err != nil {
		return err
	}
	for _, want := range qa.data.Attachments[fixture] {
		part, err := parts.NextPart()
		if err != nil {
			return err
		}
		disposition, fields, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		if err != nil || disposition != "attachment" || fields["filename"] != want.Name ||
			part.Header.Get("Content-Transfer-Encoding") != "base64" {
			return fmt.Errorf("attachment metadata mismatch: %s", want.Name)
		}
		hash := sha256.New()
		n, err := io.Copy(hash, base64.NewDecoder(base64.StdEncoding, part))
		if err != nil || n != want.Bytes || hex.EncodeToString(hash.Sum(nil)) != want.SHA256 {
			return fmt.Errorf("attachment bytes mismatch: %s", want.Name)
		}
	}
	if _, err := parts.NextPart(); err != io.EOF {
		return errors.New("unexpected additional attachment or incomplete closing boundary")
	}
	return nil
}

func (qa *fixtureRun) multiRecipient(sess *rnp.Session, locked, open rnp.KeySummary) error {
	inner := plainEntity("14 multiple recipients")
	armor, packet, err := qa.encrypt(sess, inner, locked.Fingerprint, open.Fingerprint)
	if err != nil {
		return err
	}
	qa.data.PacketOrder = []string{
		qa.data.Recipients["locked"].EncryptionPacketID,
		qa.data.Recipients["open"].EncryptionPacketID,
	}
	if err := qa.checkRecipientPackets(sess, packet, qa.data.PacketOrder...); err != nil {
		return err
	}
	for _, label := range []string{"locked", "open", "unrelated"} {
		receiver, err := qa.session(nil)
		if err != nil {
			return err
		}
		err = qa.checkDecrypt(receiver, label, armor, inner)
		receiver.Close()
		if err != nil {
			return err
		}
	}
	if err := qa.writeEncrypted("14-two-recipients.eml", "QA 14 two known recipients", packet); err != nil {
		return err
	}
	_, packet, err = qa.encrypt(sess, inner, locked.Fingerprint)
	if err != nil {
		return err
	}
	if err := qa.checkRecipientPackets(sess, packet, qa.data.Recipients["locked"].EncryptionPacketID); err != nil {
		return err
	}
	// A single protected recipient removes fallback ambiguity in the incorrect
	// passphrase case. The known-recipient fixture remains unchanged.
	if err := qa.writeEncrypted("14-protected-only.eml", "QA 14 protected recipient only", packet); err != nil {
		return err
	}

	_, hidden, err := qa.encrypt(sess, inner, open.Fingerprint)
	if err != nil {
		return err
	}
	if err := qa.checkRecipientPackets(sess, hidden, qa.data.Recipients["open"].EncryptionPacketID); err != nil {
		return err
	}
	if err := hideV3Recipient(hidden, qa.data.Recipients["open"].EncryptionPacketID); err != nil {
		return err
	}
	if err := qa.checkRecipientPackets(sess, hidden, "0000000000000000"); err != nil {
		return err
	}
	if err := qa.verifyHidden(hidden, []byte(inner)); err != nil {
		return err
	}
	return qa.writeEncrypted("14-hidden-recipient.eml", "QA 14 hidden recipient for manual selection", hidden)
}

func (qa *fixtureRun) checkDecrypt(sess *rnp.Session, label, armor, inner string) error {
	if err := sess.LoadFrom(qa.ctx, filepath.Join(qa.out, "keys-14-"+label)); err != nil {
		return err
	}
	if label == "locked" {
		wrong := append(slices.Clone(qa.pass), '!')
		err := sess.SetPassphrase(wrong)
		clear(wrong)
		if err != nil {
			return err
		}
		if _, err := sess.DecryptText(qa.ctx, armor); err == nil {
			return errors.New("wrong passphrase decrypted with locked-only keyring")
		}
		if err := sess.SetPassphrase(qa.pass); err != nil {
			return err
		}
	}
	result, err := sess.DecryptText(qa.ctx, armor)
	if label == "unrelated" {
		if err == nil {
			return errors.New("unrelated-only keyring decrypted a message unexpectedly")
		}
		return nil
	}
	if err != nil || result.Plaintext != inner {
		return fmt.Errorf("%s recipient round trip failed: %v", label, err)
	}
	return nil
}

// The v3 PKESK recipient hint is a public routing field. Zeroing it makes
// an anonymous recipient. The encrypted session key and message are untouched.
func hideV3Recipient(packet []byte, recipientID string) error {
	id, err := hex.DecodeString(recipientID)
	if err != nil || len(id) != 8 || len(packet) < 15 {
		return errors.New("invalid fixture packet or recipient")
	}
	var start int
	switch packet[0] {
	case 0x84: // old packet header, tag 1, one-octet length
		start = 2
	case 0xc1: // new packet header, tag 1, definite-length body
		switch {
		case packet[1] < 192:
			start = 2
		case packet[1] < 224:
			start = 3
		case packet[1] == 255:
			start = 6
		}
	}
	if start == 0 || packet[start] != 3 || !bytes.Equal(packet[start+1:start+9], id) {
		return errors.New("fixture first packet is not the expected v3 PKESK")
	}
	clear(packet[start+1 : start+9])
	return nil
}
