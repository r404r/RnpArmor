package mailpgp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestResultWireFidelity(t *testing.T) {
	res := Result{
		Protection: ProtectionEncrypted,
		HTML:       []byte{},
		Signatures: []Signature{{
			Status:          SignatureValid,
			Algorithm:       "SHA256",
			SignatureExpiry: false,
		}},
		Layers: []Layer{{Path: []int{}, Subject: "s", Protection: ProtectionPlain}},
		UsedKey: &Key{
			PrimaryFingerprint: "AA",
			Protected:          true,
		},
	}
	raw, err := marshalResult(res)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"plain":null`)) || !bytes.Contains(raw, []byte(`"html":""`)) {
		t.Fatalf("nil/empty body collapsed: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"SignatureExpiry":false`)) || !bytes.Contains(raw, []byte(`"Protected":true`)) {
		t.Fatalf("bool dropped: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"Path":[]`)) {
		t.Fatalf("empty path dropped: %s", raw)
	}
	out, err := unmarshalResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.PlainText != nil || out.HTML == nil || len(out.HTML) != 0 {
		t.Fatalf("plain %v html %v", out.PlainText, out.HTML)
	}
	if len(out.Layers) != 1 || out.Layers[0].Path == nil || len(out.Layers[0].Path) != 0 {
		t.Fatalf("path %#v", out.Layers)
	}
	if out.Signatures[0].SignatureExpiry || out.UsedKey == nil || !out.UsedKey.Protected {
		t.Fatalf("bool round trip %+v %+v", out.Signatures, out.UsedKey)
	}

	exp := Result{Signatures: []Signature{{SignatureExpiry: true}}}
	raw, err = marshalResult(exp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"layers":null`)) || !bytes.Contains(raw, []byte(`"SignatureExpiry":true`)) {
		t.Fatalf("nil layers: %s", raw)
	}
	out, err = unmarshalResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.Layers != nil || !out.Signatures[0].SignatureExpiry {
		t.Fatalf("nil layers became %#v expiry %v", out.Layers, out.Signatures[0].SignatureExpiry)
	}
	empty := Result{Layers: []Layer{}}
	raw, err = marshalResult(empty)
	if err != nil {
		t.Fatal(err)
	}
	out, err = unmarshalResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.Layers == nil || len(out.Layers) != 0 {
		t.Fatalf("empty layers %#v", out.Layers)
	}
}

func TestPartialFrameWiped(t *testing.T) {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], 8)
	hdr[4] = frameResult
	r := io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader([]byte("SECRET")))
	typ, payload, err := readFrame(r)
	if err == nil || payload != nil || typ != 0 {
		t.Fatalf("typ %d payload %q err %v", typ, payload, err)
	}
}

func TestWorkerDoesNotOpenConsole(t *testing.T) {
	cmd := exec.Command("/bin/true")
	hideWorkerWindow(cmd)
	if runtime.GOOS == "windows" {
		t.Fatal("this test binary is not a Windows run")
	}
	if cmd.SysProcAttr != nil {
		t.Fatal("worker set process attributes")
	}
}

func TestServeWorkerPlainPipe(t *testing.T) {
	lib := libPath(t)
	path := writeFile(t, "pipe.eml", []byte("From: a@test.example\r\nTo: b@test.example\r\nSubject: pipe\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\npipe-body\r\n"))
	pr, pw := io.Pipe()
	rr, rw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		errc <- ServeWorker(pr, rw)
		_ = rw.Close()
	}()
	req, err := json.Marshal(workerRequest{Path: path, Library: lib})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(pw, frameRequest, req); err != nil {
		t.Fatal(err)
	}
	wipe(req)
	var stages []Stage
	for {
		typ, payload, rerr := readFrame(rr)
		if rerr != nil {
			t.Fatal(rerr)
		}
		switch typ {
		case frameProgress:
			var p Progress
			if err := json.Unmarshal(payload, &p); err != nil {
				t.Fatal(err)
			}
			if p.Stage == "" {
				t.Fatal("empty stage")
			}
			stages = append(stages, p.Stage)
			wipe(payload)
		case frameResult:
			res, err := unmarshalResult(payload)
			wipe(payload)
			_ = pw.Close()
			if err != nil {
				t.Fatal(err)
			}
			if e := <-errc; e != nil {
				t.Fatal(e)
			}
			if !bytes.Contains(res.PlainText, []byte("pipe-body")) {
				t.Fatalf("body %q", res.PlainText)
			}
			if !stageHas(stages, StageParse) || !stageHas(stages, StageAttachments) {
				t.Fatalf("stages %v", stages)
			}
			res.Clear()
			return
		default:
			wipe(payload)
			t.Fatalf("frame %d", typ)
		}
	}
}

func TestRunWorkerCryptoStages(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sum, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Stage <stage@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := sess.MailEncrypt(ctx, []byte("stage-marker"), rnp.EncryptOptions{
		RecipientFprints: []string{sum.Fingerprint}, Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	var stages []Stage
	res, err := RunWorker(ctx, os.Args[0], Request{
		Path: writeFile(t, "stage.eml", clearEML(string(cipher))), Workspace: dir, LibraryPath: lib,
	}, Callbacks{Progress: func(p Progress) {
		stages = append(stages, p.Stage)
		if p.Total != 0 {
			t.Fatalf("invented total %d", p.Total)
		}
	}})
	if err != nil || !bytes.Contains(res.PlainText, []byte("stage-marker")) {
		t.Fatalf("err %v body %q stages %v", err, res.PlainText, stages)
	}
	if !stageHas(stages, StageParse) || !stageHas(stages, StageDecrypt) || !stageHas(stages, StageAttachments) {
		t.Fatalf("stages %v", stages)
	}
	if !stageHas(stages, StageMatch) {
		t.Fatalf("match missing %v", stages)
	}
	res.Clear()
}

func TestRunWorkerPrecanceled(t *testing.T) {
	lib := libPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := writeFile(t, "pre.eml", []byte("From: a\r\nTo: b\r\nSubject: c\r\n\r\nsecret-body\r\n"))
	res, err := RunWorker(ctx, os.Args[0], Request{Path: path, LibraryPath: lib}, Callbacks{})
	if err == nil || len(res.PlainText) != 0 || len(res.Attachments) != 0 {
		t.Fatalf("err %v plain %d", err, len(res.PlainText))
	}
}

func TestWorkerFiftyMiBAttachment(t *testing.T) {
	lib := libPath(t)
	const n = 50<<20 + 1
	payload := make([]byte, n)
	payload[0], payload[1] = 0xA1, 0xB2
	payload[n-2], payload[n-1] = 0xC3, 0xD4
	var b bytes.Buffer
	b.WriteString("From: T <t@test.example>\r\nTo: T <t@test.example>\r\nSubject: att\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=BIG\r\n\r\n")
	b.WriteString("--BIG\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nshort\r\n")
	b.WriteString("--BIG\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"blob.bin\"\r\n\r\n")
	b.Write(payload)
	b.WriteString("\r\n--BIG--\r\n")
	wipe(payload)
	path := writeFile(t, "bigatt.eml", b.Bytes())
	b.Reset()
	var stages []Stage
	res, err := RunWorker(context.Background(), os.Args[0], Request{Path: path, LibraryPath: lib}, Callbacks{
		Progress: func(p Progress) { stages = append(stages, p.Stage) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Attachments) != 1 {
		t.Fatalf("attachments %d stages %v", len(res.Attachments), stages)
	}
	got := res.Attachments[0].Bytes
	if len(got) != n || got[0] != 0xA1 || got[1] != 0xB2 || got[n-2] != 0xC3 || got[n-1] != 0xD4 {
		t.Fatalf("len %d ends %x %x", len(got), first2(got), last2(got))
	}
	if !stageHas(stages, StageParse) || !stageHas(stages, StageAttachments) {
		t.Fatalf("stages %v", stages)
	}
	res.Clear()
}

func TestRecipientSurvivesLargeArmor(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	recip, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Real <real@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.SetPassphrase([]byte("pw-decoy")); err != nil {
		t.Fatal(err)
	}
	var decoy rnp.KeySummary
	for i := 0; i < 64; i++ {
		k, gerr := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Decoy <decoy@test.example>"})
		if gerr != nil {
			t.Fatal(gerr)
		}
		if k.Fingerprint < recip.Fingerprint {
			decoy = k
			break
		}
	}
	if decoy.Fingerprint == "" || !(decoy.Fingerprint < recip.Fingerprint) {
		t.Fatalf("no protected key sorts first recip %s", recip.Fingerprint)
	}
	encID := encryptionKeyID(recip)
	small, err := sess.MailEncrypt(ctx, []byte("pad-marker"), rnp.EncryptOptions{
		RecipientFprints: []string{recip.Fingerprint}, Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	padded := insertArmorGap(small, 70<<10)
	recips, err := sess.MailPacketRecipients(ctx, padded)
	if err != nil || !recipientHas(recips, encID) {
		t.Fatalf("padded err %v recips %+v want %s recip %s decoy %s", err, recips, encID, recip.Fingerprint, decoy.Fingerprint)
	}
	plain := make([]byte, 128<<10)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	plain[0], plain[len(plain)-1] = 0x51, 0x52
	cipher, err := sess.MailEncrypt(ctx, plain, rnp.EncryptOptions{
		RecipientFprints: []string{recip.Fingerprint}, Compression: "zip", CompressionLevel: 9, Armor: true,
	})
	wipe(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(cipher) <= 64<<10 {
		t.Fatalf("armor %d did not pass 64 KiB", len(cipher))
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	res, err := Process(ctx, Request{
		Path: writeFile(t, "wide.eml", clearEML(string(cipher))), Workspace: dir, LibraryPath: lib,
	}, Callbacks{})
	if err != nil || len(res.PlainText) != 128<<10 || res.PlainText[0] != 0x51 || res.PlainText[len(res.PlainText)-1] != 0x52 {
		t.Fatalf("large err %v len %d recip %s decoy %s", err, len(res.PlainText), recip.Fingerprint, decoy.Fingerprint)
	}
	if res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, recip.Fingerprint) || res.UsedKey.Protected {
		t.Fatalf("used %+v recip %s decoy %s", res.UsedKey, recip.Fingerprint, decoy.Fingerprint)
	}
	if !resultHasRecipient(res, encID, recip.Fingerprint) {
		t.Fatalf("recipients %+v want %s or %s decoy %s", res.Recipients, encID, recip.Fingerprint, decoy.Fingerprint)
	}
	res.Clear()
}

func stageHas(stages []Stage, want Stage) bool {
	for _, st := range stages {
		if st == want {
			return true
		}
	}
	return false
}

func encryptionKeyID(k rnp.KeySummary) string {
	for _, sub := range k.Subkeys {
		if sub.CanEncrypt && sub.KeyID != "" {
			return strings.ToUpper(sub.KeyID)
		}
	}
	if len(k.Subkeys) > 0 && k.Subkeys[0].KeyID != "" {
		return strings.ToUpper(k.Subkeys[0].KeyID)
	}
	return strings.ToUpper(k.KeyID)
}

func recipientHas(recips []rnp.MailRecipient, id string) bool {
	for _, r := range recips {
		if strings.EqualFold(r.KeyID, id) {
			return true
		}
	}
	return false
}

func resultHasRecipient(res Result, packetID, primaryFP string) bool {
	for _, r := range res.Recipients {
		if strings.EqualFold(r.PacketID, packetID) || strings.EqualFold(r.PrimaryFingerprint, primaryFP) {
			return true
		}
	}
	return false
}

func insertArmorGap(armor []byte, n int) []byte {
	begin := bytes.Index(armor, []byte("-----BEGIN "))
	if begin < 0 {
		return armor
	}
	rest := armor[begin:]
	sep := []byte("\n\n")
	i := bytes.Index(rest, sep)
	if i < 0 {
		sep = []byte("\r\n\r\n")
		i = bytes.Index(rest, sep)
	}
	if i < 0 {
		return armor
	}
	at := begin + i + len(sep)
	out := make([]byte, 0, len(armor)+n)
	out = append(out, armor[:at]...)
	out = append(out, bytes.Repeat([]byte{'\n'}, n)...)
	out = append(out, armor[at:]...)
	return out
}

func first2(b []byte) []byte {
	if len(b) < 2 {
		return b
	}
	return b[:2]
}

func last2(b []byte) []byte {
	if len(b) < 2 {
		return b
	}
	return b[len(b)-2:]
}

func TestCanceledPassphraseKills(t *testing.T) {
	// The existing large-message cancel covers the race. This checks a
	// passphrase error is not delivered as plaintext.
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.SetPassphrase([]byte("pw-secret")); err != nil {
		t.Fatal(err)
	}
	prot, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "OnlyProt <p@test.example>"})
	if err != nil {
		t.Fatal(err)
	}
	small, err := sess.MailEncrypt(ctx, []byte("only-protected"), rnp.EncryptOptions{
		RecipientFprints: []string{prot.Fingerprint}, Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, "onlyprot.eml", clearEML(string(small)))
	res, err := RunWorker(ctx, os.Args[0], Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrBadPassphrase) || len(res.PlainText) != 0 {
		t.Fatalf("nil pass err %v plain %d", err, len(res.PlainText))
	}
}

func TestRunWorkerSwitchCandidates(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	a, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Switch A <a@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Switch B <b@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := sess.MailEncrypt(ctx, []byte("switch-body"), rnp.EncryptOptions{
		RecipientFprints: []string{a.Fingerprint, b.Fingerprint}, Armor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, "switch.eml", clearEML(string(cipher)))
	res, err := RunWorker(ctx, os.Args[0], Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("switch-body")) {
		t.Fatalf("auto err %v body %q", err, res.PlainText)
	}
	if res.UsedKey == nil {
		t.Fatal("auto used key missing")
	}
	fps := map[string]bool{}
	for _, c := range res.Candidates {
		fps[strings.ToUpper(c.PrimaryFingerprint)] = true
	}
	if len(res.Candidates) != 2 || !fps[strings.ToUpper(a.Fingerprint)] || !fps[strings.ToUpper(b.Fingerprint)] {
		t.Fatalf("candidates %+v", res.Candidates)
	}
	other := a.Fingerprint
	if strings.EqualFold(res.UsedKey.PrimaryFingerprint, a.Fingerprint) {
		other = b.Fingerprint
	}
	res.Clear()
	res, err = RunWorker(ctx, os.Args[0], Request{
		Path: path, Workspace: dir, LibraryPath: lib, SelectedFingerprint: other,
	}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("switch-body")) {
		t.Fatalf("switch err %v body %q", err, res.PlainText)
	}
	if res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, other) {
		t.Fatalf("switched used %+v want %s", res.UsedKey, other)
	}
	res.Clear()
}

func TestRunWorkerHiddenRecipient(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	right, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Hidden <hidden@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Other <other@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	owned := map[string]bool{strings.ToUpper(right.Fingerprint): true, strings.ToUpper(right.KeyID): true}
	listed, err := sess.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range listed {
		if !strings.EqualFold(k.Fingerprint, right.Fingerprint) {
			continue
		}
		owned[strings.ToUpper(k.KeyID)] = true
		for _, sub := range k.Subkeys {
			owned[strings.ToUpper(sub.Fingerprint)] = true
			owned[strings.ToUpper(sub.KeyID)] = true
		}
	}
	packet, err := sess.MailEncrypt(ctx, []byte("hidden-body-marker"), rnp.EncryptOptions{
		RecipientFprints: []string{right.Fingerprint}, Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := zeroV3RecipientIDs(packet)
	if err != nil || n != 1 {
		t.Fatalf("hide %d err %v head %s", n, err, hex.EncodeToString(packet[:min(24, len(packet))]))
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, "hidden.eml", hiddenEncryptedEML(packet))
	res, err := RunWorker(ctx, os.Args[0], Request{Path: path, Workspace: dir, LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrMissingSecret) || len(res.PlainText) != 0 {
		t.Fatalf("auto err %v plain %d", err, len(res.PlainText))
	}
	seen := false
	for _, c := range res.Candidates {
		if strings.EqualFold(c.PrimaryFingerprint, right.Fingerprint) {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("candidates %+v", res.Candidates)
	}
	res.Clear()
	res, err = RunWorker(ctx, os.Args[0], Request{
		Path: path, Workspace: dir, LibraryPath: lib, SelectedFingerprint: right.Fingerprint,
	}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("hidden-body-marker")) {
		t.Fatalf("select err %v body %q", err, res.PlainText)
	}
	if res.UsedKey == nil || !strings.EqualFold(res.UsedKey.PrimaryFingerprint, right.Fingerprint) {
		t.Fatalf("used %+v", res.UsedKey)
	}
	if res.UsedKey.Fingerprint != "" && !owned[strings.ToUpper(res.UsedKey.Fingerprint)] {
		t.Fatalf("fabricated fingerprint %s", res.UsedKey.Fingerprint)
	}
	if res.UsedKey.PacketID != "" && !owned[strings.ToUpper(res.UsedKey.PacketID)] {
		t.Fatalf("fabricated packet id %s", res.UsedKey.PacketID)
	}
	res.Clear()
	res, err = RunWorker(ctx, os.Args[0], Request{
		Path: path, Workspace: dir, LibraryPath: lib, SelectedFingerprint: wrong.Fingerprint,
	}, Callbacks{})
	if !errors.Is(err, ErrDecrypt) || len(res.PlainText) != 0 || res.UsedKey != nil || bytes.Contains(res.PlainText, []byte("hidden-body-marker")) {
		t.Fatalf("wrong key err %v used %+v body %q", err, res.UsedKey, res.PlainText)
	}
	seen = false
	for _, c := range res.Candidates {
		if strings.EqualFold(c.PrimaryFingerprint, right.Fingerprint) {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("wrong key dropped candidates %+v", res.Candidates)
	}
	res.Clear()
}

func hiddenEncryptedEML(packet []byte) []byte {
	body := base64.StdEncoding.EncodeToString(packet)
	return []byte("From: H <h@test.example>\r\nTo: H <h@test.example>\r\nSubject: hidden\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=HB\r\n\r\n" +
		"--HB\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n" +
		"--HB\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		body + "\r\n--HB--\r\n")
}

// zeroV3RecipientIDs clears the 8-byte key id of each v3 PKESK. The session key stays.
func zeroV3RecipientIDs(packet []byte) (int, error) {
	n := 0
	versions := []byte{}
	i := 0
	for i < len(packet) {
		if packet[i]&0x80 == 0 {
			return n, errors.New("not an openpgp packet")
		}
		var tag, bodyStart, bodyLen int
		if packet[i]&0x40 != 0 {
			tag = int(packet[i] & 0x3f)
			if i+1 >= len(packet) {
				return n, errors.New("short header")
			}
			l := packet[i+1]
			switch {
			case l < 192:
				bodyStart = i + 2
				bodyLen = int(l)
			case l < 224:
				if i+2 >= len(packet) {
					return n, errors.New("short header")
				}
				bodyStart = i + 3
				bodyLen = (int(l)-192)<<8 + int(packet[i+2]) + 192
			case l == 255:
				if i+5 >= len(packet) {
					return n, errors.New("short header")
				}
				bodyStart = i + 6
				bodyLen = int(packet[i+2])<<24 | int(packet[i+3])<<16 | int(packet[i+4])<<8 | int(packet[i+5])
			default:
				return n, errors.New("partial length")
			}
		} else {
			tag = int((packet[i] & 0x3c) >> 2)
			switch packet[i] & 0x03 {
			case 0:
				if i+1 >= len(packet) {
					return n, errors.New("short header")
				}
				bodyStart = i + 2
				bodyLen = int(packet[i+1])
			case 1:
				if i+2 >= len(packet) {
					return n, errors.New("short header")
				}
				bodyStart = i + 3
				bodyLen = int(packet[i+1])<<8 | int(packet[i+2])
			case 2:
				if i+4 >= len(packet) {
					return n, errors.New("short header")
				}
				bodyStart = i + 5
				bodyLen = int(packet[i+1])<<24 | int(packet[i+2])<<16 | int(packet[i+3])<<8 | int(packet[i+4])
			default:
				return n, errors.New("indeterminate length")
			}
		}
		if bodyStart+bodyLen > len(packet) {
			return n, errors.New("packet overruns")
		}
		if tag == 1 && bodyLen >= 1 {
			versions = append(versions, packet[bodyStart])
			if packet[bodyStart] == 3 && bodyLen >= 10 {
				for k := 1; k <= 8; k++ {
					packet[bodyStart+k] = 0
				}
				n++
			}
		}
		i = bodyStart + bodyLen
	}
	if n == 0 {
		return 0, errors.New("no v3 PKESK, versions " + hex.EncodeToString(versions))
	}
	return n, nil
}
