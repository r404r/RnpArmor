package mailpgp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestSignatureMaterialKeepsBinary(t *testing.T) {
	bin := []byte{0x20, 0x88, 0x00, 0x0a}
	if !bytes.Equal(signatureMaterial(bin), bin) {
		t.Fatalf("binary signature changed: %x", signatureMaterial(bin))
	}
	armor := []byte("\n-----BEGIN PGP SIGNATURE-----\nYQ==\n-----END PGP SIGNATURE-----\n")
	if !bytes.HasPrefix(signatureMaterial(armor), []byte("-----BEGIN")) {
		t.Fatal("armor was not trimmed")
	}
}

func TestReencryptedSignedKeepsStatus(t *testing.T) {
	lib := libPath(t)
	root := fixtureRoot(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for _, name := range []string{"alice-test-private.asc", "alice-test-public.asc"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sess.ImportKeys(ctx, b); err != nil {
			t.Fatal(err)
		}
		wipe(b)
	}
	sum, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Wrap <wrap@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file string
		want SignatureStatus
		body string
	}{
		{"01-pgp-mime-signed.eml", SignatureValid, "这是测试邮件正文"},
		{"07-pgp-mime-signed-tampered.eml", SignatureInvalid, "这是测试邮件正文"},
	} {
		raw, err := readFixture(t, root, tc.file)
		if err != nil {
			t.Fatal(err)
		}
		cipher, err := sess.MailEncrypt(ctx, raw, rnp.EncryptOptions{RecipientFprints: []string{sum.Fingerprint}, Armor: true})
		if err != nil {
			t.Fatal(err)
		}
		mixed := mixedSignedWithExtra(raw)
		mixedCipher, err := sess.MailEncrypt(ctx, mixed, rnp.EncryptOptions{RecipientFprints: []string{sum.Fingerprint}, Armor: true})
		if err != nil {
			t.Fatal(err)
		}
		res, err := Process(ctx, Request{Path: writeFile(t, tc.file+".wrap.eml", clearEML(string(cipher))), Workspace: dir, LibraryPath: lib}, Callbacks{})
		if err != nil || !sigStatus(res, tc.want) || !bytes.Contains(res.PlainText, []byte(tc.body)) {
			t.Fatalf("%s err %v sig %+v body %q", tc.file, err, res.Signatures, res.PlainText)
		}
		if bytes.Contains(res.PlainText, []byte("BOUNDARY-SIGNED")) {
			t.Fatalf("%s body kept the MIME boundary: %q", tc.file, res.PlainText)
		}
		res.Clear()
		mixPath := writeFile(t, tc.file+".mix.eml", clearEML(string(mixedCipher)))
		res, err = Process(ctx, Request{Path: mixPath, Workspace: dir, LibraryPath: lib}, Callbacks{})
		if !errors.Is(err, ErrChooseLayer) || len(res.Layers) < 2 {
			t.Fatalf("%s mixed choose %v layers %+v", tc.file, err, res.Layers)
		}
		var signedPath, otherPath []int
		for _, layer := range res.Layers {
			if layer.Protection == ProtectionSigned || layer.Protection == ProtectionEncryptedSigned {
				signedPath = append([]int(nil), layer.Path...)
			} else if otherPath == nil {
				otherPath = append([]int(nil), layer.Path...)
			}
		}
		if signedPath == nil || otherPath == nil {
			t.Fatalf("%s mixed layers %+v", tc.file, res.Layers)
		}
		signedRes, serr := Process(ctx, Request{Path: mixPath, Workspace: dir, LibraryPath: lib, Layer: signedPath}, Callbacks{})
		if serr != nil || !sigStatus(signedRes, tc.want) || !bytes.Contains(signedRes.PlainText, []byte(tc.body)) || hasAtt(signedRes, "extra.txt", "HELLO") {
			t.Fatalf("%s signed view %v sig %+v atts %v body %q", tc.file, serr, signedRes.Signatures, names(signedRes), signedRes.PlainText)
		}
		otherRes, oerr := Process(ctx, Request{Path: mixPath, Workspace: dir, LibraryPath: lib, Layer: otherPath}, Callbacks{})
		if oerr != nil || !hasAtt(otherRes, "extra.txt", "HELLO") || sigStatus(otherRes, tc.want) {
			t.Fatalf("%s other view %v sig %+v atts %v", tc.file, oerr, otherRes.Signatures, names(otherRes))
		}
		signedRes.Clear()
		otherRes.Clear()
		res.Clear()
		wipe(raw)
		wipe(mixedCipher)
	}
}

func TestOuterAndProtectedAreLayers(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc")
	root := fixtureRoot(t)
	raw, err := readFixture(t, root, "01-pgp-mime-signed.eml")
	if err != nil {
		t.Fatal(err)
	}
	outer := []byte("From: O <o@test.example>\r\nTo: T <t@test.example>\r\nSubject: outer-subject\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=MX\r\n\r\n" +
		"--MX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nouter-explanation\r\n" +
		"--MX\r\nContent-Type: message/rfc822\r\n\r\n" + string(raw) + "\r\n" +
		"--MX--\r\n")
	res, err := mustProcess(t, writeFile(t, "forward.eml", outer), dir)
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) != 2 {
		t.Fatalf("choose %v layers %+v body %q", err, res.Layers, res.PlainText)
	}
	if res.Layers[0].Subject != "outer-subject" || res.Layers[0].Protection != ProtectionPlain {
		t.Fatalf("outer layer %+v", res.Layers[0])
	}
	outerRes, err := Process(context.Background(), Request{
		Path: writeFile(t, "forward-outer.eml", outer), Workspace: dir, LibraryPath: libPath(t), Layer: res.Layers[0].Path,
	}, Callbacks{})
	if err != nil || !bytes.Contains(outerRes.PlainText, []byte("outer-explanation")) || bytes.Contains(outerRes.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("outer view %v body %q", err, outerRes.PlainText)
	}
	innerRes, err := Process(context.Background(), Request{
		Path: writeFile(t, "forward-inner.eml", outer), Workspace: dir, LibraryPath: libPath(t), Layer: res.Layers[1].Path,
	}, Callbacks{})
	if err != nil || !sigStatus(innerRes, SignatureValid) || !bytes.Contains(innerRes.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("inner view %v sig %+v body %q", err, innerRes.Signatures, innerRes.PlainText)
	}
	if innerRes.Header.Subject == "outer-subject" && !bytes.Contains(innerRes.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("inner subject %+v", innerRes.Header)
	}

	msg := msgBodyAndSigned("outer-explanation", "msg-outer", raw)
	res, err = mustProcess(t, writeFile(t, "forward.msg", msg), dir)
	if !errors.Is(err, ErrChooseLayer) || len(res.Layers) < 2 {
		t.Fatalf("msg choose %v layers %+v body %q", err, res.Layers, res.PlainText)
	}
	if res.Header.Subject != "msg-outer" {
		t.Fatalf("msg subject %q", res.Header.Subject)
	}
	msgOuter, err := Process(context.Background(), Request{
		Path: writeFile(t, "forward2.msg", msg), Workspace: dir, LibraryPath: libPath(t), Layer: []int{0},
	}, Callbacks{})
	if err != nil || !bytes.Contains(msgOuter.PlainText, []byte("outer-explanation")) {
		t.Fatalf("msg outer %v body %q", err, msgOuter.PlainText)
	}
}

func TestMSGPropertyMethodAndClearSign(t *testing.T) {
	dir := workspace(t, "alice-test-private.asc", "alice-test-public.asc")
	root := fixtureRoot(t)
	raw, err := readFixture(t, root, "01-pgp-mime-signed.eml")
	if err != nil {
		t.Fatal(err)
	}
	res, err := mustProcess(t, writeFile(t, "props.msg", msgSignedViaProps(raw)), dir)
	if err != nil || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("这是测试邮件正文")) {
		t.Fatalf("props err %v sig %+v body %q", err, res.Signatures, res.PlainText)
	}
	_, err = mustProcess(t, writeFile(t, "unproven.msg", msgSignedNoMethod(raw)), dir)
	if !errors.Is(err, ErrLossyMSG) {
		t.Fatalf("unproven %v", err)
	}
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sum, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Clear <clear@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	clear, err := sess.SignText(ctx, "clear-signed-body", sum.Fingerprint, rnp.SignModeCleartext, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	ring := t.TempDir()
	if err := sess.SaveTo(ctx, ring); err != nil {
		t.Fatal(err)
	}
	res, err = Process(ctx, Request{Path: writeFile(t, "clear.msg", msgPlain(clear)), Workspace: ring, LibraryPath: lib}, Callbacks{})
	if err != nil || res.Protection != ProtectionSigned || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("clear-signed-body")) {
		t.Fatalf("clearsign err %v prot %s sig %+v body %q", err, res.Protection, res.Signatures, res.PlainText)
	}
}

func readFixture(t *testing.T, root, name string) ([]byte, error) {
	t.Helper()
	return os.ReadFile(filepath.Join(root, name))
}

func mixedSignedWithExtra(raw []byte) []byte {
	var b bytes.Buffer
	b.WriteString("From: W <w@test.example>\r\nTo: W <w@test.example>\r\nSubject: wrap\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=MX\r\n\r\n")
	b.WriteString("--MX\r\n")
	b.Write(raw)
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		b.WriteString("\r\n")
	}
	b.WriteString("--MX\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"extra.txt\"\r\n\r\nHELLO\r\n--MX--\r\n")
	return b.Bytes()
}

func msgBodyAndSigned(body, subject string, eml []byte) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop(subject))
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop(body))
	st := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(st, "__substg1.0_37010102", 2, eml)
	t.add(st, "__substg1.0_3707001F", 2, utf16Prop("message.eml"))
	t.add(st, "__substg1.0_37050003", 2, u32prop(1))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgSignedViaProps(eml []byte) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop("props"))
	st := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(st, "__substg1.0_37010102", 2, eml)
	t.add(st, "__substg1.0_3707001F", 2, utf16Prop("message.eml"))
	hdr := make([]byte, 8)
	ent := make([]byte, 16)
	binary.LittleEndian.PutUint16(ent[0:2], 0x0003)
	binary.LittleEndian.PutUint16(ent[2:4], 0x3705)
	binary.LittleEndian.PutUint32(ent[8:12], 1)
	t.add(st, "__properties_version1.0", 2, append(hdr, ent...))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgSignedNoMethod(eml []byte) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop("none"))
	st := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(st, "__substg1.0_37010102", 2, eml)
	t.add(st, "__substg1.0_3707001F", 2, utf16Prop("message.eml"))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}
