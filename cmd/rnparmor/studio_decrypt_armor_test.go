package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// TestDecryptTruncatedArmorRejectsSubmit is the workbench regression.
// Text and file, with and without a leading marker, and both methods,
// reject a cut checksum, a short checksum, a missing end line, and a
// mismatched end label. Nothing is written. A full armor and a checksum
// number the library accepts still return the same plaintext.
func TestDecryptTruncatedArmorRejectsSubmit(t *testing.T) {
	if strings.TrimSpace(os.Getenv("RNPARMOR_LIBRNP")) == "" {
		t.Skip("RNPARMOR_LIBRNP is not set")
	}
	lib := testLib(t)
	msgPass := syntheticFieldPass(t)
	sess, err := rnp.Open(lib, syntheticFieldPass(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	ctx := t.Context()
	owner, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{
		UserID: "Armor <armor@example.invalid>", Unprotected: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unlocked, _ := encryptSubsOf(t, keys, owner.Fingerprint)
	if len(unlocked) == 0 {
		t.Fatal("encrypt subkey missing")
	}
	ws := t.TempDir()
	if err := sess.SaveTo(ctx, ws); err != nil {
		t.Fatal(err)
	}
	plain := "synthetic-armor"
	bin, err := sess.EncryptText(ctx, plain, rnp.EncryptOptions{
		RecipientFprints: []string{unlocked[0].Fingerprint},
		Password:         string(msgPass), Cipher: "AES256", Armor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := dearmorMessage([]byte(bin))
	marked := append([]byte{0xCA, 0x03, 'P', 'G', 'P'}, raw...)
	for _, body := range []struct {
		name string
		raw  []byte
	}{
		{"plain", raw},
		{"marker", marked},
	} {
		full := armorStudio(body.raw)
		damaged := flipStudioBody(t, body.raw)
		cases := []struct {
			name   string
			data   []byte
			ok     bool
			intact bool
		}{
			{"complete", full, true, false},
			{"crc-cut", cutStudioCRC(t, full), false, false},
			{"crc-short", shortStudioCRC(t, full), false, false},
			{"no-end", dropStudioEnd(t, full), false, false},
			{"bad-end", bytes.Replace(full, []byte("-----END PGP MESSAGE-----"), []byte("-----END PGP SIGNATURE-----"), 1), false, false},
			{"crc-value", flipStudioCRC(t, full), true, false},
			{"damaged", armorStudio(damaged), false, true},
		}
		for _, cse := range cases {
			for _, file := range []bool{false, true} {
				for _, pass := range []bool{false, true} {
					submitArmor(t, lib, ws, keys, owner.Fingerprint, plain, msgPass, cse.data, file, pass, cse.ok, cse.intact)
				}
			}
		}
	}
}

func submitArmor(t *testing.T, lib, ws string, keys []rnp.KeySummary, chosen, plain string, msgPass, data []byte, file, password, ok, intact bool) {
	t.Helper()
	s := &uiState{
		libPath: lib, workspace: ws, keys: keys, langIdx: LangIndex(LangEN),
		statusKey: "status.ready",
	}
	var src, dst string
	var sum [32]byte
	if file {
		dir := t.TempDir()
		src = filepath.Join(dir, "src.asc")
		dst = filepath.Join(dir, "out.bin")
		if err := os.WriteFile(src, data, 0o600); err != nil {
			t.Fatal(err)
		}
		sum = sha256.Sum256(data)
		s.fileSrc = src
		s.fileDst = dst
		s.fileOp = studioOpDecrypt
		s.syncFileDecrypt()
		waitDecryptReady(t, s, true)
		s.fileDec.mode = decModeSpecify
		s.fileDec.chosenFP = strings.ToUpper(chosen)
		if password {
			s.fileDec.method = decMethodMessage
			s.fileDecryptPass.replace(string(msgPass))
		} else {
			s.fileDec.method = decMethodPrivate
		}
	} else {
		s.textDecryptInput = string(data)
		s.syncTextDecrypt()
		s.textDec.mode = decModeSpecify
		s.textDec.chosenFP = strings.ToUpper(chosen)
		if password {
			s.textDec.method = decMethodMessage
			s.textDecryptPass.replace(string(msgPass))
		} else {
			s.textDec.method = decMethodPrivate
		}
	}
	s.submitDecrypt(file, decActDecrypt)
	if ok {
		if file {
			got, err := os.ReadFile(dst)
			if err != nil || string(got) != plain || s.fileDec.result.kind == "" {
				t.Fatalf("file kind=%s err=%v out=%q form=%s", s.fileDec.result.kind, err, got, s.fileFormErr)
			}
			if password && s.fileDec.result.kind != "pass" {
				t.Fatalf("file method %s", s.fileDec.result.kind)
			}
			if !password && s.fileDec.result.kind != "key" {
				t.Fatalf("file method %s", s.fileDec.result.kind)
			}
			return
		}
		if s.textOutput != plain {
			t.Fatalf("text out=%q form=%s", s.textOutput, s.textFormErr)
		}
		if password && s.textDec.result.kind != "pass" {
			t.Fatalf("text method %s", s.textDec.result.kind)
		}
		if !password && s.textDec.result.kind != "key" {
			t.Fatalf("text method %s", s.textDec.result.kind)
		}
		return
	}
	if s.textDec.unlockBad || s.fileDec.unlockBad {
		t.Fatal("truncated armor was reported as a bad passphrase")
	}
	if file {
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatal("rejected armor wrote a destination")
		}
		matches, _ := filepath.Glob(filepath.Join(filepath.Dir(src), ".rnparmor-*"))
		if len(matches) != 0 || s.fileOutput != "" || s.fileDec.result.kind != "" {
			t.Fatalf("file leftover %v out=%q kind=%s", matches, s.fileOutput, s.fileDec.result.kind)
		}
		body, err := os.ReadFile(src)
		if err != nil || sha256.Sum256(body) != sum {
			t.Fatal("source digest changed")
		}
		if intact && s.fileFormErr != s.tr("err.decrypt_integrity") {
			t.Fatalf("file integrity form %q", s.fileFormErr)
		}
		if !intact && (s.fileFormErr == "" || s.fileFormErr == s.tr("err.decrypt_message_pass")) {
			t.Fatalf("file form %q", s.fileFormErr)
		}
		return
	}
	if s.textOutput != "" || s.textDec.result.kind != "" {
		t.Fatalf("text leaked kind=%s out=%q", s.textDec.result.kind, s.textOutput)
	}
	if intact && s.textFormErr != s.tr("err.decrypt_integrity") {
		t.Fatalf("text integrity form %q", s.textFormErr)
	}
	if !intact && (s.textFormErr == "" || s.textFormErr == s.tr("err.decrypt_message_pass")) {
		t.Fatalf("text form %q", s.textFormErr)
	}
}

func armorStudio(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("-----BEGIN PGP MESSAGE-----\n\n")
	for len(enc) > 64 {
		b.WriteString(enc[:64])
		b.WriteByte('\n')
		enc = enc[64:]
	}
	if enc != "" {
		b.WriteString(enc)
		b.WriteByte('\n')
	}
	sum := crc24Studio(raw)
	chk := []byte{byte(sum >> 16), byte(sum >> 8), byte(sum)}
	b.WriteByte('=')
	b.WriteString(base64.StdEncoding.EncodeToString(chk))
	b.WriteByte('\n')
	b.WriteString("-----END PGP MESSAGE-----\n")
	return []byte(b.String())
}

func crc24Studio(data []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}

func cutStudioCRC(t *testing.T, armor []byte) []byte {
	t.Helper()
	i := bytes.Index(armor, []byte("\n="))
	if i < 0 {
		t.Fatal("checksum line missing")
	}
	nl := bytes.IndexByte(armor[i+1:], '\n')
	if nl < 4 {
		t.Fatal("checksum line too short to cut")
	}
	return append([]byte{}, armor[:i+1+nl/2]...)
}

func shortStudioCRC(t *testing.T, armor []byte) []byte {
	t.Helper()
	i := bytes.Index(armor, []byte("\n="))
	if i < 0 {
		t.Fatal("checksum line missing")
	}
	nl := bytes.IndexByte(armor[i+1:], '\n')
	if nl < 0 {
		t.Fatal("checksum line has no end")
	}
	out := append([]byte{}, armor[:i+1]...)
	out = append(out, []byte("=A")...)
	return append(out, armor[i+1+nl:]...)
}

func dropStudioEnd(t *testing.T, armor []byte) []byte {
	t.Helper()
	i := bytes.Index(armor, []byte("-----END "))
	if i < 0 {
		t.Fatal("end line missing")
	}
	return append([]byte{}, armor[:i]...)
}

func flipStudioBody(t *testing.T, raw []byte) []byte {
	t.Helper()
	out := append([]byte(nil), raw...)
	i := 0
	flipped := false
	for i+2 < len(out) {
		if out[i]&0xC0 != 0xC0 {
			t.Fatal("old-format packet")
		}
		tag := int(out[i] & 0x3F)
		l0 := int(out[i+1])
		hdr := 2
		var n int
		switch {
		case l0 < 192:
			n = l0
		case l0 < 224:
			n = ((l0 - 192) << 8) + int(out[i+2]) + 192
			hdr = 3
		case l0 == 255:
			n = int(out[i+2])<<24 | int(out[i+3])<<16 | int(out[i+4])<<8 | int(out[i+5])
			hdr = 6
		default:
			t.Fatal("partial packet")
		}
		if i+hdr+n > len(out) {
			t.Fatal("packet exceeds message")
		}
		if (tag == 18 || tag == 20) && n > 8 {
			out[i+hdr+n/2] ^= 0x5A
			flipped = true
			break
		}
		i += hdr + n
	}
	if !flipped {
		t.Fatal("encrypted body missing")
	}
	return out
}

func flipStudioCRC(t *testing.T, armor []byte) []byte {
	t.Helper()
	out := append([]byte(nil), armor...)
	i := bytes.Index(out, []byte("\n="))
	if i < 0 || i+2 >= len(out) {
		t.Fatal("checksum line missing")
	}
	if out[i+2] == 'A' {
		out[i+2] = 'B'
	} else {
		out[i+2] = 'A'
	}
	return out
}
