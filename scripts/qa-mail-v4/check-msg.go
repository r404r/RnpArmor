//go:build ignore

// Run this independent, read-only container check from a temporary Go module
// with github.com/richardlehane/mscfb v1.0.10 installed. See README.zh-CN.md.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/richardlehane/mscfb"
)

type attachment struct {
	media string
	data  []byte
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run check-msg.go FIXTURE_DIRECTORY")
		os.Exit(2)
	}
	if err := checkMSG(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func checkMSG(dir string) error {
	signed, err := os.ReadFile(filepath.Join(dir, "10-signed-source.eml"))
	if err != nil {
		return err
	}
	// The exact multipart/signed MIME entity is the suffix of the EML,
	// starting at its original Content-Type line.
	start := bytes.Index(signed, []byte("\r\nContent-Type: multipart/signed;"))
	if start < 0 {
		return errors.New("signed source lacks its top-level MIME entity")
	}
	entity := signed[start+2:]
	sigStart := bytes.Index(entity, []byte("-----BEGIN PGP SIGNATURE-----"))
	sigEnd := bytes.Index(entity, []byte("-----END PGP SIGNATURE-----"))
	if sigStart < 0 || sigEnd < sigStart {
		return errors.New("signed source lacks detached signature")
	}
	sig := entity[sigStart : sigEnd+len("-----END PGP SIGNATURE-----")]
	ciphertext, err := encryptedPayload(filepath.Join(dir, "10-encrypted-source.eml"))
	if err != nil {
		return err
	}
	for _, spec := range []struct {
		file string
		want []attachment
	}{
		{"10-signed-preserved.msg", []attachment{{"multipart/signed", entity}}},
		{"10-signed-lossy.msg", []attachment{{"application/pgp-signature", sig}}},
		{"10-encrypted-two-parts.msg", []attachment{
			{"application/pgp-encrypted", []byte("Version: 1\r\n")},
			{"application/octet-stream", ciphertext},
		}},
	} {
		streams, err := readStreams(filepath.Join(dir, spec.file))
		if err != nil {
			return fmt.Errorf("%s: %w", spec.file, err)
		}
		if err := compareAttachments(streams, spec.want); err != nil {
			return fmt.Errorf("%s: %w", spec.file, err)
		}
		fmt.Println(spec.file, "verified CFB/MAPI streams")
	}
	return nil
}

func compareAttachments(streams map[string][]byte, want []attachment) error {
	props := streams["__properties_version1.0"]
	if len(props) < 32 || int(binary.LittleEndian.Uint32(props[20:24])) != len(want) {
		return errors.New("attachment count in root MAPI property stream is wrong")
	}
	count := 0
	for name := range streams {
		if strings.HasPrefix(name, "__attach_version1.0_#") && strings.HasSuffix(name, "/__substg1.0_37010102") {
			count++
		}
	}
	if count != len(want) {
		return errors.New("number of binary attachment streams differs from fixture plan")
	}
	for i, expected := range want {
		prefix := fmt.Sprintf("__attach_version1.0_#%08X/", i)
		if got := text(streams[prefix+"__substg1.0_370E001F"]); got != expected.media {
			return fmt.Errorf("attachment %d: MIME type %q, expected %q", i, got, expected.media)
		}
		got := streams[prefix+"__substg1.0_37010102"]
		expectedBytes := expected.data
		if expected.media == "application/pgp-signature" {
			got, expectedBytes = normalizeArmor(got), normalizeArmor(expectedBytes)
		}
		if !bytes.Equal(got, expectedBytes) {
			return fmt.Errorf("attachment %d differs from the intended MIME source bytes", i)
		}
	}
	if len(streams["__substg1.0_1000001F"]) == 0 || len(streams["__substg1.0_007D001F"]) == 0 {
		return errors.New("display body or transport headers missing")
	}
	return nil
}

func normalizeArmor(value []byte) []byte {
	return bytes.TrimSpace(bytes.ReplaceAll(value, []byte("\r\n"), []byte("\n")))
}

func text(input []byte) string {
	var units []uint16
	for len(input) >= 2 {
		units = append(units, binary.LittleEndian.Uint16(input))
		input = input[2:]
	}
	return strings.TrimRight(string(utf16.Decode(units)), "\x00")
}

func readStreams(path string) (map[string][]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	cfb, err := mscfb.New(file)
	if err != nil {
		return nil, err
	}
	streams := make(map[string][]byte)
	for {
		entry, err := cfb.Next()
		if err == io.EOF {
			return streams, nil
		}
		if err != nil {
			return nil, err
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		value, err := io.ReadAll(entry)
		if err != nil {
			return nil, err
		}
		path := strings.Join(append(entry.Path, entry.Name), "/")
		if _, exists := streams[path]; exists {
			return nil, fmt.Errorf("duplicate stream %s", path)
		}
		streams[path] = value
	}
}

func encryptedPayload(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	msg, err := mail.ReadMessage(file)
	if err != nil {
		return nil, err
	}
	media, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || media != "multipart/encrypted" || params["boundary"] == "" {
		return nil, errors.New("bad encrypted source MIME")
	}
	parts := multipart.NewReader(msg.Body, params["boundary"])
	if _, err := parts.NextPart(); err != nil {
		return nil, err
	}
	payload, err := parts.NextPart()
	if err != nil {
		return nil, err
	}
	return io.ReadAll(base64.NewDecoder(base64.StdEncoding, payload))
}
