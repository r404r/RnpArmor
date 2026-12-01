package mailpgp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeclaredMIMEDoesNotDowngrade(t *testing.T) {
	lib := filepath.Join(t.TempDir(), "unused-librnp")
	ctx := context.Background()
	plain := []byte("From: a <a@test.example>\r\nSubject: s\r\n\r\nhello-mail\r\n")
	res, err := Process(ctx, Request{Path: writeFile(t, "plain.eml", plain), LibraryPath: lib}, Callbacks{})
	if err != nil || !bytes.Contains(res.PlainText, []byte("hello-mail")) {
		t.Fatalf("plain err %v body %q", err, res.PlainText)
	}

	broken := []byte("From: a <a@test.example>\r\nContent-Type: text/plain; charset\r\n\r\nHi\r\n")
	res, err = Process(ctx, Request{Path: writeFile(t, "ctype.eml", broken), LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrMalformed) || len(res.PlainText) != 0 {
		t.Fatalf("content-type err %v body %q", err, res.PlainText)
	}

	build := []byte("Build-Number: 42\r\n\r\nnot mail\r\n")
	res, err = Process(ctx, Request{Path: writeFile(t, "build.eml", build), LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrMalformed) || bytes.Contains(res.PlainText, []byte("not mail")) {
		t.Fatalf("build record err %v body %q", err, res.PlainText)
	}

	cte := []byte("From: a <a@test.example>\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nHi\r\n")
	if _, err := Process(ctx, Request{Path: writeFile(t, "cte.eml", cte), LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("cte %v", err)
	}

	proto := []byte("From: a <a@test.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/not-pgp\"; boundary=B\r\n\r\n--B\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\n--B--\r\n")
	if _, err := Process(ctx, Request{Path: writeFile(t, "proto.eml", proto), LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("protocol %v", err)
	}

	inner := "Content-Type: multipart/mixed; boundary=IN\r\n\r\n--IN\r\nContent-Type: text/plain\r\n\r\ninner-body\r\n"
	outer := "From: a <a@test.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=OUT\r\n\r\n--OUT\r\nContent-Type: text/plain\r\n\r\nouter-ok\r\n--OUT\r\n" + inner + "\r\n--OUT--\r\n"
	res, err = Process(ctx, Request{Path: writeFile(t, "open.eml", []byte(outer)), LibraryPath: lib}, Callbacks{})
	if !errors.Is(err, ErrMalformed) || bytes.Contains(res.PlainText, []byte("outer-ok")) || len(res.Attachments) != 0 {
		t.Fatalf("open boundary err %v body %q atts %d", err, res.PlainText, len(res.Attachments))
	}

	if _, err := Process(ctx, Request{Path: writeFile(t, "wide.eml", nestedParts(20, 20)), LibraryPath: lib}, Callbacks{}); err != nil {
		t.Fatalf("nested under the cap: %v", err)
	}
	if _, err := Process(ctx, Request{Path: writeFile(t, "over.eml", nestedParts(40, 30)), LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("job part cap %v", err)
	}
}

func TestMailFileHandleAndCancel(t *testing.T) {
	dir := t.TempDir()
	lib := filepath.Join(dir, "unused-librnp")
	target := filepath.Join(dir, "real.eml")
	body := []byte("From: a <a@test.example>\r\nSubject: s\r\n\r\nhello-mail\r\n")
	if err := os.WriteFile(target, body, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.eml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(context.Background(), Request{Path: link, LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrFileType) {
		t.Fatalf("symlink %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Process(ctx, Request{Path: target, LibraryPath: lib}, Callbacks{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}
}

func TestCFBDeclaredAndShortRead(t *testing.T) {
	lib := filepath.Join(t.TempDir(), "unused-librnp")
	hdr := make([]byte, 512)
	binary.LittleEndian.PutUint64(hdr[0:8], 0xE11AB1A1E011CFD0)
	binary.LittleEndian.PutUint16(hdr[26:28], 4)
	binary.LittleEndian.PutUint16(hdr[30:32], 9)
	binary.LittleEndian.PutUint32(hdr[44:48], 0x00FFFFFF)
	if _, err := Process(context.Background(), Request{Path: writeFile(t, "fat.msg", hdr), LibraryPath: lib}, Callbacks{}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("declared FAT %v", err)
	}
	msg := msgPlain("hello msg")
	if len(msg) < 80 {
		t.Fatal("short synthetic msg")
	}
	res, err := Process(context.Background(), Request{Path: writeFile(t, "cut.msg", msg[:len(msg)/2]), LibraryPath: lib}, Callbacks{})
	if err == nil || bytes.Contains(res.PlainText, []byte("hello msg")) {
		t.Fatalf("short read err %v body %q", err, res.PlainText)
	}
}

func nestedParts(innerN, outerN int) []byte {
	var inner strings.Builder
	inner.WriteString("Content-Type: multipart/mixed; boundary=IN\r\n\r\n")
	for i := 0; i < innerN; i++ {
		fmt.Fprintf(&inner, "--IN\r\nContent-Type: text/plain\r\n\r\nnested-%d\r\n", i)
	}
	inner.WriteString("--IN--\r\n")
	var outer strings.Builder
	outer.WriteString("From: a <a@test.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=OUT\r\n\r\n")
	outer.WriteString("--OUT\r\n")
	outer.WriteString(inner.String())
	for i := 0; i < outerN; i++ {
		fmt.Fprintf(&outer, "--OUT\r\nContent-Type: text/plain\r\n\r\nouter-%d\r\n", i)
	}
	outer.WriteString("--OUT--\r\n")
	return []byte(outer.String())
}
