package rnp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPublishLoadedChecksVersionAndLock(t *testing.T) {
	ctx := context.Background()
	sess, err := OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if _, err := sess.GenerateKeyWithSpec(ctx, KeyGenRequest{
		UserID: "Alice <alice@example.test>", PrimaryAlg: "EDDSA", PrimaryCurve: "Ed25519",
		SubkeyAlg: "ECDH", SubkeyCurve: "Curve25519", HashAlg: "SHA256", Unprotected: true,
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := sess.PublishLoaded(ctx, dir, RingAbsent, RingAbsent, false); err != nil {
		t.Fatal(err)
	}
	pub, sec, err := WorkspaceRingDigest(dir)
	if err != nil || pub == RingAbsent || sec == RingAbsent || pub == sec {
		t.Fatalf("digests pub %q sec %q err %v", pub, sec, err)
	}
	pubPath := filepath.Join(dir, "pubring.gpg")
	before := mustRead(t, pubPath)
	flipped := append([]byte(nil), before...)
	flipped[len(flipped)-1] ^= 0x01
	if err := os.WriteFile(pubPath, flipped, 0o644); err != nil {
		t.Fatal(err)
	}
	err = sess.PublishLoaded(ctx, dir, pub, sec, false)
	if !errors.Is(err, ErrWorkspaceChanged) {
		t.Fatalf("changed workspace %v", err)
	}
	if !bytes.Equal(flipped, mustRead(t, pubPath)) {
		t.Fatal("a rejected save replaced the public ring")
	}
	if err := os.WriteFile(pubPath, before, 0o644); err != nil {
		t.Fatal(err)
	}
	unlock, err := holdMergeLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- sess.PublishLoaded(ctx, dir, pub, sec, false)
	}()
	select {
	case err := <-done:
		t.Fatalf("save finished while the workspace lock was held: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("save stayed blocked after the workspace lock was released")
	}
}
