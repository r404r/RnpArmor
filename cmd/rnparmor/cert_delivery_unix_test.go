//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPreviewDoesNotBlockOnSecretFIFO(t *testing.T) {
	lib, base, uid, _, targetFP := saveUncertifiedPair(t)
	file := certifiedPublic(t, lib, base, targetFP, uid)
	dir := copyRingDir(t, base)
	secPath := filepath.Join(dir, "secring.gpg")
	if err := os.Remove(secPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(secPath, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &uiState{libPath: lib, workspace: dir, certFile: append([]byte(nil), file...), wsGen: 1, pickEpoch: 1}
	done := make(chan struct{})
	go func() {
		s.run("action.preview_certs", s.previewIncomingCerts)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("preview blocked while secring.gpg was a FIFO")
	}
	if s.lastErr != "" || !strings.EqualFold(s.certPreview.TargetFingerprint, targetFP) {
		t.Fatalf("fifo secring blocked preview last=%q fp=%s", s.lastErr, s.certPreview.TargetFingerprint)
	}
	info, err := os.Stat(secPath)
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("fifo secring changed err=%v mode=%v", err, info)
	}
}
