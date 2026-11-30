//go:build unix

package rnp

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadRegularLimitedFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := ReadRegularLimited(path)
	if time.Since(start) > time.Second {
		t.Fatalf("fifo open blocked for %s", time.Since(start))
	}
	if !errors.Is(err, ErrCertRing) {
		t.Fatalf("fifo err=%v", err)
	}
}
