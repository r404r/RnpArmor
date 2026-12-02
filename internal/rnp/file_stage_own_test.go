package rnp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStageOwnsDeleteHandleBeforeWrite(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	owned := false
	stageBeforeBody = func(st *DecryptStage) error {
		owned = st != nil && st.held != nil && st.leaf != ""
		return errors.New("injected write failure")
	}
	t.Cleanup(func() { stageBeforeBody = nil })
	_, err := StageDecrypt(dst, []byte("synthetic-body"))
	if err == nil || !owned {
		t.Fatalf("owned=%v err=%v", owned, err)
	}
	matches, globErr := filepath.Glob(filepath.Join(dir, ".rnparmor-*"))
	if globErr != nil {
		t.Fatal(globErr)
	}
	if len(matches) != 0 {
		t.Fatalf("temp left after cleanup %v", matches)
	}
	if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("destination was created")
	}
}
