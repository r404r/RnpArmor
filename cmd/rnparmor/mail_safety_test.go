package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/r404r/RnpArmor/internal/mailpgp"
	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestMailPassphraseFieldUsesMaskedOwnedBytes(t *testing.T) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	first := []byte(hex.EncodeToString(random[:2]))
	rest := []byte(hex.EncodeToString(random[2:]))
	clear(random[:])
	defer clear(first)
	defer clear(rest)
	state := &uiState{}
	prompt := &mailPassphrase{done: make(chan struct{})}
	state.mail.prompt = prompt
	screen := ui.NewTester(func(c *ui.Context) { state.viewMailPassphraseField(c, prompt) }, 500, 90)

	screen.Type(string(first))
	old := state.mail.pass.bytes
	if !bytes.Equal(old, first) {
		t.Fatal("focused masked field did not accept keyboard text")
	}
	screen.Type(string(rest))
	if !bytes.Equal(old, make([]byte, len(old))) {
		t.Fatal("the abandoned buffer was not wiped on growth")
	}
	screen.Key(ui.Ctrl, ui.KeyA)
	screen.Key(ui.Ctrl, ui.KeyC)
	if screen.Clipboard() != "" || slices.Contains(screen.Texts(), string(first)+string(rest)) {
		t.Fatal("passphrase escaped the masked field")
	}
	screen.Key(ui.Ctrl, ui.KeyZ)
	screen.Key(ui.Ctrl, ui.KeyY)
	screen.Key(0, ui.KeyEnter)
	got, err := prompt.wait(context.Background())
	defer clear(got)
	if err != nil || !bytes.Equal(got, bytes.Join([][]byte{first, rest}, nil)) || state.mail.pass.bytes != nil {
		t.Fatal("the submitted field did not transfer ownership exactly once")
	}
	other := &mailPassphrase{done: make(chan struct{})}
	state.mail.prompt = other
	state.mail.pass.replace(string(first))
	abandoned := state.mail.pass.bytes
	state.closeMailPrompt(context.Canceled)
	if !bytes.Equal(abandoned, make([]byte, len(abandoned))) {
		t.Fatal("input was not wiped on dismissal")
	}
}

func TestMailUnsupportedInputRetiresOldMail(t *testing.T) {
	old := []byte("past body")
	data := []byte("past attachment")
	state := &uiState{}
	state.mail.body = mailBody{plain: [][]byte{old}}
	state.mail.resultReady = true
	state.mail.attachments = newMailAttachmentSet([]mailpgp.Attachment{{Bytes: data}})
	state.openMail([]string{"unsupported.txt"})
	if state.mail.resultReady || state.mail.attachments != nil || state.mail.problem != "file_type" ||
		!bytes.Equal(old, make([]byte, len(old))) || !bytes.Equal(data, make([]byte, len(data))) {
		t.Fatal("unsupported input left the previous mail visible or actionable")
	}
}

func TestMailKeysRequireRefreshOfCurrentWorkspaceGeneration(t *testing.T) {
	a := filepath.Join(t.TempDir(), "A")
	b := filepath.Join(t.TempDir(), "B")
	s := &uiState{workspace: a}
	keysA := []rnp.KeySummary{{PrimaryUID: "Synthetic A"}}
	keysB := []rnp.KeySummary{{PrimaryUID: "Synthetic B"}}
	s.applyResult("test", actionOutcome{workspace: a, wsGen: s.wsGen, haveKeys: true, keys: keysA})
	first := s.wsGen
	if len(s.mailKeys) != 1 || !s.adoptWorkspace(b) || len(s.mailKeys) != 0 {
		t.Fatal("workspace switch kept key choices from the previous directory")
	}
	s.applyResult("test", actionOutcome{workspace: b, wsGen: s.wsGen, err: errors.New("synthetic load error")})
	if len(s.mailKeys) != 0 {
		t.Fatal("failed workspace load republished stale keys")
	}
	s.applyResult("test", actionOutcome{workspace: b, wsGen: s.wsGen, haveKeys: true, keys: keysB})
	if len(s.mailKeys) != 1 || s.mailKeys[0].PrimaryUID != keysB[0].PrimaryUID {
		t.Fatal("current refresh did not publish the new key list")
	}
	if !s.adoptWorkspace(a) {
		t.Fatal("could not return to first workspace")
	}
	s.applyResult("test", actionOutcome{workspace: a, wsGen: first, haveKeys: true, keys: keysA})
	if len(s.mailKeys) != 0 {
		t.Fatal("late result was allowed across workspace generations")
	}
}

func TestMailClearAndQuitDrainARealAttachmentWrite(t *testing.T) {
	for _, variant := range []string{"clear", "quit", "cancel"} {
		t.Run(variant, func(t *testing.T) {
			const size = 50 << 20
			dir := t.TempDir()
			s := &uiState{}
			delivered := []byte("small complete file")
			s.mail.attachments = newMailAttachmentSet([]mailpgp.Attachment{
				{Name: "complete.txt", Bytes: bytes.Clone(delivered)},
				{Name: "partial.txt", Bytes: make([]byte, size)},
			})
			defer s.resetMail()
			report := make(chan func(), 1)
			s.mailDispatch = func(fn func()) { report <- fn }
			s.startMailSave(dir, []int{0, 1})
			incomplete := filepath.Join(dir, "partial.txt")
			deadline := time.Now().Add(3 * time.Second)
			for {
				info, err := os.Stat(incomplete)
				if err == nil {
					if info.Size() >= size {
						t.Fatal("did not observe an active write")
					}
					break
				}
				if !errors.Is(err, os.ErrNotExist) || time.Now().After(deadline) {
					t.Fatalf("wait for partial file: %v", err)
				}
				runtime.Gosched()
			}
			switch variant {
			case "cancel":
				s.mail.save.cancel()
				(awaitMailValue(t, report))()
				if s.mail.saveReport == nil || !s.mail.saveReport.canceled {
					t.Fatal("cancel did not report the saved subset")
				}
			case "clear", "quit":
				if variant == "quit" {
					s.mainClosed = true
				}
				s.resetMail()
				// The writer signaled cleanup before this UI callback.
				(awaitMailValue(t, report))()
			}
			if _, err := os.Stat(incomplete); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial file survived %s: %v", variant, err)
			}
			got, err := os.ReadFile(filepath.Join(dir, "complete.txt"))
			if err != nil || !bytes.Equal(got, delivered) {
				t.Fatal("completed attachment was not retained")
			}
		})
	}
}

func TestMailNativeExactDestinationRejectsNameCollision(t *testing.T) {
	s := &uiState{}
	s.mail.warnAccepted = true
	s.mail.attachments = newMailAttachmentSet([]mailpgp.Attachment{{Name: "sample.txt", Bytes: []byte("offered")}})
	defer s.resetMail()
	promise := s.makeMailDragSource(0, s.mail.attachments.items[0]).Begin()
	defer promise.Release()
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := promise.writeAtExactDrop(context.Background(), path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("same-name destination: %v", err)
	}
	dirEntries, err := os.ReadDir(dir)
	if err != nil || len(dirEntries) != 1 {
		t.Fatal("native drop created a fallback filename")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "original" {
		t.Fatal("native drop altered an existing file")
	}
}
