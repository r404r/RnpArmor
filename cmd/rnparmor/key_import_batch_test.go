package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r404r/RnpArmor/internal/rnp"
)

// TestBatchKeyFileImport covers the keyring file picker without opening a
// native dialog. Multiple is MyGo's existing flag; GTK, AppKit, and the
// Windows IFileOpenDialog already honor it. This host only runs the Go
// checks and, when RNPARMOR_LIBRNP is set, librnp.
func TestBatchKeyFileImport(t *testing.T) {
	t.Run("picker", testBatchKeyPicker)
	t.Run("ring", testBatchKeyRing)
}

func testBatchKeyPicker(t *testing.T) {
	opts := keyImportDialogOptions(nil, "t")
	if !opts.Multiple {
		t.Fatal("key import dialog is single-select")
	}
	if len(opts.Filters) != 1 {
		t.Fatalf("filters %d", len(opts.Filters))
	}
	got := strings.Join(opts.Filters[0].Extensions, ",")
	if got != "asc,pgp,gpg,key" {
		t.Fatalf("extensions %s", got)
	}
	if opts.Directory {
		t.Fatal("key import dialog selects directories")
	}
	if n := countSource("Multiple: true"); n != 1 {
		t.Fatalf("Multiple: true appears %d times", n)
	}
	if body := funcBody(t, "mail_keys_ui.go", "func (s *uiState) pickMailKeyFile()"); strings.Contains(body, "Multiple") {
		t.Fatal("mail public-key picker is multi-select")
	}
	if body := funcBody(t, "cert_delivery_ui.go", "func (s *uiState) chooseCertFile()"); strings.Contains(body, "Multiple") {
		t.Fatal("cert file picker is multi-select")
	}

	files, err := readImportFiles(nil)
	if err != nil || files != nil {
		t.Fatalf("nil cancel files=%v err=%v", files, err)
	}
	files, err = readImportFiles([]string{"", "  ", "\t"})
	if err != nil || files != nil {
		t.Fatalf("blank cancel files=%v err=%v", files, err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "a.asc")
	payload := []byte("marker-bytes")
	if err := os.WriteFile(path, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	files, err = readImportFiles([]string{path, path, " "})
	if err != nil || len(files) != 1 || files[0].Name != "a.asc" || !bytes.Equal(files[0].Data, payload) {
		t.Fatalf("dedupe n=%d err=%v", len(files), err)
	}
	held := files[0].Data
	wipeImportFiles(files)
	if held[0] != 0 {
		t.Fatal("deduped buffer was not wiped")
	}

	missing := filepath.Join(dir, "missing.asc")
	kept := []byte("keep-me")
	second := filepath.Join(dir, "b.asc")
	if err := os.WriteFile(second, kept, 0o644); err != nil {
		t.Fatal(err)
	}
	files, err = readImportFiles([]string{second, missing})
	if err == nil || files != nil {
		t.Fatalf("unreadable files=%v err=%v", files, err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "pubring.gpg")); !os.IsNotExist(statErr) {
		t.Fatal("unreadable selection wrote a keyring")
	}

	emptyPath := filepath.Join(dir, "empty.asc")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	files, err = readImportFiles([]string{emptyPath})
	if err != nil || len(files) != 1 || files[0].Name != "empty.asc" || len(files[0].Data) != 0 {
		t.Fatalf("empty file n=%d err=%v", len(files), err)
	}

	link := filepath.Join(dir, "link.asc")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	files, err = readImportFiles([]string{second, link})
	if !errors.Is(err, rnp.ErrCertRing) || files != nil {
		t.Fatalf("symlink files=%v err=%v", files, err)
	}

	huge := filepath.Join(dir, "huge.asc")
	hf, err := os.Create(huge)
	if err != nil {
		t.Fatal(err)
	}
	if err := hf.Truncate(rnp.MaxInput + 1); err != nil {
		hf.Close()
		t.Fatal(err)
	}
	if err := hf.Close(); err != nil {
		t.Fatal(err)
	}
	files, err = readImportFiles([]string{second, huge})
	if !errors.Is(err, rnp.ErrTooLarge) || files != nil {
		t.Fatalf("huge files=%v err=%v", files, err)
	}

	if importFileLabel("good.asc") != "good.asc" {
		t.Fatal("label")
	}
	if importFileLabel("  BEGIN PGP PRIVATE KEY BLOCK.asc ") != "file" {
		t.Fatal("armor name leaked")
	}
	if importFileLabel(".") != "file" || importFileLabel("") != "file" {
		t.Fatal("empty label")
	}

	if !importWorkspaceCurrent("/keys", 3, "/keys", 3) {
		t.Fatal("same workspace")
	}
	if !importWorkspaceCurrent(" /keys ", 3, "/keys", 3) {
		t.Fatal("trimmed workspace")
	}
	if importWorkspaceCurrent("/keys", 3, "/other", 3) || importWorkspaceCurrent("/keys", 3, "/keys", 4) {
		t.Fatal("workspace mismatch accepted")
	}
	heldMismatch := []byte{7, 7, 7}
	mismatch := []importFile{{Name: "a.asc", Data: heldMismatch}}
	if importWorkspaceCurrent("/keys", 1, "/other", 1) {
		t.Fatal("guard")
	}
	wipeImportFiles(mismatch)
	if heldMismatch[0] != 0 || mismatch[0].Data != nil {
		t.Fatal("mismatch buffer kept")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "pubring.gpg")); !os.IsNotExist(statErr) {
		t.Fatal("workspace mismatch wrote a keyring")
	}

	busy := &uiState{busy: true}
	buf := []byte{9, 8, 7}
	sec := []byte{4, 5, 6}
	busy.importFiles = []importFile{{Name: "a.asc", Data: buf}}
	busy.importBytes = sec
	busy.startRun("action.import_keys", busy.importKeyBytes, false)
	if busy.importFiles != nil || busy.importBytes != nil || buf[0] != 0 || sec[0] != 0 {
		t.Fatal("busy run kept key bytes")
	}
	if busy.busy != true {
		t.Fatal("busy flag cleared")
	}

	note := &uiState{langIdx: LangIndex(LangEN)}
	note.noteActionFeedback("action.import_keys", actionOutcome{
		res: actionResult{importNote: "Imported 1 key file(s). Skipped: bad.txt"},
	}, false)
	if !note.alertOpen || len(note.pendingToasts) != 0 || !strings.Contains(note.lastErr, "bad.txt") {
		t.Fatalf("partial alert=%v last=%q toasts=%d", note.alertOpen, safeQuote(note.lastErr), len(note.pendingToasts))
	}
	if note.alertTitle != Tr(LangEN, "dlg.import_file") {
		t.Fatalf("partial title %q", note.alertTitle)
	}
	if strings.Contains(note.lastErr, "BEGIN PGP") {
		t.Fatal("partial note leaked armor")
	}

	ok := &uiState{langIdx: LangIndex(LangEN)}
	ok.noteActionFeedback("action.import_keys", actionOutcome{res: actionResult{persist: persistUpdate}}, false)
	if ok.alertOpen || len(ok.pendingToasts) != 1 || ok.pendingToasts[0].Type != "success" {
		t.Fatalf("full success alert=%v toasts=%d", ok.alertOpen, len(ok.pendingToasts))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw := []byte("not-imported")
	res, cerr := importNamedKeyFiles(nil, ctx, actionInput{
		importFiles: []importFile{{Name: "a.asc", Data: raw}},
	})
	if !errors.Is(cerr, context.Canceled) || res.persist != persistNone || raw[0] != 0 {
		t.Fatalf("cancel persist=%v wiped=%v err=%v", res.persist, raw[0] == 0, cerr)
	}
}

func testBatchKeyRing(t *testing.T) {
	if strings.TrimSpace(os.Getenv("RNPARMOR_LIBRNP")) == "" {
		t.Skip("RNPARMOR_LIBRNP is not set")
	}
	lib, err := rnp.DefaultLibrary()
	if err != nil {
		t.Skip(err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	minted := mintUnprotectedKeys(t, lib, ctx, []string{
		"One <one@example.invalid>",
		"Two <two@example.invalid>",
		"Three <three@example.invalid>",
	})
	defer minted.wipe()

	t.Run("several", func(t *testing.T) {
		ws := t.TempDir()
		paths := []string{
			writeKeyFile(t, ws, "one.asc", minted.pubs[0]),
			writeKeyFile(t, ws, "two.asc", minted.pubs[1]),
			writeKeyFile(t, ws, "three.asc", minted.secs[2]),
		}
		s := newImportState(lib, ws)
		loadImport(t, s, paths)
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		if s.alertOpen || len(s.pendingToasts) != 1 {
			t.Fatalf("success alert=%v toasts=%d", s.alertOpen, len(s.pendingToasts))
		}
		assertPrimaries(t, s.keys, minted.fps)
		if !primaryHasSecret(s.keys, minted.fps[2]) {
			t.Fatal("secret file did not unlock")
		}
		if _, err := os.Stat(filepath.Join(ws, "pubring.gpg")); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(ws, "secring.gpg")); err != nil {
			t.Fatal(err)
		}
		if s.importFiles != nil || s.importBytes != nil {
			t.Fatal("import buffers left on the ui")
		}
	})

	t.Run("one-file", func(t *testing.T) {
		ws := t.TempDir()
		s := newImportState(lib, ws)
		loadImport(t, s, []string{writeKeyFile(t, ws, "only.asc", minted.pubs[0])})
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		assertPrimaries(t, s.keys, minted.fps[:1])
		if _, err := os.Stat(filepath.Join(ws, "secring.gpg")); !os.IsNotExist(err) {
			t.Fatal("public file wrote secring")
		}
	})

	t.Run("paste", func(t *testing.T) {
		ws := t.TempDir()
		s := newImportState(lib, ws)
		s.importBytes = append([]byte(nil), minted.pubs[1]...)
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		assertPrimaries(t, s.keys, minted.fps[1:2])
		if s.importBytes != nil {
			t.Fatal("paste buffer left on the ui")
		}
	})

	t.Run("empty-paste", func(t *testing.T) {
		ws := t.TempDir()
		s := newImportState(lib, ws)
		s.importBytes = []byte("  \n")
		s.run("action.import_keys", s.importKeyBytes)
		if s.statusDone || !strings.Contains(s.lastErr, Tr(LangEN, "err.import_empty")) {
			t.Fatalf("empty paste done=%v last=%q", s.statusDone, safeQuote(s.lastErr))
		}
		if err := assertNoKeyring(ws); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("mixed", func(t *testing.T) {
		ws := t.TempDir()
		bad := []byte("not a key\n")
		paths := []string{
			writeKeyFile(t, ws, "good.asc", minted.pubs[0]),
			writeKeyFile(t, ws, "bad.txt", bad),
		}
		s := newImportState(lib, ws)
		loadImport(t, s, paths)
		s.run("action.import_keys", s.importKeyBytes)
		if !s.statusDone || !s.alertOpen || len(s.pendingToasts) != 0 {
			t.Fatalf("mixed done=%v alert=%v toasts=%d last=%q", s.statusDone, s.alertOpen, len(s.pendingToasts), safeQuote(s.lastErr))
		}
		if !strings.Contains(s.lastErr, "bad.txt") || strings.Contains(s.lastErr, "not a key") || strings.Contains(s.lastErr, "BEGIN PGP") {
			t.Fatalf("mixed note %q", safeQuote(s.lastErr))
		}
		if !strings.Contains(s.lastErr, "1") {
			t.Fatalf("mixed count %q", safeQuote(s.lastErr))
		}
		assertPrimaries(t, s.keys, minted.fps[:1])
		reloaded := newImportState(lib, ws)
		if err := runUI(reloaded, "action.load_keyring", reloaded.loadKeyring); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		assertPrimaries(t, reloaded.keys, minted.fps[:1])
	})

	t.Run("all-bad", func(t *testing.T) {
		ws := t.TempDir()
		s := newImportState(lib, ws)
		loadImport(t, s, []string{writeKeyFile(t, ws, "keep.asc", minted.pubs[0])})
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		pubBefore, err := os.ReadFile(filepath.Join(ws, "pubring.gpg"))
		if err != nil {
			t.Fatal(err)
		}
		s.pendingToasts = nil
		s.alertOpen = false
		loadImport(t, s, []string{
			writeKeyFile(t, ws, "nope.txt", []byte("nope")),
			writeKeyFile(t, ws, "also.txt", []byte("   ")),
		})
		s.run("action.import_keys", s.importKeyBytes)
		if s.statusDone || len(s.pendingToasts) != 0 {
			t.Fatalf("all-bad done=%v toasts=%d last=%q", s.statusDone, len(s.pendingToasts), safeQuote(s.lastErr))
		}
		if !strings.Contains(s.lastErr, "nope.txt") || !strings.Contains(s.lastErr, "also.txt") || strings.Contains(s.lastErr, "BEGIN PGP") {
			t.Fatalf("all-bad note %q", safeQuote(s.lastErr))
		}
		pubAfter, err := os.ReadFile(filepath.Join(ws, "pubring.gpg"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pubBefore, pubAfter) {
			t.Fatal("all-bad changed pubring")
		}
		if _, err := os.Stat(filepath.Join(ws, "secring.gpg")); !os.IsNotExist(err) {
			t.Fatal("all-bad created secring")
		}
		assertPrimaries(t, s.keys, minted.fps[:1])
	})

	t.Run("shell-mixed", func(t *testing.T) {
		probe, err := rnp.OpenOptionalPass(lib, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw := shellArmor("PUBLIC")
		if _, err := probe.ImportKeys(ctx, raw); err != nil {
			probe.Close()
			t.Fatal(safeQuote(err.Error()))
		}
		pub, sec, cerr := probe.Counts(ctx)
		probe.Close()
		if cerr != nil || pub != 0 || sec != 0 {
			t.Fatalf("shell pub=%d sec=%d err=%v", pub, sec, cerr)
		}
		if err := keyFileImports(ctx, lib, raw); err == nil || errors.Is(err, errImportOpen) {
			t.Fatalf("shell accepted err=%v", err)
		}

		ws := t.TempDir()
		s := newImportState(lib, ws)
		loadImport(t, s, []string{writeKeyFile(t, ws, "keep.asc", minted.pubs[0])})
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		s.pendingToasts = nil
		s.alertOpen = false
		loadImport(t, s, []string{
			writeKeyFile(t, ws, "next.asc", minted.pubs[1]),
			writeKeyFile(t, ws, "shell.asc", shellArmor("PUBLIC")),
		})
		s.run("action.import_keys", s.importKeyBytes)
		if !s.statusDone || !s.alertOpen || len(s.pendingToasts) != 0 {
			t.Fatalf("shell mixed done=%v alert=%v toasts=%d last=%q", s.statusDone, s.alertOpen, len(s.pendingToasts), safeQuote(s.lastErr))
		}
		if !strings.Contains(s.lastErr, "shell.asc") || !strings.Contains(s.lastErr, "1") || strings.Contains(s.lastErr, "BEGIN PGP") {
			t.Fatalf("shell mixed note %q", safeQuote(s.lastErr))
		}
		assertPrimaries(t, s.keys, minted.fps[:2])
	})

	t.Run("shell-only", func(t *testing.T) {
		ws := t.TempDir()
		s := newImportState(lib, ws)
		loadImport(t, s, []string{writeKeyFile(t, ws, "keep.asc", minted.pubs[0])})
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		pubBefore, err := os.ReadFile(filepath.Join(ws, "pubring.gpg"))
		if err != nil {
			t.Fatal(err)
		}
		s.pendingToasts = nil
		s.alertOpen = false
		loadImport(t, s, []string{
			writeKeyFile(t, ws, "shell-pub.asc", shellArmor("PUBLIC")),
			writeKeyFile(t, ws, "shell-sec.asc", shellArmor("PRIVATE")),
			writeKeyFile(t, ws, "empty.asc", nil),
		})
		s.run("action.import_keys", s.importKeyBytes)
		if s.statusDone || len(s.pendingToasts) != 0 {
			t.Fatalf("shell only done=%v toasts=%d last=%q", s.statusDone, len(s.pendingToasts), safeQuote(s.lastErr))
		}
		for _, name := range []string{"shell-pub.asc", "shell-sec.asc", "empty.asc"} {
			if !strings.Contains(s.lastErr, name) {
				t.Fatalf("shell only note %q", safeQuote(s.lastErr))
			}
		}
		if strings.Contains(s.lastErr, "BEGIN PGP") {
			t.Fatal("shell only note leaked armor")
		}
		pubAfter, err := os.ReadFile(filepath.Join(ws, "pubring.gpg"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pubBefore, pubAfter) {
			t.Fatal("empty armor rewrote pubring")
		}
		if _, err := os.Stat(filepath.Join(ws, "secring.gpg")); !os.IsNotExist(err) {
			t.Fatal("empty armor created secring")
		}
		assertPrimaries(t, s.keys, minted.fps[:1])
	})

	t.Run("duplicate-merges", func(t *testing.T) {
		ws := t.TempDir()
		s := newImportState(lib, ws)
		loadImport(t, s, []string{writeKeyFile(t, ws, "first.asc", minted.pubs[0])})
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		s.pendingToasts = nil
		loadImport(t, s, []string{
			writeKeyFile(t, ws, "again.asc", minted.pubs[0]),
			writeKeyFile(t, ws, "other.asc", minted.pubs[1]),
		})
		if err := runUI(s, "action.import_keys", s.importKeyBytes); err != nil {
			t.Fatal(safeQuote(err.Error()))
		}
		assertPrimaries(t, s.keys, minted.fps[:2])
	})

	t.Run("live-merge-aborts", func(t *testing.T) {
		sess, err := rnp.OpenOptionalPass(lib, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Close(); err != nil {
			t.Fatal(err)
		}
		raw := append([]byte(nil), minted.pubs[0]...)
		res, err := importNamedKeyFiles(sess, ctx, actionInput{
			libPath:     lib,
			langIdx:     LangIndex(LangEN),
			importFiles: []importFile{{Name: "ok.asc", Data: raw}},
		})
		if err == nil || res.persist != persistNone {
			t.Fatalf("abort persist=%v err=%v", res.persist, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "ok.asc") || !strings.Contains(msg, "not saved") || strings.Contains(msg, "BEGIN PGP") {
			t.Fatalf("abort message %q", safeQuote(msg))
		}
		if raw[0] != 0 {
			t.Fatal("aborted batch kept key bytes")
		}
	})

	t.Run("library-open", func(t *testing.T) {
		// The real library is already loaded above. A different path must
		// abort the batch instead of importing the file.
		raw := []byte("abc")
		res, err := importNamedKeyFiles(nil, context.Background(), actionInput{
			libPath:     "/no/such/librnp.so",
			langIdx:     LangIndex(LangEN),
			importFiles: []importFile{{Name: "a.asc", Data: raw}},
		})
		if !errors.Is(err, errImportOpen) || res.persist != persistNone || raw[0] != 0 {
			t.Fatalf("open persist=%v wiped=%v err=%v", res.persist, raw[0] == 0, err)
		}
	})
}

type mintedKeys struct {
	fps  []string
	pubs [][]byte
	secs [][]byte
}

func (m mintedKeys) wipe() {
	for _, b := range m.pubs {
		wipeBytes(b)
	}
	for _, b := range m.secs {
		wipeBytes(b)
	}
}

func mintUnprotectedKeys(t *testing.T, lib string, ctx context.Context, uids []string) mintedKeys {
	t.Helper()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	var out mintedKeys
	for _, uid := range uids {
		sum, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: uid, Unprotected: true})
		if err != nil {
			t.Fatal(err)
		}
		pub, err := sess.ExportKey(ctx, sum.Fingerprint, false)
		if err != nil {
			t.Fatal(err)
		}
		sec, err := sess.ExportKey(ctx, sum.Fingerprint, true)
		if err != nil {
			t.Fatal(err)
		}
		out.fps = append(out.fps, sum.Fingerprint)
		out.pubs = append(out.pubs, []byte(pub))
		out.secs = append(out.secs, []byte(sec))
	}
	return out
}

func shellArmor(kind string) []byte {
	return []byte("-----BEGIN PGP " + kind + " KEY BLOCK-----\n\n-----END PGP " + kind + " KEY BLOCK-----\n")
}

func writeKeyFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newImportState(lib, ws string) *uiState {
	return &uiState{libPath: lib, workspace: ws, langIdx: LangIndex(LangEN)}
}

func loadImport(t *testing.T, s *uiState, paths []string) {
	t.Helper()
	files, err := readImportFiles(paths)
	if err != nil || len(files) != len(paths) {
		t.Fatalf("read n=%d want %d err=%v", len(files), len(paths), err)
	}
	s.importFiles = files
}

func assertPrimaries(t *testing.T, keys []rnp.KeySummary, fps []string) {
	t.Helper()
	for _, fp := range fps {
		if _, ok := primaryByFP(keys, fp); !ok {
			t.Fatalf("missing primary, have %d", len(keys))
		}
	}
	n := 0
	for _, k := range keys {
		if isPrimaryRow(k) {
			n++
		}
	}
	if n != len(fps) {
		t.Fatalf("primaries %d want %d", n, len(fps))
	}
}

func primaryHasSecret(keys []rnp.KeySummary, fp string) bool {
	k, ok := primaryByFP(keys, fp)
	return ok && k.HasSecret
}

func countSource(needle string) int {
	entries, err := os.ReadDir(".")
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			return -1
		}
		n += strings.Count(string(b), needle)
	}
	return n
}

func funcBody(t *testing.T, file, sig string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	start := strings.Index(text, sig)
	if start < 0 {
		t.Fatalf("%s missing %s", file, sig)
	}
	rest := text[start+len(sig):]
	next := strings.Index(rest, "\nfunc ")
	if next < 0 {
		return text[start:]
	}
	return text[start : start+len(sig)+next]
}

func safeQuote(s string) string {
	if strings.Contains(s, "BEGIN PGP") {
		return "[redacted]"
	}
	return s
}
