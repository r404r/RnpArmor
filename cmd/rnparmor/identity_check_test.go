package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func TestIdentityCheckStoreIsolation(t *testing.T) {
	fpA := strings.Repeat("ab", 20)
	fpB := strings.Repeat("cd", 20)
	uid := "Alice <alice@example.com>"
	dirA := t.TempDir()
	dirB := t.TempDir()
	pub := []byte("pub-bytes")
	sec := []byte("sec-bytes")
	if err := os.WriteFile(filepath.Join(dirA, "pubring.gpg"), pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "secring.gpg"), sec, 0o600); err != nil {
		t.Fatal(err)
	}

	book, err := confirmIdentityCheck(dirA, "  "+strings.ToLower(fpA)+"  ", []string{uid, uid}, 10)
	if err != nil || !book.checked(fpA, uid) {
		t.Fatalf("confirm %+v %v", book, err)
	}
	if book.checked(fpA, "alice <alice@example.com>") || book.checked(fpB, uid) {
		t.Fatal("uid or fingerprint matched too loosely")
	}
	info, err := os.Stat(filepath.Join(dirA, identityCheckFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("check path is not a regular file: %v", info.Mode())
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("check file permissions = %o, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(filepath.Join(dirA, identityCheckFileName))
	if err != nil || bytes.Contains(raw, pub) || bytes.Contains(raw, []byte("-----BEGIN")) {
		t.Fatal("check file holds key material")
	}
	if got, _ := os.ReadFile(filepath.Join(dirA, "pubring.gpg")); !bytes.Equal(got, pub) {
		t.Fatal("pubring changed")
	}
	if got, _ := os.ReadFile(filepath.Join(dirA, "secring.gpg")); !bytes.Equal(got, sec) {
		t.Fatal("secring changed")
	}
	names, err := os.ReadDir(dirA)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		switch name.Name() {
		case "pubring.gpg", "secring.gpg", identityCheckFileName:
		default:
			t.Fatalf("unexpected file %s", name.Name())
		}
	}

	reloaded, err := loadIdentityBook(dirA)
	if err != nil || !reloaded.checked(groupFingerprint(fpA), uid) {
		t.Fatalf("reload %+v %v", reloaded, err)
	}
	other, err := loadIdentityBook(dirB)
	if err != nil || other.checked(fpA, uid) {
		t.Fatalf("other folder %+v %v", other, err)
	}

	both, err := confirmIdentityCheck(dirA, fpB, []string{uid}, 11)
	if err != nil || !both.checked(fpA, uid) || !both.checked(fpB, uid) {
		t.Fatalf("second fingerprint %+v %v", both, err)
	}
	cleared, err := clearIdentityCheck(dirA, fpA, []string{uid})
	if err != nil || cleared.checked(fpA, uid) || !cleared.checked(fpB, uid) {
		t.Fatalf("clear %+v %v", cleared, err)
	}

	staleBook, err := confirmIdentityCheck(dirA, fpA, []string{"Gone <gone@example.com>"}, 12)
	if err != nil {
		t.Fatal(err)
	}
	current := []string{uid}
	if staleBook.checked(fpA, uid) {
		t.Fatal("cleared uid came back")
	}
	stale := staleBook.staleUIDs(fpA, current)
	if len(stale) != 1 || stale[0] != "Gone <gone@example.com>" {
		t.Fatalf("stale %v", stale)
	}
	if len(staleBook.staleUIDs(fpB, []string{uid})) != 0 {
		t.Fatal("live uid on the other fingerprint looked stale")
	}

	if _, err := confirmIdentityCheck("relative/workspace", fpA, []string{uid}, 1); err == nil {
		t.Fatal("relative workspace wrote a file")
	}
	if _, err := confirmIdentityCheck(dirA, fpA, nil, 1); err == nil {
		t.Fatal("empty selection saved")
	}
}

func TestIdentityCheckDamageAndSaveFailure(t *testing.T) {
	dir := t.TempDir()
	fp := strings.Repeat("ef", 20)
	uid := "Ada <ada@example.com>"
	if _, err := confirmIdentityCheck(dir, fp, []string{uid}, 3); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, identityCheckFileName)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fixedTmp := path + ".tmp"
	sentinel := []byte("leave-this-temp-alone")
	if err := os.WriteFile(fixedTmp, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmIdentityCheck(dir, fp, []string{"New <new@example.com>"}, 4); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(fixedTmp); err != nil || !bytes.Equal(got, sentinel) {
		t.Fatal("save overwrote the existing .tmp file")
	}
	kept, err := loadIdentityBook(dir)
	if err != nil || !kept.checked(fp, uid) || !kept.checked(fp, "New <new@example.com>") {
		t.Fatalf("book after save beside a fixed tmp %+v %v", kept, err)
	}
	linkDst := filepath.Join(dir, "tmp-target.txt")
	if err := os.WriteFile(linkDst, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fixedTmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkDst, fixedTmp); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmIdentityCheck(dir, fp, []string{"Sym <sym@example.com>"}, 5); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(linkDst); err != nil || !bytes.Equal(got, sentinel) {
		t.Fatal("save followed the .tmp symlink")
	}
	info, err := os.Lstat(fixedTmp)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("fixed .tmp symlink was replaced")
	}
	notDir := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmIdentityCheck(notDir, fp, []string{uid}, 6); err == nil {
		t.Fatal("save into a file path succeeded")
	}
	if got, err := os.ReadFile(path); err != nil || bytes.Equal(got, orig) {
		t.Fatal("successful save left the note unchanged")
	}

	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	damaged, err := loadIdentityBook(dir)
	if !errors.Is(err, errIdentityCorrupt) || damaged.checked(fp, uid) {
		t.Fatalf("corrupt load %+v %v", damaged, err)
	}
	before := append([]byte(nil), []byte("{")...)
	if _, err := confirmIdentityCheck(dir, fp, []string{uid}, 5); !errors.Is(err, errIdentityCorrupt) {
		t.Fatalf("confirm on corrupt file: %v", err)
	}
	if _, err := clearIdentityCheck(dir, fp, []string{uid}); !errors.Is(err, errIdentityCorrupt) {
		t.Fatalf("clear on corrupt file: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
		t.Fatal("corrupt file was rewritten")
	}

	future := []byte(`{"version":2,"records":[{"fingerprint":"` + strings.ToUpper(fp) + `","uid":"` + uid + `","checkedUnix":9}]}`)
	if err := os.WriteFile(path, future, 0o600); err != nil {
		t.Fatal(err)
	}
	if book, err := loadIdentityBook(dir); !errors.Is(err, errIdentityCorrupt) || book.checked(fp, uid) {
		t.Fatalf("future version %+v %v", book, err)
	}

	elsewhere := filepath.Join(dir, "elsewhere.json")
	if err := os.WriteFile(elsewhere, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Fatal(err)
	}
	if book, err := loadIdentityBook(dir); !errors.Is(err, errIdentityCorrupt) || book.checked(fp, uid) {
		t.Fatalf("symlink %+v %v", book, err)
	}
	if _, err := confirmIdentityCheck(dir, fp, []string{uid}, 6); !errors.Is(err, errIdentityCorrupt) {
		t.Fatalf("confirm followed a symlink: %v", err)
	}

	huge := filepath.Join(t.TempDir(), "wide")
	if err := os.Mkdir(huge, 0o755); err != nil {
		t.Fatal(err)
	}
	blob := bytes.Repeat([]byte("x"), identityCheckMaxBytes+1)
	if err := os.WriteFile(filepath.Join(huge, identityCheckFileName), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if book, err := loadIdentityBook(huge); !errors.Is(err, errIdentityCorrupt) || len(book.Records) != 0 {
		t.Fatalf("oversize %+v %v", book, err)
	}
}

func TestIdentityCheckStaysOutOfVerifyAndExport(t *testing.T) {
	if identityCheckFileName == "pubring.gpg" || identityCheckFileName == "secring.gpg" {
		t.Fatal("check file uses a keyring name")
	}
	roots := []string{
		"main.go",
		"config.go",
		"keyserver.go",
		"keyserver_ui.go",
		"certify_ui.go",
		"../../internal/rnp/ops.go",
		"../../internal/rnp/session.go",
	}
	for _, name := range roots {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), identityCheckFileName) {
			t.Fatalf("%s references the check file", name)
		}
	}
	ops, err := os.ReadFile("../../internal/rnp/ops.go")
	if err != nil || !strings.Contains(string(ops), "IdentityTrusted: false") {
		t.Fatal("verify trust flag changed")
	}
	uiSrc, err := os.ReadFile("identity_check_ui.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Badge(", "cert.valid", "cert.invalid", "#", "Success", "Green"} {
		if strings.Contains(string(uiSrc), bad) {
			t.Fatalf("identity ui contains %s", bad)
		}
	}
	fp := strings.Repeat("ab", 20)
	text := formatVerify(actionInput{langIdx: LangIndex(LangEN)}, rnp.VerifyResult{
		MathValid:         true,
		IdentityTrusted:   false,
		SignerFingerprint: fp,
	})
	if strings.Contains(text, Tr(LangEN, "label.id_status")) || strings.Contains(text, Tr(LangEN, "verify.identity_trusted")) {
		t.Fatalf("verify text used the local note: %s", text)
	}
	if Tr(LangEN, "cert.valid") != "Signature checked" || Tr(LangZH, "cert.valid") != "签名通过校验" {
		t.Fatal("certification status copy changed")
	}
}

func TestIdentityCheckUI(t *testing.T) {
	if err := ValidateCatalog(); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"btn.id_check", "btn.id_clear", "check.id_compared", "label.id_status",
		"label.id_stale", "err.id_corrupt", "err.id_save", "hint.id_local_only",
		"err.id_workspace_changed", "err.id_target_gone", "err.id_uid_gone",
	} {
		for _, lang := range []Lang{LangEN, LangZH, LangJA} {
			if v := strings.TrimSpace(Tr(lang, key)); v == "" || v == key {
				t.Fatalf("missing %s/%s", key, lang)
			}
		}
		if strings.Contains(Tr(LangZH, key), "主键") || strings.Contains(Tr(LangZH, key), "副键") {
			t.Fatalf("term %s", key)
		}
	}
	if Tr(LangZH, "btn.id_check") != "记录已核对" || Tr(LangEN, "btn.id_check") != "Record as checked" || Tr(LangJA, "btn.id_check") != "確認済みとして記録" {
		t.Fatal("check button copy")
	}
	if Tr(LangZH, "check.id_compared") != "我已逐字核对这把主钥的完整指纹" {
		t.Fatal("checkbox copy")
	}
	if Tr(LangEN, "err.id_workspace_changed") != "The workspace folder changed. Nothing was written." ||
		Tr(LangZH, "err.id_workspace_changed") != "工作目录已切换，没有向任何目录写入。" ||
		Tr(LangJA, "err.id_workspace_changed") != "作業フォルダが変わったため、どのフォルダにも書き込んでいません。" {
		t.Fatal("workspace-change copy")
	}
	if Tr(LangEN, "err.id_target_gone") != "This primary key is no longer the key being checked. Nothing was written." ||
		Tr(LangZH, "err.id_target_gone") != "这把主钥已不是正在核对的钥匙，没有写入。" ||
		Tr(LangJA, "err.id_target_gone") != "この主鍵は、確認していた鍵ではなくなりました。書き込んでいません。" {
		t.Fatal("target-gone copy")
	}
	if Tr(LangEN, "err.id_uid_gone") != "A selected user ID is no longer on this primary key. Nothing was written." ||
		Tr(LangZH, "err.id_uid_gone") != "所选的用户名已不在这把主钥上，没有写入。" ||
		Tr(LangJA, "err.id_uid_gone") != "選択したユーザー ID は、この主鍵にもうありません。書き込んでいません。" {
		t.Fatal("uid-gone copy")
	}

	fp := strings.Repeat("ab", 20)
	other := strings.Repeat("cd", 20)
	uid := "Alice Chen <alice@example.com>"
	gone := "Gone User <gone@example.com>"
	dir := t.TempDir()
	if _, err := confirmIdentityCheck(dir, fp, []string{uid, gone}, 20); err != nil {
		t.Fatal(err)
	}
	if _, err := confirmIdentityCheck(dir, other, []string{uid}, 21); err != nil {
		t.Fatal(err)
	}
	pub := sampleDetailKey(false)
	pub.UserIDs = []string{uid, "Bob <bob@example.com>"}
	st := &uiState{
		langIdx:     LangIndex(LangZH),
		keys:        []rnp.KeySummary{pub},
		selected:    pub.Fingerprint,
		keySplitPct: 58,
		workspace:   dir,
	}
	tt := ui.NewTester(func(c *ui.Context) { st.view(c) }, 1120, 769)
	texts := strings.Join(tt.Texts(), "\n")
	if !strings.Contains(texts, "本目录已核对") || !strings.Contains(texts, gone) || !strings.Contains(texts, "旧记录不算当前已核对") {
		t.Fatalf("detail texts %s", texts)
	}
	for _, label := range []string{"记录已核对", "清除已核对", "为这个用户名签名"} {
		if _, ok := tt.AccessByRole(ui.RoleButton, label); !ok {
			t.Fatalf("missing %s", label)
		}
	}

	secret := sampleDetailKey(true)
	secret.UserIDs = []string{uid}
	secState := &uiState{
		langIdx:     LangIndex(LangZH),
		keys:        []rnp.KeySummary{secret},
		selected:    secret.Fingerprint,
		keySplitPct: 58,
		workspace:   dir,
	}
	secView := ui.NewTester(func(c *ui.Context) { secState.view(c) }, 1120, 769)
	if _, ok := secView.AccessByRole(ui.RoleButton, "记录已核对"); ok {
		t.Fatal("own key offered a local check")
	}
	if strings.Contains(strings.Join(secView.Texts(), "\n"), "本目录已核对") {
		t.Fatal("own key showed the note")
	}

	sub := pub
	sub.IsPrimary = false
	sub.IsSub = true
	sub.HasSecret = false
	subState := &uiState{langIdx: LangIndex(LangEN), keys: []rnp.KeySummary{sub}, selected: sub.Fingerprint, keySplitPct: 58, workspace: dir}
	subView := ui.NewTester(func(c *ui.Context) { subState.view(c) }, 1120, 769)
	if _, ok := subView.AccessByRole(ui.RoleButton, "Record as checked"); ok {
		t.Fatal("subkey offered a local check")
	}

	third := strings.Repeat("12", 20)
	thirdKey := sampleDetailKey(false)
	thirdKey.Fingerprint = third
	thirdKey.UserIDs = []string{uid}
	onlyThird := &uiState{langIdx: LangIndex(LangZH), keys: []rnp.KeySummary{thirdKey}, selected: third, keySplitPct: 58, workspace: dir}
	viewB := ui.NewTester(func(c *ui.Context) { onlyThird.view(c) }, 1120, 769)
	joined := strings.Join(viewB.Texts(), "\n")
	if strings.Contains(joined, "本目录已核对") {
		t.Fatal("same user ID on another fingerprint looked checked")
	}

	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, identityCheckFileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	badKey := sampleDetailKey(false)
	badKey.UserIDs = []string{uid}
	bad := &uiState{langIdx: LangIndex(LangZH), keys: []rnp.KeySummary{badKey}, selected: badKey.Fingerprint, keySplitPct: 58, workspace: broken}
	badView := ui.NewTester(func(c *ui.Context) { bad.view(c) }, 1120, 769)
	badText := strings.Join(badView.Texts(), "\n")
	if !strings.Contains(badText, "核对记录文件已损坏") || strings.Contains(badText, "本目录已核对") {
		t.Fatalf("corrupt detail %s", badText)
	}

	work := t.TempDir()
	bound, err := workspaceDir(work)
	if err != nil {
		t.Fatal(err)
	}
	checkKey := sampleDetailKey(false)
	checkKey.UserIDs = []string{uid}
	win := &uiState{
		langIdx:     LangIndex(LangEN),
		workspace:   work,
		keys:        []rnp.KeySummary{checkKey},
		idMode:      idModeCheck,
		idStep:      1,
		idTarget:    fp,
		idWorkspace: bound,
		idChoices:   []idChoice{{uid: uid}},
		idPick:      []bool{true},
		idChecked:   false,
	}
	confirmView := ui.NewTester(func(c *ui.Context) { win.viewIdentity(c) }, 640, 640)
	top, bottom := fingerprintLines(fp)
	confirmText := strings.Join(confirmView.Texts(), "\n")
	if !strings.Contains(confirmText, top) || !strings.Contains(confirmText, bottom) {
		t.Fatalf("fingerprint missing %s", confirmText)
	}
	if _, ok := confirmView.AccessByRole(ui.RoleCheckBox, Tr(LangEN, "check.id_compared")); !ok {
		t.Fatalf("checkbox missing %s", confirmText)
	}
	win.submitIdentity()
	if win.idErr == "" {
		t.Fatal("unchecked confirm saved")
	}
	if _, err := os.Stat(filepath.Join(win.workspace, identityCheckFileName)); !os.IsNotExist(err) {
		t.Fatal("unchecked confirm wrote a file")
	}
	win.idChecked = true
	win.idStep = 0
	win.submitIdentity()
	if _, err := os.Stat(filepath.Join(win.workspace, identityCheckFileName)); !os.IsNotExist(err) {
		t.Fatal("confirm before the review step wrote a file")
	}
	win.idStep = 1
	win.submitIdentity()
	if win.idErr != "" || !win.idBook.checked(fp, uid) {
		t.Fatalf("save %q %+v", win.idErr, win.idBook)
	}
	loaded, err := loadIdentityBook(win.workspace)
	if err != nil || !loaded.checked(fp, uid) {
		t.Fatalf("saved book %+v %v", loaded, err)
	}

	win.idMode = idModeClear
	win.idChecked = false
	win.idStep = 0
	win.idPick = []bool{true}
	win.idWorkspace = bound
	win.idLoaded = true
	win.idDir, _ = workspaceDir(win.workspace)
	win.submitIdentity()
	if win.idBook.checked(fp, uid) {
		t.Fatal("clear left the note")
	}
}

func TestIdentityCheckWorkspaceSwitchWritesNothing(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	uid := "Alice Chen <alice@example.com>"
	dirA := t.TempDir()
	dirB := t.TempDir()
	sentinel := []byte("{\"version\":1,\"records\":[]}\n")
	pathA := filepath.Join(dirA, identityCheckFileName)
	if err := os.WriteFile(pathA, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	key := sampleDetailKey(false)
	key.UserIDs = []string{uid}
	win := &uiState{
		langIdx:   LangIndex(LangEN),
		workspace: dirA,
		keys:      []rnp.KeySummary{key},
	}
	win.prepareIdentity(key, idModeCheck)
	bound, err := workspaceDir(dirA)
	if err != nil || win.idWorkspace != bound {
		t.Fatalf("bound %q want %q (%v)", win.idWorkspace, bound, err)
	}
	if len(win.idChoices) != 1 || win.idChoices[0].uid != uid {
		t.Fatalf("choices %+v", win.idChoices)
	}
	win.idPick[0] = true
	win.idStep = 1
	win.idChecked = true
	win.workspace = dirB
	win.submitIdentity()
	if win.idErr != Tr(LangEN, "err.id_workspace_changed") {
		t.Fatalf("switch submit err %q", win.idErr)
	}
	got, err := os.ReadFile(pathA)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("opened folder changed %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dirB, identityCheckFileName)); !os.IsNotExist(err) {
		t.Fatal("new folder received a check file")
	}
	names, err := os.ReadDir(dirB)
	if err != nil || len(names) != 0 {
		t.Fatalf("new folder not empty: %+v %v", names, err)
	}

	win.workspace = dirA
	win.idErr = ""
	win.keys = nil
	win.submitIdentity()
	if win.idErr != Tr(LangEN, "err.id_target_gone") {
		t.Fatalf("missing key err %q", win.idErr)
	}
	secret := key
	secret.HasSecret = true
	win.keys = []rnp.KeySummary{secret}
	win.submitIdentity()
	if win.idErr != Tr(LangEN, "err.id_target_gone") {
		t.Fatalf("secret key err %q", win.idErr)
	}
	moved := key
	moved.UserIDs = []string{"Other <other@example.com>"}
	win.keys = []rnp.KeySummary{moved}
	win.submitIdentity()
	if win.idErr != Tr(LangEN, "err.id_uid_gone") {
		t.Fatalf("missing uid err %q", win.idErr)
	}
	got, err = os.ReadFile(pathA)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("refused submit changed the opened folder %q %v", got, err)
	}

	win.keys = []rnp.KeySummary{key}
	win.idErr = ""
	win.submitIdentity()
	if win.idErr != "" || !win.idBook.checked(fp, uid) {
		t.Fatalf("same folder save %q %+v", win.idErr, win.idBook)
	}
	if win.idWorkspace != "" {
		t.Fatal("successful submit kept the bound folder")
	}

	staleDir := t.TempDir()
	gone := "Gone User <gone@example.com>"
	if _, err := confirmIdentityCheck(staleDir, fp, []string{gone}, 8); err != nil {
		t.Fatal(err)
	}
	staleKey := key
	staleKey.UserIDs = []string{uid}
	clearWin := &uiState{
		langIdx:   LangIndex(LangZH),
		workspace: staleDir,
		keys:      []rnp.KeySummary{staleKey},
	}
	clearWin.prepareIdentity(staleKey, idModeClear)
	var stalePick int = -1
	for i, choice := range clearWin.idChoices {
		if choice.uid == gone && choice.stale {
			stalePick = i
		}
	}
	if stalePick < 0 {
		t.Fatalf("stale choice missing %+v", clearWin.idChoices)
	}
	clearWin.idPick[stalePick] = true
	clearWin.submitIdentity()
	if clearWin.idErr != "" || clearWin.idBook.checked(fp, gone) {
		t.Fatalf("stale clear %q %+v", clearWin.idErr, clearWin.idBook)
	}

	note := &uiState{langIdx: LangIndex(LangZH), workspace: dirA, keys: []rnp.KeySummary{key}}
	note.prepareIdentity(key, idModeCheck)
	note.noteIdentityWorkspaceSwitch(dirA)
	if note.alertOpen || note.idWorkspace == "" {
		t.Fatalf("same folder alert=%v bound=%q", note.alertOpen, note.idWorkspace)
	}
	note.noteIdentityWorkspaceSwitch(dirB)
	if !note.alertOpen || note.alertTitle != Tr(LangZH, "alert.error") || note.alertMsg != Tr(LangZH, "err.id_workspace_changed") {
		t.Fatalf("switch alert open=%v title=%q msg=%q", note.alertOpen, note.alertTitle, note.alertMsg)
	}
	if note.idWorkspace != "" {
		t.Fatal("switch left the check bound to the old folder")
	}
	note.alertOpen = false
	note.alertMsg = ""
	note.noteIdentityWorkspaceSwitch(dirB)
	if note.alertOpen || note.alertMsg != "" {
		t.Fatal("closed check warned again")
	}
}

func TestIdentityCheckSaveKeepsDestinationOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, identityCheckFileName)
	orig := []byte("{\"version\":1,\"records\":[]}\n")
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := publishIdentityFile
	publishIdentityFile = func(string, string) error {
		return errors.New("forced publish failure")
	}
	defer func() { publishIdentityFile = prev }()
	fp := strings.Repeat("AB", 20)
	book := identityBook{Records: []identityRecord{{
		Fingerprint: fp,
		UID:         "Ada <ada@example.com>",
		CheckedUnix: 4,
	}}}
	if err := saveIdentityBook(dir, book); err == nil {
		t.Fatal("forced publish failure still saved")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("existing record changed %q %v", got, err)
	}
	if leftoverIdentityTemp(t, dir) {
		t.Fatal("temp file left after a failed publish")
	}

	publishIdentityFile = prev
	dirOnly := t.TempDir()
	dest := filepath.Join(dirOnly, identityCheckFileName)
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := saveIdentityBook(dirOnly, book); err == nil {
		t.Fatal("save replaced a directory")
	}
	info, err := os.Stat(dest)
	if err != nil || !info.IsDir() {
		t.Fatalf("destination directory gone: %v %+v", err, info)
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 0 {
		t.Fatalf("destination directory changed: %+v %v", entries, err)
	}
	if leftoverIdentityTemp(t, dirOnly) {
		t.Fatal("temp file left after refusing a directory")
	}
}

func leftoverIdentityTemp(t *testing.T, dir string) bool {
	t.Helper()
	names, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasPrefix(name.Name(), ".rnparmor-id-") {
			return true
		}
	}
	return false
}
