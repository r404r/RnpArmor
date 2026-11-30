package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"github.com/r404r/RnpArmor/internal/rnp"
)

func testLib(t *testing.T) string {
	t.Helper()
	p := os.Getenv("RNPARMOR_LIBRNP")
	if p == "" || !filepath.IsAbs(p) {
		t.Fatal("RNPARMOR_LIBRNP is not an absolute path")
	}
	return p
}

func saveUncertifiedPair(t *testing.T) (lib, dir, uid, signerFP, targetFP string) {
	t.Helper()
	lib = testLib(t)
	ctx := context.Background()
	origin, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	signer, err := origin.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Signer <signer@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	target, err := origin.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Target <target@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	pubTarget, err := origin.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	secSigner, err := origin.ExportKey(ctx, signer.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	hold, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	if _, err := hold.ImportKeys(ctx, []byte(secSigner)); err != nil {
		t.Fatal(err)
	}
	// The target stays public. Certify refuses a target that has a secret.
	if _, err := hold.ImportKeys(ctx, []byte(pubTarget)); err != nil {
		t.Fatal(err)
	}
	keys, err := hold.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if strings.EqualFold(key.Fingerprint, target.Fingerprint) && len(key.UserIDs) > 0 {
			uid = key.UserIDs[0]
		}
	}
	if uid == "" {
		t.Fatal("target has no user id")
	}
	dir = t.TempDir()
	if err := hold.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	return lib, dir, uid, signer.Fingerprint, target.Fingerprint
}

func copyRingDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	for _, name := range []string{"pubring.gpg", "secring.gpg"} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func certifiedPublic(t *testing.T, lib, base, targetFP, uid string) []byte {
	t.Helper()
	ctx := context.Background()
	origin, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	signer, err := origin.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Other <other@example.invalid>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := origin.ImportKeys(ctx, mustReadFile(t, filepath.Join(base, "pubring.gpg"))); err != nil {
		t.Fatal(err)
	}
	if err := origin.CertifyUserIDs(ctx, rnp.CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: targetFP,
		UserIDs:           []string{uid},
		Level:             rnp.CertGeneric,
	}); err != nil {
		t.Fatal(err)
	}
	file, err := origin.ExportKey(ctx, targetFP, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(file), []byte("PRIVATE KEY")) || bytes.Contains([]byte(file), []byte("SECRET KEY")) {
		t.Fatal("certified file contained a secret key")
	}
	return []byte(file)
}

func TestPreviewAndMergeIgnoreBadSecretRing(t *testing.T) {
	lib, base, uid, _, targetFP := saveUncertifiedPair(t)
	file := certifiedPublic(t, lib, base, targetFP, uid)

	dir := copyRingDir(t, base)
	secBefore := mustReadFile(t, filepath.Join(dir, "secring.gpg"))
	if err := os.WriteFile(filepath.Join(dir, "secring.gpg"), []byte("not a secret keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	badSec := mustReadFile(t, filepath.Join(dir, "secring.gpg"))
	s := &uiState{libPath: lib, workspace: dir, certFile: append([]byte(nil), file...), wsGen: 3, pickEpoch: 4}
	s.run("action.preview_certs", s.previewIncomingCerts)
	if s.lastErr != "" || s.certPreview.TargetFingerprint == "" || !strings.EqualFold(s.certPreview.TargetFingerprint, targetFP) {
		t.Fatalf("preview last=%q fp=%s", s.lastErr, s.certPreview.TargetFingerprint)
	}
	if !bytes.Equal(mustReadFile(t, filepath.Join(dir, "secring.gpg")), badSec) {
		t.Fatal("preview changed secring")
	}
	s.run("action.merge_certs", s.mergeIncomingCerts)
	if s.certMergeErr != s.tr("hint.cert_merged_list") || s.lastErr != "" || !s.certMergeBlocked || !s.statusDone || s.certFile != nil {
		t.Fatalf("refresh semantics err=%q last=%q blocked=%v done=%v file=%d", s.certMergeErr, s.lastErr, s.certMergeBlocked, s.statusDone, len(s.certFile))
	}
	if bytes.Equal(mustReadFile(t, filepath.Join(dir, "pubring.gpg")), mustReadFile(t, filepath.Join(base, "pubring.gpg"))) {
		t.Fatal("merge did not write pubring")
	}
	if !bytes.Equal(mustReadFile(t, filepath.Join(dir, "secring.gpg")), badSec) {
		t.Fatal("merge changed the invalid secring")
	}
	_ = secBefore

	dirOnly := copyRingDir(t, base)
	secPath := filepath.Join(dirOnly, "secring.gpg")
	if err := os.Remove(secPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(secPath, 0o700); err != nil {
		t.Fatal(err)
	}
	s2 := &uiState{libPath: lib, workspace: dirOnly, certFile: append([]byte(nil), file...), wsGen: 1, pickEpoch: 1}
	s2.run("action.preview_certs", s2.previewIncomingCerts)
	if s2.lastErr != "" || !strings.EqualFold(s2.certPreview.TargetFingerprint, targetFP) {
		t.Fatalf("directory secring blocked preview last=%q fp=%s", s2.lastErr, s2.certPreview.TargetFingerprint)
	}
	if info, err := os.Stat(secPath); err != nil || !info.IsDir() {
		t.Fatalf("secring directory stat err=%v", err)
	}
}

func TestRunErrorsStayOnTheirGeneration(t *testing.T) {
	lib := testLib(t)
	dir := t.TempDir()
	s := &uiState{libPath: lib, workspace: dir, wsGen: 2, pickEpoch: 5, certWinEpoch: 7}
	s.certFile = []byte("not a key")
	s.run("action.preview_certs", s.previewIncomingCerts)
	if s.lastErr == "" {
		t.Fatal("current preview error was hidden")
	}
	s.alertOpen = false
	s.run("action.preview_certs", func(*rnp.Session, context.Context, actionInput) (actionResult, error) {
		s.mu.Lock()
		s.wsGen++
		s.mu.Unlock()
		return actionResult{}, fmt.Errorf("stale preview")
	})
	if s.lastErr != "" || s.alertOpen {
		t.Fatalf("preview leaked last=%q alert=%v", s.lastErr, s.alertOpen)
	}

	s.wsGen = 2
	s.certExportFP = strings.Repeat("ab", 20)
	s.certExportWS = dir
	s.exportPath = ""
	s.run("action.export_certified_public", s.exportCertifiedPublicFile)
	if s.certErr == "" || s.lastErr == "" {
		t.Fatalf("current export error hidden cert=%q last=%q", s.certErr, s.lastErr)
	}
	s.alertOpen = false
	s.certErr = "keep-inline"
	s.run("action.export_certified_public", func(*rnp.Session, context.Context, actionInput) (actionResult, error) {
		s.mu.Lock()
		s.wsGen++
		s.mu.Unlock()
		return actionResult{}, fmt.Errorf("other window")
	})
	if s.certErr != "keep-inline" || s.lastErr != "" || s.alertOpen {
		t.Fatalf("export leaked cert=%q last=%q alert=%v", s.certErr, s.lastErr, s.alertOpen)
	}
}

func TestExportListFailureIsNotAnExportFailure(t *testing.T) {
	lib, base, uid, signerFP, targetFP := saveUncertifiedPair(t)
	dir := copyRingDir(t, base)
	s := &uiState{libPath: lib, workspace: dir, wsGen: 1, certWinEpoch: 1}
	s.certReq = rnp.CertifyRequest{
		SignerFingerprint: signerFP,
		TargetFingerprint: targetFP,
		UserIDs:           []string{uid},
		Level:             rnp.CertGeneric,
	}
	s.run("action.certify_uids", s.certifyUserIDs)
	if s.certErr != "" || !s.certDelivery.canExport || s.certDelivery.exportUnavailable || len(s.certDelivery.sigIDs) == 0 {
		t.Fatalf("ordinary certify export=%v unavailable=%v ids=%d err=%q", s.certDelivery.canExport, s.certDelivery.exportUnavailable, len(s.certDelivery.sigIDs), s.certErr)
	}

	taken := filepath.Join(t.TempDir(), "taken.asc")
	if err := os.WriteFile(taken, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.certExportFP = targetFP
	s.certExportWS = dir
	s.exportPath = taken
	s.run("action.export_certified_public", s.exportCertifiedPublicFile)
	if !strings.Contains(s.certErr, s.tr("err.cert_export_exists")) {
		t.Fatalf("existing path was not reported inline: %q", s.certErr)
	}
	if got := mustReadFile(t, taken); string(got) != "keep" {
		t.Fatalf("existing file changed %q", got)
	}

	dest := filepath.Join(t.TempDir(), "certified.asc")
	s.alertOpen = false
	s.certExportFP = targetFP
	s.certExportWS = dir
	s.exportPath = dest
	prev := keyRefreshHook
	keyRefreshHook = func(context.Context) ([]rnp.KeySummary, string, error) {
		return nil, "", errors.New("list failed")
	}
	t.Cleanup(func() { keyRefreshHook = prev })
	s.run("action.export_certified_public", s.exportCertifiedPublicFile)
	keyRefreshHook = prev
	body := mustReadFile(t, dest)
	if len(body) == 0 || bytes.Contains(body, []byte("PRIVATE KEY")) || bytes.Contains(body, []byte("SECRET KEY")) {
		t.Fatal("certified export was not written")
	}
	if s.certErr != "" || s.certExportNote != s.tr("hint.cert_exported") || s.lastErr != s.tr("hint.cert_export_list") || s.alertOpen {
		t.Fatalf("list refresh shown as export failure cert=%q note=%q last=%q alert=%v", s.certErr, s.certExportNote, s.lastErr, s.alertOpen)
	}
	if strings.Contains(s.lastErr, s.tr("action.export_certified_public")) {
		t.Fatalf("status prefixed the export title: %q", s.lastErr)
	}
}

func TestCertifySavesWhenExportIdentityFails(t *testing.T) {
	lib, base, uid, signerFP, targetFP := saveUncertifiedPair(t)
	dir := copyRingDir(t, base)
	s := &uiState{libPath: lib, workspace: dir, wsGen: 1, certWinEpoch: 1}
	s.certReq = rnp.CertifyRequest{
		SignerFingerprint: signerFP,
		TargetFingerprint: targetFP,
		UserIDs:           []string{uid},
		Level:             rnp.CertGeneric,
	}
	prev := loadCertIDs
	loadCertIDs = func(*rnp.Session, context.Context, []byte, string, string, []string) ([]string, error) {
		return nil, errors.New("snapshot")
	}
	t.Cleanup(func() { loadCertIDs = prev })
	s.run("action.certify_uids", s.certifyUserIDs)
	loadCertIDs = prev
	if s.certErr != "" || !s.certDelivery.ready || s.certDelivery.canExport || !s.certDelivery.exportUnavailable || s.certDelivery.rereadFailed {
		t.Fatalf("delivery %+v err=%q", s.certDelivery, s.certErr)
	}
	ctx := context.Background()
	check, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	if err := check.LoadFrom(ctx, dir); err != nil {
		t.Fatal(err)
	}
	keys, err := check.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, key := range keys {
		if !strings.EqualFold(key.Fingerprint, targetFP) {
			continue
		}
		for _, cert := range key.Certifications {
			if cert.UserID == uid && !cert.SelfSigned {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("certification was not saved when export identity failed")
	}
	tt := ui.NewTester(func(c *ui.Context) { s.viewCertifyDone(c) }, 680, 720)
	if !strings.Contains(strings.Join(tt.Texts(), "\n"), s.tr("hint.cert_saved_no_export")) {
		t.Fatalf("completion page texts %v", tt.Texts())
	}
	if _, ok := tt.AccessByRole(ui.RoleButton, s.tr("btn.export_certified")); ok {
		t.Fatal("export button shown when the page cannot name the certification")
	}
}

func TestMergeConfirmFollowsTheCurrentPreview(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	s := &uiState{workspace: t.TempDir(), wsGen: 1, certBoundGen: 1}
	s.certFile = []byte("preview")
	s.certPreview = rnp.CertPreview{
		Dir:               s.workspace,
		TargetFingerprint: fp,
		NewCerts: []rnp.IncomingCert{{
			UserID:        "Ada <ada@example.invalid>",
			Check:         rnp.CertCheckMissing,
			SignerMissing: true,
			SignerPacket:  strings.Repeat("cd", 8),
		}},
	}
	tt := ui.NewTester(func(c *ui.Context) { s.viewMergeCerts(c) }, 680, 720)
	texts := strings.Join(tt.Texts(), "\n")
	if !strings.Contains(texts, "Unchecked") || !strings.Contains(texts, "does not change trust") {
		t.Fatalf("missing signer was not marked unchecked: %s", texts)
	}
	if _, ok := tt.AccessByRole(ui.RoleButton, s.tr("btn.merge_certs_confirm")); !ok {
		t.Fatal("confirm hidden for an unchecked signer")
	}
	if !s.adoptWorkspace(t.TempDir()) {
		t.Fatal("workspace switch rejected")
	}
	tt = ui.NewTester(func(c *ui.Context) { s.viewMergeCerts(c) }, 680, 720)
	if _, ok := tt.AccessByRole(ui.RoleButton, s.tr("btn.merge_certs_confirm")); ok {
		t.Fatal("confirm stayed after the workspace change cleared the preview")
	}
	line := s.certChangeLine(rnp.CertChange{Kind: rnp.CertChangeRevoked, Fingerprint: fp})
	if !strings.Contains(line, fp) {
		t.Fatalf("revocation line %q", line)
	}
	exp := s.certChangeLine(rnp.CertChange{Kind: rnp.CertChangeExpiry, Fingerprint: fp, BeforeUnix: 0, AfterUnix: 1 << 32})
	if !strings.Contains(exp, fp) || !strings.Contains(exp, "2106-02-07") || !strings.Contains(exp, s.tr("label.never")) {
		t.Fatalf("expiry line %q", exp)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
