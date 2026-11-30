package rnp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertDeliveryDiffAndPackets(t *testing.T) {
	if _, err := parsePublicTransfer([]byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n")); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("armored secret key err=%v", err)
	}
	if _, err := parsePublicTransfer([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nnot-a-key\n-----END PGP PUBLIC KEY BLOCK-----\n")); err == nil {
		t.Fatal("broken public armor was accepted")
	}
	if _, err := parsePublicTransfer([]byte{0xC5, 1, 0}); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("binary secret-key packet err=%v", err)
	}
	if _, err := parsePublicTransfer([]byte{0xC6, 1, 0}); err == nil {
		t.Fatal("truncated public-key packet was accepted")
	}
	sampleSig := func(tail byte) []byte {
		return []byte{
			4, 0x13, 1, 8, 0, 10,
			9, 16, 1, 2, 3, 4, 5, 6, 7, 8,
			0, 0, 0xab, 0xcd, tail,
		}
	}
	left, err := signatureIdentity(sampleSig(1), "0102030405060708", "uid", "uid", "")
	if err != nil {
		t.Fatal(err)
	}
	right, err := signatureIdentity(sampleSig(2), "0102030405060708", "uid", "uid", "")
	if err != nil {
		t.Fatal(err)
	}
	if left.id == "" || left.id == right.id || left.issuer != right.issuer {
		t.Fatalf("same-second signatures left=%+v right=%+v", left, right)
	}
	if crc24([]byte("123456789")) != 0x21CF02 {
		t.Fatalf("crc24 %06x", crc24([]byte("123456789")))
	}
	secretArmor := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.StdEncoding.EncodeToString([]byte{0xC5, 1, 0}) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
	if _, err := parsePublicTransfer([]byte(secretArmor)); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("public armor hid a secret packet: %v", err)
	}
	plain := []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nYQ==\n-----END PGP PUBLIC KEY BLOCK-----\n")
	if _, err := parsePublicTransfer(append(append([]byte(nil), plain...), 'x')); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("trailing armor err=%v", err)
	}
	if _, err := parsePublicTransfer(append(append([]byte(nil), plain...), plain...)); !errors.Is(err, ErrCertPrimary) {
		t.Fatalf("second armor block err=%v", err)
	}
	localXfer := publicTransfer{sigs: []transferSig{{id: "aaa", parent: "uid", uid: "u", issuer: "BBBB"}}}
	fileXfer := publicTransfer{sigs: []transferSig{
		{id: "aaa", parent: "uid", uid: "u", issuer: "BBBB"},
		{id: "bbb", parent: "uid", uid: "u", issuer: "BBBB"},
	}}
	third, _, _, _, err := novelSigs(localXfer, fileXfer)
	if err != nil || len(third) != 1 || third[0].id != "bbb" {
		t.Fatalf("same-second packet identity third=%+v err=%v", third, err)
	}
	fileXfer.sigs = append(fileXfer.sigs, transferSig{id: "dir", parent: "direct"})
	if _, err := accountPackets(localXfer, fileXfer, []IncomingCert{{UserID: "u"}}, nil); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("unexplained direct signature err=%v", err)
	}
	selfOnly := publicTransfer{sigs: []transferSig{{id: "self", parent: "uid", self: true, uid: "u"}}}
	if _, err := accountPackets(publicTransfer{}, selfOnly, nil, nil); !errors.Is(err, ErrCertNone) {
		t.Fatalf("self-signature-only err=%v", err)
	}
	groups := GroupIncomingCerts([]IncomingCert{
		{UserID: "one <a@ex>", Level: CertGeneric},
		{UserID: "two <b@ex>", Level: CertGeneric},
		{UserID: "one <a@ex>", Level: CertPersona},
	})
	if len(groups) != 2 || groups[0].UserID != "one <a@ex>" || len(groups[0].Certs) != 2 || groups[1].UserID != "two <b@ex>" {
		t.Fatalf("groups %+v", groups)
	}

	uid := "Target <target@example.com>"
	local := KeySummary{
		Fingerprint: "AAAA",
		IsPrimary:   true,
		Algorithm:   "EDDSA",
		CanCertify:  true,
		CanSign:     true,
		UserIDs:     []string{uid},
		Certifications: []UserIDCertification{{
			UserID: uid, SigKind: CertSigCertification, Level: CertPositive,
			CreatedUnix: 10, SignerFingerprint: "AAAA",
		}},
		Subkeys: []KeySummary{{Fingerprint: "CCCC", Algorithm: "ECDH", CanEncrypt: true}},
	}
	merged := local
	merged.Certifications = append([]UserIDCertification{}, local.Certifications...)
	merged.Certifications = append(merged.Certifications, UserIDCertification{
		UserID: uid, SigKind: CertSigCertification, Level: CertGeneric,
		CreatedUnix: 20, SignerFingerprint: "BBBB", SignerMissing: true,
	})
	certs, changes, err := diffCertifiedKey(local, merged)
	if err != nil || len(certs) != 1 || certs[0].UserID != uid || len(changes) != 0 {
		t.Fatalf("new cert err=%v certs=%+v changes=%+v", err, certs, changes)
	}
	if _, _, err := diffCertifiedKey(merged, merged); !errors.Is(err, ErrCertNone) {
		t.Fatalf("duplicate err=%v", err)
	}
	dropped := local
	dropped.UserIDs = nil
	if _, _, err := diffCertifiedKey(local, dropped); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("dropped uid err=%v", err)
	}
	withSub := merged
	withSub.Subkeys = append([]KeySummary{}, merged.Subkeys...)
	withSub.Subkeys = append(withSub.Subkeys, KeySummary{Fingerprint: "DDDD", Algorithm: "EDDSA", CanSign: true, ValidTillKnown: true})
	_, changes, err = diffCertifiedKey(local, withSub)
	if err != nil || len(changes) != 1 || changes[0].Kind != CertChangeSubkey || changes[0].Fingerprint != "DDDD" {
		t.Fatalf("subkey change err=%v %+v", err, changes)
	}
	unknownTill := withSub
	unknownTill.Subkeys = append([]KeySummary{}, withSub.Subkeys...)
	unknownTill.Subkeys[len(unknownTill.Subkeys)-1].ValidTillKnown = false
	if _, _, err := diffCertifiedKey(local, unknownTill); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("unknown subkey validity err=%v", err)
	}
	revokedSub := withSub
	revokedSub.Subkeys = append([]KeySummary{}, withSub.Subkeys...)
	revokedSub.Subkeys[len(revokedSub.Subkeys)-1] = KeySummary{
		Fingerprint: "DDDD", Algorithm: "ECDH", CanEncrypt: true,
		IsRevoked: true, ExpiresUnix: 50, ValidTillKnown: true,
	}
	_, changes, err = diffCertifiedKey(local, revokedSub)
	if err != nil || len(changes) != 3 || changes[0].Kind != CertChangeSubkey || changes[1].Kind != CertChangeRevoked || changes[1].Fingerprint != "DDDD" || changes[2].Kind != CertChangeExpiry || changes[2].AfterUnix != 50 || changes[2].Fingerprint != "DDDD" {
		t.Fatalf("revoked subkey changes err=%v %+v", err, changes)
	}
	localXfer = publicTransfer{fingerprint: "AAAA"}
	fileXfer = publicTransfer{
		fingerprint: "AAAA",
		subKeys:     []string{"DDDD"},
		sigs: []transferSig{
			{id: "cert", parent: "uid", uid: "u", issuer: "BBBB"},
			{id: "bind", parent: "sub", subKey: "DDDD", sigType: 0x18},
			{id: "rev", parent: "sub", subKey: "DDDD", sigType: 0x28},
		},
	}
	expiryOnly := []CertChange{
		{Kind: CertChangeSubkey, Fingerprint: "DDDD"},
		{Kind: CertChangeExpiry, Fingerprint: "DDDD", AfterUnix: 50},
	}
	if _, err := accountPackets(localXfer, fileXfer, []IncomingCert{{UserID: "u"}}, expiryOnly); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("expiry explained a revocation signature: %v", err)
	}
	withRevocation := append(append([]CertChange{}, expiryOnly...), CertChange{Kind: CertChangeRevoked, Fingerprint: "DDDD"})
	if _, err := accountPackets(localXfer, fileXfer, []IncomingCert{{UserID: "u"}}, withRevocation); err != nil {
		t.Fatalf("revoked new subkey packets: %v", err)
	}
	expired := merged
	expired.ExpiresUnix = 99
	_, changes, err = diffCertifiedKey(local, expired)
	if err != nil || len(changes) != 1 || changes[0].Kind != CertChangeExpiry || changes[0].AfterUnix != 99 {
		t.Fatalf("expiry change err=%v %+v", err, changes)
	}
	revoked := merged
	revoked.IsRevoked = true
	_, changes, err = diffCertifiedKey(local, revoked)
	if err != nil || len(changes) != 1 || changes[0].Kind != CertChangeRevoked {
		t.Fatalf("revocation change err=%v %+v", err, changes)
	}
}

func TestIncomingCertDelivery(t *testing.T) {
	ctx := context.Background()
	pass := newPass(t)
	origin := openSession(t, pass)
	signer, err := origin.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Signer <signer@example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := origin.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Target <target@example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	pubTarget, err := origin.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	secTarget, err := origin.ExportKey(ctx, target.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	pubSigner, err := origin.ExportKey(ctx, signer.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	secSigner, err := origin.ExportKey(ctx, signer.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pubTarget, "PRIVATE KEY") || strings.Contains(pubSigner, "PRIVATE KEY") {
		t.Fatal("public export contained a secret key")
	}

	work := openSession(t, pass)
	if _, err := work.ImportKeys(ctx, []byte(secSigner)); err != nil {
		t.Fatal(err)
	}
	if _, err := work.ImportKeys(ctx, []byte(pubTarget)); err != nil {
		t.Fatal(err)
	}
	imported, err := findKey(work, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if len(imported.UserIDs) == 0 {
		t.Fatal("target has no user id")
	}
	uid := imported.UserIDs[0]
	beforeBin, err := work.ExportKeyBinary(ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := range beforeBin {
			beforeBin[i] = 0
		}
	})
	if err := work.CertifyUserIDs(ctx, CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: target.Fingerprint,
		UserIDs:           []string{uid, uid},
		Level:             CertGeneric,
	}); err != nil {
		t.Fatal(err)
	}
	certified, err := work.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(certified, "PRIVATE KEY") || strings.Contains(certified, "SECRET KEY") {
		t.Fatal("certified export contained a secret key")
	}
	ids, err := work.CertificationIDs(ctx, beforeBin, signer.Fingerprint, target.Fingerprint, []string{uid})
	if err != nil || len(ids) != 1 || ids[0] == "" {
		t.Fatalf("certification identity ids=%v err=%v", ids, err)
	}
	if err := TransferHasSigIDs([]byte(certified), ids); err != nil {
		t.Fatal(err)
	}
	if err := TransferHasSigIDs([]byte(pubTarget), ids); err == nil {
		t.Fatal("the key from before this signing still matched the certification")
	}
	afterBin, err := work.ExportKeyBinary(ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	mutated := append([]byte(nil), afterBin...)
	mutated[len(mutated)-1] ^= 0xff
	for i := range afterBin {
		afterBin[i] = 0
	}
	dirA := t.TempDir()
	if err := work.SaveTo(ctx, dirA); err != nil {
		t.Fatal(err)
	}
	pubA, secA := readRing(t, dirA)

	hold := openSession(t, pass)
	if _, err := hold.ImportKeys(ctx, []byte(secTarget)); err != nil {
		t.Fatal(err)
	}
	dirB := t.TempDir()
	if err := hold.SaveTo(ctx, dirB); err != nil {
		t.Fatal(err)
	}
	pubB, secB := readRing(t, dirB)
	dirOther := t.TempDir()
	writeRing(t, dirOther, pubB, secB)

	preview, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(certified))
	if err != nil {
		t.Fatal(err)
	}
	pubNow, secNow := readRing(t, dirB)
	if !bytes.Equal(pubB, pubNow) || !bytes.Equal(secB, secNow) {
		t.Fatal("preview wrote a keyring")
	}
	if !fpEqual(preview.TargetFingerprint, target.Fingerprint) {
		t.Fatalf("target fingerprint %s", preview.TargetFingerprint)
	}
	groups := GroupIncomingCerts(preview.NewCerts)
	if len(groups) != 1 || groups[0].UserID != uid || len(groups[0].Certs) == 0 {
		t.Fatalf("uid groups %+v", groups)
	}
	for _, cert := range groups[0].Certs {
		if cert.UserID != uid || cert.Kind != CertSigCertification {
			t.Fatalf("cert %+v", cert)
		}
		if !cert.SignerMissing || cert.VerifiedFingerprint != "" {
			t.Fatalf("missing signer was treated as checked %+v", cert)
		}
	}
	if len(preview.Changes) != 0 {
		t.Fatalf("unexpected changes %+v", preview.Changes)
	}

	checkedRing := publicRingWith(t, ctx, pubB, []byte(pubSigner))
	checked, err := PreviewIncomingCerts(ctx, libPath(t), checkedRing, []byte(certified))
	if err != nil {
		t.Fatal(err)
	}
	sawVerified := false
	for _, cert := range checked.NewCerts {
		if cert.UserID == uid && !cert.SignerMissing && fpEqual(cert.VerifiedFingerprint, signer.Fingerprint) && len(stripFP(cert.VerifiedFingerprint)) == 40 {
			sawVerified = true
		}
	}
	if !sawVerified {
		t.Fatalf("verified fingerprint missing %+v", checked.NewCerts)
	}

	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(pubSigner)); !errors.Is(err, ErrCertAbsent) {
		t.Fatalf("wrong fingerprint err=%v", err)
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(certified+"\n"+pubSigner)); !errors.Is(err, ErrCertPrimary) {
		t.Fatalf("two primaries err=%v", err)
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, append([]byte(certified), 'x')); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("trailing certified armor err=%v", err)
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, mutated); err == nil {
		t.Fatal("a transfer with an unpreviewed signature change was accepted")
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte("not a key")); err == nil {
		t.Fatal("bad file was accepted")
	}
	if _, err := PreviewIncomingCerts(ctx, libPath(t), pubB, []byte(secTarget)); !errors.Is(err, ErrCertSecret) {
		t.Fatalf("secret file err=%v", err)
	}
	pubNow, secNow = readRing(t, dirB)
	if !bytes.Equal(pubB, pubNow) || !bytes.Equal(secB, secNow) {
		t.Fatal("rejected preview wrote a keyring")
	}

	bound, err := BindCertPreview(dirB, preview)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirOther, []byte(certified), bound); !errors.Is(err, ErrCertStale) {
		t.Fatalf("other workspace err=%v", err)
	}
	if pub, sec := readRing(t, dirOther); !bytes.Equal(pubB, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("other workspace changed")
	}

	dirStale := t.TempDir()
	writeRing(t, dirStale, pubB, secB)
	staleBound, err := BindCertPreview(dirStale, preview)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte{}, pubB...)
	flipped[len(flipped)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(dirStale, "pubring.gpg"), flipped, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirStale, []byte(certified), staleBound); !errors.Is(err, ErrCertStale) {
		t.Fatalf("changed pubring err=%v", err)
	}
	if pub, sec := readRing(t, dirStale); !bytes.Equal(flipped, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("stale apply replaced a keyring")
	}

	dirMoved := t.TempDir()
	writeRing(t, dirMoved, pubB, secB)
	movedBound, err := BindCertPreview(dirMoved, preview)
	if err != nil {
		t.Fatal(err)
	}
	movedTo := dirMoved + "-moved"
	if err := os.Rename(dirMoved, movedTo); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dirMoved, 0o700); err != nil {
		t.Fatal(err)
	}
	writeRing(t, dirMoved, pubB, secB)
	if err := ApplyIncomingCerts(ctx, libPath(t), dirMoved, []byte(certified), movedBound); !errors.Is(err, ErrCertStale) {
		t.Fatalf("replaced directory err=%v", err)
	}
	if pub, sec := readRing(t, dirMoved); !bytes.Equal(pubB, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("replaced directory was written")
	}
	os.RemoveAll(movedTo)

	dirFail := t.TempDir()
	writeRing(t, dirFail, pubB, secB)
	failBound, err := BindCertPreview(dirFail, preview)
	if err != nil {
		t.Fatal(err)
	}
	prevPublish := publishExisting
	publishExisting = func(dst string, data []byte, mode os.FileMode) error {
		return errors.New("disk full")
	}
	t.Cleanup(func() { publishExisting = prevPublish })
	if err := ApplyIncomingCerts(ctx, libPath(t), dirFail, []byte(certified), failBound); err == nil || errors.Is(err, ErrCertStale) {
		t.Fatalf("forced publish failure err=%v", err)
	}
	if pub, sec := readRing(t, dirFail); !bytes.Equal(pubB, pub) || !bytes.Equal(secB, sec) {
		t.Fatal("failed publish changed a keyring")
	}
	publishExisting = prevPublish

	dirLink := t.TempDir()
	writeRing(t, dirLink, pubB, secB)
	linkBound, err := BindCertPreview(dirLink, preview)
	if err != nil {
		t.Fatal(err)
	}
	realPub := filepath.Join(dirLink, "pubring-real.gpg")
	if err := os.Rename(filepath.Join(dirLink, "pubring.gpg"), realPub); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPub, filepath.Join(dirLink, "pubring.gpg")); err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirLink, []byte(certified), linkBound); !errors.Is(err, ErrCertRing) {
		t.Fatalf("symlink pubring err=%v", err)
	}
	gotReal, err := os.ReadFile(realPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotReal, pubB) {
		t.Fatal("symlink target changed")
	}

	pubPath := filepath.Join(dirB, "pubring.gpg")
	if err := os.Chmod(pubPath, 0o640); err != nil {
		t.Fatal(err)
	}
	// Windows Chmod reports writable files as 0666 regardless of the Unix mode.
	originalInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirB, []byte(certified), bound); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := info.Mode().Perm(), originalInfo.Mode().Perm(); got != want {
		t.Fatalf("pubring mode %o, want the original %o", got, want)
	}
	if sec := mustRead(t, filepath.Join(dirB, "secring.gpg")); !bytes.Equal(sec, secB) {
		t.Fatal("secring changed")
	}
	reloaded := openSession(t, pass)
	if err := reloaded.LoadFrom(ctx, dirB); err != nil {
		t.Fatal(err)
	}
	held, err := findKey(reloaded, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if !held.HasSecret || !held.UsableSecret() {
		t.Fatalf("secret not usable after merge secret=%v protection=%s", held.HasSecret, held.SecretProtection)
	}
	if _, err := reloaded.SignText(ctx, "cert-delivery", target.Fingerprint, SignModeDetached, "SHA256"); err != nil {
		t.Fatal(err)
	}
	if countCert(held, signer.Fingerprint, uid, CertGeneric) != 1 {
		t.Fatalf("merged certs %+v", held.Certifications)
	}
	again, err := PreviewIncomingCerts(ctx, libPath(t), mustRead(t, filepath.Join(dirB, "pubring.gpg")), []byte(certified))
	if !errors.Is(err, ErrCertNone) {
		t.Fatalf("duplicate preview err=%v", err)
	}
	pubAfter, secAfter := readRing(t, dirB)
	if !errors.Is(err, ErrCertNone) {
		t.Fatal(err)
	}
	_ = again
	if !bytes.Equal(secAfter, secB) {
		t.Fatal("duplicate check changed secring")
	}
	if bytes.Equal(pubAfter, pubB) {
		t.Fatal("merge left pubring unchanged")
	}
	if pub, sec := readRing(t, dirA); !bytes.Equal(pub, pubA) || !bytes.Equal(sec, secA) {
		t.Fatal("signer workspace changed")
	}
	if pub, sec := readRing(t, dirOther); !bytes.Equal(pub, pubB) || !bytes.Equal(sec, secB) {
		t.Fatal("untouched workspace changed")
	}
	leftover, err := filepath.Glob(filepath.Join(dirB, ".rnparmor-cert-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftover) != 0 {
		t.Fatalf("temp files left behind %v", leftover)
	}

	dirHuge := t.TempDir()
	writeRing(t, dirHuge, pubB, secB)
	hugeBound, err := BindCertPreview(dirHuge, preview)
	if err != nil {
		t.Fatal(err)
	}
	prevExport := exportMergedPackets
	exportMergedPackets = func(*Session, context.Context) ([]byte, error) {
		return bytes.Repeat([]byte{1}, MaxInput+1), nil
	}
	t.Cleanup(func() { exportMergedPackets = prevExport })
	if err := ApplyIncomingCerts(ctx, libPath(t), dirHuge, []byte(certified), hugeBound); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over-limit publish err=%v", err)
	}
	exportMergedPackets = prevExport
	if pub, sec := readRing(t, dirHuge); !bytes.Equal(pub, pubB) || !bytes.Equal(sec, secB) {
		t.Fatal("over-limit publish changed a keyring")
	}
}

func TestCertDeliveryFileEdges(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(MaxInput, ioSeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularLimited(big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over-limit read err=%v", err)
	}
	link := filepath.Join(dir, "big.link")
	if err := os.Symlink(big, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularLimited(link); !errors.Is(err, ErrCertRing) {
		t.Fatalf("symlink read err=%v", err)
	}

	dst := filepath.Join(dir, "out.asc")
	if err := os.WriteFile(dst, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := PublishExclusive(dst, []byte("new"), 0o644); !errors.Is(err, ErrExists) {
		t.Fatalf("existing file err=%v", err)
	}
	if got := mustRead(t, dst); string(got) != "keep" {
		t.Fatalf("existing file became %q", got)
	}
	alias := filepath.Join(dir, "out.link")
	if err := os.Symlink(dst, alias); err != nil {
		t.Fatal(err)
	}
	if err := PublishExclusive(alias, []byte("new"), 0o644); !errors.Is(err, ErrExists) {
		t.Fatalf("symlink publish err=%v", err)
	}
	if got := mustRead(t, dst); string(got) != "keep" {
		t.Fatalf("symlink target became %q", got)
	}
	hard := filepath.Join(dir, "out.hard")
	if err := os.Link(dst, hard); err != nil {
		t.Fatal(err)
	}
	if err := PublishExclusive(hard, []byte("new"), 0o644); !errors.Is(err, ErrExists) {
		t.Fatalf("hard link publish err=%v", err)
	}
	if got := mustRead(t, dst); string(got) != "keep" {
		t.Fatalf("hard link target became %q", got)
	}
	fresh := filepath.Join(dir, "fresh.asc")
	if err := PublishExclusive(fresh, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := mustRead(t, fresh); string(got) != "ok" {
		t.Fatalf("new file %q", got)
	}

	asDir := filepath.Join(dir, "pubring.gpg")
	if err := os.Mkdir(asDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceRegularFile(asDir, []byte("nope"), 0); !errors.Is(err, ErrCertRing) {
		t.Fatalf("directory replace err=%v", err)
	}
	if info, err := os.Lstat(asDir); err != nil || !info.IsDir() {
		t.Fatalf("directory replacement info=%v err=%v", info, err)
	}

	lockDir := t.TempDir()
	unlock, err := holdMergeLock(lockDir)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan struct{})
	go func() {
		second, err := holdMergeLock(lockDir)
		if err != nil {
			t.Errorf("second lock %v", err)
			close(held)
			return
		}
		close(held)
		second()
	}()
	select {
	case <-held:
		t.Fatal("second merge lock was not blocked")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case <-held:
	case <-time.After(2 * time.Second):
		t.Fatal("second merge lock stayed blocked")
	}
}

const ioSeekStart = 0

func publicRingWith(t *testing.T, ctx context.Context, pubRing, extra []byte) []byte {
	t.Helper()
	sess, err := OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.importPublicOnly(ctx, pubRing, extra); err != nil {
		t.Fatal(err)
	}
	out, err := sess.exportPublicPackets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wipe(out) })
	return out
}

func readRing(t *testing.T, dir string) (pub, sec []byte) {
	t.Helper()
	pub = mustRead(t, filepath.Join(dir, "pubring.gpg"))
	sec = mustRead(t, filepath.Join(dir, "secring.gpg"))
	return pub, sec
}

func writeRing(t *testing.T, dir string, pub, sec []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "pubring.gpg"), pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secring.gpg"), sec, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRevokedSubkeyCertDelivery(t *testing.T) {
	ctx := context.Background()
	pass := newPass(t)
	origin := openSession(t, pass)
	signer, err := origin.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Signer <signer@example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := origin.GenerateKeyWithSpec(ctx, KeyGenRequest{UserID: "Target <target@example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	secTarget, err := origin.ExportKey(ctx, target.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	secSigner, err := origin.ExportKey(ctx, signer.Fingerprint, true)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := findKey(origin, ctx, target.Fingerprint)
	if err != nil || len(imported.UserIDs) == 0 {
		t.Fatal(err)
	}
	uid := imported.UserIDs[0]
	const subkeyLifetime = 3_000_000_000
	enc, err := origin.AddSubkey(ctx, target.Fingerprint, SubkeyGenRequest{
		Usage: "encrypt", Algorithm: "ECDH", Curve: "Curve25519",
		HashAlg: "SHA256", Cipher: "AES256", ExpirationSec: subkeyLifetime,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := origin.RevokeKey(ctx, enc.Fingerprint, "retired", "preview"); err != nil {
		t.Fatal(err)
	}
	pubWithSub, err := origin.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pubWithSub, "PRIVATE KEY") || strings.Contains(pubWithSub, "SECRET KEY") {
		t.Fatal("public export contained a secret key")
	}

	// Certify where the target has no secret. The holder below is the key from before this subkey.
	work := openSession(t, pass)
	if _, err := work.ImportKeys(ctx, []byte(secSigner)); err != nil {
		t.Fatal(err)
	}
	if _, err := work.ImportKeys(ctx, []byte(pubWithSub)); err != nil {
		t.Fatal(err)
	}
	if err := work.CertifyUserIDs(ctx, CertifyRequest{
		SignerFingerprint: signer.Fingerprint,
		TargetFingerprint: target.Fingerprint,
		UserIDs:           []string{uid},
		Level:             CertGeneric,
	}); err != nil {
		t.Fatal(err)
	}
	file, err := work.ExportKey(ctx, target.Fingerprint, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(file, "PRIVATE KEY") || strings.Contains(file, "SECRET KEY") {
		t.Fatal("incoming file contained a secret key")
	}
	// Same certifications, without subkeys. This is a legal public export that omits the previewed subkey.
	certOnly, err := work.exportKeyBinaryFlags(ctx, target.Fingerprint, keyExportPublic)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wipe(certOnly) })

	hold := openSession(t, pass)
	if _, err := hold.ImportKeys(ctx, []byte(secTarget)); err != nil {
		t.Fatal(err)
	}
	holder := t.TempDir()
	if err := hold.SaveTo(ctx, holder); err != nil {
		t.Fatal(err)
	}
	pub, sec := readRing(t, holder)
	preview, err := PreviewIncomingCerts(ctx, libPath(t), pub, []byte(file))
	if err != nil {
		t.Fatal(err)
	}
	var subFP, revFP, expFP string
	var expAfter uint64
	for _, ch := range preview.Changes {
		switch ch.Kind {
		case CertChangeSubkey:
			subFP = ch.Fingerprint
		case CertChangeRevoked:
			revFP = ch.Fingerprint
		case CertChangeExpiry:
			if fpEqual(ch.Fingerprint, enc.Fingerprint) {
				expFP = ch.Fingerprint
				expAfter = ch.AfterUnix
			}
		}
	}
	wantExpiry := uint64(enc.CreatedUnix) + subkeyLifetime
	if !fpEqual(subFP, enc.Fingerprint) || len(stripFP(subFP)) != 40 || !fpEqual(revFP, subFP) || !fpEqual(expFP, subFP) || expAfter != wantExpiry {
		t.Fatalf("preview sub=%s rev=%s exp=%s after=%d changes=%+v", subFP, revFP, expFP, expAfter, preview.Changes)
	}

	expectSess, err := OpenOptionalPass(libPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer expectSess.Close()
	if err := expectSess.importPublicOnly(ctx, pub, []byte(file)); err != nil {
		t.Fatal(err)
	}
	expected, err := expectSess.exportKeyBinary(ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wipe(expected) })
	if err := confirmPublished(ctx, libPath(t), pub, certOnly, preview, expected); !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("missing subkey was accepted: %v", err)
	}

	dirRefuse := t.TempDir()
	writeRing(t, dirRefuse, pub, sec)
	refuseBound, err := BindCertPreview(dirRefuse, preview)
	if err != nil {
		t.Fatal(err)
	}
	prevExport := exportMergedPackets
	exportMergedPackets = func(*Session, context.Context) ([]byte, error) {
		return append([]byte(nil), certOnly...), nil
	}
	t.Cleanup(func() { exportMergedPackets = prevExport })
	err = ApplyIncomingCerts(ctx, libPath(t), dirRefuse, []byte(file), refuseBound)
	exportMergedPackets = prevExport
	if !errors.Is(err, ErrCertOpaque) {
		t.Fatalf("publish of a cert without the previewed subkey err=%v", err)
	}
	if gotPub, gotSec := readRing(t, dirRefuse); !bytes.Equal(gotPub, pub) || !bytes.Equal(gotSec, sec) {
		t.Fatal("refused checker wrote a keyring")
	}

	dirOK := t.TempDir()
	writeRing(t, dirOK, pub, sec)
	bound, err := BindCertPreview(dirOK, preview)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyIncomingCerts(ctx, libPath(t), dirOK, []byte(file), bound); err != nil {
		t.Fatal(err)
	}
	if gotSec := mustRead(t, filepath.Join(dirOK, "secring.gpg")); !bytes.Equal(gotSec, sec) {
		t.Fatal("merge changed secring")
	}
	reloaded := openSession(t, pass)
	if err := reloaded.LoadFrom(ctx, dirOK); err != nil {
		t.Fatal(err)
	}
	held, err := findKey(reloaded, ctx, target.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, sub := range held.Subkeys {
		if !fpEqual(sub.Fingerprint, enc.Fingerprint) {
			continue
		}
		found = true
		if !sub.IsRevoked || sub.ExpiresUnix != expAfter {
			t.Fatalf("merged subkey does not match preview expiry %d: %+v", expAfter, sub)
		}
	}
	if !found {
		t.Fatalf("merged key lost the subkey %+v", held.Subkeys)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
