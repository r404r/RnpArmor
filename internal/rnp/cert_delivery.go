package rnp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Incoming certification merge writes only pubring.gpg. It does not call
// SaveTo and it does not open secring.gpg for writing. commitKeyring deletes
// both ring files before SaveTo, so this path must not use it.

var (
	ErrCertSecret  = errors.New("certification file contains a secret key")
	ErrCertPrimary = errors.New("certification file must contain exactly one primary key")
	ErrCertAbsent  = errors.New("workspace has no matching primary key")
	ErrCertNone    = errors.New("certification file has no new certification")
	ErrCertOpaque  = errors.New("certification file has a change the preview cannot describe")
	ErrCertStale   = errors.New("certification preview is no longer current")
	ErrCertRing    = errors.New("keyring file is not a regular file")
)

const (
	CertChangeUID       = "uid"
	CertChangeSubkey    = "subkey"
	CertChangeExpiry    = "expiry"
	CertChangeRevoked   = "revoked"
	CertChangeUnrevoked = "unrevoked"
)

// publishExisting replaces one regular file. Tests in this package may swap
// it to simulate a failed publish, and must restore it.
var publishExisting = replaceRegularFile

// IncomingCert is one certification from the file that is not already on
// the workspace key. UserID is the raw user ID packet. VerifiedFingerprint
// is set only when the signature check completed.
type IncomingCert struct {
	UserID              string
	Level               string
	Kind                string
	CreatedUnix         uint32
	SignerPacket        string
	VerifiedFingerprint string
	SignerMissing       bool
	ExpireKnown         bool
	ExpireSeconds       uint32
}

// IncomingCertGroup keeps certifications for one exact user ID together.
type IncomingCertGroup struct {
	UserID string
	Certs  []IncomingCert
}

// CertChange is one accompanying difference the preview can describe.
// Fingerprints are normalized. Expiry times are absolute unix seconds.
type CertChange struct {
	Kind        string
	UserID      string
	Fingerprint string
	BeforeUnix  uint32
	AfterUnix   uint32
}

// CertPreview is the no-write description of one external public key.
// Baseline is the sha256 of the workspace pubring bytes. Source is the
// sha256 of the external file. Dir, DirDev, and DirIno are filled by
// BindCertPreview and checked again before a write.
type CertPreview struct {
	TargetFingerprint string
	NewCerts          []IncomingCert
	Changes           []CertChange
	Baseline          string
	Source            string
	Dir               string
	DirDev            uint64
	DirIno            uint64
}

// GroupIncomingCerts groups certifications by exact user ID, in order.
func GroupIncomingCerts(in []IncomingCert) []IncomingCertGroup {
	var out []IncomingCertGroup
	index := map[string]int{}
	for _, cert := range in {
		i, ok := index[cert.UserID]
		if !ok {
			index[cert.UserID] = len(out)
			out = append(out, IncomingCertGroup{UserID: cert.UserID})
			i = len(out) - 1
		}
		out[i].Certs = append(out[i].Certs, cert)
	}
	return out
}

// PreviewIncomingCerts reads nothing from disk and writes nothing.
// pubRing is the current public keyring. file is the external bytes.
func PreviewIncomingCerts(ctx context.Context, libPath string, pubRing, file []byte) (CertPreview, error) {
	if len(pubRing) == 0 || len(file) == 0 {
		return CertPreview{}, ErrEmpty
	}
	if len(pubRing) > MaxInput || len(file) > MaxInput {
		return CertPreview{}, ErrTooLarge
	}
	if secretKeyMaterial(file) {
		return CertPreview{}, ErrCertSecret
	}
	fileSess, err := OpenOptionalPass(libPath, nil)
	if err != nil {
		return CertPreview{}, err
	}
	defer fileSess.Close()
	if err := fileSess.importPublicOnly(ctx, nil, file); err != nil {
		return CertPreview{}, err
	}
	fileKeys, err := fileSess.ListKeys(ctx)
	if err != nil {
		return CertPreview{}, err
	}
	primaries := primaryKeys(fileKeys)
	if len(primaries) != 1 {
		return CertPreview{}, ErrCertPrimary
	}
	target := primaries[0]
	if err := fileSess.noteOpaquePrimary(ctx, target.Fingerprint); err != nil {
		return CertPreview{}, err
	}

	localSess, err := OpenOptionalPass(libPath, nil)
	if err != nil {
		return CertPreview{}, err
	}
	defer localSess.Close()
	if err := localSess.importPublicOnly(ctx, pubRing, nil); err != nil {
		return CertPreview{}, err
	}
	localKeys, err := localSess.ListKeys(ctx)
	if err != nil {
		return CertPreview{}, err
	}
	local, ok := findPrimary(localKeys, target.Fingerprint)
	if !ok {
		return CertPreview{}, ErrCertAbsent
	}

	merged, err := OpenOptionalPass(libPath, nil)
	if err != nil {
		return CertPreview{}, err
	}
	defer merged.Close()
	if err := merged.importPublicOnly(ctx, pubRing, file); err != nil {
		return CertPreview{}, err
	}
	mergedKeys, err := merged.ListKeys(ctx)
	if err != nil {
		return CertPreview{}, err
	}
	if !samePrimarySet(localKeys, mergedKeys) {
		return CertPreview{}, ErrCertPrimary
	}
	mergedKey, ok := findPrimary(mergedKeys, target.Fingerprint)
	if !ok {
		return CertPreview{}, ErrCertPrimary
	}
	certs, changes, err := diffCertifiedKey(local, mergedKey)
	if err != nil {
		return CertPreview{}, err
	}
	sortIncoming(certs)
	sortChanges(changes)
	return CertPreview{
		TargetFingerprint: normFP(target.Fingerprint),
		NewCerts:          certs,
		Changes:           changes,
		Baseline:          sumHex(pubRing),
		Source:            sumHex(file),
	}, nil
}

// BindCertPreview attaches the workspace directory identity to a preview.
func BindCertPreview(dir string, p CertPreview) (CertPreview, error) {
	abs, err := filepath.Abs(dir)
	if err != nil || !filepath.IsAbs(abs) {
		return CertPreview{}, ErrRelative
	}
	info, err := os.Stat(abs)
	if err != nil {
		return CertPreview{}, err
	}
	if !info.IsDir() {
		return CertPreview{}, ErrRelative
	}
	dev, ino, err := dirIdentity(abs)
	if err != nil {
		return CertPreview{}, err
	}
	p.Dir = abs
	p.DirDev = dev
	p.DirIno = ino
	return p, nil
}

// ApplyIncomingCerts merges file into dir's pubring.gpg when the preview
// still matches. A stale preview, a failed publish, or a non-regular ring
// leaves the existing files in place. secring.gpg is only read.
func ApplyIncomingCerts(ctx context.Context, libPath, dir string, file []byte, want CertPreview) error {
	abs, err := filepath.Abs(dir)
	if err != nil || !filepath.IsAbs(abs) {
		return ErrRelative
	}
	if filepath.Clean(want.Dir) != filepath.Clean(abs) || want.Baseline == "" || want.Source == "" || want.TargetFingerprint == "" {
		return ErrCertStale
	}
	dev, ino, err := dirIdentity(abs)
	if err != nil {
		return err
	}
	if dev != want.DirDev || ino != want.DirIno {
		return ErrCertStale
	}
	pubPath := filepath.Join(abs, "pubring.gpg")
	secPath := filepath.Join(abs, "secring.gpg")
	pub, err := ReadRegularFile(pubPath)
	if err != nil {
		return err
	}
	secBefore, secExists, err := readOptionalRegular(secPath)
	if err != nil {
		return err
	}
	if sumHex(pub) != want.Baseline || sumHex(file) != want.Source {
		return ErrCertStale
	}
	again, err := PreviewIncomingCerts(ctx, libPath, pub, file)
	if err != nil {
		return err
	}
	if !samePreviewContent(again, want) {
		return ErrCertStale
	}
	sess, err := OpenOptionalPass(libPath, nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	if err := sess.importPublicOnly(ctx, pub, file); err != nil {
		return err
	}
	out, err := sess.exportPublicPackets(ctx)
	if err != nil {
		return err
	}
	defer wipe(out)
	if err := sessionSeesPrimary(ctx, libPath, out, want.TargetFingerprint); err != nil {
		return err
	}
	pubNow, err := ReadRegularFile(pubPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub, pubNow) {
		return ErrCertStale
	}
	dev2, ino2, err := dirIdentity(abs)
	if err != nil {
		return err
	}
	if dev2 != want.DirDev || ino2 != want.DirIno {
		return ErrCertStale
	}
	if err := publishExisting(pubPath, out, 0o644); err != nil {
		return err
	}
	if secExists {
		secAfter, err := ReadRegularFile(secPath)
		if err != nil {
			return err
		}
		if !bytes.Equal(secBefore, secAfter) {
			return errors.New("secring bytes changed")
		}
	}
	return nil
}

func (s *Session) importPublicOnly(ctx context.Context, ring, file []byte) error {
	return s.Do(ctx, func(context.Context) error {
		if len(ring) > 0 {
			if err := s.importKeys(ring, flagPublic); err != nil {
				return err
			}
		}
		if len(file) > 0 {
			if err := s.importPublicPackets(file); err != nil {
				return err
			}
		}
		return s.requireNoSecret()
	})
}

func (s *Session) importPublicPackets(b []byte) error {
	in, err := memInput(b)
	if err != nil {
		return err
	}
	defer bound.inDestroy(in)
	var p uintptr
	if err := bound.check("import_keys", bound.importKeys(s.ffi, in, flagPublic, &p)); err != nil {
		if p != 0 {
			_ = takeAllocatedCString(p)
		}
		return err
	}
	_ = takeAllocatedCString(p)
	return nil
}

func (s *Session) requireNoSecret() error {
	var n uintptr
	if err := bound.check("count", bound.secCount(s.ffi, &n)); err != nil {
		return err
	}
	if n != 0 {
		return ErrCertSecret
	}
	return nil
}

func (s *Session) exportPublicPackets(ctx context.Context) ([]byte, error) {
	var out []byte
	err := s.Do(ctx, func(context.Context) error {
		if err := s.requireNoSecret(); err != nil {
			return err
		}
		b, err := s.exportKeys(flagPublic)
		if err != nil {
			return err
		}
		out = b
		return nil
	})
	return out, err
}

func (s *Session) noteOpaquePrimary(ctx context.Context, fp string) error {
	return s.Do(ctx, func(context.Context) error {
		key, err := s.locateKeyHandle("fingerprint", strings.TrimSpace(fp))
		if err != nil {
			return err
		}
		defer bound.keyDestroy(key)
		var n uintptr
		if err := bound.check("uid_count", bound.uidCount(key, &n)); err != nil {
			return err
		}
		for i := uintptr(0); i < n; i++ {
			var uid uintptr
			if err := bound.check("uid_at", bound.uidAt(key, i, &uid)); err != nil {
				return err
			}
			err := uidDescribable(uid)
			bound.uidDestroy(uid)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func uidDescribable(uid uintptr) error {
	var typ uint32
	if err := bound.check("uid_type", bound.uidType(uid, &typ)); err != nil {
		return err
	}
	if typ != rnpUserID {
		return ErrCertOpaque
	}
	var n uintptr
	if err := bound.check("uid_sig_count", bound.uidSigCount(uid, &n)); err != nil {
		return err
	}
	for i := uintptr(0); i < n; i++ {
		var sig uintptr
		if err := bound.check("uid_sig_at", bound.uidSigAt(uid, i, &sig)); err != nil {
			return err
		}
		var p uintptr
		terr := bound.check("sig_type", bound.sigType(sig, &p))
		raw := ""
		if terr == nil {
			raw = takeAllocatedCString(p)
		}
		if sig != 0 {
			bound.sigDestroy(sig)
		}
		if terr != nil {
			return terr
		}
		if _, _, ok := certSigKind(raw); !ok {
			return fmt.Errorf("%w: %s", ErrCertOpaque, raw)
		}
	}
	return nil
}

func sessionSeesPrimary(ctx context.Context, libPath string, pub []byte, fp string) error {
	sess, err := OpenOptionalPass(libPath, nil)
	if err != nil {
		return err
	}
	defer sess.Close()
	if err := sess.importPublicOnly(ctx, pub, nil); err != nil {
		return err
	}
	keys, err := sess.ListKeys(ctx)
	if err != nil {
		return err
	}
	if _, ok := findPrimary(keys, fp); !ok {
		return ErrCertPrimary
	}
	return nil
}

func diffCertifiedKey(local, merged KeySummary) ([]IncomingCert, []CertChange, error) {
	for _, cert := range local.Certifications {
		if !certMatchesAny(merged.Certifications, cert) {
			return nil, nil, ErrCertOpaque
		}
	}
	var fresh []IncomingCert
	for _, cert := range merged.Certifications {
		if certMatchesAny(local.Certifications, cert) {
			continue
		}
		fresh = append(fresh, incomingFrom(cert))
	}
	changes, err := diffKeyShape(local, merged)
	if err != nil {
		return nil, nil, err
	}
	if len(fresh) == 0 {
		return nil, nil, ErrCertNone
	}
	return fresh, changes, nil
}

func diffKeyShape(local, merged KeySummary) ([]CertChange, error) {
	if local.Algorithm != merged.Algorithm ||
		local.CanSign != merged.CanSign || local.CanEncrypt != merged.CanEncrypt ||
		local.CanCertify != merged.CanCertify || local.CanAuth != merged.CanAuth {
		return nil, ErrCertOpaque
	}
	var changes []CertChange
	localUID := multiset(local.UserIDs)
	mergedUID := multiset(merged.UserIDs)
	for uid, n := range localUID {
		if mergedUID[uid] < n {
			return nil, ErrCertOpaque
		}
	}
	for uid, n := range mergedUID {
		extra := n - localUID[uid]
		for i := 0; i < extra; i++ {
			changes = append(changes, CertChange{Kind: CertChangeUID, UserID: uid})
		}
	}
	if local.IsRevoked != merged.IsRevoked {
		kind := CertChangeRevoked
		if !merged.IsRevoked {
			kind = CertChangeUnrevoked
		}
		changes = append(changes, CertChange{Kind: kind, Fingerprint: normFP(merged.Fingerprint)})
	} else if local.ExpiresUnix != merged.ExpiresUnix {
		changes = append(changes, CertChange{
			Kind:        CertChangeExpiry,
			Fingerprint: normFP(merged.Fingerprint),
			BeforeUnix:  local.ExpiresUnix,
			AfterUnix:   merged.ExpiresUnix,
		})
	} else if local.ValidTillKnown != merged.ValidTillKnown || local.ValidTillUnix != merged.ValidTillUnix {
		return nil, ErrCertOpaque
	}
	localSub := subByFP(local.Subkeys)
	mergedSub := subByFP(merged.Subkeys)
	for fp, sub := range localSub {
		if _, ok := mergedSub[fp]; !ok {
			return nil, ErrCertOpaque
		}
		_ = sub
	}
	for fp, sub := range mergedSub {
		prev, ok := localSub[fp]
		if !ok {
			changes = append(changes, CertChange{Kind: CertChangeSubkey, Fingerprint: fp})
			continue
		}
		if prev.Algorithm != sub.Algorithm || prev.CanSign != sub.CanSign || prev.CanEncrypt != sub.CanEncrypt ||
			prev.CanCertify != sub.CanCertify || prev.CanAuth != sub.CanAuth {
			return nil, ErrCertOpaque
		}
		if prev.IsRevoked != sub.IsRevoked {
			kind := CertChangeRevoked
			if !sub.IsRevoked {
				kind = CertChangeUnrevoked
			}
			changes = append(changes, CertChange{Kind: kind, Fingerprint: fp})
			continue
		}
		if prev.ExpiresUnix != sub.ExpiresUnix {
			changes = append(changes, CertChange{
				Kind:        CertChangeExpiry,
				Fingerprint: fp,
				BeforeUnix:  prev.ExpiresUnix,
				AfterUnix:   sub.ExpiresUnix,
			})
			continue
		}
		if prev.ValidTillKnown != sub.ValidTillKnown || prev.ValidTillUnix != sub.ValidTillUnix {
			return nil, ErrCertOpaque
		}
	}
	return changes, nil
}

func incomingFrom(c UserIDCertification) IncomingCert {
	verified := ""
	if !c.SignerMissing {
		verified = normFP(c.VerifiedFingerprint)
	}
	return IncomingCert{
		UserID:              c.RawUserID(),
		Level:               c.Level,
		Kind:                c.SigKind,
		CreatedUnix:         c.CreatedUnix,
		SignerPacket:        normFP(c.SignerFingerprint),
		VerifiedFingerprint: verified,
		SignerMissing:       c.SignerMissing || verified == "",
		ExpireKnown:         c.ExpireKnown,
		ExpireSeconds:       c.ExpireSeconds,
	}
}

func certMatchesAny(list []UserIDCertification, want UserIDCertification) bool {
	for _, got := range list {
		if sameCert(got, want) {
			return true
		}
	}
	return false
}

func sameCert(a, b UserIDCertification) bool {
	if a.RawUserID() != b.RawUserID() || a.SigKind != b.SigKind || a.Level != b.Level || a.CreatedUnix != b.CreatedUnix {
		return false
	}
	return signerMatch(a.SignerFingerprint, b.SignerFingerprint) ||
		signerMatch(a.VerifiedFingerprint, b.SignerFingerprint) ||
		signerMatch(a.SignerFingerprint, b.VerifiedFingerprint) ||
		(normFP(a.VerifiedFingerprint) != "" && signerMatch(a.VerifiedFingerprint, b.VerifiedFingerprint))
}

func signerMatch(a, b string) bool {
	aa, bb := normFP(a), normFP(b)
	if aa == "" || bb == "" {
		return false
	}
	if aa == bb {
		return true
	}
	if len(aa) == 16 && len(bb) >= 16 && aa == bb[len(bb)-16:] {
		return true
	}
	if len(bb) == 16 && len(aa) >= 16 && bb == aa[len(aa)-16:] {
		return true
	}
	return false
}

func primaryKeys(keys []KeySummary) []KeySummary {
	out := make([]KeySummary, 0, len(keys))
	for _, k := range keys {
		if k.IsPrimary && !k.IsSub {
			out = append(out, k)
		}
	}
	return out
}

func findPrimary(keys []KeySummary, fp string) (KeySummary, bool) {
	for _, k := range primaryKeys(keys) {
		if fpEqual(k.Fingerprint, fp) {
			return k, true
		}
	}
	return KeySummary{}, false
}

func samePrimarySet(a, b []KeySummary) bool {
	left := map[string]int{}
	right := map[string]int{}
	for _, k := range primaryKeys(a) {
		left[normFP(k.Fingerprint)]++
	}
	for _, k := range primaryKeys(b) {
		right[normFP(k.Fingerprint)]++
	}
	if len(left) != len(right) {
		return false
	}
	for fp, n := range left {
		if right[fp] != n {
			return false
		}
	}
	return true
}

func subByFP(keys []KeySummary) map[string]KeySummary {
	out := map[string]KeySummary{}
	for _, k := range keys {
		out[normFP(k.Fingerprint)] = k
	}
	return out
}

func multiset(ids []string) map[string]int {
	out := map[string]int{}
	for _, id := range ids {
		out[id]++
	}
	return out
}

func sortIncoming(certs []IncomingCert) {
	sort.Slice(certs, func(i, j int) bool {
		a, b := certs[i], certs[j]
		if a.UserID != b.UserID {
			return a.UserID < b.UserID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Level != b.Level {
			return a.Level < b.Level
		}
		if a.CreatedUnix != b.CreatedUnix {
			return a.CreatedUnix < b.CreatedUnix
		}
		if a.SignerPacket != b.SignerPacket {
			return a.SignerPacket < b.SignerPacket
		}
		return a.VerifiedFingerprint < b.VerifiedFingerprint
	})
}

func sortChanges(changes []CertChange) {
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i], changes[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.UserID != b.UserID {
			return a.UserID < b.UserID
		}
		if a.Fingerprint != b.Fingerprint {
			return a.Fingerprint < b.Fingerprint
		}
		if a.BeforeUnix != b.BeforeUnix {
			return a.BeforeUnix < b.BeforeUnix
		}
		return a.AfterUnix < b.AfterUnix
	})
}

func samePreviewContent(a, b CertPreview) bool {
	if normFP(a.TargetFingerprint) != normFP(b.TargetFingerprint) || a.Baseline != b.Baseline || a.Source != b.Source {
		return false
	}
	if len(a.NewCerts) != len(b.NewCerts) || len(a.Changes) != len(b.Changes) {
		return false
	}
	for i := range a.NewCerts {
		if a.NewCerts[i] != b.NewCerts[i] {
			return false
		}
	}
	for i := range a.Changes {
		if a.Changes[i] != b.Changes[i] {
			return false
		}
	}
	return true
}

func normFP(s string) string {
	return strings.ToUpper(stripFP(s))
}

func sumHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadRegularFile reads a regular file. A symlink, directory, or other
// special file is ErrCertRing. The path must be absolute.
func ReadRegularFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrRelative
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrCertRing
	}
	if info.Size() == 0 {
		return nil, ErrEmpty
	}
	if info.Size() > MaxInput {
		return nil, ErrTooLarge
	}
	return os.ReadFile(path)
}

func readOptionalRegular(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, ErrCertRing
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

func secretKeyMaterial(b []byte) bool {
	if bytes.Contains(b, []byte("BEGIN PGP PRIVATE KEY BLOCK")) || bytes.Contains(b, []byte("BEGIN PGP SECRET KEY BLOCK")) {
		return true
	}
	if bytes.Contains(b, []byte("-----BEGIN PGP")) {
		return false
	}
	return binaryHasSecretPacket(b)
}

func binaryHasSecretPacket(b []byte) bool {
	i := 0
	for i < len(b) {
		if b[i]&0x80 == 0 {
			return false
		}
		var tag, body int
		var ok bool
		if b[i]&0x40 != 0 {
			tag = int(b[i] & 0x3f)
			i++
			body, i, ok = packetNewLength(b, i)
		} else {
			tag = int((b[i] >> 2) & 0x0f)
			lt := b[i] & 0x03
			i++
			body, i, ok = packetOldLength(b, i, lt)
		}
		if !ok {
			return false
		}
		if tag == 5 || tag == 7 {
			return true
		}
		if body < 0 || i > len(b) || body > len(b)-i {
			return false
		}
		i += body
	}
	return false
}

func packetNewLength(b []byte, i int) (int, int, bool) {
	if i >= len(b) {
		return 0, i, false
	}
	l := int(b[i])
	i++
	switch {
	case l < 192:
		return l, i, true
	case l < 224:
		if i >= len(b) {
			return 0, i, false
		}
		return ((l - 192) << 8) + int(b[i]) + 192, i + 1, true
	case l == 255:
		if i+4 > len(b) {
			return 0, i, false
		}
		body := int(b[i])<<24 | int(b[i+1])<<16 | int(b[i+2])<<8 | int(b[i+3])
		if body < 0 {
			return 0, i, false
		}
		return body, i + 4, true
	default:
		return 0, i, false
	}
}

func packetOldLength(b []byte, i int, lt byte) (int, int, bool) {
	switch lt {
	case 0:
		if i >= len(b) {
			return 0, i, false
		}
		return int(b[i]), i + 1, true
	case 1:
		if i+2 > len(b) {
			return 0, i, false
		}
		return int(b[i])<<8 | int(b[i+1]), i + 2, true
	case 2:
		if i+4 > len(b) {
			return 0, i, false
		}
		body := int(b[i])<<24 | int(b[i+1])<<16 | int(b[i+2])<<8 | int(b[i+3])
		if body < 0 {
			return 0, i, false
		}
		return body, i + 4, true
	default:
		if i > len(b) {
			return 0, i, false
		}
		return len(b) - i, i, true
	}
}
