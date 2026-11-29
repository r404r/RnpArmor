package rnp

import (
	"context"
	"strings"
	"unsafe"
)

const (
	rnpUserID           = 1
	signatureRevalidate = 1
	maxUserIDBytes      = 64 * 1024
)

// CertifyUserIDs signs each requested user ID once with
// rnp_key_certification_create and rnp_key_signature_sign.
// It does not set a trust level, export a lone signature, or touch the network.
func (s *Session) CertifyUserIDs(ctx context.Context, req CertifyRequest) error {
	return s.Do(ctx, func(context.Context) error {
		return s.certifyUserIDs(req)
	})
}

func (s *Session) certifyUserIDs(req CertifyRequest) error {
	level, err := normalizeCertLevel(req.Level)
	if err != nil {
		return err
	}
	want := uniqueUserIDs(req.UserIDs)
	if len(want) == 0 {
		return errorsNew("certify: no user id selected")
	}
	signerFP := strings.TrimSpace(req.SignerFingerprint)
	targetFP := strings.TrimSpace(req.TargetFingerprint)
	if signerFP == "" || targetFP == "" {
		return errorsNew("certify: fingerprint required")
	}
	if fpEqual(signerFP, targetFP) {
		return errorsNew("certify: a key cannot certify itself")
	}

	signer, err := s.locateKeyHandle("fingerprint", signerFP)
	if err != nil {
		return err
	}
	defer bound.keyDestroy(signer)
	target, err := s.locateKeyHandle("fingerprint", targetFP)
	if err != nil {
		return err
	}
	defer bound.keyDestroy(target)

	gotSigner, err := keyFingerprint(signer)
	if err != nil {
		return err
	}
	gotTarget, err := keyFingerprint(target)
	if err != nil {
		return err
	}
	if fpEqual(gotSigner, gotTarget) {
		return errorsNew("certify: a key cannot certify itself")
	}
	if err := requireCertifySigner(signer); err != nil {
		return err
	}
	if err := requireCertifyTarget(target); err != nil {
		return err
	}

	found, handles, err := userIDHandles(target)
	defer destroyUIDs(handles)
	if err != nil {
		return err
	}
	for _, uid := range want {
		handle, ok := found[uid]
		if !ok || handle == 0 {
			return errorsNew("certify: user id not found")
		}
		var sig uintptr
		if err := bound.check("certification_create", bound.certCreate(signer, handle, level, &sig)); err != nil {
			if sig != 0 {
				bound.sigDestroy(sig)
			}
			return err
		}
		err := bound.check("signature_sign", bound.sigSign(sig))
		bound.sigDestroy(sig)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) readPrimaryIdentities(key uintptr) ([]string, []UserIDCertification, error) {
	primaryFP, err := keyFingerprint(key)
	if err != nil {
		return nil, nil, err
	}
	var n uintptr
	if err := bound.check("uid_count", bound.uidCount(key, &n)); err != nil {
		return nil, nil, err
	}
	var uids []string
	var certs []UserIDCertification
	for i := uintptr(0); i < n; i++ {
		var uid uintptr
		if err := bound.check("uid_at", bound.uidAt(key, i, &uid)); err != nil {
			return nil, nil, err
		}
		text, keep, err := primaryUserID(uid)
		if err != nil || !keep {
			bound.uidDestroy(uid)
			if err != nil {
				return nil, nil, err
			}
			continue
		}
		part, err := readUIDCerts(uid, text, primaryFP)
		bound.uidDestroy(uid)
		if err != nil {
			return nil, nil, err
		}
		uids = append(uids, text)
		certs = append(certs, part...)
	}
	return uids, applyCertificationStandings(certs), nil
}

func primaryUserID(uid uintptr) (string, bool, error) {
	var typ uint32
	if err := bound.check("uid_type", bound.uidType(uid, &typ)); err != nil {
		return "", false, err
	}
	if typ != rnpUserID {
		return "", false, nil
	}
	text, err := uidString(uid)
	if err != nil {
		return "", false, err
	}
	return text, true, nil
}

func readUIDCerts(uid uintptr, user, primaryFP string) ([]UserIDCertification, error) {
	var n uintptr
	if err := bound.check("uid_sig_count", bound.uidSigCount(uid, &n)); err != nil {
		return nil, err
	}
	out := make([]UserIDCertification, 0)
	for i := uintptr(0); i < n; i++ {
		var sig uintptr
		if err := bound.check("uid_sig_at", bound.uidSigAt(uid, i, &sig)); err != nil {
			return nil, err
		}
		cert, ok, err := readOneCert(sig, user, primaryFP)
		if sig != 0 {
			bound.sigDestroy(sig)
		}
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, cert)
		}
	}
	return out, nil
}

func readOneCert(sig uintptr, user, primaryFP string) (UserIDCertification, bool, error) {
	var p uintptr
	if err := bound.check("sig_type", bound.sigType(sig, &p)); err != nil {
		return UserIDCertification{}, false, err
	}
	kind, level, ok := certSigKind(takeAllocatedCString(p))
	if !ok {
		return UserIDCertification{}, false, nil
	}
	var created uint32
	if err := bound.check("sig_creation", bound.sigCreated(sig, &created)); err != nil {
		return UserIDCertification{}, false, err
	}
	fp := ""
	if bound.sigFprint(sig, &p) == 0 {
		fp = takeAllocatedCString(p)
	}
	if fp == "" && bound.sigKeyID(sig, &p) == 0 {
		fp = takeAllocatedCString(p)
	}
	revoker := ""
	if bound.sigRevoker(sig, &p) == 0 {
		revoker = takeAllocatedCString(p)
	}
	notRevocable, revocableUnknown := signatureNotRevocable(sig)
	hasTarget, targetUnknown := signatureHasTarget(sig)
	var signer uintptr
	_ = bound.sigSigner(sig, &signer)
	missing := signer == 0
	verified := ""
	usableSecret := false
	if signer != 0 {
		if got, err := keyFingerprint(signer); err == nil {
			verified = got
		}
		var secret bool
		if bound.keySecret(signer, &secret) == 0 && secret {
			if typ, ok := secretProtectionOf(signer); ok && realSecretProtection(typ) && keyMaterialValid(signer) {
				usableSecret = true
			}
		}
		bound.keyDestroy(signer)
	}
	valid, timeProblem := signatureChecked(bound.sigValid(sig, signatureRevalidate))
	signatureExpired := false
	signatureFuture := false
	signatureTimeUnknown := false
	if timeProblem {
		signatureExpired, signatureFuture, signatureTimeUnknown = signatureTimeDetail(sig)
	}
	if missing {
		valid = false
		signatureExpired = false
		signatureFuture = false
		signatureTimeUnknown = false
	}
	if !valid || !fullFingerprint(verified) {
		// A key ID, or a fingerprint from a signature that did not check,
		// is not a usable verified fingerprint. A completed check keeps both,
		// including a future timestamp, a true expiry, and an unreadable
		// time list. Those are not failed checks.
		verified = ""
		usableSecret = false
		signatureExpired = false
		signatureFuture = false
		signatureTimeUnknown = false
		if !missing {
			valid = false
		}
	}
	if kind == CertSigRevocation && targetUnknown {
		// An unreadable signature target must not become a confirmed withdrawal.
		hasTarget = true
	}
	var expires uint32
	expireKnown := bound.sigExpires(sig, &expires) == 0
	self := valid && fpEqual(verified, primaryFP)
	return UserIDCertification{
		UserID:               strings.TrimRight(user, "\x00"),
		userIDRaw:            user,
		SignerFingerprint:    fp,
		Level:                level,
		CreatedUnix:          created,
		Valid:                valid,
		SignatureExpired:     signatureExpired,
		SignatureFuture:      signatureFuture,
		SignatureTimeUnknown: signatureTimeUnknown,
		SignerMissing:        missing,
		SigKind:              kind,
		VerifiedFingerprint:  verified,
		SignerHasSecret:      usableSecret && valid,
		SelfSigned:           self,
		NotRevocable:         notRevocable,
		RevocableUnknown:     revocableUnknown,
		HasSignatureTarget:   hasTarget,
		RevokerFingerprint:   revoker,
		ExpireSeconds:        expires,
		ExpireKnown:          expireKnown,
	}, true, nil
}

func realSecretProtection(kind string) bool {
	switch kind {
	case "None", "Encrypted", "Encrypted-Hashed":
		return true
	default:
		return false
	}
}

func secretProtectionOf(key uintptr) (string, bool) {
	var p uintptr
	if bound.keyProtectType(key, &p) != 0 {
		return "", false
	}
	return takeAllocatedCString(p), true
}

func keyMaterialValid(key uintptr) bool {
	var valid bool
	if bound.keyIsValid(key, &valid) != 0 {
		return false
	}
	return valid
}

func certSigKind(raw string) (kind, level string, ok bool) {
	if level, ok = certLevelFromType(raw); ok {
		return CertSigCertification, level, true
	}
	if strings.TrimSpace(raw) == "certification revocation" {
		return CertSigRevocation, "", true
	}
	return "", "", false
}

func signatureNotRevocable(sig uintptr) (notRevocable, unknown bool) {
	data, found, err := signatureSubpacket(sig, sigSubRevocable, true)
	if err != nil {
		return false, true
	}
	if !found {
		return false, false
	}
	if len(data) != 1 {
		return false, true
	}
	return data[0] == 0, false
}

func signatureHasTarget(sig uintptr) (bool, bool) {
	_, found, err := signatureSubpacket(sig, sigSubSignatureTarget, false)
	if err != nil {
		return false, true
	}
	return found, false
}

func signatureSubpacket(sig uintptr, typ uint8, hashed bool) ([]byte, bool, error) {
	var sub uintptr
	code := bound.sigSubFind(sig, typ, hashed, 0, &sub)
	if code == rnpErrorNotFound {
		return nil, false, nil
	}
	if code != 0 {
		return nil, false, errorsNew("certify: signature subpacket")
	}
	if sub == 0 {
		return nil, false, nil
	}
	defer bound.sigSubDestroy(sub)
	var data uintptr
	var n uintptr
	if err := bound.check("signature_subpacket_data", bound.sigSubData(sub, &data, &n)); err != nil {
		if data != 0 {
			bound.bufDestroy(data)
		}
		return nil, false, err
	}
	raw, err := takeAllocatedBytes(data, n)
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func userIDHandles(key uintptr) (map[string]uintptr, []uintptr, error) {
	var n uintptr
	if err := bound.check("uid_count", bound.uidCount(key, &n)); err != nil {
		return nil, nil, err
	}
	found := map[string]uintptr{}
	handles := make([]uintptr, 0, n)
	for i := uintptr(0); i < n; i++ {
		var uid uintptr
		if err := bound.check("uid_at", bound.uidAt(key, i, &uid)); err != nil {
			destroyUIDs(handles)
			return nil, nil, err
		}
		handles = append(handles, uid)
		text, keep, err := primaryUserID(uid)
		if err != nil {
			destroyUIDs(handles)
			return nil, nil, err
		}
		if !keep {
			continue
		}
		if _, ok := found[text]; !ok {
			found[text] = uid
		}
	}
	return found, handles, nil
}

func destroyUIDs(handles []uintptr) {
	for _, h := range handles {
		if h != 0 {
			bound.uidDestroy(h)
		}
	}
}

func uidString(uid uintptr) (string, error) {
	var data uintptr
	var n uintptr
	if err := bound.check("uid_data", bound.uidData(uid, &data, &n)); err != nil {
		return "", err
	}
	b, err := takeAllocatedBytes(data, n)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func takeAllocatedBytes(p uintptr, n uintptr) ([]byte, error) {
	if p == 0 {
		return nil, nil
	}
	if n > maxUserIDBytes {
		bound.bufDestroy(p)
		return nil, errorsNew("certify: user id too large")
	}
	b := make([]byte, n)
	if n > 0 {
		src := unsafe.Slice((*byte)(cPtr(p)), n)
		copy(b, src)
		bound.bufClear(p, n)
	}
	bound.bufDestroy(p)
	return b, nil
}

func requireCertifySigner(key uintptr) error {
	var primary bool
	if err := bound.check("key_is_primary", bound.keyIsPrimary(key, &primary)); err != nil {
		return err
	}
	var secret bool
	if err := bound.check("key_have_secret", bound.keySecret(key, &secret)); err != nil {
		return err
	}
	var certify bool
	if err := bound.check("key_allows_usage", bound.keyUsage(key, "certify", &certify)); err != nil {
		return err
	}
	if !primary || !secret || !certify {
		return errorsNew("certify: signer must be a primary secret key that can certify")
	}
	return nil
}

func requireCertifyTarget(key uintptr) error {
	var primary bool
	if err := bound.check("key_is_primary", bound.keyIsPrimary(key, &primary)); err != nil {
		return err
	}
	var secret bool
	if err := bound.check("key_have_secret", bound.keySecret(key, &secret)); err != nil {
		return err
	}
	if !primary || secret {
		return errorsNew("certify: target must be someone else's public primary key")
	}
	return nil
}

func keyFingerprint(key uintptr) (string, error) {
	var p uintptr
	if err := bound.check("key_get_fprint", bound.keyFprint(key, &p)); err != nil {
		return "", err
	}
	return takeAllocatedCString(p), nil
}

func normalizeCertLevel(level string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", CertGeneric:
		return CertGeneric, nil
	case CertPersona:
		return CertPersona, nil
	case CertCasual:
		return CertCasual, nil
	case CertPositive:
		return CertPositive, nil
	default:
		return "", errorsNew("certify: unknown certification level")
	}
}

func certLevelFromType(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case "certification (generic)", CertGeneric:
		return CertGeneric, true
	case "certification (persona)", CertPersona:
		return CertPersona, true
	case "certification (casual)", CertCasual:
		return CertCasual, true
	case "certification (positive)", CertPositive:
		return CertPositive, true
	default:
		return "", false
	}
}

func uniqueUserIDs(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, uid := range in {
		if uid == "" || seen[uid] {
			continue
		}
		seen[uid] = true
		out = append(out, uid)
	}
	return out
}

func fpEqual(a, b string) bool {
	return strings.EqualFold(stripFP(a), stripFP(b))
}

func stripFP(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}
