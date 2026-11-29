package rnp

import (
	"strings"
	"time"
)

// Signature kinds stored on a user ID. Key and subkey revocations are
// separate packets and are not represented here.
const (
	CertSigCertification = "certification"
	CertSigRevocation    = "revocation"
)

// Standing values for a certification or a certification revocation.
// A revocation is confirmed only by CertStandingRevoked on the
// certification and CertStandingApplies on the revocation. The other
// values keep the evidence without calling the withdrawal confirmed.
const (
	CertStandingActive              = "active"
	CertStandingRevoked             = "revoked"
	CertStandingOrderUnknown        = "order_unknown"
	CertStandingNotRevocable        = "not_revocable"
	CertStandingSignerMissing       = "signer_missing"
	CertStandingInvalid             = "invalid"
	CertStandingTargetUnverified    = "target_unverified"
	CertStandingWithdrawalUncertain = "withdrawal_uncertain"
	CertStandingOutsider            = "outsider"
	CertStandingOtherUID            = "other_uid"
	CertStandingNoMatch             = "no_match"
	CertStandingDelegated           = "delegated"
	CertStandingApplies             = "applies"
)

const (
	sigSubRevocable          = 7
	sigSubSignatureTarget    = 31
	rnpErrorNotFound         = 0x10000008
	rnpErrorSignatureExpired = 0x1200000c // rnp_result_to_string: "Expired signature"
)

// CertificationBadgeGreen reports whether this row may use the pale badge
// at now. True only when the signature is a certification, its check
// succeeded, the signer has a real usable secret, it is not a
// self-signature, the verified fingerprint is complete, the expiration
// was read and has not passed, and the certification is definitely not
// withdrawn. Every other explicit state stays ordinary.
func (c UserIDCertification) CertificationBadgeGreen(now time.Time) bool {
	if c.SigKind != CertSigCertification || c.Standing != CertStandingActive {
		return false
	}
	if !c.Valid || c.SignatureExpired || c.SignerMissing || c.SelfSigned || !c.SignerHasSecret {
		return false
	}
	if !c.ExpireKnown || c.CertificationExpired(now) {
		return false
	}
	return fullFingerprint(c.VerifiedFingerprint)
}

// signatureChecked separates a succeeded check from RNP_ERROR_SIGNATURE_EXPIRED.
// That code means the signature checked and then its lifetime ended. Every
// other non-zero code, including a check that could not be performed, is not
// a confirmed signature. Callers keep a fingerprint only when valid is true.
func signatureChecked(code uint32) (valid, expired bool) {
	switch code {
	case 0:
		return true, false
	case rnpErrorSignatureExpired:
		return true, true
	default:
		return false, false
	}
}

// CertificationExpired reports whether a known lifetime has ended.
// Expiration is seconds after creation. Zero means there is no lifetime.
// The sum is wider than uint32 so a late creation time does not wrap.
func (c UserIDCertification) CertificationExpired(now time.Time) bool {
	if !c.ExpireKnown || c.ExpireSeconds == 0 {
		return false
	}
	unix := now.Unix()
	if unix < 0 {
		return false
	}
	end := uint64(c.CreatedUnix) + uint64(c.ExpireSeconds)
	return uint64(unix) >= end
}

// RawUserID is the user ID packet bytes. UserID may have trailing NUL
// bytes removed for display.
func (c UserIDCertification) RawUserID() string {
	return c.certificationUserID()
}

// VisibleUserID is the raw user ID with trailing NUL bytes removed.
func (c UserIDCertification) VisibleUserID() string {
	return strings.TrimRight(c.RawUserID(), "\x00")
}

func fullFingerprint(fp string) bool {
	raw := stripFP(fp)
	if len(raw) != 40 && len(raw) != 64 {
		return false
	}
	for _, r := range raw {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func (c UserIDCertification) certificationUserID() string {
	if c.userIDRaw != "" {
		return c.userIDRaw
	}
	return c.UserID
}

func applyCertificationStandings(rows []UserIDCertification) []UserIDCertification {
	out := append([]UserIDCertification(nil), rows...)
	revokers := map[string]bool{}
	signerUIDs := map[string]map[string]bool{}
	for _, row := range out {
		if !row.Valid || !fullFingerprint(row.VerifiedFingerprint) {
			continue
		}
		fp := strings.ToUpper(stripFP(row.VerifiedFingerprint))
		if row.SigKind != CertSigCertification {
			continue
		}
		// Only a certification's own full revoker fingerprint authorizes
		// that source. A revocation packet does not add one.
		if rev := strings.ToUpper(stripFP(row.RevokerFingerprint)); fullFingerprint(rev) {
			revokers[rev] = true
		}
		if signerUIDs[fp] == nil {
			signerUIDs[fp] = map[string]bool{}
		}
		signerUIDs[fp][row.certificationUserID()] = true
	}
	for i := range out {
		switch out[i].SigKind {
		case CertSigCertification:
			out[i].Standing = certificationStanding(out, i)
		case CertSigRevocation:
			out[i].Standing = revocationStanding(out, i, revokers, signerUIDs)
		default:
			out[i].Standing = CertStandingInvalid
		}
	}
	return out
}

func certificationStanding(rows []UserIDCertification, i int) string {
	row := rows[i]
	if row.SignerMissing {
		return CertStandingSignerMissing
	}
	if !row.Valid || !fullFingerprint(row.VerifiedFingerprint) {
		return CertStandingInvalid
	}
	fp := strings.ToUpper(stripFP(row.VerifiedFingerprint))
	later := false
	same := false
	blocked := false
	uncertain := false
	revocablePending := false
	for _, rev := range rows {
		if !sameSignerRevocation(rev, row.certificationUserID(), fp) {
			continue
		}
		if row.RevocableUnknown && rev.CreatedUnix >= row.CreatedUnix {
			// The Revocable bit could not be read, so a matching
			// revocation cannot confirm a withdrawal.
			revocablePending = true
			continue
		}
		if rev.HasSignatureTarget {
			uncertain = uncertain || rev.CreatedUnix >= row.CreatedUnix
			continue
		}
		if row.NotRevocable {
			if rev.CreatedUnix >= row.CreatedUnix {
				blocked = true
			}
			continue
		}
		if rev.CreatedUnix > row.CreatedUnix {
			later = true
		} else if rev.CreatedUnix == row.CreatedUnix {
			same = true
		}
	}
	if later {
		return CertStandingRevoked
	}
	if blocked {
		return CertStandingNotRevocable
	}
	if same {
		return CertStandingOrderUnknown
	}
	if uncertain || revocablePending {
		return CertStandingWithdrawalUncertain
	}
	if delegatedCovers(rows, row) {
		if row.NotRevocable {
			return CertStandingNotRevocable
		}
		return CertStandingWithdrawalUncertain
	}
	// An unreadable Revocable subpacket is neutral even when no revocation exists.
	if row.RevocableUnknown {
		return CertStandingWithdrawalUncertain
	}
	return CertStandingActive
}

// delegatedCovers is true only for this certification's own designated
// revoker. The source must be that certification's full revoker fingerprint.
// The same raw user ID, a time at or after the certification, and a
// revocation by that source are required. An unverified signature target
// still counts, and the result is pending rather than a confirmed withdrawal.
func delegatedCovers(rows []UserIDCertification, cert UserIDCertification) bool {
	source := strings.ToUpper(stripFP(cert.RevokerFingerprint))
	if !fullFingerprint(source) {
		return false
	}
	uid := cert.certificationUserID()
	own := strings.ToUpper(stripFP(cert.VerifiedFingerprint))
	for _, rev := range rows {
		if rev.SigKind != CertSigRevocation || !rev.Valid {
			continue
		}
		if rev.certificationUserID() != uid || rev.CreatedUnix < cert.CreatedUnix {
			continue
		}
		if !fullFingerprint(rev.VerifiedFingerprint) {
			continue
		}
		fp := strings.ToUpper(stripFP(rev.VerifiedFingerprint))
		if fp == own || fp != source {
			continue
		}
		return true
	}
	return false
}

func sameSignerRevocation(rev UserIDCertification, uid, fp string) bool {
	if rev.SigKind != CertSigRevocation || rev.certificationUserID() != uid {
		return false
	}
	if !rev.Valid || !fullFingerprint(rev.VerifiedFingerprint) {
		return false
	}
	return strings.ToUpper(stripFP(rev.VerifiedFingerprint)) == fp
}

func revocationStanding(rows []UserIDCertification, i int, revokers map[string]bool, signerUIDs map[string]map[string]bool) string {
	row := rows[i]
	if row.SignerMissing {
		return CertStandingSignerMissing
	}
	if !row.Valid || !fullFingerprint(row.VerifiedFingerprint) {
		return CertStandingInvalid
	}
	if row.HasSignatureTarget {
		return CertStandingTargetUnverified
	}
	fp := strings.ToUpper(stripFP(row.VerifiedFingerprint))
	earlier := false
	same := false
	matched := false
	revocable := false
	notRevocable := false
	unknownCovered := false
	for _, cert := range rows {
		if cert.SigKind != CertSigCertification || cert.certificationUserID() != row.certificationUserID() || !cert.Valid {
			continue
		}
		if !fullFingerprint(cert.VerifiedFingerprint) || strings.ToUpper(stripFP(cert.VerifiedFingerprint)) != fp {
			continue
		}
		matched = true
		if cert.RevocableUnknown {
			if cert.CreatedUnix <= row.CreatedUnix {
				unknownCovered = true
			}
			continue
		}
		if cert.NotRevocable {
			notRevocable = true
			continue
		}
		revocable = true
		if cert.CreatedUnix < row.CreatedUnix {
			earlier = true
		} else if cert.CreatedUnix == row.CreatedUnix {
			same = true
		}
	}
	if !matched {
		if revokers[fp] {
			return CertStandingDelegated
		}
		if uids := signerUIDs[fp]; len(uids) > 0 && !uids[row.certificationUserID()] {
			return CertStandingOtherUID
		}
		return CertStandingOutsider
	}
	if earlier {
		return CertStandingApplies
	}
	if same {
		return CertStandingOrderUnknown
	}
	if unknownCovered {
		return CertStandingWithdrawalUncertain
	}
	if !revocable && notRevocable {
		return CertStandingNotRevocable
	}
	return CertStandingNoMatch
}
