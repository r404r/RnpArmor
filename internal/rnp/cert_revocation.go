package rnp

import "strings"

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
	CertStandingActive           = "active"
	CertStandingRevoked          = "revoked"
	CertStandingOrderUnknown     = "order_unknown"
	CertStandingNotRevocable     = "not_revocable"
	CertStandingSignerMissing    = "signer_missing"
	CertStandingInvalid          = "invalid"
	CertStandingTargetUnverified = "target_unverified"
	CertStandingOutsider         = "outsider"
	CertStandingOtherUID         = "other_uid"
	CertStandingNoMatch          = "no_match"
	CertStandingDelegated        = "delegated"
	CertStandingApplies          = "applies"
)

const (
	sigSubRevocable       = 7
	sigSubSignatureTarget = 31
	rnpErrorNotFound      = 0x10000008
)

// CertificationBadgeGreen reports whether this row may use the green
// badge. True only when the signature is a certification, its check
// succeeded, the workspace holds that signer's secret key, it is not a
// self-signature, the verified fingerprint is complete, and the
// certification is definitely not withdrawn. Every other explicit state
// stays ordinary.
func (c UserIDCertification) CertificationBadgeGreen() bool {
	if c.SigKind != CertSigCertification || c.Standing != CertStandingActive {
		return false
	}
	if !c.Valid || c.SignerMissing || c.SelfSigned || !c.SignerHasSecret {
		return false
	}
	return fullFingerprint(c.VerifiedFingerprint)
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

func applyCertificationStandings(rows []UserIDCertification) []UserIDCertification {
	out := append([]UserIDCertification(nil), rows...)
	revokers := map[string]bool{}
	signerUIDs := map[string]map[string]bool{}
	for _, row := range out {
		if !row.Valid || !fullFingerprint(row.VerifiedFingerprint) {
			continue
		}
		fp := strings.ToUpper(stripFP(row.VerifiedFingerprint))
		if rev := strings.ToUpper(stripFP(row.RevokerFingerprint)); fullFingerprint(rev) {
			revokers[rev] = true
		}
		if row.SigKind != CertSigCertification {
			continue
		}
		if signerUIDs[fp] == nil {
			signerUIDs[fp] = map[string]bool{}
		}
		signerUIDs[fp][row.UserID] = true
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
	for _, rev := range rows {
		if !sameSignerRevocation(rev, row.UserID, fp) {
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
	return CertStandingActive
}

func sameSignerRevocation(rev UserIDCertification, uid, fp string) bool {
	if rev.SigKind != CertSigRevocation || rev.UserID != uid {
		return false
	}
	if !rev.Valid || rev.HasSignatureTarget || !fullFingerprint(rev.VerifiedFingerprint) {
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
	for _, cert := range rows {
		if cert.SigKind != CertSigCertification || cert.UserID != row.UserID || !cert.Valid {
			continue
		}
		if !fullFingerprint(cert.VerifiedFingerprint) || strings.ToUpper(stripFP(cert.VerifiedFingerprint)) != fp {
			continue
		}
		matched = true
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
		if uids := signerUIDs[fp]; len(uids) > 0 && !uids[row.UserID] {
			return CertStandingOtherUID
		}
		return CertStandingOutsider
	}
	if !revocable && notRevocable {
		return CertStandingNotRevocable
	}
	if earlier {
		return CertStandingApplies
	}
	if same {
		return CertStandingOrderUnknown
	}
	return CertStandingNoMatch
}
