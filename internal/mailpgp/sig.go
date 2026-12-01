package mailpgp

import (
	"strings"
	"time"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const (
	statusInvalid     uint32 = 0x12000002
	statusKeyNotFound uint32 = 0x12000005
	statusSigExpired  uint32 = 0x1200000c

	sigError      uint32 = 0x14000000
	sigParse      uint32 = 0x14000001
	sigUntrusted  uint32 = 0x14000002
	sigPubAlg     uint32 = 0x14000003
	sigWeakHash   uint32 = 0x14000004
	sigHashAlg    uint32 = 0x14000005
	sigLBits      uint32 = 0x14000006
	sigFromFuture uint32 = 0x14000007
	sigExpired    uint32 = 0x14000008
	sigOlderKey   uint32 = 0x14000009
	sigExpiredKey uint32 = 0x1400000a
	sigFPMismatch uint32 = 0x1400000b
)

func classifySig(ms rnp.MailSig) SignatureStatus {
	hash := false
	untrustedOnly := len(ms.Errors) > 0
	for _, code := range ms.Errors {
		if cryptoOrHash(code) {
			hash = true
			untrustedOnly = false
		}
		if code != sigUntrusted {
			untrustedOnly = false
		}
	}
	missing := ms.Status == statusKeyNotFound || strings.Contains(strings.ToLower(ms.StatusText), "not found")
	if !missing {
		for _, code := range ms.Errors {
			if code == 0x14000010 { // RNP_ERROR_SIG_NO_SIGNER_KEY, sequential after the documented list
				missing = true
			}
		}
	}
	if hash || (ms.Status == statusInvalid && !untrustedOnly) {
		return SignatureInvalid
	}
	if missing && ms.Status != 0 {
		return SignatureMissingKey
	}
	if ms.Revoked || untrustedOnly {
		return SignatureRevokedKey
	}
	if ms.Expired {
		return SignatureExpiredKey
	}
	for _, code := range ms.Errors {
		if code == sigExpiredKey {
			return SignatureExpiredKey
		}
	}
	if hasSigCode(ms, sigFromFuture) {
		return SignatureNotYetValid
	}
	if ms.Status == 0 || ms.Status == statusSigExpired {
		return SignatureValid
	}
	if ms.Status == statusKeyNotFound {
		return SignatureMissingKey
	}
	// An unrecognized librnp status stays unverified. It is not shown as valid.
	return SignatureUnchecked
}

func hasSigCode(ms rnp.MailSig, want uint32) bool {
	for _, code := range ms.Errors {
		if code == want {
			return true
		}
	}
	return false
}

func cryptoOrHash(code uint32) bool {
	switch code {
	case sigError, sigParse, sigPubAlg, sigWeakHash, sigHashAlg, sigLBits, sigFPMismatch:
		return true
	default:
		return false
	}
}

func signatureFrom(ms rnp.MailSig) Signature {
	exp := false
	if ms.ExpireAfter > 0 {
		end := uint64(ms.Created) + uint64(ms.ExpireAfter)
		if uint64(time.Now().Unix()) >= end {
			exp = true
		}
	}
	lifetime := false
	future := false
	for _, code := range ms.Errors {
		if code == sigExpired {
			lifetime = true
		}
		if code == sigFromFuture {
			future = true
		}
	}
	if lifetime {
		exp = true
	}
	// librnp uses the signature-expired status together with FROM_FUTURE
	// for a signature whose creation time has not arrived. That is not expiry.
	if ms.Status == statusSigExpired && !(future && !lifetime) {
		exp = true
	}
	fp := ms.Fingerprint
	if fp == "" {
		fp = ms.PrimaryFP
	}
	return Signature{
		Status: classifySig(ms),
		Signer: Key{
			PacketID:           strings.ToUpper(ms.KeyID),
			Fingerprint:        strings.ToUpper(fp),
			PrimaryFingerprint: strings.ToUpper(ms.PrimaryFP),
			PrimaryKeyID:       strings.ToUpper(ms.PrimaryKeyID),
			UserID:             ms.UID,
			Protected:          ms.Protected,
		},
		CreatedUnix:     uint64(ms.Created),
		Algorithm:       joinAlg(ms.Alg, ms.Hash),
		SignatureExpiry: exp,
	}
}

func joinAlg(pub, hash string) string {
	pub = strings.TrimSpace(pub)
	hash = strings.TrimSpace(hash)
	switch {
	case pub == "":
		return hash
	case hash == "":
		return pub
	case strings.EqualFold(pub, hash):
		return hash
	default:
		return pub + " " + hash
	}
}

func badPassphraseText(text string) bool {
	t := strings.ToLower(text)
	return strings.Contains(t, "password") || strings.Contains(t, "passphrase")
}

func hiddenKeyID(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	for _, c := range id {
		if c != '0' {
			return false
		}
	}
	return true
}

func sameID(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func normFP(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}
