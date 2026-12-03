package rnp

// DecryptMember is one primary or subkey that can decrypt.
type DecryptMember struct {
	Fingerprint string
	KeyID       string
	IsSub       bool
	Protected   bool
	Locked      bool
	Revoked     bool
}

// DecryptGroup is one primary key and the decrypting secrets under it.
// Groups are deduplicated by the full primary fingerprint.
type DecryptGroup struct {
	PrimaryFP    string
	PrimaryKeyID string
	Name         string
	Members      []DecryptMember
}

// DecryptGroups lists workspace keys that have a usable decrypting secret.
// A sign-only primary is included when one of its subkeys can decrypt.
func DecryptGroups(keys []KeySummary) []DecryptGroup {
	out := make([]DecryptGroup, 0, len(keys))
	seen := map[string]bool{}
	for _, k := range keys {
		if k.IsSub && !k.IsPrimary {
			continue
		}
		fp := normalizeFP(k.Fingerprint)
		if fp == "" || seen[fp] {
			continue
		}
		g := DecryptGroup{
			PrimaryFP:    fp,
			PrimaryKeyID: normalizeFP(k.KeyID),
			Name:         k.PrimaryUID,
		}
		if m, ok := decryptMember(k, false); ok {
			g.Members = append(g.Members, m)
		}
		for _, sub := range k.Subkeys {
			if m, ok := decryptMember(sub, true); ok {
				g.Members = append(g.Members, m)
			}
		}
		if len(g.Members) == 0 {
			continue
		}
		seen[fp] = true
		out = append(out, g)
	}
	return out
}

// decryptSecret is the decrypt candidate check. A revoked encrypt secret
// stays listed: rnp_key_is_valid is false after revocation even when that
// secret still opens ciphertext written before the revocation. UsableSecret
// keeps the validity and revocation gates for copy, export, sign, and certify.
func decryptSecret(k KeySummary) bool {
	if !k.HasSecret {
		return false
	}
	switch k.SecretProtection {
	case "None", "Encrypted", "Encrypted-Hashed":
		return true
	default:
		return false
	}
}

func decryptMember(k KeySummary, isSub bool) (DecryptMember, bool) {
	if !k.CanEncrypt || !decryptSecret(k) {
		return DecryptMember{}, false
	}
	fp := normalizeFP(k.Fingerprint)
	id := normalizeFP(k.KeyID)
	if fp == "" || id == "" {
		return DecryptMember{}, false
	}
	return DecryptMember{
		Fingerprint: fp,
		KeyID:       id,
		IsSub:       isSub || k.IsSub,
		Protected:   k.IsProtected,
		Locked:      k.IsLocked,
		Revoked:     k.IsRevoked,
	}, true
}

// MatchGroups keeps groups that own a named recipient key id or fingerprint.
// Anonymous recipients do not add groups. The result is deduplicated by
// the primary fingerprint already stored on each group.
func MatchGroups(groups []DecryptGroup, keyIDs, fingerprints []string) []DecryptGroup {
	ids := map[string]struct{}{}
	for _, id := range keyIDs {
		id = normalizeFP(id)
		if id != "" && !keyIDAnonymous([]byte(mustKeyID(id))) {
			ids[id] = struct{}{}
		}
	}
	fps := map[string]struct{}{}
	for _, fp := range fingerprints {
		fp = normalizeFP(fp)
		if fp != "" {
			fps[fp] = struct{}{}
		}
	}
	out := make([]DecryptGroup, 0, len(groups))
	for _, g := range groups {
		if groupMatches(g, ids, fps) {
			out = append(out, g)
		}
	}
	return out
}

func mustKeyID(hexID string) []byte {
	if len(hexID) != 16 {
		return []byte{1}
	}
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		hi := fromHex(hexID[i*2])
		lo := fromHex(hexID[i*2+1])
		if hi < 0 || lo < 0 {
			return []byte{1}
		}
		out[i] = byte(hi<<4 | lo)
	}
	return out
}

func fromHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return -1
	}
}

func groupMatches(g DecryptGroup, ids, fps map[string]struct{}) bool {
	for _, m := range g.Members {
		if _, ok := ids[m.KeyID]; ok {
			return true
		}
		if _, ok := fps[m.Fingerprint]; ok {
			return true
		}
	}
	return false
}

// GroupByFP returns the group with this full primary fingerprint.
func GroupByFP(groups []DecryptGroup, fp string) (DecryptGroup, bool) {
	fp = normalizeFP(fp)
	for _, g := range groups {
		if g.PrimaryFP == fp {
			return g, true
		}
	}
	return DecryptGroup{}, false
}

// MemberByID returns the decrypting member with this key id.
func (g DecryptGroup) MemberByID(keyID string) (DecryptMember, bool) {
	keyID = normalizeFP(keyID)
	for _, m := range g.Members {
		if m.KeyID == keyID {
			return m, true
		}
	}
	return DecryptMember{}, false
}

// MemberByFP returns the decrypting member with this fingerprint.
func (g DecryptGroup) MemberByFP(fp string) (DecryptMember, bool) {
	fp = normalizeFP(fp)
	for _, m := range g.Members {
		if m.Fingerprint == fp {
			return m, true
		}
	}
	return DecryptMember{}, false
}
