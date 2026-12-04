package rnp

import "context"

// KeyDisplayDetails contains optional display metadata. It stays outside
// KeySummary so key selection, crypto operations, and storage keep their models.
type KeyDisplayDetails struct {
	Curve           string
	Bits            uint32
	EncryptionCurve string // Curve of the subkey librnp would use for encryption.
}

// ListKeysForDisplay returns the usual key list and its display details from
// the same session operation, keyed by fingerprint for primary keys and subkeys.
func (s *Session) ListKeysForDisplay(ctx context.Context) ([]KeySummary, map[string]KeyDisplayDetails, error) {
	details := make(map[string]KeyDisplayDetails)
	keys, err := s.listKeys(ctx, details)
	return keys, details, err
}

func readKeyCurve(key uintptr) string {
	var p uintptr
	status := bound.keyCurve(key, &p)
	curve := takeAllocatedCString(p)
	if status != 0 {
		return "" // librnp reports an error for keys without a curve.
	}
	return curve
}

func readKeyDisplayDetails(key uintptr, summary KeySummary) KeyDisplayDetails {
	details := KeyDisplayDetails{Curve: readKeyCurve(key)}
	var bits uint32
	if bound.keyBits(key, &bits) == 0 {
		details.Bits = bits
	}
	if details.Curve == "" || len(summary.Subkeys) == 0 {
		return details
	}
	var selected uintptr
	// Zero flags mirror rnp_op_encrypt_add_recipient. If it selects
	// the primary itself, there is no default encryption subkey to show.
	status := bound.keyDefault(key, "encrypt", 0, &selected)
	if selected == 0 {
		return details
	}
	defer bound.keyDestroy(selected)
	var subkey bool
	if status == 0 && bound.keyIsSub(selected, &subkey) == 0 && subkey {
		details.EncryptionCurve = readKeyCurve(selected)
	}
	return details
}
