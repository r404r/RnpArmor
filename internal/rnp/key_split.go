package rnp

import (
	"bytes"
	"strings"
)

// PublicKeyView is one transferable public key. Packets are the OpenPGP
// bytes of that key only. A signature packet id, an address, and a file
// name are not part of this value and do not make the key trusted.
type PublicKeyView struct {
	Packets     []byte
	Fingerprint string
	KeyID       string
	UIDs        []string
	Subkeys     []string
}

// SplitPublicKeys returns every transferable public key in in.
// Secret material, a damaged stream, or more than limit keys rejects the
// whole input. limit is the caller's count cap. This function does not
// import a key, contact a network, or write a file.
func SplitPublicKeys(in []byte, limit int) ([]PublicKeyView, error) {
	if limit < 1 || len(in) == 0 || len(bytes.TrimSpace(in)) == 0 {
		return nil, ErrEmpty
	}
	if len(in) > MaxInput {
		return nil, ErrTooLarge
	}
	if bytes.Contains(in, []byte("BEGIN PGP PRIVATE KEY BLOCK")) || bytes.Contains(in, []byte("BEGIN PGP SECRET KEY BLOCK")) {
		return nil, ErrCertSecret
	}
	if bytes.Contains(in, []byte("-----BEGIN ")) {
		raws, err := decodePublicArmor(in)
		if err != nil {
			return nil, err
		}
		var out []PublicKeyView
		for _, raw := range raws {
			views, err := splitBinaryPublicKeys(raw, limit-len(out))
			if err != nil {
				return nil, err
			}
			out = append(out, views...)
			if len(out) > limit {
				return nil, ErrTooLarge
			}
		}
		if len(out) == 0 {
			return nil, ErrEmpty
		}
		return out, nil
	}
	return splitBinaryPublicKeys(in, limit)
}

func decodePublicArmor(in []byte) ([][]byte, error) {
	text := strings.ReplaceAll(string(in), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	const begin = "-----BEGIN "
	const publicBegin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	const publicEnd = "-----END PGP PUBLIC KEY BLOCK-----"
	if strings.TrimSpace(text) == "" {
		return nil, ErrEmpty
	}
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "-----BEGIN ") && !strings.HasPrefix(trimmed, "-----END ") {
		return nil, ErrEmpty
	}
	var raws [][]byte
	rest := text
	sawOther := false
	for {
		i := strings.Index(rest, begin)
		if i < 0 {
			break
		}
		if strings.TrimSpace(rest[:i]) != "" {
			return nil, ErrCertOpaque
		}
		rest = rest[i:]
		lineEnd := strings.Index(rest, "\n")
		if lineEnd < 0 {
			return nil, ErrCertOpaque
		}
		header := rest[:lineEnd]
		if header != publicBegin {
			sawOther = true
			next := strings.Index(rest[lineEnd:], begin)
			if next < 0 {
				break
			}
			rest = rest[lineEnd+next:]
			continue
		}
		end := strings.Index(rest, publicEnd)
		if end < 0 {
			return nil, ErrCertOpaque
		}
		block := rest[:end+len(publicEnd)]
		after := rest[end+len(publicEnd):]
		if strings.HasPrefix(after, "\n") {
			block += "\n"
			after = after[1:]
		}
		raw, err := onePublicBlob([]byte(block))
		if err != nil {
			return nil, err
		}
		raws = append(raws, raw)
		rest = after
	}
	if len(raws) == 0 {
		if sawOther {
			return nil, ErrEmpty
		}
		return nil, ErrCertOpaque
	}
	if sawOther {
		return nil, ErrCertOpaque
	}
	if strings.TrimSpace(rest) != "" {
		return nil, ErrCertOpaque
	}
	return raws, nil
}

type packetSpan struct {
	tag        int
	start, end int
	body       []byte
}

func splitBinaryPublicKeys(raw []byte, limit int) ([]PublicKeyView, error) {
	if limit < 1 {
		return nil, ErrTooLarge
	}
	if len(raw) == 0 || raw[0]&0x80 == 0 {
		return nil, ErrEmpty
	}
	spans, err := walkPublicPackets(raw)
	if err != nil {
		return nil, err
	}
	if len(spans) > limit*48 {
		return nil, ErrTooLarge
	}
	var out []PublicKeyView
	for i := 0; i < len(spans); {
		if spans[i].tag != pktPublicKey {
			return nil, ErrCertOpaque
		}
		j := i + 1
		for j < len(spans) && spans[j].tag != pktPublicKey {
			j++
		}
		chunk := append([]byte(nil), raw[spans[i].start:spans[j-1].end]...)
		view, err := viewPublicKey(chunk)
		if err != nil {
			return nil, err
		}
		out = append(out, view)
		if len(out) > limit {
			return nil, ErrTooLarge
		}
		i = j
	}
	if len(out) == 0 {
		return nil, ErrEmpty
	}
	return out, nil
}

func viewPublicKey(raw []byte) (PublicKeyView, error) {
	packets, err := splitPackets(raw)
	if err != nil {
		return PublicKeyView{}, err
	}
	xfer, err := assembleTransfer(packets)
	if err != nil {
		return PublicKeyView{}, err
	}
	return PublicKeyView{
		Packets:     raw,
		Fingerprint: xfer.fingerprint,
		KeyID:       xfer.keyID,
		UIDs:        append([]string(nil), xfer.uids...),
		Subkeys:     append([]string(nil), xfer.subKeys...),
	}, nil
}

func walkPublicPackets(b []byte) ([]packetSpan, error) {
	var out []packetSpan
	i := 0
	for i < len(b) {
		if b[i]&0x80 == 0 {
			return nil, ErrCertOpaque
		}
		start := i
		var tag, body, next int
		var ok bool
		if b[i]&0x40 != 0 {
			tag = int(b[i] & 0x3f)
			body, next, ok = packetNewLength(b, i+1)
		} else {
			tag = int((b[i] >> 2) & 0x0f)
			body, next, ok = packetOldLengthStrict(b, i+1, b[i]&0x03)
		}
		if !ok || body < 0 || next > len(b) || body > len(b)-next {
			return nil, ErrCertOpaque
		}
		if tag == pktSecretKey || tag == pktSecretSub {
			return nil, ErrCertSecret
		}
		switch tag {
		case pktSig, pktPublicKey, pktUserID, pktPublicSubkey:
		default:
			return nil, ErrCertOpaque
		}
		end := next + body
		out = append(out, packetSpan{
			tag: tag, start: start, end: end,
			body: append([]byte(nil), b[next:end]...),
		})
		i = end
	}
	if len(out) == 0 {
		return nil, ErrCertOpaque
	}
	return out, nil
}
