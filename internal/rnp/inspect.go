package rnp

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/zlib"
	"encoding/base64"
	"io"
	"strings"
)

// InputClass is the OpenPGP shape of one decrypt input.
// It is decided from packets, not from an armor label alone.
type InputClass int

const (
	ClassEmpty InputClass = iota
	ClassPending
	ClassNotPGP
	ClassClearSigned
	ClassInlineSigned
	ClassDetached
	ClassEncrypted
	ClassOther
)

// OtherKind is a recognized OpenPGP object that is not a decrypt input.
type OtherKind int

const (
	OtherNone OtherKind = iota
	OtherPublic
	OtherSecret
	OtherLiteral
	OtherCompressed
)

const (
	// ReasonTruncated means the header or a session-key packet was cut.
	ReasonTruncated = "truncated"
	// ReasonOverLimit means the input or the recipient list is past the cap.
	ReasonOverLimit = "overlimit"
	// ReasonUnknown means the bytes are OpenPGP-shaped but not a known kind.
	ReasonUnknown = "unknown"
	// ReasonUnread means a compressed layer was not fully read.
	ReasonUnread = "unread"
)

const (
	inspectBinLimit  = 256 << 10
	decompressLimit  = 256 << 10
	maxDecryptRecips = 64
)

// Inspection is the bounded classification of one input.
// Named key ids and fingerprints are only set for a confirmed
// encrypted message. A pending result is not a missing-key result.
type Inspection struct {
	Class       InputClass
	Other       OtherKind
	NamedKeyIDs []string
	NamedFPs    []string
	Anonymous   int
	SKESK       int
	Reason      string
}

// Inspect classifies data without decrypting it and without a keyring.
// A PGP MESSAGE armor can still be an unencrypted signature or
// compressed data. A cleartext signature is not a detached signature.
func Inspect(data []byte) Inspection {
	if len(bytes.TrimSpace(data)) == 0 {
		return Inspection{Class: ClassEmpty}
	}
	if len(data) > MaxInput {
		return Inspection{Class: ClassPending, Reason: ReasonOverLimit}
	}
	if armoredPrefix(data) {
		return inspectArmor(data)
	}
	if data[skipSpace(data)]&0x80 == 0 {
		return Inspection{Class: ClassNotPGP}
	}
	return classifyBinary(data, 0)
}

func skipSpace(data []byte) int {
	i := 0
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
		i++
		if i > 64 {
			return 0
		}
	}
	return i
}

func inspectArmor(data []byte) Inspection {
	label, complete := armorLabel(data)
	switch label {
	case "PGP SIGNED MESSAGE":
		// Cleartext has no END line for this label. The signature armor
		// closes it. A SIGNATURE line alone must not win over that.
		if !clearSignatureClosed(data) {
			return Inspection{Class: ClassPending, Reason: ReasonTruncated}
		}
		return Inspection{Class: ClassClearSigned}
	case "PGP SIGNATURE":
		if !complete {
			return Inspection{Class: ClassPending, Reason: ReasonTruncated}
		}
		return Inspection{Class: ClassDetached}
	case "PGP PUBLIC KEY BLOCK":
		if !complete {
			return Inspection{Class: ClassPending, Reason: ReasonTruncated}
		}
		return Inspection{Class: ClassOther, Other: OtherPublic}
	case "PGP PRIVATE KEY BLOCK", "PGP SECRET KEY BLOCK":
		if !complete {
			return Inspection{Class: ClassPending, Reason: ReasonTruncated}
		}
		return Inspection{Class: ClassOther, Other: OtherSecret}
	case "PGP MESSAGE":
		raw := dearmorPrefix(data, inspectBinLimit)
		if len(raw) == 0 {
			return Inspection{Class: ClassPending, Reason: ReasonTruncated}
		}
		got := classifyBinary(raw, 0)
		wipe(raw)
		if got.Class == ClassPending && got.Reason == "" {
			got.Reason = ReasonTruncated
		}
		return got
	default:
		if label == "" || !complete {
			return Inspection{Class: ClassPending, Reason: ReasonTruncated}
		}
		raw := dearmorPrefix(data, inspectBinLimit)
		if len(raw) == 0 {
			return Inspection{Class: ClassPending, Reason: ReasonUnknown}
		}
		got := classifyBinary(raw, 0)
		wipe(raw)
		return got
	}
}

// armorLabel returns the BEGIN label and whether an END line for it exists.
func armorLabel(data []byte) (string, bool) {
	i := skipSpace(data)
	const begin = "-----BEGIN "
	if i+len(begin) > len(data) || string(data[i:i+len(begin)]) != begin {
		return "", false
	}
	rest := data[i+len(begin):]
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		return "", false
	}
	line := strings.TrimSpace(string(rest[:nl]))
	line = strings.TrimSuffix(line, "-----")
	line = strings.TrimSpace(line)
	end := "-----END " + line + "-----"
	return line, bytes.Contains(data, []byte(end))
}

func clearSignatureClosed(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN PGP SIGNATURE-----")) &&
		bytes.Contains(data, []byte("-----END PGP SIGNATURE-----"))
}

type walkState struct {
	named     []string
	fps       []string
	anon      int
	skesk     int
	sawEnc    bool
	sawLit    bool
	sawSig    bool
	sawPub    bool
	sawSec    bool
	sawComp   bool
	packets   int
	over      bool
	unknown   bool
	truncated bool
	unread    bool
}

func (st *walkState) hasSession() bool {
	return len(st.named) > 0 || len(st.fps) > 0 || st.anon > 0 || st.skesk > 0
}

func classifyBinary(raw []byte, depth int) Inspection {
	if len(raw) > inspectBinLimit {
		raw = raw[:inspectBinLimit]
	}
	st := walkState{}
	end := 0
	for n := 0; n < maxDecryptRecips+8 && end < len(raw); n++ {
		hdr, body, stop, ok := packetFrame(raw, end)
		if !ok {
			if end == 0 {
				st.truncated = true
			}
			break
		}
		tag := packetTag(raw[end])
		if stop {
			if st.hasSession() && encryptedDataTag(tag) {
				st.sawEnc = true
				break
			}
			st.truncated = true
			break
		}
		if hdr <= 0 || end+hdr > len(raw) {
			st.truncated = true
			break
		}
		if !packetFits(raw, end, hdr, body, len(raw)) {
			if st.hasSession() && encryptedDataTag(tag) {
				st.sawEnc = true
				break
			}
			st.truncated = true
			break
		}
		pkt := raw[end+hdr : end+hdr+body]
		end += hdr + body
		st.packets++
		if tag == 10 {
			continue
		}
		if tag == 8 {
			if depth > 0 {
				st.unread = true
				break
			}
			inner, kind := unwrapCompressed(pkt)
			if kind == "over" {
				st.over = true
				break
			}
			if kind == "bad" {
				st.unread = true
				break
			}
			st.sawComp = true
			nested := classifyBinary(inner, depth+1)
			wipe(inner)
			return nested
		}
		if tag == 1 || tag == 3 {
			if len(pkt) < 1 {
				st.truncated = true
				break
			}
			ver := pkt[0]
			if tag == 1 {
				if !consumePKESK(&st, pkt, ver) {
					break
				}
				continue
			}
			if ver != 4 && ver != 6 {
				st.unknown = true
				break
			}
			st.skesk++
			if st.skesk > maxDecryptRecips {
				st.over = true
				break
			}
			continue
		}
		if encryptedDataTag(tag) {
			st.sawEnc = true
			break
		}
		switch tag {
		case 2, 4:
			st.sawSig = true
		case 11:
			st.sawLit = true
		case 6, 14:
			st.sawPub = true
		case 5, 7:
			st.sawSec = true
		}
	}
	return finishWalk(st)
}

func consumePKESK(st *walkState, pkt []byte, ver byte) bool {
	switch ver {
	case 3:
		if len(pkt) < 10 {
			st.truncated = true
			return false
		}
		id := pkt[1:9]
		if keyIDAnonymous(id) {
			st.anon++
		} else {
			st.named = appendUnique(st.named, hexUpper(id))
		}
	case 6:
		// Version 6: version, algorithm, octet count, then an optional
		// key version and fingerprint. A zero count is anonymous.
		if len(pkt) < 3 {
			st.truncated = true
			return false
		}
		n := int(pkt[2])
		if n == 0 {
			st.anon++
			break
		}
		if len(pkt) < 3+n || n < 2 {
			st.truncated = true
			return false
		}
		st.fps = appendUnique(st.fps, hexUpper(pkt[4:3+n]))
	default:
		st.unknown = true
		return false
	}
	if len(st.named)+len(st.fps)+st.anon > maxDecryptRecips {
		st.over = true
		return false
	}
	return true
}

func finishWalk(st walkState) Inspection {
	switch {
	case st.over:
		return Inspection{Class: ClassPending, Reason: ReasonOverLimit}
	case st.unknown:
		return Inspection{Class: ClassPending, Reason: ReasonUnknown}
	case st.unread:
		return Inspection{Class: ClassPending, Reason: ReasonUnread}
	case st.sawEnc && st.hasSession():
		return Inspection{
			Class:       ClassEncrypted,
			NamedKeyIDs: st.named,
			NamedFPs:    st.fps,
			Anonymous:   st.anon,
			SKESK:       st.skesk,
		}
	case st.sawEnc || st.truncated:
		return Inspection{Class: ClassPending, Reason: ReasonTruncated}
	case st.sawSig && st.sawLit:
		return Inspection{Class: ClassInlineSigned}
	case st.sawSig && !st.sawLit && !st.sawPub && !st.sawSec:
		return Inspection{Class: ClassDetached}
	case st.sawSec:
		return Inspection{Class: ClassOther, Other: OtherSecret}
	case st.sawPub:
		return Inspection{Class: ClassOther, Other: OtherPublic}
	case st.sawLit:
		return Inspection{Class: ClassOther, Other: OtherLiteral}
	case st.sawComp:
		return Inspection{Class: ClassOther, Other: OtherCompressed}
	default:
		return Inspection{Class: ClassPending, Reason: ReasonUnknown}
	}
}

func unwrapCompressed(pkt []byte) ([]byte, string) {
	if len(pkt) < 1 {
		return nil, "bad"
	}
	body := pkt[1:]
	var r io.Reader
	switch pkt[0] {
	case 0:
		if len(body) > decompressLimit {
			return nil, "over"
		}
		return append([]byte(nil), body...), ""
	case 1:
		fr := flate.NewReader(bytes.NewReader(body))
		defer fr.Close()
		r = fr
	case 2:
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, "bad"
		}
		defer zr.Close()
		r = zr
	case 3:
		r = bzip2.NewReader(bytes.NewReader(body))
	default:
		return nil, "bad"
	}
	out, err := io.ReadAll(io.LimitReader(r, decompressLimit+1))
	if err != nil {
		return nil, "bad"
	}
	if len(out) > decompressLimit {
		wipe(out)
		return nil, "over"
	}
	return out, ""
}

func keyIDAnonymous(id []byte) bool {
	if len(id) != 8 {
		return false
	}
	for _, b := range id {
		if b != 0 {
			return false
		}
	}
	return true
}

func hexUpper(b []byte) string {
	const d = "0123456789ABCDEF"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = d[v>>4]
		out[i*2+1] = d[v&0x0f]
	}
	return string(out)
}

func appendUnique(dst []string, v string) []string {
	for _, have := range dst {
		if have == v {
			return dst
		}
	}
	return append(dst, v)
}

// ArmorBytes wraps raw packets in a PGP MESSAGE block. Tests and the
// signature router use it. It is not a second crypto implementation.
func ArmorBytes(label string, raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----\n\n")
	for len(enc) > 64 {
		b.WriteString(enc[:64])
		b.WriteByte('\n')
		enc = enc[64:]
	}
	if enc != "" {
		b.WriteString(enc)
		b.WriteByte('\n')
	}
	b.WriteString("-----END " + label + "-----\n")
	return []byte(b.String())
}
