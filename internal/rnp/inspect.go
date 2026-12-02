package rnp

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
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
	// Classification stays bounded by the same input cap the product
	// already rejects. A larger buffer is pending, not a prefix of it.
	inspectBinLimit  = MaxInput
	decompressLimit  = MaxInput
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

type classStep struct {
	tag       int
	body      []byte
	next      int
	truncated bool
	over      bool
}

func classifyBinary(raw []byte, depth int) Inspection {
	if len(raw) > inspectBinLimit {
		return Inspection{Class: ClassPending, Reason: ReasonOverLimit}
	}
	st := walkState{}
	end := 0
	for n := 0; n < maxDecryptRecips+8 && end < len(raw); n++ {
		step, ok := classifyStep(raw, end)
		if !ok {
			if end == 0 {
				st.truncated = true
			}
			break
		}
		if step.over {
			st.over = true
			break
		}
		tag := step.tag
		if step.truncated {
			if st.hasSession() && encryptedDataTag(tag) {
				st.sawEnc = true
				break
			}
			st.truncated = true
			break
		}
		end = step.next
		pkt := step.body
		st.packets++
		if tag == 10 {
			// RFC 9580 marker packets are the three octets "PGP".
			// Anything else is not treated as a marker.
			if standardMarkerBody(pkt) {
				continue
			}
			st.unknown = true
			break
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
			if !consumeSKESK(&st, pkt, ver) {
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

// classifyStep parses one packet for classification. A partial body is
// skipped by chunk size, so a signature after a long literal stays visible
// without copying that literal. Mail's packetFrame still stops on partial
// lengths; this walker is only for inspect.
func classifyStep(raw []byte, i int) (classStep, bool) {
	if i >= len(raw) || raw[i]&0x80 == 0 {
		return classStep{}, false
	}
	tag := packetTag(raw[i])
	if raw[i]&0x40 != 0 {
		if i+1 >= len(raw) {
			return classStep{tag: tag, truncated: true, next: len(raw)}, true
		}
		l0 := int(raw[i+1])
		if l0 >= 224 && l0 != 255 {
			next, body, over, ok := consumePartial(raw, i+1, classNeedsBody(tag))
			return classStep{tag: tag, body: body, next: next, truncated: !ok && !over, over: over}, true
		}
	} else if raw[i]&0x03 == 3 {
		var body []byte
		if classNeedsBody(tag) {
			body = raw[i+1:]
		}
		return classStep{tag: tag, body: body, next: len(raw)}, true
	}
	hdr, body, stop, ok := packetFrame(raw, i)
	if !ok {
		return classStep{}, false
	}
	if stop {
		return classStep{tag: tag, truncated: true, next: len(raw)}, true
	}
	if hdr <= 0 || body < 0 || i+hdr > len(raw) || body > len(raw)-i-hdr {
		return classStep{tag: tag, truncated: true, next: len(raw)}, true
	}
	return classStep{tag: tag, body: raw[i+hdr : i+hdr+body], next: i + hdr + body}, true
}

func classNeedsBody(tag int) bool {
	return tag == 1 || tag == 3 || tag == 8
}

// consumePartial reads a new-format partial body starting at the first
// length octet. Literal and signature bodies are not copied.
func consumePartial(raw []byte, i int, keep bool) (next int, body []byte, over, ok bool) {
	var buf []byte
	for {
		if i >= len(raw) {
			wipe(buf)
			return i, nil, false, false
		}
		l0 := int(raw[i])
		i++
		var n int
		last := false
		switch {
		case l0 < 192:
			n = l0
			last = true
		case l0 < 224:
			if i >= len(raw) {
				wipe(buf)
				return i, nil, false, false
			}
			n = ((l0 - 192) << 8) + int(raw[i]) + 192
			i++
			last = true
		case l0 == 255:
			if i+4 > len(raw) {
				wipe(buf)
				return len(raw), nil, false, false
			}
			n = int(binary.BigEndian.Uint32(raw[i : i+4]))
			i += 4
			last = true
		default:
			shift := l0 & 0x1F
			if shift > 30 {
				wipe(buf)
				return i, nil, false, false
			}
			n = 1 << shift
		}
		if n < 0 || i > len(raw) || n > len(raw)-i {
			wipe(buf)
			return len(raw), nil, false, false
		}
		if keep {
			if len(buf) > inspectBinLimit || n > inspectBinLimit-len(buf) {
				wipe(buf)
				return i + n, nil, true, false
			}
			buf = append(buf, raw[i:i+n]...)
		}
		i += n
		if last {
			return i, buf, false, true
		}
	}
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
		// RFC 9580 §5.1.2: octet 1 is the size of the key version and
		// fingerprint. Zero omits both and is anonymous. The algorithm
		// octet follows those fields.
		if len(pkt) < 2 {
			st.truncated = true
			return false
		}
		n := int(pkt[1])
		if n == 0 {
			st.anon++
			break
		}
		if n < 2 || len(pkt) < 2+n+1 {
			st.truncated = true
			return false
		}
		st.fps = appendUnique(st.fps, hexUpper(pkt[3:2+n]))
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

func consumeSKESK(st *walkState, pkt []byte, ver byte) bool {
	switch ver {
	case 4, 6:
	case 5:
		// Version 5 is the LibrePGP AEAD session key this library writes.
		// A short or shapeless body stays unknown instead of a password packet.
		if !skeskV5WellFormed(pkt) {
			if len(pkt) < 4 {
				st.truncated = true
			} else {
				st.unknown = true
			}
			return false
		}
	default:
		st.unknown = true
		return false
	}
	st.skesk++
	if st.skesk > maxDecryptRecips {
		st.over = true
		return false
	}
	return true
}

// skeskV5WellFormed checks version, cipher, AEAD algorithm, and an S2K
// specifier. It does not decrypt the session key.
func skeskV5WellFormed(pkt []byte) bool {
	if len(pkt) < 6 || pkt[0] != 5 || pkt[1] == 0 || pkt[2] == 0 {
		return false
	}
	switch pkt[3] {
	case 0:
		return len(pkt) >= 6
	case 1:
		return len(pkt) >= 14
	case 3:
		return len(pkt) >= 15
	default:
		return false
	}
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
