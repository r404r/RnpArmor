package mailpgp

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"unicode/utf16"

	"github.com/richardlehane/mscfb"
)

// MSG reading uses pinned github.com/richardlehane/mscfb v1.0.4 (Apache-2.0).
// Two layouts are accepted:
//   - one BY_VALUE attachment whose bytes are a complete multipart/signed entity
//   - two BY_VALUE attachments, with the OpenPGP ciphertext in the second,
//     or in the attachment named GpgOL_original_OpenPGP_message.txt
// A detached signature without the original signed bytes is lossy.

const (
	gpgOLMIME     = "GpgOL_MIME_structure.mime"
	gpgOLOriginal = "GpgOL_original_OpenPGP_message.txt"
)

type msgAttach struct {
	name        string
	method      uint32
	methodKnown bool
	sawStream   bool
	mime        string
	data        []byte
	known       bool
	propStream  []byte
}

func parseMSG(raw []byte) (parsed, error) {
	var doc parsed
	reader, err := mscfb.New(bytes.NewReader(raw))
	if err != nil {
		return doc, fail(ErrMalformed, "MSG compound file cannot be read")
	}
	props := map[string][]byte{}
	groups := map[string]*msgAttach{}
	var order []string
	for {
		f, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return doc, fail(ErrMalformed, "MSG directory cannot be read")
		}
		if f == nil || f.Size <= 0 {
			continue
		}
		buf := make([]byte, f.Size)
		n, rerr := io.ReadFull(f, buf)
		if rerr != nil && rerr != io.ErrUnexpectedEOF {
			return doc, fail(ErrMalformed, "MSG stream cannot be read")
		}
		buf = buf[:n]
		name := f.Name
		group := directAttach(f.Path)
		if strings.EqualFold(name, "__properties_version1.0") && group != "" {
			at := groups[group]
			if at == nil {
				at = &msgAttach{}
				groups[group] = at
				order = append(order, group)
			}
			at.propStream = buf
			continue
		}
		if id, typ, ok := propName(name); ok && group != "" {
			at := groups[group]
			if at == nil {
				at = &msgAttach{}
				groups[group] = at
				order = append(order, group)
			}
			switch strings.ToUpper(id) {
			case "3701":
				if strings.EqualFold(typ, "0102") {
					at.data = buf
					at.known = true
				}
			case "3704", "3707":
				if at.name == "" || strings.ToUpper(id) == "3707" {
					at.name = propString(typ, buf)
				}
			case "3705":
				// Some writers store PidTagAttachMethod as its own stream.
				// The specification keeps this fixed-length value in the
				// attachment property stream; that value wins when present.
				if strings.EqualFold(typ, "0003") && len(buf) >= 4 {
					at.method = binary.LittleEndian.Uint32(buf[:4])
					at.sawStream = true
				}
			case "370E":
				at.mime = propString(typ, buf)
			}
			continue
		}
		if id, typ, ok := propName(name); ok {
			props[strings.ToUpper(id)+"/"+strings.ToUpper(typ)] = buf
			continue
		}
		low := strings.ToLower(name)
		if strings.EqualFold(name, gpgOLOriginal) || strings.EqualFold(name, gpgOLMIME) || strings.Contains(low, "gpgol") {
			key := "named:" + name
			groups[key] = &msgAttach{name: name, data: buf, known: true}
			order = append(order, key)
		}
	}
	doc.header = headerFromProps(props)
	var atts []msgAttach
	for _, key := range order {
		at := groups[key]
		if at == nil || !at.known || len(at.data) == 0 {
			continue
		}
		if m, ok := methodFromPropertyStream(at.propStream); ok {
			at.method = m
			at.methodKnown = true
		} else if at.sawStream {
			at.methodKnown = true
		}
		atts = append(atts, *at)
	}
	return applyMSGAttachments(doc, props, atts), nil
}

func applyMSGAttachments(doc parsed, props map[string][]byte, atts []msgAttach) parsed {
	display := propBytes(props, "1000")
	html := propBytes(props, "1013")
	if looksLikeClearSign(display) {
		doc.inlineSign = bytes.TrimSpace(display)
		display = nil
	}
	var signed, cipher, detached []byte
	var signedName string
	var rest []msgAttach
	unproven := false
	gpgolMIME := false
	for _, at := range atts {
		if strings.EqualFold(at.name, gpgOLMIME) {
			gpgolMIME = true
			continue
		}
		proven := at.methodKnown && at.method == 1
		if !proven {
			if msgProtectedBytes(at.data) || strings.EqualFold(at.name, gpgOLOriginal) {
				unproven = true
			}
			continue
		}
		if strings.EqualFold(at.name, gpgOLOriginal) && looksLikeOpenPGP(at.data) && !onlyDetachedSig(at.data) {
			cipher = at.data
			continue
		}
		if looksLikeSignedMIME(at.data) && signed == nil {
			signed = at.data
			signedName = at.name
			continue
		}
		if onlyDetachedSig(at.data) {
			detached = at.data
			continue
		}
		rest = append(rest, at)
	}
	// A named GpgOL pair is a proven wrap. Order and the first byte are not.
	if cipher == nil && gpgolMIME {
		for _, at := range atts {
			if !at.methodKnown || at.method != 1 || strings.EqualFold(at.name, gpgOLMIME) {
				continue
			}
			if looksLikeOpenPGP(at.data) && !onlyDetachedSig(at.data) && bytes.HasPrefix(bytes.ToUpper(bytes.TrimSpace(at.data)), []byte("-----BEGIN PGP")) {
				cipher = at.data
				break
			}
		}
	}
	if unproven && cipher == nil && signed == nil {
		doc.lossy = "cannot losslessly verify this MSG; the original signed bytes are missing; save the message as EML"
		return doc
	}
	if cipher != nil {
		doc.cipher = cipher
		return doc
	}
	if signed != nil && len(display) == 0 && len(html) == 0 && doc.inlineSign == nil {
		inner, err := parseEML(signed)
		if err != nil {
			doc.lossy = "signed MSG attachment is not a readable MIME entity"
			return doc
		}
		if doc.header.Subject == "" {
			doc.header = inner.header
		}
		doc.signedEntity = inner.signedEntity
		doc.sig = inner.sig
		doc.cipher = inner.cipher
		doc.inlineSign = inner.inlineSign
		doc.body = inner.body
		doc.html = inner.html
		doc.attachments = inner.attachments
		doc.nested = inner.nested
		return doc
	}
	if signed != nil {
		name := signedName
		if name == "" {
			name = "message.eml"
		}
		doc.nested = append(doc.nested, nestedMsg{raw: signed, subject: name})
		doc.attachments = append(doc.attachments, Attachment{Name: name, MediaType: "message/rfc822", Bytes: append([]byte(nil), signed...)})
	}
	if detached != nil && signed == nil && cipher == nil && doc.inlineSign == nil {
		doc.lossy = "cannot losslessly verify this MSG; the original signed bytes are missing; save the message as EML"
		return doc
	}
	if len(display) > 0 {
		doc.body = display
	}
	if len(html) > 0 {
		doc.html = html
	}
	for _, at := range rest {
		name := at.name
		if name == "" {
			name = "attachment"
		}
		doc.attachments = append(doc.attachments, Attachment{
			Name:      name,
			MediaType: at.mime,
			Bytes:     append([]byte(nil), at.data...),
		})
	}
	return doc
}

func looksLikeClearSign(b []byte) bool {
	return bytes.HasPrefix(bytes.ToUpper(bytes.TrimSpace(b)), []byte("-----BEGIN PGP SIGNED MESSAGE-----"))
}

func msgProtectedBytes(b []byte) bool {
	if looksLikeSignedMIME(b) || onlyDetachedSig(b) || looksLikeClearSign(b) {
		return true
	}
	return bytes.HasPrefix(bytes.ToUpper(bytes.TrimSpace(b)), []byte("-----BEGIN PGP"))
}

// methodFromPropertyStream reads PidTagAttachMethod (0x37050003) from an
// attachment __properties_version1.0 stream. The 8-byte header is reserved.
// Fixed-length values live in the 16-byte entries, not in a guessed stream.
func methodFromPropertyStream(b []byte) (uint32, bool) {
	if len(b) < 8+16 {
		return 0, false
	}
	rest := b[8:]
	for len(rest) >= 16 {
		typ := binary.LittleEndian.Uint16(rest[0:2])
		id := binary.LittleEndian.Uint16(rest[2:4])
		if id == 0x3705 && typ == 0x0003 {
			return binary.LittleEndian.Uint32(rest[8:12]), true
		}
		rest = rest[16:]
	}
	return 0, false
}

// directAttach is the attachment storage that immediately owns this stream.
// Recipient, embedded-message, and root property streams are not attachments.
func directAttach(path []string) string {
	// mscfb Path is the parent storages. It does not include this stream.
	if len(path) == 0 {
		return ""
	}
	parent := path[len(path)-1]
	if strings.Contains(parent, "__attach_version1.0_") {
		return parent
	}
	return ""
}

func propName(name string) (id, typ string, ok bool) {
	const prefix = "__substg1.0_"
	if !strings.HasPrefix(strings.ToLower(name), prefix) || len(name) != len(prefix)+8 {
		return "", "", false
	}
	return name[len(prefix) : len(prefix)+4], name[len(prefix)+4:], true
}

func propString(typ string, b []byte) string {
	switch strings.ToUpper(typ) {
	case "001F":
		return utf16String(b)
	default:
		return strings.TrimRight(string(b), "\x00")
	}
}

func utf16String(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
	}
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

func propBytes(props map[string][]byte, id string) []byte {
	id = strings.ToUpper(id)
	if b, ok := props[id+"/001F"]; ok {
		return []byte(utf16String(b))
	}
	if b, ok := props[id+"/001E"]; ok {
		return []byte(strings.TrimRight(string(b), "\x00"))
	}
	if b, ok := props[id+"/0102"]; ok {
		return b
	}
	return nil
}

func headerFromProps(props map[string][]byte) Header {
	h := Header{}
	if raw := propBytes(props, "007D"); len(raw) > 0 {
		for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "from":
				h.From = v
			case "to":
				h.To = v
			case "date":
				h.Date = v
			case "subject":
				h.Subject = v
			}
		}
	}
	if h.Subject == "" {
		if s := propBytes(props, "0037"); len(s) > 0 {
			h.Subject = string(s)
		}
	}
	return h
}
