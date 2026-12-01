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
	name   string
	method uint32
	mime   string
	data   []byte
	known  bool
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
		group := attachGroup(f.Path)
		if id, typ, ok := propName(name); ok && group != "" {
			at := groups[group]
			if at == nil {
				at = &msgAttach{method: 1, known: false}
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
				if strings.EqualFold(typ, "0003") && len(buf) >= 4 {
					at.method = binary.LittleEndian.Uint32(buf[:4])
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
			groups[key] = &msgAttach{name: name, method: 1, data: buf, known: true}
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
		if at.method != 0 && at.method != 1 {
			continue
		}
		atts = append(atts, *at)
	}
	return applyMSGAttachments(doc, props, atts), nil
}

func applyMSGAttachments(doc parsed, props map[string][]byte, atts []msgAttach) parsed {
	display := propBytes(props, "1000")
	html := propBytes(props, "1013")
	var signed, cipher, detached []byte
	var rest []msgAttach
	for _, at := range atts {
		if strings.EqualFold(at.name, gpgOLMIME) {
			continue
		}
		if strings.EqualFold(at.name, gpgOLOriginal) && looksLikeOpenPGP(at.data) && !onlyDetachedSig(at.data) {
			cipher = at.data
			continue
		}
		if looksLikeSignedMIME(at.data) && signed == nil {
			signed = at.data
			continue
		}
		if onlyDetachedSig(at.data) {
			detached = at.data
			continue
		}
		rest = append(rest, at)
	}
	if cipher == nil && signed == nil && len(atts) >= 2 {
		second := atts[1]
		if !strings.EqualFold(second.name, gpgOLMIME) && looksLikeOpenPGP(second.data) && !onlyDetachedSig(second.data) {
			cipher = second.data
			rest = nil
			for i, at := range atts {
				if i == 1 {
					continue
				}
				if strings.EqualFold(at.name, gpgOLMIME) || onlyDetachedSig(at.data) || looksLikeSignedMIME(at.data) {
					continue
				}
				rest = append(rest, at)
			}
		}
	}
	if signed == nil && cipher == nil {
		for _, at := range rest {
			if looksLikeOpenPGP(at.data) && !onlyDetachedSig(at.data) {
				cipher = at.data
			}
		}
	}
	if signed != nil {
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
	if cipher != nil {
		doc.cipher = cipher
		return doc
	}
	if detached != nil {
		doc.lossy = "cannot losslessly verify this MSG; the original signed bytes are missing; save the message as EML"
		return doc
	}
	if len(display) > 0 {
		doc.body = display
	}
	if len(html) > 0 {
		doc.html = html
	}
	for _, at := range atts {
		if strings.EqualFold(at.name, gpgOLMIME) {
			continue
		}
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

func attachGroup(path []string) string {
	for _, p := range path {
		if strings.Contains(p, "__attach_version1.0_") {
			return p
		}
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
