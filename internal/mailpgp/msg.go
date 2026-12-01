package mailpgp

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/r404r/RnpArmor/internal/rnp"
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
	maxCFBEntries = 1024
	maxCFBStreams = 256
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

func parseMSG(raw []byte, job *jobLimit) (parsed, error) {
	var doc parsed
	if job == nil {
		job = &jobLimit{}
	}
	if err := cfbDeclared(raw); err != nil {
		return doc, err
	}
	reader, err := mscfb.New(bytes.NewReader(raw))
	if err != nil {
		return doc, fail(ErrMalformed, "MSG compound file cannot be read")
	}
	if len(reader.File) > maxCFBEntries {
		return doc, ErrTooLarge
	}
	props := map[string][]byte{}
	var rootFixed []byte
	recips := map[string]*msgRecip{}
	var recipOrder []string
	groups := map[string]*msgAttach{}
	var order []string
	embedded := map[string]*embeddedMSG{}
	var embOrder []string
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
		name := f.Name
		root := len(f.Path) == 0
		group := directAttach(f.Path)
		recip := directRecipient(f.Path)
		msgKey, childKey, embKind, embOK := embeddedSite(f.Path)
		if !neededMSGStream(name, root, group != "", recip != "") && !embOK {
			continue
		}
		if f.Size > int64(maxMailBytes) {
			return doc, ErrTooLarge
		}
		if err := job.addDecoded(int(f.Size)); err != nil {
			return doc, err
		}
		if err := job.addStream(); err != nil {
			return doc, err
		}
		buf := make([]byte, f.Size)
		if _, rerr := io.ReadFull(f, buf); rerr != nil {
			wipe(buf)
			return doc, fail(ErrMalformed, "MSG stream cannot be read")
		}
		if embOK {
			ed := embedded[msgKey]
			if ed == nil {
				ed = &embeddedMSG{props: map[string][]byte{}, groups: map[string]*msgAttach{}, recips: map[string]*msgRecip{}}
				embedded[msgKey] = ed
				embOrder = append(embOrder, msgKey)
			}
			if embKind == "prop" {
				if strings.EqualFold(name, "__properties_version1.0") {
					ed.fixed = buf
					continue
				}
				if id, typ, ok := propName(name); ok {
					up := strings.ToUpper(id)
					if headerPropID(up) || up == "1000" || up == "1013" {
						ed.props[up+"/"+strings.ToUpper(typ)] = buf
					}
				}
				continue
			}
			if embKind == "recip" {
				fillRecip(ed.recip(childKey), name, buf)
				continue
			}
			at := ed.groups[childKey]
			if at == nil {
				at = &msgAttach{}
				ed.groups[childKey] = at
				ed.order = append(ed.order, childKey)
			}
			fillAttachStream(at, name, buf)
			continue
		}
		if strings.EqualFold(name, "__properties_version1.0") && root {
			rootFixed = buf
			continue
		}
		if recip != "" {
			r := recips[recip]
			if r == nil {
				r = &msgRecip{props: map[string][]byte{}}
				recips[recip] = r
				recipOrder = append(recipOrder, recip)
			}
			fillRecip(r, name, buf)
			continue
		}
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
		if root {
			if id, typ, ok := propName(name); ok {
				props[strings.ToUpper(id)+"/"+strings.ToUpper(typ)] = buf
				continue
			}
		}
		low := strings.ToLower(name)
		if strings.EqualFold(name, gpgOLOriginal) || strings.EqualFold(name, gpgOLMIME) || strings.Contains(low, "gpgol") {
			key := "named:" + name
			groups[key] = &msgAttach{name: name, data: buf, known: true}
			order = append(order, key)
		}
	}
	if len(rootFixed) > 0 {
		mergeFixedProps(props, rootFixed, 32)
	}
	doc.header = headerFromMSG(props, recipSlice(recips, recipOrder))
	if rawHeader, ok := transportHeaderText(props); ok {
		doc.headerBlock = []byte(rawHeader)
	}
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
	doc, err = applyMSGAttachments(doc, props, atts, job)
	if err != nil {
		return doc, err
	}
	for _, key := range embOrder {
		ed := embedded[key]
		if ed != nil && len(ed.fixed) > 0 {
			mergeFixedProps(ed.props, ed.fixed, 24)
		}
		raw := mimeFromEmbedded(ed)
		if len(raw) == 0 {
			continue
		}
		doc.nested = append(doc.nested, nestedMsg{raw: raw, subject: headerFromMSG(ed.props, ed.recipientSlice()).Subject})
	}
	return doc, nil
}

type embeddedMSG struct {
	props      map[string][]byte
	fixed      []byte
	groups     map[string]*msgAttach
	order      []string
	recips     map[string]*msgRecip
	recipOrder []string
}

func (ed *embeddedMSG) recip(name string) *msgRecip {
	r := ed.recips[name]
	if r == nil {
		r = &msgRecip{props: map[string][]byte{}}
		ed.recips[name] = r
		ed.recipOrder = append(ed.recipOrder, name)
	}
	return r
}

func (ed *embeddedMSG) recipientSlice() []map[string][]byte {
	if ed == nil {
		return nil
	}
	return recipSlice(ed.recips, ed.recipOrder)
}

type msgRecip struct {
	props      map[string][]byte
	propStream []byte
}

func applyMSGAttachments(doc parsed, props map[string][]byte, atts []msgAttach, job *jobLimit) (parsed, error) {
	display := propBytes(props, "1000")
	html := propBytes(props, "1013")
	if looksLikeClearSign(display) {
		doc.inlineSign = bytes.TrimSpace(display)
		display = nil
	}
	var signed, cipher, detached []byte
	var signedName string
	var rest, controls, octets []msgAttach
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
		if strings.EqualFold(at.name, gpgOLOriginal) && rnp.EncryptedMessage(at.data) && !onlyDetachedSig(at.data) {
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
		if pgpVersionControl(at) {
			controls = append(controls, at)
			continue
		}
		if pgpOctetCipher(at) {
			octets = append(octets, at)
			continue
		}
		rest = append(rest, at)
	}
	// A direct pair is the encrypted message only when one control part is
	// application/pgp-encrypted Version: 1 and one octet-stream is OpenPGP.
	// Any other combination stays an ordinary attachment.
	if cipher == nil && len(controls) == 1 && len(octets) == 1 {
		cipher = octets[0].data
	} else {
		rest = append(rest, controls...)
		rest = append(rest, octets...)
	}
	// A named GpgOL pair is a proven wrap. Order and the first byte are not.
	if cipher == nil && gpgolMIME {
		for _, at := range atts {
			if !at.methodKnown || at.method != 1 || strings.EqualFold(at.name, gpgOLMIME) {
				continue
			}
			if rnp.EncryptedMessage(at.data) && !onlyDetachedSig(at.data) {
				cipher = at.data
				break
			}
		}
	}
	if unproven && cipher == nil && signed == nil {
		doc.lossy = "cannot losslessly verify this MSG; the original signed bytes are missing; save the message as EML"
		return doc, nil
	}
	if cipher != nil {
		// Files beside the ciphertext are not covered by the inner signature.
		// They stay on the outer message. The ciphertext is its own layer.
		if len(rest) > 0 {
			subj := doc.header.Subject
			doc.nested = append(doc.nested, nestedMsg{raw: encryptedMIME(cipher), subject: subj})
			if len(display) > 0 {
				doc.body = display
			}
			doc.attachments = append(doc.attachments, attachmentsFrom(rest)...)
			return doc, nil
		}
		doc.cipher = cipher
		return doc, nil
	}
	if signed != nil && len(display) == 0 && len(html) == 0 && doc.inlineSign == nil && len(rest) == 0 {
		if job == nil {
			job = &jobLimit{}
		}
		inner, err := parseEMLDepth(signed, 0, &mimeTree{job: job}, true)
		if errors.Is(err, ErrTooLarge) {
			return doc, err
		}
		if err != nil {
			doc.lossy = "signed MSG attachment is not a readable MIME entity"
			return doc, nil
		}
		// Keep each outer field. Empty fields take the inner header's own flags.
		doc.header = mergeHeader(doc.header, inner.header, false)
		doc.signedEntity = inner.signedEntity
		doc.sig = inner.sig
		doc.cipher = inner.cipher
		doc.inlineSign = inner.inlineSign
		doc.body = inner.body
		doc.html = inner.html
		doc.attachments = inner.attachments
		doc.nested = inner.nested
		return doc, nil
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
		return doc, nil
	}
	if len(display) > 0 {
		doc.body = display
	}
	if doc.inlineSign != nil && len(html) > 0 {
		// PidTagHtml is a separate display property. It is not covered by the
		// clearsigned body, so it stays on its own layer.
		doc.nested = append(doc.nested, nestedMsg{raw: append([]byte(nil), doc.inlineSign...), subject: doc.header.Subject})
		doc.inlineSign = nil
		doc.html = html
	} else if len(html) > 0 {
		doc.html = html
	}
	doc.attachments = append(doc.attachments, attachmentsFrom(rest)...)
	return doc, nil
}

func attachmentsFrom(atts []msgAttach) []Attachment {
	out := make([]Attachment, 0, len(atts))
	for _, at := range atts {
		name := at.name
		if name == "" {
			name = "attachment"
		}
		out = append(out, Attachment{
			Name:      name,
			MediaType: at.mime,
			Bytes:     append([]byte(nil), at.data...),
		})
	}
	return out
}

func mediaOnly(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if i := strings.Index(v, ";"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

func pgpVersionControl(at msgAttach) bool {
	if mediaOnly(at.mime) != "application/pgp-encrypted" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(at.data)), "Version: 1")
}

func pgpOctetCipher(at msgAttach) bool {
	if mediaOnly(at.mime) != "application/octet-stream" {
		return false
	}
	return rnp.EncryptedMessage(at.data) && !onlyDetachedSig(at.data)
}

// encryptedMIME wraps one ciphertext as multipart/encrypted so an outer MSG
// can keep sibling attachments on a different layer.
func encryptedMIME(cipher []byte) []byte {
	boundary := "bRnpArmorMsgEnc"
	for bytes.Contains(cipher, []byte(boundary)) {
		boundary += "Z"
	}
	trim := bytes.TrimSpace(cipher)
	var payload []byte
	if bytes.HasPrefix(bytes.ToUpper(trim), []byte("-----BEGIN PGP MESSAGE-----")) {
		payload = append(append([]byte{}, trim...), '\r', '\n')
	} else {
		payload = foldBase64(cipher)
	}
	var b bytes.Buffer
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=")
	b.WriteString(boundary)
	b.WriteString("\r\n\r\n--")
	b.WriteString(boundary)
	b.WriteString("\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--")
	b.WriteString(boundary)
	b.WriteString("\r\nContent-Type: application/octet-stream\r\n")
	if bytes.HasPrefix(bytes.ToUpper(trim), []byte("-----BEGIN PGP MESSAGE-----")) {
		b.WriteString("Content-Transfer-Encoding: 7bit\r\n\r\n")
	} else {
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	}
	b.Write(payload)
	b.WriteString("--")
	b.WriteString(boundary)
	b.WriteString("--\r\n")
	return b.Bytes()
}

func foldBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	out := make([]byte, 0, len(enc)+len(enc)/76*2+2)
	for i := 0; i < len(enc); i += 76 {
		j := i + 76
		if j > len(enc) {
			j = len(enc)
		}
		out = append(out, enc[i:j]...)
		out = append(out, '\r', '\n')
	}
	return out
}

func neededMSGStream(name string, root, attach, recip bool) bool {
	if strings.EqualFold(name, gpgOLOriginal) || strings.EqualFold(name, gpgOLMIME) || strings.Contains(strings.ToLower(name), "gpgol") {
		return root || attach
	}
	if strings.EqualFold(name, "__properties_version1.0") {
		return root || attach || recip
	}
	id, _, ok := propName(name)
	if !ok {
		return false
	}
	up := strings.ToUpper(id)
	switch up {
	case "3701", "3704", "3705", "3707", "370E":
		return attach
	case "1000", "1013":
		return root
	case "3001", "3002", "3003", "39FE", "0C15":
		return recip
	default:
		return root && headerPropID(up)
	}
}

func headerPropID(id string) bool {
	switch id {
	case "007D", "0037", "0039", "0042", "0064", "0065", "0E04", "3FFD",
		"0C1A", "0C1E", "0C1F", "5D01", "5D02":
		return true
	default:
		return false
	}
}

func recipientPropID(id string) bool {
	switch id {
	case "3001", "3002", "3003", "39FE", "0C15":
		return true
	default:
		return false
	}
}

// cfbDeclared rejects a compound file whose header advertises more directory
// or FAT bytes than the buffer can hold. It runs before mscfb walks the chains.
func cfbDeclared(raw []byte) error {
	if len(raw) < 512 || len(raw) > maxMailBytes {
		return fail(ErrMalformed, "MSG compound file cannot be read")
	}
	if binary.LittleEndian.Uint64(raw[:8]) != 0xE11AB1A1E011CFD0 {
		return fail(ErrMalformed, "MSG compound file cannot be read")
	}
	shift := binary.LittleEndian.Uint16(raw[30:32])
	if shift != 9 && shift != 12 {
		return fail(ErrMalformed, "MSG compound file cannot be read")
	}
	sector := uint64(1) << shift
	major := binary.LittleEndian.Uint16(raw[26:28])
	counts := []uint32{
		binary.LittleEndian.Uint32(raw[40:44]),
		binary.LittleEndian.Uint32(raw[44:48]),
		binary.LittleEndian.Uint32(raw[64:68]),
		binary.LittleEndian.Uint32(raw[72:76]),
	}
	var sum uint64
	for _, n := range counts {
		if uint64(n) > uint64(len(raw))/sector+1 {
			return ErrTooLarge
		}
		sum += uint64(n) * sector
		if sum > uint64(len(raw))+sector*8 {
			return ErrTooLarge
		}
	}
	if major >= 4 {
		entries := uint64(counts[0]) * sector / 128
		if entries > maxCFBEntries {
			return ErrTooLarge
		}
	}
	return nil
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

func directRecipient(path []string) string {
	if len(path) != 1 {
		return ""
	}
	if strings.Contains(strings.ToLower(path[0]), "__recip_version1.0_") {
		return path[0]
	}
	return ""
}

func fillRecip(r *msgRecip, name string, buf []byte) {
	if r == nil {
		return
	}
	if strings.EqualFold(name, "__properties_version1.0") {
		r.propStream = buf
		return
	}
	id, typ, ok := propName(name)
	if !ok || !recipientPropID(strings.ToUpper(id)) {
		return
	}
	r.props[strings.ToUpper(id)+"/"+strings.ToUpper(typ)] = buf
}

func recipSlice(m map[string]*msgRecip, order []string) []map[string][]byte {
	names := append([]string(nil), order...)
	sort.Strings(names)
	out := make([]map[string][]byte, 0, len(names))
	for _, name := range names {
		r := m[name]
		if r == nil {
			continue
		}
		if len(r.propStream) > 0 {
			mergeFixedProps(r.props, r.propStream, 8)
		}
		if len(r.props) > 0 {
			out = append(out, r.props)
		}
	}
	return out
}

// directAttach is the attachment storage that immediately owns this stream.
// The key is the full parent path. Recipient, embedded-message, and root
// property streams are not attachments. mscfb Path is the parent storages
// and does not include this stream.
func directAttach(path []string) string {
	// Only a storage that is a direct child of the current message. An attachment
	// inside an embedded message has a longer parent path and stays on that message.
	if len(path) != 1 {
		return ""
	}
	if strings.Contains(path[0], "__attach_version1.0_") {
		return path[0]
	}
	return ""
}

// embeddedSite reports a stream that belongs to one embedded message (PidTag 0x3701000D).
// A second embedded level is ignored. kind is "prop", "attach", or "recip".
func embeddedSite(path []string) (msgKey, childKey, kind string, ok bool) {
	at := -1
	hits := 0
	for i, p := range path {
		if strings.Contains(strings.ToLower(p), "3701000d") {
			hits++
			at = i
		}
	}
	if hits != 1 {
		return "", "", "", false
	}
	msgKey = strings.Join(path[:at+1], "/")
	rest := path[at+1:]
	switch {
	case len(rest) == 0:
		return msgKey, "", "prop", true
	case len(rest) == 1 && strings.Contains(rest[0], "__attach_version1.0_"):
		return msgKey, rest[0], "attach", true
	case len(rest) == 1 && strings.Contains(strings.ToLower(rest[0]), "__recip_version1.0_"):
		return msgKey, rest[0], "recip", true
	default:
		return "", "", "", false
	}
}

func fillAttachStream(at *msgAttach, name string, buf []byte) {
	if strings.EqualFold(name, "__properties_version1.0") {
		at.propStream = buf
		return
	}
	id, typ, ok := propName(name)
	if !ok {
		return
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
			at.sawStream = true
		}
	case "370E":
		at.mime = propString(typ, buf)
	}
}

func mimeFromEmbedded(ed *embeddedMSG) []byte {
	if ed == nil {
		return nil
	}
	var atts []msgAttach
	for _, key := range ed.order {
		at := ed.groups[key]
		if at == nil || !at.known || len(at.data) == 0 {
			continue
		}
		if m, ok := methodFromPropertyStream(at.propStream); ok {
			at.method = m
			at.methodKnown = true
		} else if at.sawStream {
			at.methodKnown = true
		}
		if !at.methodKnown || at.method != 1 {
			continue
		}
		atts = append(atts, *at)
	}
	header := headerFromMSG(ed.props, ed.recipientSlice())
	body := propBytes(ed.props, "1000")
	html := propBytes(ed.props, "1013")
	if len(body) == 0 && len(html) == 0 && len(atts) == 0 {
		return nil
	}
	var b bytes.Buffer
	write := func(k, v string) {
		if v == "" {
			return
		}
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(v)
		b.WriteString("\r\n")
	}
	write("From", header.From)
	write("To", header.To)
	write("Date", header.Date)
	write("Subject", header.Subject)
	b.WriteString("MIME-Version: 1.0\r\n")
	if len(atts) == 0 && len(html) == 0 {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n")
		b.Write(body)
		return b.Bytes()
	}
	b.WriteString("Content-Type: multipart/mixed; boundary=EMB7c1e\r\n\r\n")
	if len(body) > 0 {
		b.WriteString("--EMB7c1e\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
		b.Write(body)
		b.WriteString("\r\n")
	}
	if len(html) > 0 {
		b.WriteString("--EMB7c1e\r\nContent-Type: text/html; charset=utf-8\r\n\r\n")
		b.Write(html)
		b.WriteString("\r\n")
	}
	for _, at := range atts {
		name := at.name
		if name == "" {
			name = "attachment"
		}
		media := at.mime
		if media == "" {
			media = "application/octet-stream"
		}
		b.WriteString("--EMB7c1e\r\nContent-Type: ")
		b.WriteString(media)
		b.WriteString("\r\nContent-Disposition: attachment; filename=\"")
		b.WriteString(name)
		b.WriteString("\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		b.WriteString(base64.StdEncoding.EncodeToString(at.data))
		b.WriteString("\r\n")
	}
	b.WriteString("--EMB7c1e--\r\n")
	return b.Bytes()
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
