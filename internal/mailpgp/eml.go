package mailpgp

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"unicode/utf8"

	"github.com/r404r/RnpArmor/internal/rnp"
)

const maxMIMEParts = 64
const maxMIMEDepth = 8
const maxMIMENodes = 512

// jobLimit is the budget for one Process call.
// decoded counts presentable body and attachment bytes.
// transport counts armored ciphertext that is replaced by a later decrypt.
// The two counters are not added together. Nested containers share both.
// A fresh parse tree does not reset them.
type jobLimit struct {
	decoded   int
	transport int
	streams   int
}

func (j *jobLimit) addDecoded(n int) error {
	if j == nil || n == 0 {
		return nil
	}
	if n < 0 || j.decoded > maxMailBytes || n > maxMailBytes-j.decoded {
		return ErrTooLarge
	}
	j.decoded += n
	return nil
}

func (j *jobLimit) addTransport(n int) error {
	if j == nil || n == 0 {
		return nil
	}
	if n < 0 || j.transport > maxMailBytes || n > maxMailBytes-j.transport {
		return ErrTooLarge
	}
	j.transport += n
	return nil
}

func (j *jobLimit) addStream() error {
	if j == nil {
		return nil
	}
	j.streams++
	if j.streams > maxCFBStreams {
		return ErrTooLarge
	}
	return nil
}

// mimeTree counts parts and nodes inside one parse, including nested containers.
type mimeTree struct {
	job   *jobLimit
	parts int
	nodes int
}

func (t *mimeTree) addNode() error {
	if t == nil {
		return nil
	}
	t.nodes++
	if t.nodes > maxMIMENodes {
		return fail(ErrMalformed, "too many MIME nodes")
	}
	return nil
}

func (t *mimeTree) addPart() error {
	if t == nil {
		return nil
	}
	t.parts++
	if t.parts > maxMIMEParts {
		return fail(ErrMalformed, "too many MIME parts")
	}
	return nil
}

// parsed is one MIME message. signedEntity is the first multipart/signed
// child with the delimiter newline removed and line endings unified to CRLF.
// cipher is the decoded OpenPGP payload of multipart/encrypted or an inline
// PGP MESSAGE. sig is the detached signature armor or bytes.
type parsed struct {
	header       Header
	signedEntity []byte
	sig          []byte
	cipher       []byte
	inlineSign   []byte
	body         []byte
	html         []byte
	attachments  []Attachment
	nested       []nestedMsg
	lossy        string
}

type nestedMsg struct {
	raw     []byte
	subject string
}

func parseEML(raw []byte) (parsed, error) {
	return parseEMLDepth(raw, 0, &mimeTree{job: &jobLimit{}}, true)
}

func parseEMLDepth(raw []byte, depth int, tree *mimeTree, top bool) (parsed, error) {
	var doc parsed
	if tree == nil {
		tree = &mimeTree{job: &jobLimit{}}
	}
	if err := tree.addNode(); err != nil {
		return doc, err
	}
	if depth > maxMIMEDepth {
		return doc, fail(ErrMalformed, "MIME nesting is too deep")
	}
	if len(raw) == 0 {
		return doc, fail(ErrMalformed, "empty message")
	}
	// A clearsign has its own blank line. That is not a mail header.
	if looksLikeArmor(raw) {
		armed := parseArmorBody(raw)
		return armed, nil
	}
	header, body, ok := splitHeader(raw)
	if !ok {
		if looksLikeArmor(raw) {
			return parseArmorBody(raw), nil
		}
		return doc, fail(ErrMalformed, "message has no header")
	}
	hdr, err := readMIMEHeader(header)
	if err != nil {
		return doc, fail(ErrMalformed, "message header cannot be read")
	}
	if top && !mailHeader(hdr) {
		return doc, fail(ErrMalformed, "message is not mail")
	}
	doc.header = headerFromMIME(hdr)
	media, params, err := contentType(hdr)
	if err != nil {
		return doc, err
	}
	cte := hdr.Get("Content-Transfer-Encoding")

	switch {
	case strings.HasPrefix(media, "multipart/"):
		return parseMultipart(doc, body, media, params, depth, tree)
	case media == "message/rfc822":
		doc.nested = []nestedMsg{{raw: body, subject: doc.header.Subject}}
		return doc, nil
	default:
		decoded, owned, err := decodeCTE(cte, body)
		if err != nil {
			return doc, fail(ErrMalformed, "transfer encoding cannot be decoded")
		}
		dispType, _, _ := mime.ParseMediaType(hdr.Get("Content-Disposition"))
		// Inline PGP MESSAGE armor is transport. Its presentable plaintext is
		// charged later, on the decrypted document, and the two are not summed.
		// Clearsigned text stays on the decoded budget.
		if !strings.EqualFold(dispType, "attachment") && media != "text/html" && pgpMessageArmor(decoded) {
			if err := tree.job.addTransport(len(decoded)); err != nil {
				if owned {
					wipe(decoded)
				}
				return doc, err
			}
			armed := parseArmorBody(decoded)
			armed.header = doc.header
			return armed, nil
		}
		if err := tree.job.addDecoded(len(decoded)); err != nil {
			if owned {
				wipe(decoded)
			}
			return doc, err
		}
		if strings.EqualFold(dispType, "attachment") {
			name := fileName(hdr, params)
			if name == "" {
				name = "attachment"
			}
			doc.attachments = []Attachment{{Name: name, MediaType: media, Bytes: decoded}}
			return doc, nil
		}
		if media == "text/html" {
			doc.html = decoded
			return doc, nil
		}
		if looksLikeArmor(decoded) {
			armed := parseArmorBody(decoded)
			armed.header = doc.header
			return armed, nil
		}
		if media == "text/plain" || strings.HasPrefix(media, "text/") {
			doc.body = decoded
			return doc, nil
		}
		name := fileName(hdr, params)
		if name == "" {
			name = "attachment"
		}
		doc.attachments = []Attachment{{Name: name, MediaType: media, Bytes: decoded}}
		if strings.HasSuffix(strings.ToLower(name), ".eml") || media == "message/rfc822" {
			doc.nested = append(doc.nested, nestedMsg{raw: decoded, subject: name})
		}
		return doc, nil
	}
}

func parseMultipart(doc parsed, body []byte, media string, params map[string]string, depth int, tree *mimeTree) (parsed, error) {
	boundary := params["boundary"]
	if boundary == "" {
		return doc, fail(ErrMalformed, "multipart boundary is missing")
	}
	if err := multipartProtocol(media, params); err != nil {
		return doc, err
	}
	parts, err := splitMultipart(body, boundary, tree)
	if err != nil {
		return doc, err
	}
	if media == "multipart/signed" {
		if len(parts) < 2 {
			return doc, fail(ErrMalformed, "signed message needs two parts")
		}
		doc.signedEntity = toCRLF(parts[0])
		sigBody, _, serr := partPayload(parts[1])
		if serr != nil {
			return doc, serr
		}
		doc.sig = sigBody
		inner, ierr := parseEMLDepth(parts[0], depth+1, tree, false)
		if ierr != nil {
			return doc, ierr
		}
		doc.body = inner.body
		doc.html = inner.html
		doc.attachments = inner.attachments
		doc.nested = inner.nested
		if doc.header.Subject == "" {
			doc.header = inner.header
		} else {
			keep := doc.header
			if keep.From == "" {
				keep.From = inner.header.From
			}
			if keep.To == "" {
				keep.To = inner.header.To
			}
			if keep.Date == "" {
				keep.Date = inner.header.Date
			}
			doc.header = keep
		}
		return doc, nil
	}
	if media == "multipart/encrypted" {
		cipherPart := parts[len(parts)-1]
		for _, p := range parts {
			h, _, _ := splitHeader(p)
			if bytes.Contains(bytes.ToLower(h), []byte("application/octet-stream")) || bytes.Contains(bytes.ToLower(h), []byte("application/pgp-encrypted")) && bytes.Contains(p, []byte("-----BEGIN PGP")) {
				cipherPart = p
			}
		}
		// Prefer the part that is not the version marker.
		for _, p := range parts {
			payload, _, perr := partPayload(p)
			if perr != nil {
				continue
			}
			trim := bytes.TrimSpace(payload)
			if bytes.HasPrefix(bytes.ToLower(trim), []byte("version:")) && !rnp.EncryptedMessage(trim) {
				continue
			}
			if rnp.EncryptedMessage(trim) {
				cipherPart = p
			}
		}
		payload, _, perr := partPayload(cipherPart)
		if perr != nil {
			return doc, perr
		}
		if !rnp.EncryptedMessage(bytes.TrimSpace(payload)) {
			return doc, fail(ErrMalformed, "encrypted message has no OpenPGP payload")
		}
		doc.cipher = payload
		return doc, nil
	}

	// Parse every sibling first. Adopting the first protected part and then
	// copying a later HTML part or attachment would put uncovered bytes on
	// the signature view.
	type mimePart struct {
		raw   []byte
		child parsed
		att   *Attachment
	}
	var parsedParts []mimePart
	for _, p := range parts {
		child, cerr := parseEMLDepth(p, depth+1, tree, false)
		if cerr != nil {
			if errors.Is(cerr, ErrTooLarge) || partDeclaresStructure(p) {
				return doc, cerr
			}
			payload, mediaType, perr := partPayload(p)
			if perr != nil {
				return doc, perr
			}
			name := "attachment"
			if fh, _, fok := splitHeader(p); fok {
				if h, herr := readMIMEHeader(fh); herr == nil {
					if n := fileName(h, nil); n != "" {
						name = n
					}
				}
			}
			parsedParts = append(parsedParts, mimePart{raw: p, att: &Attachment{Name: name, MediaType: mediaType, Bytes: payload}})
			continue
		}
		parsedParts = append(parsedParts, mimePart{raw: p, child: child})
	}
	nProtected := 0
	uncovered := false
	showForward := false
	for _, part := range parsedParts {
		if part.att != nil {
			uncovered = true
			if plainAttachment(*part.att) {
				showForward = true
			}
			continue
		}
		if protectedCoverage(part.child) && !partIsForward(part.raw) {
			nProtected++
			continue
		}
		if contributesUncovered(part.raw, part.child) {
			uncovered = true
		}
		if outerDisplay(part.child) {
			showForward = true
		}
		for _, at := range part.child.attachments {
			if plainAttachment(at) {
				showForward = true
			}
		}
	}
	// One protected part with nothing beside it keeps a single signed result.
	// Any uncovered sibling stays on the outer layer instead.
	adoptOnly := nProtected == 1 && !uncovered
	for _, part := range parsedParts {
		if part.att != nil {
			doc.attachments = append(doc.attachments, *part.att)
			continue
		}
		if protectedCoverage(part.child) && !partIsForward(part.raw) {
			if adoptOnly {
				adoptProtected(&doc, part.child)
			} else {
				doc.nested = append(doc.nested, nestedMsg{raw: part.raw, subject: part.child.header.Subject})
			}
			continue
		}
		if len(part.child.body) > 0 && len(doc.body) == 0 {
			doc.body = part.child.body
		}
		if len(part.child.html) > 0 && len(doc.html) == 0 {
			doc.html = part.child.html
		}
		doc.attachments = append(doc.attachments, part.child.attachments...)
		doc.nested = append(doc.nested, part.child.nested...)
		if part.child.header.Subject != "" && doc.header.Subject == "" {
			doc.header.Subject = part.child.header.Subject
		}
		if showForward {
			if at, ok := forwardAttachment(part.raw, part.child); ok {
				doc.attachments = append(doc.attachments, at)
			}
		}
	}
	return doc, nil
}

func protectedCoverage(doc parsed) bool {
	return doc.signedEntity != nil || doc.cipher != nil || doc.inlineSign != nil
}

func outerDisplay(doc parsed) bool {
	return len(bytes.TrimSpace(doc.body)) > 0 || len(bytes.TrimSpace(doc.html)) > 0
}

// uncoveredOuter is an ordinary view that must not be dropped when a
// protected attachment is also present. Forwarded messages alone are layers,
// not a third plain wrapper.
func uncoveredOuter(doc parsed) bool {
	if outerDisplay(doc) {
		return true
	}
	for _, at := range doc.attachments {
		if plainAttachment(at) {
			return true
		}
	}
	return false
}

func plainAttachment(at Attachment) bool {
	if strings.EqualFold(at.MediaType, "message/rfc822") {
		return false
	}
	return !strings.HasSuffix(strings.ToLower(at.Name), ".eml")
}

func contributesUncovered(part []byte, child parsed) bool {
	if protectedCoverage(child) && !partIsForward(part) {
		return false
	}
	if partIsForward(part) || len(child.nested) > 0 {
		return true
	}
	if len(bytes.TrimSpace(child.body)) > 0 || len(bytes.TrimSpace(child.html)) > 0 {
		return true
	}
	return len(child.attachments) > 0
}

// forwardAttachment keeps an attached message on the outer view. The nested
// copy is what the layer chooser opens.
func forwardAttachment(part []byte, child parsed) (Attachment, bool) {
	if !partIsForward(part) || len(child.nested) == 0 || len(child.attachments) > 0 {
		return Attachment{}, false
	}
	name := "message.eml"
	mediaType := "message/rfc822"
	if header, _, ok := splitHeader(part); ok {
		if h, err := readMIMEHeader(header); err == nil {
			if mt, params, err := mime.ParseMediaType(h.Get("Content-Type")); err == nil && mt != "" {
				mediaType = mt
				if n := fileName(h, params); n != "" {
					name = n
				}
			}
		}
	}
	return Attachment{
		Name:      name,
		MediaType: mediaType,
		Bytes:     append([]byte(nil), child.nested[0].raw...),
	}, true
}

func adoptProtected(dst *parsed, child parsed) {
	if child.signedEntity != nil && dst.signedEntity == nil {
		dst.signedEntity = child.signedEntity
		dst.sig = child.sig
	}
	if child.cipher != nil && dst.cipher == nil {
		dst.cipher = child.cipher
	}
	if child.inlineSign != nil && dst.inlineSign == nil {
		dst.inlineSign = child.inlineSign
	}
	if len(dst.body) == 0 {
		dst.body = child.body
	}
	if len(dst.html) == 0 {
		dst.html = child.html
	}
	if dst.header.Subject == "" {
		dst.header.Subject = child.header.Subject
	}
	if dst.lossy == "" {
		dst.lossy = child.lossy
	}
	dst.attachments = append(dst.attachments, child.attachments...)
	dst.nested = append(dst.nested, child.nested...)
}

func partIsForward(part []byte) bool {
	header, _, ok := splitHeader(part)
	if !ok {
		return false
	}
	hdr, err := readMIMEHeader(header)
	if err != nil {
		return false
	}
	media, params, err := mime.ParseMediaType(hdr.Get("Content-Type"))
	if err == nil && strings.EqualFold(media, "message/rfc822") {
		return true
	}
	name := ""
	if err == nil {
		name = fileName(hdr, params)
	}
	return strings.HasSuffix(strings.ToLower(name), ".eml")
}

func parseArmorBody(body []byte) parsed {
	var doc parsed
	trim := bytes.TrimSpace(body)
	upper := bytes.ToUpper(trim)
	switch {
	case bytes.Contains(upper, []byte("BEGIN PGP SIGNED MESSAGE")):
		doc.inlineSign = trim
	case bytes.Contains(upper, []byte("BEGIN PGP MESSAGE")):
		doc.cipher = trim
	case bytes.Contains(upper, []byte("BEGIN PGP SIGNATURE")):
		doc.sig = trim
		doc.lossy = "detached signature without the original signed bytes"
	default:
		doc.body = trim
	}
	return doc
}

func partPayload(part []byte) ([]byte, string, error) {
	header, body, ok := splitHeader(part)
	if !ok {
		if looksLikeArmor(part) || looksLikeOpenPGP(part) {
			return bytes.TrimSpace(part), "application/octet-stream", nil
		}
		return part, "application/octet-stream", nil
	}
	hdr, err := readMIMEHeader(header)
	if err != nil {
		return nil, "", fail(ErrMalformed, "MIME part header cannot be read")
	}
	media, _, _ := mime.ParseMediaType(hdr.Get("Content-Type"))
	if media == "" {
		media = "application/octet-stream"
	}
	decoded, _, err := decodeCTE(hdr.Get("Content-Transfer-Encoding"), body)
	if err != nil {
		return nil, "", fail(ErrMalformed, "MIME part cannot be decoded")
	}
	return decoded, strings.ToLower(media), nil
}

func mailHeader(h textproto.MIMEHeader) bool {
	for _, key := range []string{
		"From", "Sender", "Reply-To", "To", "Cc", "Bcc", "Subject", "Date",
		"Message-Id", "MIME-Version", "Content-Type", "Content-Transfer-Encoding",
		"Content-Disposition",
	} {
		if strings.TrimSpace(h.Get(key)) != "" {
			return true
		}
	}
	return false
}

func contentType(h textproto.MIMEHeader) (string, map[string]string, error) {
	raw := strings.TrimSpace(h.Get("Content-Type"))
	if raw == "" {
		return "text/plain", nil, nil
	}
	media, params, err := mime.ParseMediaType(raw)
	if err != nil || media == "" {
		return "", nil, fail(ErrMalformed, "content type cannot be read")
	}
	return strings.ToLower(media), params, nil
}

func multipartProtocol(media string, params map[string]string) error {
	var want string
	switch media {
	case "multipart/signed":
		want = "application/pgp-signature"
	case "multipart/encrypted":
		want = "application/pgp-encrypted"
	default:
		return nil
	}
	if strings.ToLower(strings.TrimSpace(params["protocol"])) != want {
		return fail(ErrMalformed, "multipart protocol is not OpenPGP")
	}
	return nil
}

func partDeclaresStructure(part []byte) bool {
	header, _, ok := splitHeader(part)
	if !ok {
		return false
	}
	hdr, err := readMIMEHeader(header)
	if err != nil {
		return true
	}
	ct := strings.TrimSpace(hdr.Get("Content-Type"))
	if ct != "" {
		media, _, perr := mime.ParseMediaType(ct)
		if perr != nil || media == "" {
			return true
		}
		media = strings.ToLower(media)
		if strings.HasPrefix(media, "multipart/") || strings.HasPrefix(media, "message/") {
			return true
		}
	}
	switch strings.ToLower(strings.TrimSpace(hdr.Get("Content-Transfer-Encoding"))) {
	case "", "7bit", "8bit", "binary", "base64", "quoted-printable":
		return false
	default:
		return true
	}
}

func declaredMIME(b []byte) bool {
	header, _, ok := splitHeader(b)
	if !ok {
		return false
	}
	low := bytes.ToLower(header)
	return bytes.HasPrefix(low, []byte("content-type:")) || bytes.HasPrefix(low, []byte("mime-version:")) ||
		bytes.Contains(low, []byte("\ncontent-type:")) || bytes.Contains(low, []byte("\nmime-version:"))
}

func partBodyLoose(part []byte) []byte {
	_, body, ok := splitHeader(part)
	if !ok {
		return part
	}
	return body
}

func splitHeader(raw []byte) (header, body []byte, ok bool) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i], raw[i+4:], true
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[:i], raw[i+2:], true
	}
	return nil, raw, false
}

func readMIMEHeader(header []byte) (textproto.MIMEHeader, error) {
	var buf bytes.Buffer
	buf.Write(header)
	if bytes.HasSuffix(header, []byte("\r\n")) || bytes.HasSuffix(header, []byte("\n")) {
		buf.WriteString("\r\n")
	} else {
		buf.WriteString("\r\n\r\n")
	}
	// A trailing blank line is required. If header already ended with CRLF,
	// one more CRLF finishes it. The branch above adds one CRLF when the
	// header already has a line ending, which is one short. Add another.
	if !bytes.HasSuffix(buf.Bytes(), []byte("\r\n\r\n")) && !bytes.HasSuffix(buf.Bytes(), []byte("\n\n")) {
		buf.WriteString("\r\n")
	}
	r := textproto.NewReader(bufio.NewReader(&buf))
	return r.ReadMIMEHeader()
}

func headerFromMIME(h textproto.MIMEHeader) Header {
	dec := new(mime.WordDecoder)
	decode := func(s string) string {
		out, err := dec.DecodeHeader(s)
		if err != nil {
			return s
		}
		return out
	}
	return Header{
		From:    decode(h.Get("From")),
		To:      decode(h.Get("To")),
		Date:    h.Get("Date"),
		Subject: decode(h.Get("Subject")),
	}
}

func fileName(h textproto.MIMEHeader, params map[string]string) string {
	if h != nil {
		if _, disp, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil {
			if n := disp["filename"]; n != "" {
				return n
			}
		}
		if _, p, err := mime.ParseMediaType(h.Get("Content-Type")); err == nil {
			if n := p["name"]; n != "" {
				return n
			}
		}
	}
	if params != nil {
		if n := params["name"]; n != "" {
			return n
		}
	}
	return ""
}

func decodeCTE(cte string, body []byte) ([]byte, bool, error) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "", "7bit", "8bit", "binary":
		return body, false, nil
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, body)
		out, err := base64.StdEncoding.DecodeString(string(clean))
		return out, true, err
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		return out, true, err
	default:
		return nil, false, fail(ErrMalformed, "transfer encoding is not supported")
	}
}

func splitMultipart(body []byte, boundary string, tree *mimeTree) ([][]byte, error) {
	_, after, closing, ok := findBoundary(body, boundary, 0)
	if !ok || closing {
		return nil, fail(ErrMalformed, "multipart boundary was not found")
	}
	var parts [][]byte
	for !closing {
		next, nextAfter, nextClose, found := findBoundary(body, boundary, after)
		if !found {
			return nil, fail(ErrMalformed, "multipart boundary does not close")
		}
		end := next
		if end > 0 && body[end-1] == '\n' {
			end--
		}
		if end > 0 && body[end-1] == '\r' {
			end--
		}
		if end < after {
			return nil, fail(ErrMalformed, "multipart part is out of order")
		}
		parts = append(parts, body[after:end])
		if err := tree.addPart(); err != nil {
			return nil, err
		}
		after = nextAfter
		closing = nextClose
	}
	return parts, nil
}

func findBoundary(b []byte, boundary string, from int) (dash, after int, closing, ok bool) {
	marker := []byte("--" + boundary)
	for from <= len(b) {
		rel := bytes.Index(b[from:], marker)
		if rel < 0 {
			return 0, 0, false, false
		}
		i := from + rel
		if i > 0 && b[i-1] != '\n' {
			from = i + 1
			continue
		}
		j := i + len(marker)
		close := false
		if j+1 < len(b) && b[j] == '-' && b[j+1] == '-' {
			close = true
			j += 2
		}
		for j < len(b) && (b[j] == ' ' || b[j] == '\t') {
			j++
		}
		if j < len(b) && b[j] != '\r' && b[j] != '\n' {
			from = i + 1
			continue
		}
		if j < len(b) && b[j] == '\r' {
			j++
		}
		if j < len(b) && b[j] == '\n' {
			j++
		}
		return i, j, close, true
	}
	return 0, 0, false, false
}

func toCRLF(b []byte) []byte {
	out := make([]byte, 0, len(b)+8)
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' && (i == 0 || b[i-1] != '\r') {
			out = append(out, '\r', '\n')
			continue
		}
		out = append(out, b[i])
	}
	return out
}

func looksLikeArmor(b []byte) bool {
	// Only a text leaf that begins with armor. A signature block later in a
	// MIME entity is not the whole message.
	t := bytes.ToUpper(bytes.TrimSpace(b))
	return bytes.HasPrefix(t, []byte("-----BEGIN PGP"))
}

func pgpMessageArmor(b []byte) bool {
	t := bytes.ToUpper(bytes.TrimSpace(b))
	return bytes.HasPrefix(t, []byte("-----BEGIN PGP MESSAGE-----"))
}

func looksLikeOpenPGP(b []byte) bool {
	t := bytes.TrimSpace(b)
	if len(t) == 0 {
		return false
	}
	if bytes.HasPrefix(bytes.ToUpper(t), []byte("-----BEGIN PGP")) {
		return true
	}
	return rnp.EncryptedMessage(t)
}

func onlyDetachedSig(b []byte) bool {
	t := bytes.ToUpper(bytes.TrimSpace(b))
	if bytes.HasPrefix(t, []byte("-----BEGIN PGP SIGNATURE")) {
		return !bytes.Contains(t, []byte("BEGIN PGP MESSAGE")) && !bytes.Contains(t, []byte("BEGIN PGP SIGNED MESSAGE"))
	}
	if len(t) > 0 && t[0]&0x80 != 0 {
		tag := -1
		if t[0]&0x40 != 0 {
			tag = int(t[0] & 0x3f)
		} else {
			tag = int((t[0] & 0x3c) >> 2)
		}
		return tag == 2
	}
	return false
}

func looksLikeSignedMIME(b []byte) bool {
	if onlyDetachedSig(b) {
		return false
	}
	head := b
	if len(head) > 8192 {
		head = head[:8192]
	}
	low := bytes.ToLower(head)
	if !bytes.Contains(low, []byte("multipart/signed")) {
		return false
	}
	return bytes.Contains(bytes.ToLower(b), []byte("application/pgp-signature")) || bytes.Contains(bytes.ToLower(b), []byte("begin pgp signature"))
}

func validText(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	b = bytes.Trim(b, "\x00")
	if !utf8.Valid(b) {
		return b
	}
	return b
}
