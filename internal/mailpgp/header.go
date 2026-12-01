package mailpgp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

const (
	maxTransportHeader = 64 << 10
	maxHeaderLines     = 512
	maxEncodedText     = 8192
	maxHeaderField     = 64 << 10
	// filetimeEpoch is 100-nanosecond ticks between 1601-01-01 and 1970-01-01.
	filetimeEpoch = 11644473600
)

var errWord = errors.New("bad encoded-word")

var headerWord = mime.WordDecoder{CharsetReader: headerCharset}

// headerFromProps reads From, To, Date, and Subject from MAPI properties.
// A usable transport field wins. Each other field falls back on its own.
// Unicode properties win over String8. String8 uses PidTagMessageCodepage
// (0x3FFD) only. PidTagInternetCodepage (0x3FDE) is body and HTML, not headers.
func headerFromProps(props map[string][]byte) Header {
	return headerFromMSG(props, nil)
}

func headerFromMSG(props map[string][]byte, recips []map[string][]byte) Header {
	if len(props) == 0 && len(recips) == 0 {
		return Header{}
	}
	var h Header
	if raw, ok := transportHeaderText(props); ok {
		h = parseTransport(raw)
	}
	return applyOutlook(h, props, recips)
}

func transportHeaderText(props map[string][]byte) (string, bool) {
	if _, ok := props["007D/001F"]; ok {
		// A Unicode transport header is authoritative, even when it cannot be decoded.
		if b := props["007D/001F"]; len(b) > maxTransportHeader*2+2 {
			return "", false
		}
		return utf16Header(props["007D/001F"])
	}
	b, ok := props["007D/001E"]
	if !ok || len(b) > maxTransportHeader+8 {
		return "", false
	}
	cp, ok := propLong(props, "3FFD")
	if !ok {
		return "", false
	}
	return decodeCodePage(cp, b)
}

func propLong(props map[string][]byte, id string) (uint32, bool) {
	b, ok := props[strings.ToUpper(id)+"/0003"]
	if !ok || len(b) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b[:4]), true
}

// mergeFixedProps copies fixed PT_LONG and PT_SYSTIME values out of one
// __properties_version1.0 stream. header is 32 for the root message,
// 24 for an embedded message, and 8 for an attachment or recipient.
// Variable-length properties stay in their __substg1.0 streams.
func mergeFixedProps(dst map[string][]byte, b []byte, header int) {
	if dst == nil || header < 0 || len(b) < header {
		return
	}
	rest := b[header:]
	for len(rest) >= 16 {
		typ := binary.LittleEndian.Uint16(rest[0:2])
		id := binary.LittleEndian.Uint16(rest[2:4])
		switch typ {
		case 0x0003:
			dst[fmt.Sprintf("%04X/0003", id)] = append([]byte(nil), rest[8:12]...)
		case 0x0040:
			dst[fmt.Sprintf("%04X/0040", id)] = append([]byte(nil), rest[8:16]...)
		}
		rest = rest[16:]
	}
}

// utf16Header rejects odd lengths, a big-endian BOM, and unpaired surrogates.
func utf16Header(b []byte) (string, bool) {
	if len(b) == 0 || len(b) > maxTransportHeader*2+2 {
		return "", false
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return "", false
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
	}
	if len(b) == 0 {
		return "", false
	}
	if len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	if len(u) == 0 {
		return "", false
	}
	for i := 0; i < len(u); i++ {
		r := u[i]
		if r >= 0xD800 && r <= 0xDBFF {
			if i+1 >= len(u) || u[i+1] < 0xDC00 || u[i+1] > 0xDFFF {
				return "", false
			}
			i++
			continue
		}
		if r >= 0xDC00 && r <= 0xDFFF {
			return "", false
		}
	}
	return string(utf16.Decode(u)), true
}

func propText(props map[string][]byte, id string) (string, bool) {
	cp, ok := propLong(props, "3FFD")
	return propTextCP(props, id, cp, ok)
}

func propTextCP(props map[string][]byte, id string, cp uint32, cpOK bool) (string, bool) {
	id = strings.ToUpper(id)
	if _, exists := props[id+"/001F"]; exists {
		s, ok := unicodeProp(props, id)
		return s, ok
	}
	b, ok := props[id+"/001E"]
	if !ok || !cpOK {
		return "", false
	}
	s, ok := decodeCodePage(cp, b)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) {
		return "", false
	}
	return s, true
}

func unicodeProp(props map[string][]byte, id string) (string, bool) {
	b, ok := props[strings.ToUpper(id)+"/001F"]
	if !ok {
		return "", false
	}
	s, ok := utf16Header(b)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) {
		return "", false
	}
	return s, true
}

func applyOutlook(h Header, props map[string][]byte, recips []map[string][]byte) Header {
	if needsFallback(h.Fields.Subject, "subject") {
		if s, ok := propText(props, "0037"); ok {
			h.Subject = s
			h.Fields.Subject = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		}
	}
	if needsFallback(h.Fields.From, "from") {
		if s, origin, ok := outlookFrom(props); ok {
			h.From = s
			h.Fields.From = HeaderField{Value: s, Origin: origin}
		} else {
			h.From = ""
			h.Fields.From = HeaderField{}
		}
	}
	if needsFallback(h.Fields.To, "to") {
		if s, ok := formatRecipients(recips, props); ok {
			h.To = s
			h.Fields.To = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		} else if s, ok := propText(props, "0E04"); ok {
			h.To = s
			h.Fields.To = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		} else {
			h.To = ""
			h.Fields.To = HeaderField{}
		}
	}
	if needsFallback(h.Fields.Date, "date") {
		if s, ok := formatSubmitTime(props); ok {
			h.Date = s
			h.Fields.Date = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		} else {
			h.Date = ""
			h.Fields.Date = HeaderField{}
		}
	}
	return h
}

// outlookFrom prefers the nominal sender (sent-representing). The actual
// sender is a separate source and must not be presented as that From.
// An Exchange DN is never an SMTP address.
func outlookFrom(props map[string][]byte) (string, HeaderOrigin, bool) {
	if s, ok := mailboxOf(props, "0042", "0064", "0065", "5D02"); ok {
		return s, HeaderOriginOutlook, true
	}
	if s, ok := mailboxOf(props, "0C1A", "0C1E", "0C1F", "5D01"); ok {
		return s, HeaderOriginSender, true
	}
	return "", "", false
}

func mailboxOf(props map[string][]byte, nameID, typeID, emailID, smtpID string) (string, bool) {
	name, _ := propText(props, nameID)
	addrType, _ := propText(props, typeID)
	email, _ := propText(props, emailID)
	smtp, _ := propText(props, smtpID)
	return formatPerson(name, smtpAddress(addrType, email, smtp))
}

func formatRecipients(recips []map[string][]byte, msg map[string][]byte) (string, bool) {
	if len(recips) == 0 {
		return "", false
	}
	cp, cpOK := propLong(msg, "3FFD")
	var parts []string
	for _, r := range recips {
		typ, ok := propLong(r, "0C15")
		if !ok || typ != 1 {
			continue
		}
		name, _ := propTextCP(r, "3001", cp, cpOK)
		addrType, _ := propTextCP(r, "3002", cp, cpOK)
		email, _ := propTextCP(r, "3003", cp, cpOK)
		smtp, _ := propTextCP(r, "39FE", cp, cpOK)
		s, ok := formatPerson(name, smtpAddress(addrType, email, smtp))
		if !ok {
			continue
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, ", "), true
}

func formatPerson(name, email string) (string, bool) {
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	if name == "" && email == "" {
		return "", false
	}
	return formatMailbox(name, email, false), true
}

func smtpAddress(addrType, email, smtp string) string {
	smtp = strings.TrimSpace(smtp)
	email = strings.TrimSpace(email)
	if isExchange(addrType) {
		if validSMTP(smtp) {
			return smtp
		}
		return ""
	}
	if validSMTP(smtp) {
		return smtp
	}
	if validSMTP(email) {
		return email
	}
	return ""
}

func isExchange(addrType string) bool {
	return strings.EqualFold(strings.TrimSpace(addrType), "EX")
}

func validSMTP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t/\\") || !strings.Contains(s, "@") {
		return false
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return false
	}
	return true
}

func formatMailbox(name, email string, keepQuotes bool) string {
	if email == "" {
		return name
	}
	if name == "" {
		return email
	}
	if keepQuotes || needsQuote(name) {
		return quoteMailbox(name) + " <" + email + ">"
	}
	return name + " <" + email + ">"
}

func needsQuote(name string) bool {
	return strings.ContainsAny(name, "()<>[]:;@\\,\"")
}

func quoteMailbox(name string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range name {
		if r == '\\' || r == '"' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

func formatSubmitTime(props map[string][]byte) (string, bool) {
	b, ok := props["0039/0040"]
	if !ok || len(b) < 8 {
		return "", false
	}
	ticks := binary.LittleEndian.Uint64(b[:8])
	if ticks == 0 {
		return "", false
	}
	const ticksPerSec = 10000000
	sec := ticks / ticksPerSec
	if sec > 1<<63-1 {
		return "", false
	}
	frac := ticks % ticksPerSec
	t := time.Unix(int64(sec)-filetimeEpoch, int64(frac)*100).UTC()
	if t.Year() < 1980 || t.Year() > 2200 {
		return "", false
	}
	if t.Second() == 0 && t.Nanosecond() == 0 {
		return t.Format("2006-01-02 15:04 UTC"), true
	}
	return t.Format("2006-01-02 15:04:05 UTC"), true
}

func needsFallback(f HeaderField, kind string) bool {
	switch kind {
	case "date":
		if strings.TrimSpace(f.Value) == "" {
			return true
		}
		_, err := mail.ParseDate(f.Value)
		return err != nil
	case "from", "to":
		return !validAddressList(f.Value)
	default:
		if strings.TrimSpace(f.Value) == "" {
			return true
		}
		if !f.Damaged {
			return false
		}
		return !hasReadable(f.Value)
	}
}

func validAddressList(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	list, err := mail.ParseAddressList(s)
	if err != nil || len(list) == 0 {
		return false
	}
	for _, a := range list {
		if !validSMTP(a.Address) {
			return false
		}
	}
	return true
}

func hasReadable(s string) bool {
	var b strings.Builder
	i := 0
	for i < len(s) {
		rel := strings.Index(s[i:], "=?")
		if rel < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + rel
		end, _, ok := scanWord(s, start)
		if !ok {
			b.WriteString(s[i : start+2])
			i = start + 2
			continue
		}
		b.WriteString(s[i:start])
		i = end
	}
	for _, r := range b.String() {
		if r == utf8.RuneError || unicode.IsSpace(r) {
			continue
		}
		return true
	}
	return false
}

func parseTransport(raw string) Header {
	if len(raw) > maxTransportHeader {
		return Header{}
	}
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	n := 0
	for _, line := range lines {
		if line == "" {
			break
		}
		n++
		if n > maxHeaderLines {
			return Header{}
		}
	}
	type pair struct{ k, v string }
	var fields []pair
	var curK, curV string
	have := false
	flush := func() {
		if !have {
			return
		}
		fields = append(fields, pair{curK, curV})
		have = false
	}
	for _, line := range lines {
		if line == "" {
			flush()
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && have {
			curV += line
			continue
		}
		flush()
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" || strings.ContainsAny(k, " \t") {
			continue
		}
		curK, curV, have = k, v, true
	}
	flush()
	var h Header
	seen := map[string]bool{}
	for _, f := range fields {
		if seen[f.k] {
			continue
		}
		switch f.k {
		case "from", "to", "date", "subject":
			seen[f.k] = true
			h.setField(f.k, decodeField(f.v, f.k))
		}
	}
	return h
}

func (h *Header) setField(kind string, f HeaderField) {
	if strings.TrimSpace(f.Value) == "" && !f.Damaged {
		return
	}
	switch kind {
	case "from":
		h.From, h.Fields.From = f.Value, f
	case "to":
		h.To, h.Fields.To = f.Value, f
	case "date":
		h.Date, h.Fields.Date = f.Value, f
	case "subject":
		h.Subject, h.Fields.Subject = f.Value, f
	}
}

func decodeField(v, kind string) HeaderField {
	v = strings.TrimSpace(v)
	if len(v) > maxHeaderField {
		return HeaderField{Damaged: true, Origin: HeaderOriginMessage}
	}
	var out string
	var damaged bool
	switch kind {
	case "from", "to":
		out, damaged = decodeAddressList(v)
	case "date":
		out, damaged = decodeWords(v)
		if _, err := mail.ParseDate(strings.TrimSpace(out)); err != nil {
			damaged = true
		}
	default:
		if strings.Contains(v, "=?") {
			out, damaged = decodeWords(v)
		} else {
			out = v
			damaged = !utf8.ValidString(out)
		}
	}
	out = strings.TrimSpace(out)
	if out == "" && !damaged {
		return HeaderField{}
	}
	if out != "" && !utf8.ValidString(out) {
		damaged = true
	}
	return HeaderField{Value: out, Origin: HeaderOriginMessage, Damaged: damaged}
}

func decodeAddressList(s string) (string, bool) {
	// Decode display names while the address structure is still intact.
	// Decoding first would expose a comma or angle brackets inside a name
	// and make net/mail split or reject a legitimate SMTP address.
	list, err := (&mail.AddressParser{WordDecoder: &headerWord}).ParseList(s)
	if err != nil || len(list) == 0 {
		return s, true
	}
	damaged := false
	parts := make([]string, 0, len(list))
	rest := s
	for _, a := range list {
		if a == nil || !validSMTP(a.Address) {
			return s, true
		}
		rawName, next := rawDisplayName(rest, a.Address)
		rest = next
		name, keep, dmg := decodedDisplayName(rawName, a.Name)
		if dmg {
			damaged = true
		}
		parts = append(parts, formatMailbox(name, a.Address, keep))
	}
	return strings.Join(parts, ", "), damaged
}

func rawDisplayName(rest, addr string) (string, string) {
	rest = strings.TrimSpace(rest)
	rest = strings.TrimPrefix(rest, ",")
	rest = strings.TrimSpace(rest)
	needle := "<" + addr + ">"
	if i := strings.Index(rest, needle); i >= 0 {
		return strings.TrimSpace(rest[:i]), strings.TrimSpace(rest[i+len(needle):])
	}
	if i := strings.Index(rest, addr); i >= 0 {
		return strings.TrimSpace(rest[:i]), strings.TrimSpace(rest[i+len(addr):])
	}
	return "", rest
}

func decodedDisplayName(raw, parsed string) (string, bool, bool) {
	raw = strings.TrimSpace(raw)
	quoted := len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"'
	// A quoted encoded-word is not decoded by AddressParser.
	if quoted && strings.Contains(raw, "=?") {
		name, damaged := decodeWords(raw[1 : len(raw)-1])
		return strings.TrimSpace(name), true, damaged
	}
	if strings.Contains(parsed, "=?") {
		name, damaged := decodeWords(parsed)
		return strings.TrimSpace(name), quoted, damaged
	}
	if strings.ContainsRune(parsed, '\uFFFD') && strings.Contains(raw, "=?") {
		name, damaged := decodeWords(raw)
		if damaged || !strings.ContainsRune(name, '\uFFFD') {
			return strings.TrimSpace(name), quoted, true
		}
	}
	return parsed, quoted, false
}

func decodeWords(s string) (string, bool) {
	if !strings.Contains(s, "=?") {
		return s, !utf8.ValidString(s)
	}
	var b strings.Builder
	damaged := false
	i := 0
	between := false
	for i < len(s) {
		rel := strings.Index(s[i:], "=?")
		if rel < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + rel
		end, fail, ok := scanWord(s, start)
		if !ok {
			b.WriteString(s[i : start+2])
			i = start + 2
			between = false
			continue
		}
		word := s[start:end]
		if fail {
			damaged = true
			if start > i {
				b.WriteString(s[i:start])
			}
			b.WriteString(word)
			i = end
			between = false
			continue
		}
		text, err := decodeOne(word)
		if err != nil {
			damaged = true
			if start > i {
				b.WriteString(s[i:start])
			}
			b.WriteString(word)
			i = end
			between = false
			continue
		}
		if start > i {
			gap := s[i:start]
			if !(between && onlyWSP(gap)) {
				b.WriteString(gap)
			}
		}
		b.WriteString(text)
		i = end
		between = true
	}
	out := b.String()
	if !utf8.ValidString(out) {
		damaged = true
	}
	return out, damaged
}

func scanWord(s string, i int) (end int, fail, ok bool) {
	if i < 0 || i+2 > len(s) || s[i:i+2] != "=?" {
		return 0, false, false
	}
	rest := s[i+2:]
	q1 := strings.IndexByte(rest, '?')
	if q1 <= 0 || q1 > 40 || !charsetToken(rest[:q1]) {
		return 0, false, false
	}
	rest = rest[q1+1:]
	if len(rest) < 2 || rest[1] != '?' {
		return 0, false, false
	}
	switch rest[0] {
	case 'B', 'b', 'Q', 'q':
	default:
		return 0, false, false
	}
	rest = rest[2:]
	q2 := strings.Index(rest, "?=")
	if q2 < 0 || strings.ContainsAny(rest[:q2], " \t\r\n") {
		return 0, false, false
	}
	end = i + 2 + q1 + 1 + 2 + q2 + 2
	if q2 > maxEncodedText {
		return end, true, true
	}
	return end, false, true
}

func charsetToken(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.' || c == ':':
		default:
			return false
		}
	}
	return true
}

func onlyWSP(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return false
		}
	}
	return true
}

func decodeOne(word string) (string, error) {
	cs, text, ok := splitEncoded(word)
	if !ok || len(text) > maxEncodedText {
		return "", errWord
	}
	s, err := headerWord.Decode(word)
	if err != nil || !utf8.ValidString(s) {
		return "", errWord
	}
	if (strings.EqualFold(cs, "us-ascii") || strings.EqualFold(cs, "ascii")) && strings.ContainsRune(s, '\uFFFD') {
		return "", errWord
	}
	return s, nil
}

func splitEncoded(word string) (charset, text string, ok bool) {
	if len(word) < 8 || !strings.HasPrefix(word, "=?") || !strings.HasSuffix(word, "?=") {
		return "", "", false
	}
	inner := word[2 : len(word)-2]
	charset, rest, ok := strings.Cut(inner, "?")
	if !ok || charset == "" {
		return "", "", false
	}
	enc, text, ok := strings.Cut(rest, "?")
	if !ok || len(enc) != 1 {
		return "", "", false
	}
	switch enc[0] {
	case 'B', 'b', 'Q', 'q':
	default:
		return "", "", false
	}
	return charset, text, true
}

func headerCharset(charset string, input io.Reader) (io.Reader, error) {
	raw, err := io.ReadAll(io.LimitReader(input, maxEncodedText+1))
	if err != nil || len(raw) > maxEncodedText {
		return nil, errWord
	}
	switch strings.ToLower(charset) {
	case "utf-8", "utf8":
		if !utf8.Valid(raw) {
			return nil, errWord
		}
		return bytes.NewReader(raw), nil
	case "us-ascii", "ascii":
		for _, c := range raw {
			if c >= 0x80 {
				return nil, errWord
			}
		}
		return bytes.NewReader(raw), nil
	case "iso-8859-1", "latin1", "latin-1":
		var b strings.Builder
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
		return strings.NewReader(b.String()), nil
	}
	enc, ok := charsetEnc(charset)
	if !ok {
		return nil, errWord
	}
	s, err := decodeEnc(enc, raw)
	if err != nil {
		return nil, err
	}
	return strings.NewReader(s), nil
}

func charsetEnc(charset string) (encoding.Encoding, bool) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "windows-1252", "cp1252":
		return charmap.Windows1252, true
	case "iso-2022-jp":
		return japanese.ISO2022JP, true
	case "euc-jp":
		return japanese.EUCJP, true
	case "shift_jis", "shift-jis":
		return japanese.ShiftJIS, true
	case "gb2312", "gbk":
		return simplifiedchinese.GBK, true
	case "gb18030":
		return simplifiedchinese.GB18030, true
	case "big5":
		return traditionalchinese.Big5, true
	case "euc-kr":
		return korean.EUCKR, true
	default:
		return nil, false
	}
}

func decodeEnc(enc encoding.Encoding, content []byte) (string, error) {
	out, err := enc.NewDecoder().Bytes(content)
	if err != nil || bytes.Contains(out, []byte{0xEF, 0xBF, 0xBD}) || !utf8.Valid(out) {
		return "", errWord
	}
	return string(out), nil
}

func decodeCodePage(cp uint32, b []byte) (string, bool) {
	b = bytes.TrimRight(b, "\x00")
	switch cp {
	case 65001:
		b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
		if !utf8.Valid(b) {
			return "", false
		}
		return string(b), true
	case 1200:
		return utf16Header(b)
	case 20127:
		for _, c := range b {
			if c >= 0x80 {
				return "", false
			}
		}
		return string(b), true
	default:
		enc, ok := codePageEnc(cp)
		if !ok {
			return "", false
		}
		s, err := decodeEnc(enc, b)
		if err != nil {
			return "", false
		}
		return s, true
	}
}

func codePageEnc(cp uint32) (encoding.Encoding, bool) {
	switch cp {
	case 932:
		return japanese.ShiftJIS, true
	case 936:
		return simplifiedchinese.GBK, true
	case 950:
		return traditionalchinese.Big5, true
	case 949:
		return korean.EUCKR, true
	case 50220, 50221, 50222:
		return japanese.ISO2022JP, true
	case 1252:
		return charmap.Windows1252, true
	case 28591:
		return charmap.ISO8859_1, true
	case 51932:
		return japanese.EUCJP, true
	case 54936:
		return simplifiedchinese.GB18030, true
	default:
		return nil, false
	}
}

// mergeHeader fills empty destination fields from src.
// A sender-only value does not block a real header from the signed or
// transport layer. fromSigned marks an undamaged message field covered
// only when src was parsed from this layer's signed entity.
// Outlook, sender, and outer values stay uncovered.
func mergeHeader(dst, src Header, fromSigned bool) Header {
	dst.From, dst.Fields.From = mergeOne(dst.From, dst.Fields.From, src.From, src.Fields.From, fromSigned)
	dst.To, dst.Fields.To = mergeOne(dst.To, dst.Fields.To, src.To, src.Fields.To, fromSigned)
	dst.Date, dst.Fields.Date = mergeOne(dst.Date, dst.Fields.Date, src.Date, src.Fields.Date, fromSigned)
	dst.Subject, dst.Fields.Subject = mergeOne(dst.Subject, dst.Fields.Subject, src.Subject, src.Fields.Subject, fromSigned)
	return dst
}

func mergeOne(dstV string, dstF HeaderField, srcV string, srcF HeaderField, fromSigned bool) (string, HeaderField) {
	if strings.TrimSpace(dstV) != "" && dstF.Origin != HeaderOriginSender {
		if dstF.Value == "" {
			dstF.Value = dstV
			if dstF.Origin == "" {
				dstF.Origin = HeaderOriginMessage
			}
		}
		return dstV, dstF
	}
	if strings.TrimSpace(srcV) == "" {
		return dstV, dstF
	}
	f := srcF
	if f.Value == "" {
		f.Value = srcV
	}
	if fromSigned && f.Origin != HeaderOriginOuter && f.Origin != HeaderOriginOutlook && f.Origin != HeaderOriginSender && !f.Damaged {
		f.Covered = true
		if f.Origin == "" {
			f.Origin = HeaderOriginMessage
		}
	}
	return f.Value, f
}

func copySubjectIfEmpty(dst *Header, src Header) {
	if dst == nil || strings.TrimSpace(dst.Subject) != "" || strings.TrimSpace(src.Subject) == "" {
		return
	}
	f := src.Fields.Subject
	if f.Value == "" {
		f.Value = src.Subject
	}
	dst.Subject = src.Subject
	dst.Fields.Subject = f
}
