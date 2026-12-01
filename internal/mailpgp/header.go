package mailpgp

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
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
)

var errWord = errors.New("bad encoded-word")

// headerFromProps reads From, To, Date, and Subject from MAPI properties.
// Transport headers are unfolded and decoded. Each missing or unusable field
// falls back on its own to an explicit Unicode property. String8 is converted
// only with the declared code page. Sender is never From.
func headerFromProps(props map[string][]byte) Header {
	if len(props) == 0 {
		return Header{}
	}
	var h Header
	if raw, ok := transportHeaderText(props); ok {
		h = parseTransport(raw)
	}
	return applyOutlook(h, props)
}

func transportHeaderText(props map[string][]byte) (string, bool) {
	if b, ok := props["007D/001F"]; ok {
		// A Unicode transport header is authoritative. String8 is not a second guess.
		if len(b) > maxTransportHeader*2+2 {
			return "", false
		}
		return utf16Header(b)
	}
	b, ok := props["007D/001E"]
	if !ok || len(b) > maxTransportHeader+8 {
		return "", false
	}
	b = bytes.TrimRight(b, "\x00")
	cp, ok := propLong(props, "3FDE")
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

func applyOutlook(h Header, props map[string][]byte) Header {
	if needsFallback(h.Fields.Subject, false) {
		if s, ok := unicodeProp(props, "0037"); ok {
			h.Subject = s
			h.Fields.Subject = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		}
	}
	if needsFallback(h.Fields.From, true) {
		if s, ok := outlookFrom(props); ok {
			h.From = s
			h.Fields.From = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		}
	}
	if needsFallback(h.Fields.To, true) {
		if s, ok := unicodeProp(props, "0E04"); ok {
			h.To = s
			h.Fields.To = HeaderField{Value: s, Origin: HeaderOriginOutlook}
		}
	}
	return h
}

// outlookFrom uses sent-representing name and address. PidTagSenderName is not From.
func outlookFrom(props map[string][]byte) (string, bool) {
	name, _ := unicodeProp(props, "0042")
	email, _ := unicodeProp(props, "0065")
	name = strings.TrimSpace(name)
	email = strings.TrimSpace(email)
	switch {
	case name != "" && email != "":
		if strings.Contains(name, "<") && strings.Contains(name, ">") {
			return name, true
		}
		if strings.Contains(email, "<") {
			return strings.TrimSpace(name + " " + email), true
		}
		return name + " <" + email + ">", true
	case email != "":
		return email, true
	case name != "":
		return name, true
	default:
		return "", false
	}
}

func needsFallback(f HeaderField, keepAddress bool) bool {
	if strings.TrimSpace(f.Value) == "" {
		return true
	}
	if !f.Damaged {
		return false
	}
	if keepAddress && strings.Contains(f.Value, "<") && strings.Contains(f.Value, ">") {
		return false
	}
	return !hasReadable(f.Value)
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
			continue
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
			continue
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
	var b strings.Builder
	var outside strings.Builder
	damaged := false
	flush := func() {
		if outside.Len() == 0 {
			return
		}
		out, dmg := decodeWords(outside.String())
		if dmg {
			damaged = true
		}
		b.WriteString(out)
		outside.Reset()
	}
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes {
			outside.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			outside.WriteByte(c)
			inQuotes = true
			continue
		}
		if c == '<' {
			flush()
			j := strings.IndexByte(s[i:], '>')
			if j < 0 {
				outside.WriteString(s[i:])
				break
			}
			addr := s[i : i+j+1]
			b.WriteString(addr)
			if !utf8.ValidString(addr) {
				damaged = true
			}
			i += j
			continue
		}
		outside.WriteByte(c)
	}
	flush()
	return b.String(), damaged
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
	if len(word) < 8 || !strings.HasPrefix(word, "=?") || !strings.HasSuffix(word, "?=") {
		return "", errWord
	}
	inner := word[2 : len(word)-2]
	charset, rest, ok := strings.Cut(inner, "?")
	if !ok || charset == "" {
		return "", errWord
	}
	enc, text, ok := strings.Cut(rest, "?")
	if !ok || len(enc) != 1 {
		return "", errWord
	}
	var raw []byte
	var err error
	switch enc[0] {
	case 'B', 'b':
		raw, err = decodeB(text)
	case 'Q', 'q':
		raw, err = decodeQ(text)
	default:
		return "", errWord
	}
	if err != nil {
		return "", err
	}
	return convertCharset(charset, raw)
}

func decodeB(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	switch len(s) % 4 {
	case 1:
		return nil, errWord
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errWord
	}
	return out, nil
}

func decodeQ(s string) ([]byte, error) {
	dec := make([]byte, len(s))
	n := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '_':
			dec[n] = ' '
		case c == '=':
			if i+2 >= len(s) {
				return nil, errWord
			}
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if !ok1 || !ok2 {
				return nil, errWord
			}
			dec[n] = hi<<4 | lo
			i += 2
		case c >= ' ' && c <= '~':
			dec[n] = c
		default:
			return nil, errWord
		}
		n++
	}
	return dec[:n], nil
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}

func convertCharset(charset string, content []byte) (string, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8":
		if !utf8.Valid(content) {
			return "", errWord
		}
		return string(content), nil
	case "us-ascii", "ascii":
		for _, c := range content {
			if c >= 0x80 {
				return "", errWord
			}
		}
		return string(content), nil
	case "iso-8859-1", "latin1", "latin-1":
		var b strings.Builder
		for _, c := range content {
			b.WriteRune(rune(c))
		}
		return b.String(), nil
	case "windows-1252", "cp1252":
		return decodeEnc(charmap.Windows1252, content)
	case "iso-2022-jp":
		return decodeEnc(japanese.ISO2022JP, content)
	case "euc-jp":
		return decodeEnc(japanese.EUCJP, content)
	case "shift_jis", "shift-jis":
		return decodeEnc(japanese.ShiftJIS, content)
	case "gb2312", "gbk":
		// gb2312 has no separate decoder here. GBK is the explicit superset table.
		return decodeEnc(simplifiedchinese.GBK, content)
	case "gb18030":
		return decodeEnc(simplifiedchinese.GB18030, content)
	case "big5":
		return decodeEnc(traditionalchinese.Big5, content)
	case "euc-kr":
		return decodeEnc(korean.EUCKR, content)
	default:
		return "", errWord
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
// fromSigned marks an undamaged message field covered only when src was parsed
// from this layer's signed entity. Outlook and outer values stay uncovered.
func mergeHeader(dst, src Header, fromSigned bool) Header {
	dst.From, dst.Fields.From = mergeOne(dst.From, dst.Fields.From, src.From, src.Fields.From, fromSigned)
	dst.To, dst.Fields.To = mergeOne(dst.To, dst.Fields.To, src.To, src.Fields.To, fromSigned)
	dst.Date, dst.Fields.Date = mergeOne(dst.Date, dst.Fields.Date, src.Date, src.Fields.Date, fromSigned)
	dst.Subject, dst.Fields.Subject = mergeOne(dst.Subject, dst.Fields.Subject, src.Subject, src.Fields.Subject, fromSigned)
	return dst
}

func mergeOne(dstV string, dstF HeaderField, srcV string, srcF HeaderField, fromSigned bool) (string, HeaderField) {
	if strings.TrimSpace(dstV) != "" {
		if dstF.Value == "" {
			dstF.Value = dstV
			if dstF.Origin == "" {
				dstF.Origin = HeaderOriginMessage
			}
		}
		return dstV, dstF
	}
	if strings.TrimSpace(srcV) == "" {
		return "", HeaderField{}
	}
	f := srcF
	if f.Value == "" {
		f.Value = srcV
	}
	if fromSigned && f.Origin != HeaderOriginOuter && f.Origin != HeaderOriginOutlook && !f.Damaged {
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
