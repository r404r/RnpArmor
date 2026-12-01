package mailpgp

import (
	"encoding/binary"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
)

type oxMsg struct {
	cfb    *cfbTree
	parent int
	props  []byte
}

func newOxRoot() *oxMsg {
	return &oxMsg{cfb: newCFB(), parent: 0, props: make([]byte, 32)}
}

func (o *oxMsg) property(tag uint32, value uint64) {
	var entry [16]byte
	binary.LittleEndian.PutUint32(entry[0:4], tag)
	binary.LittleEndian.PutUint32(entry[4:8], 6)
	binary.LittleEndian.PutUint64(entry[8:16], value)
	o.props = append(o.props, entry[:]...)
}

func (o *oxMsg) stream(id, typ uint16, data []byte) {
	tag := uint32(id)<<16 | uint32(typ)
	o.cfb.add(o.parent, fmt.Sprintf("__substg1.0_%08X", tag), 2, data)
	size := len(data)
	switch typ {
	case 0x001F:
		size += 2
	case 0x001E:
		size++
	}
	o.property(tag, uint64(size))
}

func (o *oxMsg) text(id uint16, value string) {
	o.stream(id, 0x001F, utf16Prop(value))
}

func (o *oxMsg) ansi(t *testing.T, id uint16, enc encoding.Encoding, value string) {
	t.Helper()
	data, err := enc.NewEncoder().Bytes([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	o.stream(id, 0x001E, append(data, 0))
}

func (o *oxMsg) child(kind string, seq int) *oxMsg {
	id := o.cfb.add(o.parent, fmt.Sprintf("__%s_version1.0_#%08X", kind, seq), 1, nil)
	return &oxMsg{cfb: o.cfb, parent: id, props: make([]byte, 8)}
}

func (o *oxMsg) recipient(seq int, name, addr string, recipientType uint64) {
	child := o.child("recip", seq)
	child.text(0x3001, name)
	child.text(0x3002, "SMTP")
	child.text(0x3003, addr)
	child.text(0x39FE, addr)
	child.property(0x0C150003, recipientType)
	child.finish()
}

func (o *oxMsg) finish() {
	o.cfb.add(o.parent, "__properties_version1.0", 2, o.props)
}

func (o *oxMsg) bytes(t *testing.T) []byte {
	t.Helper()
	o.finish()
	b, err := encodeCFB(o.cfb.ents)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantHeader(t *testing.T, h Header, from, to, date, subject string, fromOrigin HeaderOrigin) {
	t.Helper()
	if h.From != from || h.Fields.From.Origin != fromOrigin || h.Fields.From.Covered {
		t.Fatalf("from %q origin %q covered %v", h.From, h.Fields.From.Origin, h.Fields.From.Covered)
	}
	if h.To != to || h.Fields.To.Covered || (to != "" && h.Fields.To.Origin == "") {
		t.Fatalf("to %q %+v", h.To, h.Fields.To)
	}
	if h.Date != date || h.Fields.Date.Covered || (date != "" && h.Fields.Date.Origin == "") {
		t.Fatalf("date %q %+v", h.Date, h.Fields.Date)
	}
	if h.Subject != subject || h.Fields.Subject.Covered || (subject != "" && h.Fields.Subject.Origin == "") {
		t.Fatalf("subject %q %+v", h.Subject, h.Fields.Subject)
	}
	if strings.ContainsRune(h.From+h.To+h.Date+h.Subject, '\uFFFD') {
		t.Fatalf("replacement character in %+v", h)
	}
	if !utf8.ValidString(h.From + h.To + h.Date + h.Subject) {
		t.Fatal("header is not utf-8")
	}
}

func assertMatrix(t *testing.T, name string, h Header) {
	t.Helper()
	switch name {
	case "H01":
		wantHeader(t, h,
			"上海测试窓口 <folded-from@example.test>",
			"收件方 <first@example.test>, 第二受信者 <second@example.test>",
			"Tue, 01 Dec 2026 08:15:00 +0800",
			"中文项目と日本語",
			HeaderOriginMessage)
		if h.Fields.Subject.Origin != HeaderOriginMessage || strings.Contains(h.Subject, "DO NOT") {
			t.Fatalf("h01 subject %+v", h.Fields.Subject)
		}
	case "H02":
		wantHeader(t, h,
			"测试窓口 <unicode-from@example.test>",
			"\"甲, 通知\" <unicode-one@example.test>, 乙 <unicode-two@example.test>",
			"",
			"中文 原生日本語 🌱",
			HeaderOriginSender)
		if strings.Contains(h.From, "/o=") || strings.Contains(h.To, "抄送") || h.To == "甲; 乙" || h.Fields.To.Origin != HeaderOriginOutlook {
			t.Fatalf("h02 address policy %+v", h)
		}
	case "H03":
		wantHeader(t, h, "山田窓口 <cp932@example.test>", "", "", "日本語の通知", HeaderOriginSender)
		if h.Fields.Subject.Origin != HeaderOriginOutlook {
			t.Fatalf("h03 subject %+v", h.Fields.Subject)
		}
	case "H04":
		wantHeader(t, h, "上海测试 <cp936@example.test>", "", "", "中文项目通知", HeaderOriginSender)
	case "H05":
		wantHeader(t, h,
			"Fallback Sender <mapi-fallback@example.test>",
			"\"Transport, Recipient\" <transport-to@example.test>",
			"2026-12-01 00:20 UTC",
			"Transport subject lives",
			HeaderOriginSender)
		if h.Fields.Subject.Origin != HeaderOriginMessage || h.Fields.To.Origin != HeaderOriginMessage || h.Fields.Date.Origin != HeaderOriginOutlook {
			t.Fatalf("h05 origins %+v", h.Fields)
		}
		if strings.Contains(h.From, "after-blank") || strings.Contains(h.To, "Wrong") || strings.Contains(h.Subject, "DO NOT") {
			t.Fatalf("h05 leaked %+v", h)
		}
	case "H06":
		wantHeader(t, h, "Unresolved Exchange User", "", "", "Known title survives bad addresses", HeaderOriginSender)
		if strings.Contains(h.From, "/o=") || strings.Contains(h.From, "@") || strings.Contains(h.To, "jane") || strings.Contains(h.From, "bad@") {
			t.Fatalf("h06 presented an invalid address %+v", h)
		}
	case "H07":
		wantHeader(t, h, "\"Valid, Sender\" <valid@example.test>", "", "", "有效の主題", HeaderOriginMessage)
		if h.Fields.Subject.Origin != HeaderOriginOutlook {
			t.Fatalf("h07 subject %+v", h.Fields.Subject)
		}
	default:
		t.Fatalf("unknown matrix row %s", name)
	}
}

func matrixMsgs(t *testing.T) map[string][]byte {
	t.Helper()
	q := func(value string) string { return mime.QEncoding.Encode("UTF-8", value) }
	b := func(value string) string { return mime.BEncoding.Encode("UTF-8", value) }
	out := map[string][]byte{}

	folded := newOxRoot()
	folded.text(0x0037, "DO NOT DISPLAY: root subject fallback")
	folded.text(0x007D, "Subject: "+b("中文项目")+"\r\n\t"+q("と日本語")+"\r\n"+
		"From: "+q("上海测试")+"\r\n "+b("窓口")+" <folded-from@example.test>\r\n"+
		"To: "+b("收件方")+" <first@example.test>,\r\n\t"+q("第二受信者")+" <second@example.test>\r\n"+
		"Date: Tue, 01 Dec 2026 08:15:00 +0800\r\n\r\n")
	out["H01"] = folded.bytes(t)

	unicode := newOxRoot()
	unicode.text(0x0037, "中文 原生日本語 🌱")
	unicode.text(0x0C1A, "测试窓口")
	unicode.text(0x0C1E, "EX")
	unicode.text(0x0C1F, "/o=QA/ou=Lab/cn=Recipients/cn=LegacyDirectoryEntry")
	unicode.text(0x5D01, "unicode-from@example.test")
	unicode.text(0x0E04, "甲; 乙")
	unicode.recipient(0, "甲, 通知", "unicode-one@example.test", 1)
	unicode.recipient(1, "乙", "unicode-two@example.test", 1)
	unicode.recipient(2, "抄送", "unicode-cc@example.test", 2)
	out["H02"] = unicode.bytes(t)

	for _, tc := range []struct {
		id, subject, from, address string
		page                       uint64
		enc                        encoding.Encoding
	}{
		{"H03", "日本語の通知", "山田窓口", "cp932@example.test", 932, japanese.ShiftJIS},
		{"H04", "中文项目通知", "上海测试", "cp936@example.test", 936, simplifiedchinese.GBK},
	} {
		doc := newOxRoot()
		doc.property(0x3FFD0003, tc.page)
		doc.ansi(t, 0x0037, tc.enc, tc.subject)
		doc.ansi(t, 0x0C1A, tc.enc, tc.from)
		doc.ansi(t, 0x0C1E, tc.enc, "SMTP")
		doc.ansi(t, 0x0C1F, tc.enc, tc.address)
		out[tc.id] = doc.bytes(t)
	}

	mixed := newOxRoot()
	mixed.text(0x007D, "Subject: Transport subject lives\r\n"+
		"From: <bad@@example.test>\r\nTo: \"Transport, Recipient\" <transport-to@example.test>\r\n"+
		"Date: this is not a date\r\n\r\nFrom: after-blank@example.test\r\n")
	mixed.text(0x0037, "DO NOT DISPLAY: fallback subject")
	mixed.text(0x0C1A, "Fallback Sender")
	mixed.text(0x5D01, "mapi-fallback@example.test")
	mixed.recipient(0, "Wrong Recipient Source", "wrong-source@example.test", 1)
	submit := time.Date(2026, 12, 1, 0, 20, 0, 0, time.UTC)
	mixed.property(0x00390040, uint64(submit.Unix()+filetimeEpoch)*10_000_000)
	out["H05"] = mixed.bytes(t)

	noAddress := newOxRoot()
	noAddress.text(0x007D, "From: Invalid <bad@@example.test>\r\nTo: jane at example.test\r\n\r\n")
	noAddress.text(0x0037, "Known title survives bad addresses")
	noAddress.text(0x0C1A, "Unresolved Exchange User")
	noAddress.text(0x0C1E, "EX")
	noAddress.text(0x0C1F, "/o=QA/ou=Lab/cn=Recipients/cn=Unresolved")
	out["H06"] = noAddress.bytes(t)

	badSubject := newOxRoot()
	badSubject.text(0x007D, "Subject: =?UTF-8?B?@@@?=\r\nFrom: \"Valid, Sender\" <valid@example.test>\r\n\r\n")
	badSubject.text(0x0037, "有效の主題")
	out["H07"] = badSubject.bytes(t)
	return out
}

func TestOutlookHeaderMatrix(t *testing.T) {
	for name, raw := range matrixMsgs(t) {
		t.Run(name, func(t *testing.T) {
			assertMatrix(t, name, mustParseMSG(t, raw).header)
		})
	}
}

func TestOutlookQAGeneratorFiles(t *testing.T) {
	dir := os.Getenv("RNPARMOR_QA_OUTLOOK_DIR")
	if dir == "" {
		t.Skip("set RNPARMOR_QA_OUTLOOK_DIR to generated Outlook QA fixtures")
	}
	files := map[string]string{
		"H01": "H01-folded-bq.msg",
		"H02": "H02-mapi-unicode.msg",
		"H03": "H03-string8-cp932.msg",
		"H04": "H04-string8-cp936.msg",
		"H05": "H05-malformed-field-fallback.msg",
		"H06": "H06-no-valid-address.msg",
		"H07": "H07-broken-encoded-word.msg",
	}
	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil {
				t.Fatal(err)
			}
			assertMatrix(t, name, mustParseMSG(t, raw).header)
		})
	}
	raw, err := os.ReadFile(filepath.Join(dir, "H08-signed-preserved.msg"))
	if err != nil {
		t.Fatal(err)
	}
	outer := mustParseMSG(t, raw).header
	if outer.Subject != "Outer subject A" || outer.Fields.Subject.Covered || outer.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("h08 outer subject %+v", outer.Fields.Subject)
	}
	if outer.From != "QA Outer <outer@example.test>" || outer.Fields.From.Covered || outer.Fields.From.Origin != HeaderOriginMessage {
		t.Fatalf("h08 outer from %+v %q", outer.Fields.From, outer.From)
	}
	if outer.To != "outer-to@example.test" || outer.Fields.To.Covered {
		t.Fatalf("h08 outer to %+v %q", outer.Fields.To, outer.To)
	}
}

func TestPropertyStreamHeaderSizes(t *testing.T) {
	var entry [16]byte
	binary.LittleEndian.PutUint32(entry[0:4], 0x3FFD0003)
	binary.LittleEndian.PutUint64(entry[8:16], 936)
	for _, header := range []int{32, 24, 8} {
		props := map[string][]byte{}
		mergeFixedProps(props, append(make([]byte, header), entry[:]...), header)
		cp, ok := propLong(props, "3FFD")
		if !ok || cp != 936 {
			t.Fatalf("header %d cp %d ok %v", header, cp, ok)
		}
	}
	props := map[string][]byte{}
	mergeFixedProps(props, append(make([]byte, 24), entry[:]...), 32)
	if _, ok := propLong(props, "3FFD"); ok {
		t.Fatal("embedded 24-byte header was read as a root header")
	}

	sj := encBytes(t, japanese.ShiftJIS, "埋め込み")
	doc := newOxRoot()
	st := doc.cfb.add(0, "__attach_version1.0_#00000000", 1, nil)
	doc.cfb.add(st, "__substg1.0_37050003", 2, u32prop(5))
	emb := &oxMsg{cfb: doc.cfb, parent: doc.cfb.add(st, "__substg1.0_3701000D", 1, nil), props: make([]byte, 24)}
	emb.property(0x3FFD0003, 932)
	emb.ansi(t, 0x0037, japanese.ShiftJIS, "埋め込み")
	emb.text(0x1000, "inner-body")
	emb.finish()
	doc.finish()
	raw, err := encodeCFB(doc.cfb.ents)
	if err != nil {
		t.Fatal(err)
	}
	parsed := mustParseMSG(t, raw)
	if len(parsed.nested) != 1 || parsed.nested[0].subject != "埋め込み" {
		t.Fatalf("embedded subject %+v bytes %d", parsed.nested, len(sj))
	}
}

func TestSenderYieldsToSignedFrom(t *testing.T) {
	part := "Content-Type: text/plain; charset=utf-8\r\nSubject: signed-subject\r\nFrom: Signed <signed@example.test>\r\n\r\nbody\r\n"
	wrap := "From: Outer <outer@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=SG\r\n\r\n" +
		"--SG\r\n" + part + "\r\n--SG\r\nContent-Type: application/pgp-signature\r\n\r\nnot-a-signature\r\n--SG--\r\n"
	raw := cfbBytes(t, func(tree *cfbTree) {
		tree.add(0, "__substg1.0_0C1A001F", 2, utf16Prop("Proxy Sender"))
		tree.add(0, "__substg1.0_5D01001F", 2, utf16Prop("proxy@example.test"))
		st := tree.add(0, "__attach_version1.0_#00000000", 1, nil)
		tree.add(st, "__substg1.0_37010102", 2, []byte(wrap))
		tree.add(st, "__substg1.0_3707001F", 2, utf16Prop("message.eml"))
		tree.add(st, "__substg1.0_37050003", 2, u32prop(1))
	})
	h := mustParseMSG(t, raw).header
	if h.From != "Outer <outer@example.test>" || h.Fields.From.Origin == HeaderOriginSender || h.Fields.From.Covered || strings.Contains(h.From, "proxy@") {
		t.Fatalf("sender hid the message from %+v", h)
	}
	if h.Subject != "signed-subject" || !h.Fields.Subject.Covered || h.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("signed subject %+v", h.Fields.Subject)
	}

	bare := cfbBytes(t, func(tree *cfbTree) {
		tree.add(0, "__substg1.0_0C1A001F", 2, utf16Prop("Proxy Sender"))
		tree.add(0, "__substg1.0_0C1E001F", 2, utf16Prop("EX"))
		tree.add(0, "__substg1.0_0C1F001F", 2, utf16Prop("/o=QA/cn=Proxy"))
		tree.add(0, "__substg1.0_5D01001F", 2, utf16Prop("proxy@example.test"))
		tree.add(0, "__substg1.0_1000001F", 2, utf16Prop("body"))
	})
	only := mustParseMSG(t, bare).header
	if only.From != "Proxy Sender <proxy@example.test>" || only.Fields.From.Origin != HeaderOriginSender || only.Fields.From.Covered || strings.Contains(only.From, "/o=") {
		t.Fatalf("bare sender %+v", only)
	}
}
