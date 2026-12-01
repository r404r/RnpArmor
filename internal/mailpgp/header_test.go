package mailpgp

import (
	"bytes"
	"context"
	"encoding/base64"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/r404r/RnpArmor/internal/rnp"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func wordB(charset, text string) string {
	return "=?" + charset + "?B?" + b64(text) + "?="
}

func encBytes(t *testing.T, enc encoding.Encoding, s string) []byte {
	t.Helper()
	b, err := enc.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return b
}

func mustParseEML(t *testing.T, raw string) parsed {
	t.Helper()
	doc, err := parseEML([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func mustParseMSG(t *testing.T, raw []byte) parsed {
	t.Helper()
	doc, err := parseMSG(raw, &jobLimit{})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func cfbBytes(t *testing.T, build func(*cfbTree)) []byte {
	t.Helper()
	tree := newCFB()
	build(tree)
	b, err := encodeCFB(tree.ents)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHeaderFoldedWordsAndCharsets(t *testing.T) {
	folded := "From: " + wordB("utf-8", "中文") + " <keep@example.com>\r\n" +
		"To: Bob <bob@example.com>\r\n" +
		"Date: Mon, 1 Dec 2026 00:00:00 +0000\r\n" +
		"Subject: " + wordB("utf-8", "中") + "\r\n" +
		" =?utf-8?Q?=E6=96=87?=\r\n" +
		"\r\nbody\r\n"
	doc := mustParseEML(t, folded)
	if doc.header.Subject != "中文" || doc.header.Fields.Subject.Damaged || doc.header.Fields.Subject.Covered {
		t.Fatalf("eml subject %+v", doc.header.Fields.Subject)
	}
	if doc.header.From != "中文 <keep@example.com>" || doc.header.Fields.From.Origin != HeaderOriginMessage {
		t.Fatalf("eml from %q %+v", doc.header.From, doc.header.Fields.From)
	}
	if doc.header.Date != "Mon, 1 Dec 2026 00:00:00 +0000" {
		t.Fatalf("date %q", doc.header.Date)
	}
	msg := mustParseMSG(t, cfbBytes(t, func(tree *cfbTree) {
		tree.add(0, "__substg1.0_007D001F", 2, utf16Prop(folded))
		tree.add(0, "__substg1.0_0037001F", 2, utf16Prop("should-not-win"))
		tree.add(0, "__substg1.0_0C1A001F", 2, utf16Prop("QA Sender"))
	}))
	if msg.header.Subject != "中文" || msg.header.Fields.Subject.Origin != HeaderOriginMessage || msg.header.Fields.Subject.Covered {
		t.Fatalf("msg subject %+v", msg.header)
	}
	if strings.Contains(msg.header.From, "QA Sender") || msg.header.From != "中文 <keep@example.com>" {
		t.Fatalf("msg from %q", msg.header.From)
	}

	rawUTF := "Subject: 中文\r\nFrom: Ann <a@b.c>\r\n\r\n"
	if got := mustParseEML(t, rawUTF).header; got.Subject != "中文" || got.Fields.Subject.Damaged {
		t.Fatalf("raw utf-8 %+v", got.Fields.Subject)
	}

	sj := encBytes(t, japanese.ShiftJIS, "日本語")
	mixed := "Subject: " + wordB("utf-8", "中文") + " =?shift_jis?B?" + base64.StdEncoding.EncodeToString(sj) + "?=\r\n\r\n"
	if got := mustParseEML(t, mixed).header.Subject; got != "中文日本語" {
		t.Fatalf("mixed %q", got)
	}
	jp := "Subject: =?iso-2022-jp?B?" + base64.StdEncoding.EncodeToString(encBytes(t, japanese.ISO2022JP, "日本語")) + "?=\r\n\r\n"
	if got := mustParseEML(t, jp).header.Subject; got != "日本語" {
		t.Fatalf("iso-2022-jp %q", got)
	}
	gb := "Subject: =?gb2312?B?" + base64.StdEncoding.EncodeToString(encBytes(t, simplifiedchinese.GBK, "中文")) + "?=\r\n\r\n"
	if got := mustParseEML(t, gb).header.Subject; got != "中文" {
		t.Fatalf("gb2312 %q", got)
	}
	big := "Subject: =?big5?B?" + base64.StdEncoding.EncodeToString(encBytes(t, traditionalchinese.Big5, "中文")) + "?=\r\n\r\n"
	if got := mustParseEML(t, big).header.Subject; got != "中文" {
		t.Fatalf("big5 %q", got)
	}
	kr := "Subject: =?euc-kr?B?" + base64.StdEncoding.EncodeToString(encBytes(t, korean.EUCKR, "한글")) + "?=\r\n\r\n"
	if got := mustParseEML(t, kr).header.Subject; got != "한글" {
		t.Fatalf("euc-kr %q", got)
	}
	if got := mustParseEML(t, "Subject: =?utf-8?Q?a_b?=\r\n\r\n").header.Subject; got != "a b" {
		t.Fatalf("q space %q", got)
	}
	quoted := "From: \"=?utf-8?B?" + b64("中文") + "?=\" <a@b.c>\r\n\r\n"
	if got := mustParseEML(t, quoted).header.From; got != "\"中文\" <a@b.c>" {
		t.Fatalf("quoted %q", got)
	}
	held := "From: " + wordB("utf-8", "中") + " <=?utf-8?B?" + b64("ABC") + "?=@x.test>\r\n\r\n"
	got := mustParseEML(t, held).header.From
	if got != "中 <=?utf-8?B?"+b64("ABC")+"?=@x.test>" {
		t.Fatalf("addr changed %q", got)
	}
	fffd := "Subject: " + wordB("utf-8", "\uFFFD") + "\r\n\r\n"
	if h := mustParseEML(t, fffd).header; h.Subject != "\uFFFD" || h.Fields.Subject.Damaged {
		t.Fatalf("legal replacement %+v %q", h.Fields.Subject, h.Subject)
	}
}

func TestEncodedDisplayNameKeepsSMTP(t *testing.T) {
	check := func(name, encoded string) {
		t.Helper()
		got := decodeField(encoded+" <support@example.test>", "from")
		if got.Damaged || got.Origin != HeaderOriginMessage || got.Covered {
			t.Fatalf("%s damaged %+v", name, got)
		}
		list, err := mail.ParseAddressList(got.Value)
		if err != nil || len(list) != 1 || list[0].Address != "support@example.test" || list[0].Name != name {
			t.Fatalf("%s parsed %v value %q list %#v", name, err, got.Value, list)
		}
	}
	check("上海, 窓口", mime.BEncoding.Encode("UTF-8", "上海, 窓口"))
	check("サポート <窓口>", mime.BEncoding.Encode("UTF-8", "サポート <窓口>"))

	raw := "From: " + mime.BEncoding.Encode("UTF-8", "上海, 窓口") + " <support@example.test>\r\n" +
		"To: " + mime.BEncoding.Encode("UTF-8", "サポート <窓口>") + " <support@example.test>\r\n"
	msg := headerFromProps(map[string][]byte{
		"007D/001F": utf16Prop(raw),
		"0C1A/001F": utf16Prop("Wrong Sender"),
		"5D01/001F": utf16Prop("wrong@example.test"),
		"0042/001F": utf16Prop("Wrong Nominal"),
		"0065/001F": utf16Prop("nominal-wrong@example.test"),
	})
	if msg.Fields.From.Damaged || msg.Fields.From.Origin != HeaderOriginMessage || strings.Contains(msg.From, "Wrong") || strings.Contains(msg.From, "wrong@") {
		t.Fatalf("msg dropped the address %+v", msg)
	}
	from, err := mail.ParseAddress(msg.From)
	if err != nil || from.Address != "support@example.test" || from.Name != "上海, 窓口" {
		t.Fatalf("msg from %q %v", msg.From, err)
	}
	to, err := mail.ParseAddress(msg.To)
	if err != nil || to.Address != "support@example.test" || to.Name != "サポート <窓口>" {
		t.Fatalf("msg to %q %v", msg.To, err)
	}
}

func TestHeaderDamagedFieldStaysLocal(t *testing.T) {
	raw := "From: " + wordB("utf-8", "中文") + " <keep@example.com>\r\n" +
		"Subject: Hello =?utf-8?B?!!!!?=\r\n" +
		"To: =?no-such?B?" + b64("ZZ") + "?=\r\n\r\n"
	h := mustParseEML(t, raw).header
	if h.From != "中文 <keep@example.com>" || h.Fields.From.Damaged {
		t.Fatalf("from %+v", h)
	}
	if h.Subject != "Hello =?utf-8?B?!!!!?=" || !h.Fields.Subject.Damaged || h.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("mixed subject %+v %q", h.Fields.Subject, h.Subject)
	}
	if !h.Fields.To.Damaged || h.To == "" || strings.ContainsRune(h.To, '\uFFFD') {
		t.Fatalf("unknown charset %+v %q", h.Fields.To, h.To)
	}
	ascii := mustParseEML(t, "Subject: =?us-ascii?Q?=80?=\r\n\r\n").header
	if !ascii.Fields.Subject.Damaged || strings.ContainsRune(ascii.Subject, '\uFFFD') || ascii.Subject != "=?us-ascii?Q?=80?=" {
		t.Fatalf("us-ascii %+v %q", ascii.Fields.Subject, ascii.Subject)
	}
	latin := mustParseEML(t, "Subject: =?iso-8859-1?Q?=E9?=\r\n\r\n").header
	if latin.Subject != "é" || latin.Fields.Subject.Damaged {
		t.Fatalf("latin1 %q %+v", latin.Subject, latin.Fields.Subject)
	}
	bad := "Subject: \xff\xff\r\nFrom: Ann <a@b.c>\r\n\r\n"
	inv := mustParseEML(t, bad).header
	if inv.Subject != "\xff\xff" || !inv.Fields.Subject.Damaged || bytes.Contains([]byte(inv.Subject), []byte{0xEF, 0xBF, 0xBD}) {
		t.Fatalf("invalid utf-8 %q %+v", inv.Subject, inv.Fields.Subject)
	}
	if inv.From != "Ann <a@b.c>" {
		t.Fatalf("neighbor from %q", inv.From)
	}
	longText := strings.Repeat("A", maxEncodedText+8)
	longWord := "Subject: =?utf-8?B?" + longText + "?=\r\n\r\n"
	longH := mustParseEML(t, longWord).header
	if !longH.Fields.Subject.Damaged || longH.Subject != "=?utf-8?B?"+longText+"?=" {
		t.Fatalf("long word %+v", longH.Fields.Subject)
	}
}

func TestMSGOutlookFallback(t *testing.T) {
	plain := mustParseMSG(t, cfbBytes(t, func(tree *cfbTree) {
		tree.add(0, "__substg1.0_0037001F", 2, utf16Prop("件名"))
		tree.add(0, "__substg1.0_0042001F", 2, utf16Prop("Alice"))
		tree.add(0, "__substg1.0_0065001F", 2, utf16Prop("alice@test.example"))
		tree.add(0, "__substg1.0_0C1A001F", 2, utf16Prop("QA Sender"))
		tree.add(0, "__substg1.0_0C1F001F", 2, utf16Prop("sender@test.example"))
		tree.add(0, "__substg1.0_0E04001F", 2, utf16Prop("Bob"))
		tree.add(0, "__substg1.0_00390040", 2, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	}))
	h := plain.header
	if h.Subject != "件名" || h.Fields.Subject.Origin != HeaderOriginOutlook || h.Fields.Subject.Covered {
		t.Fatalf("fallback subject %+v", h)
	}
	if h.From != "Alice <alice@test.example>" || strings.Contains(h.From, "QA Sender") || strings.Contains(h.From, "sender@") {
		t.Fatalf("from %q", h.From)
	}
	if h.To != "Bob" || h.Fields.To.Origin != HeaderOriginOutlook || h.Date != "" {
		t.Fatalf("to %q date %q", h.To, h.Date)
	}

	onlySender := headerFromProps(map[string][]byte{
		"0C1A/001F": utf16Prop("QA Sender"),
		"0C1F/001F": utf16Prop("sender@test.example"),
		"0037/001F": utf16Prop("only-subject"),
		"0039/0040": {1, 2, 3, 4, 5, 6, 7, 8},
	})
	if onlySender.From != "QA Sender <sender@test.example>" || onlySender.Fields.From.Origin != HeaderOriginSender || onlySender.Fields.From.Covered {
		t.Fatalf("sender source %+v", onlySender.Fields.From)
	}
	if onlySender.Date != "" || onlySender.Subject != "only-subject" || onlySender.Fields.Subject.Origin != HeaderOriginOutlook {
		t.Fatalf("sender or filetime used %+v", onlySender)
	}
	nominal := headerFromProps(map[string][]byte{
		"0042/001F": utf16Prop("Nominal"),
		"0064/001F": utf16Prop("EX"),
		"0065/001F": utf16Prop("/o=QA/ou=Lab/cn=Recipients/cn=Nominal"),
		"5D02/001F": utf16Prop("nominal@example.test"),
		"0C1A/001F": utf16Prop("Actual"),
		"5D01/001F": utf16Prop("actual@example.test"),
	})
	if nominal.From != "Nominal <nominal@example.test>" || nominal.Fields.From.Origin != HeaderOriginOutlook || nominal.Fields.From.Covered || strings.Contains(nominal.From, "/o=") || strings.Contains(nominal.From, "actual@") {
		t.Fatalf("nominal from %+v", nominal)
	}
	emailOnly := headerFromProps(map[string][]byte{"0065/001F": utf16Prop("alice@test.example")})
	if emailOnly.From != "alice@test.example" {
		t.Fatalf("email only %q", emailOnly.From)
	}

	damaged := "Subject: =?utf-8?B?!!!!?=\r\nFrom: " + wordB("utf-8", "中文") + " <keep@example.com>\r\n"
	got := headerFromProps(map[string][]byte{
		"007D/001F": utf16Prop(damaged),
		"0037/001F": utf16Prop("回退"),
		"0042/001F": utf16Prop("Not From"),
		"0C1A/001F": utf16Prop("QA Sender"),
	})
	if got.Subject != "回退" || got.Fields.Subject.Origin != HeaderOriginOutlook || got.Fields.Subject.Covered {
		t.Fatalf("damaged subject %+v", got)
	}
	if got.From != "中文 <keep@example.com>" || got.Fields.From.Origin != HeaderOriginMessage || got.Fields.From.Damaged {
		t.Fatalf("good from replaced %+v", got)
	}
	mixed := headerFromProps(map[string][]byte{
		"007D/001F": utf16Prop("Subject: Hello =?utf-8?B?!!!!?=\r\n"),
		"0037/001F": utf16Prop("Other"),
	})
	if mixed.Subject != "Hello =?utf-8?B?!!!!?=" || !mixed.Fields.Subject.Damaged || mixed.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("readable damaged %+v %q", mixed.Fields.Subject, mixed.Subject)
	}

	sj := append([]byte("Subject: "), encBytes(t, japanese.ShiftJIS, "日本語")...)
	sj = append(sj, "\r\nFrom: a@b.c\r\n"...)
	page := mustParseMSG(t, cfbBytes(t, func(tree *cfbTree) {
		tree.add(0, "__substg1.0_007D001E", 2, sj)
		tree.add(0, "__substg1.0_3FFD0003", 2, u32prop(932))
		tree.add(0, "__substg1.0_0037001F", 2, utf16Prop("回退"))
	}))
	if page.header.Subject != "日本語" || page.header.Fields.Subject.Origin != HeaderOriginMessage || page.header.From != "a@b.c" {
		t.Fatalf("cp932 %+v", page.header)
	}
	noPage := headerFromProps(map[string][]byte{
		"007D/001E": append([]byte(nil), sj...),
		"0037/001F": utf16Prop("回退"),
	})
	if noPage.Subject != "回退" || noPage.Fields.Subject.Origin != HeaderOriginOutlook {
		t.Fatalf("missing page %+v", noPage)
	}
	unknown := headerFromProps(map[string][]byte{
		"007D/001E": append([]byte(nil), sj...),
		"3FFD/0003": u32prop(99999),
		"0037/001F": utf16Prop("回退"),
	})
	if unknown.Subject != "回退" || strings.Contains(unknown.Subject, "日本語") {
		t.Fatalf("unknown page %+v", unknown)
	}
	euro := headerFromProps(map[string][]byte{
		"007D/001E": []byte("Subject: caf\x80\r\n"),
		"3FFD/0003": u32prop(1252),
	})
	if euro.Subject != "caf€" || euro.Fields.Subject.Damaged {
		t.Fatalf("cp1252 %q %+v", euro.Subject, euro.Fields.Subject)
	}
	asciiPage := headerFromProps(map[string][]byte{
		"007D/001E": []byte("Subject: caf\x80\r\n"),
		"3FFD/0003": u32prop(20127),
		"0037/001F": utf16Prop("回退"),
	})
	if asciiPage.Subject != "回退" {
		t.Fatalf("ascii page guessed %q", asciiPage.Subject)
	}

	prefer := headerFromProps(map[string][]byte{
		"007D/001F": utf16Prop("Subject: Hello\r\n"),
		"007D/001E": []byte("Subject: Other\r\n"),
		"3FFD/0003": u32prop(65001),
	})
	if prefer.Subject != "Hello" {
		t.Fatalf("001F lost %q", prefer.Subject)
	}
	odd := headerFromProps(map[string][]byte{
		"007D/001F": {0x48, 0x00, 0x69},
		"007D/001E": []byte("Subject: Other\r\n"),
		"3FFD/0003": u32prop(65001),
		"0037/001F": utf16Prop("Fallback"),
	})
	if odd.Subject != "Fallback" || odd.Fields.Subject.Origin != HeaderOriginOutlook {
		t.Fatalf("damaged 001F used string8 %q %+v", odd.Subject, odd.Fields.Subject)
	}
	surrogate := headerFromProps(map[string][]byte{
		"0037/001F": []byte{0x00, 0xD8, 0x00, 0x00},
		"0C1A/001F": utf16Prop("QA Sender"),
	})
	if surrogate.Subject != "" || surrogate.From != "QA Sender" || surrogate.Fields.From.Origin != HeaderOriginSender || surrogate.Fields.From.Covered {
		t.Fatalf("bad unicode accepted %+v", surrogate)
	}
	pageIgnored := headerFromProps(map[string][]byte{
		"007D/001E": append([]byte(nil), sj...),
		"3FDE/0003": u32prop(932),
		"0037/001F": utf16Prop("回退"),
	})
	if pageIgnored.Subject != "回退" || strings.Contains(pageIgnored.Subject, "日本語") {
		t.Fatalf("3FDE decoded a header %+v", pageIgnored)
	}

	huge := "Subject: " + strings.Repeat("A", maxTransportHeader+32) + "\r\n"
	capped := headerFromProps(map[string][]byte{
		"007D/001F": utf16Prop(huge),
		"0037/001F": utf16Prop("Fallback"),
	})
	if capped.Subject != "Fallback" || capped.Fields.Subject.Origin != HeaderOriginOutlook {
		t.Fatalf("cap %+v %q", capped.Fields.Subject, capped.Subject)
	}
	var many strings.Builder
	for i := 0; i < maxHeaderLines+10; i++ {
		many.WriteString("X-Ignore: a\n")
	}
	many.WriteString("Subject: Keep\n")
	lines := headerFromProps(map[string][]byte{
		"007D/001F": utf16Prop(many.String()),
		"0037/001F": utf16Prop("Fallback"),
	})
	if lines.Subject != "Fallback" {
		t.Fatalf("line cap %q", lines.Subject)
	}
}

func TestSignedHeaderCoverageIsPerField(t *testing.T) {
	part := "Content-Type: text/plain; charset=utf-8\r\nSubject: " + wordB("utf-8", "日本") + "\r\n =?utf-8?B?" + b64("語") + "?=\r\nFrom: Inner <i@test.example>\r\n\r\nbody-cjk\r\n"
	wrap := func(subject string) string {
		head := "From: Outer <o@test.example>\r\nTo: T <t@test.example>\r\n"
		if subject != "" {
			head += "Subject: " + subject + "\r\n"
		}
		return head + "MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=SG\r\n\r\n" +
			"--SG\r\n" + part + "\r\n--SG\r\nContent-Type: application/pgp-signature\r\n\r\nnot-a-signature\r\n--SG--\r\n"
	}
	inner := mustParseEML(t, wrap(""))
	if !bytes.Equal(inner.signedEntity, []byte(part)) {
		t.Fatalf("signed bytes changed\n got %q", inner.signedEntity)
	}
	if inner.header.Subject != "日本語" || !inner.header.Fields.Subject.Covered || inner.header.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("covered subject %+v", inner.header)
	}
	if inner.header.From != "Outer <o@test.example>" || inner.header.Fields.From.Covered {
		t.Fatalf("outer from inherited coverage %+v", inner.header)
	}
	outer := mustParseEML(t, wrap("outer-subject"))
	if outer.header.Subject != "outer-subject" || outer.header.Fields.Subject.Covered || outer.header.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("outer subject %+v", outer.header.Fields.Subject)
	}
	if !bytes.Contains(outer.signedEntity, []byte("=?utf-8?B?")) || bytes.Contains(outer.signedEntity, []byte("日本語")) {
		t.Fatal("decoder rewrote the signed entity")
	}
	msg := mustParseMSG(t, msgSigned([]byte(wrap("")), "outer-subject"))
	if msg.header.Subject != "outer-subject" || msg.header.Fields.Subject.Covered || msg.header.Fields.Subject.Origin != HeaderOriginOutlook {
		t.Fatalf("msg outer %+v", msg.header)
	}
	if !bytes.Contains(msg.signedEntity, []byte("=?utf-8?B?")) {
		t.Fatal("msg lost signed encoded-words")
	}
	adopted := mustParseMSG(t, msgSigned([]byte(wrap("")), ""))
	if adopted.header.Subject != "日本語" || !adopted.header.Fields.Subject.Covered {
		t.Fatalf("adopted %+v", adopted.header)
	}
	if adopted.header.Fields.From.Covered || adopted.header.From != "Outer <o@test.example>" {
		t.Fatalf("adopted from %+v", adopted.header)
	}
}

func TestFillHeaderDoesNotInheritCoverage(t *testing.T) {
	dst := Header{Subject: "inner"}
	dst.Fields.Subject = HeaderField{Value: "inner", Origin: HeaderOriginMessage, Covered: true}
	src := Header{Subject: "outer", From: "O <o@x>"}
	src.Fields.Subject = HeaderField{Value: "outer", Origin: HeaderOriginOutlook, Covered: true}
	src.Fields.From = HeaderField{Value: "O <o@x>", Origin: HeaderOriginOutlook, Covered: true}
	fillHeader(&dst, src)
	if dst.Subject != "inner" || !dst.Fields.Subject.Covered || dst.Fields.Subject.Origin != HeaderOriginMessage {
		t.Fatalf("inner subject lost %+v", dst)
	}
	if dst.From != "O <o@x>" || dst.Fields.From.Origin != HeaderOriginOuter || dst.Fields.From.Covered {
		t.Fatalf("backfill %+v", dst.Fields.From)
	}
	raw, err := marshalResult(Result{Header: dst})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"Subject":"inner"`)) || !bytes.Contains(raw, []byte(`"covered":true`)) || !bytes.Contains(raw, []byte(`"origin":"outer"`)) || !bytes.Contains(raw, []byte(`"covered":false`)) {
		t.Fatalf("wire %s", raw)
	}
	back, err := unmarshalResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Header.Subject != "inner" || !back.Header.Fields.Subject.Covered || back.Header.Fields.From.Origin != HeaderOriginOuter || back.Header.Fields.From.Covered {
		t.Fatalf("round trip %+v", back.Header)
	}
	if !utf8.Valid(raw) {
		t.Fatal("wire is not utf-8")
	}
}

func TestSignedCJKHeaderStillVerifies(t *testing.T) {
	lib := libPath(t)
	ctx := context.Background()
	sess, err := rnp.OpenOptionalPass(lib, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	key, err := sess.GenerateKeyWithSpec(ctx, rnp.KeyGenRequest{UserID: "Hdr <hdr@test.example>", Unprotected: true})
	if err != nil {
		t.Fatal(err)
	}
	part := "Content-Type: text/plain; charset=utf-8\r\nSubject: " + wordB("utf-8", "日本") + "\r\n =?utf-8?B?" + b64("語") + "?=\r\nFrom: Inner <i@test.example>\r\n\r\nbody-cjk\r\n"
	sig, err := sess.SignText(ctx, part, key.Fingerprint, rnp.SignModeDetached, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(subject string) []byte {
		head := "From: Outer <o@test.example>\r\nTo: T <t@test.example>\r\n"
		if subject != "" {
			head += "Subject: " + subject + "\r\n"
		}
		return []byte(head + "MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=SG\r\n\r\n" +
			"--SG\r\n" + part + "\r\n--SG\r\nContent-Type: application/pgp-signature\r\n\r\n" + sig + "\r\n--SG--\r\n")
	}
	dir := t.TempDir()
	if err := sess.SaveTo(ctx, dir); err != nil {
		t.Fatal(err)
	}
	check := func(name string, raw []byte, subject string, covered bool, origin HeaderOrigin) {
		t.Helper()
		res, err := Process(ctx, Request{Path: writeFile(t, name, raw), Workspace: dir, LibraryPath: lib}, Callbacks{})
		if err != nil || !sigStatus(res, SignatureValid) || !bytes.Contains(res.PlainText, []byte("body-cjk")) {
			t.Fatalf("%s %v sig %+v body %q header %+v", name, err, res.Signatures, res.PlainText, res.Header)
		}
		if res.Header.Subject != subject || res.Header.Fields.Subject.Covered != covered || res.Header.Fields.Subject.Origin != origin {
			t.Fatalf("%s subject %+v", name, res.Header)
		}
		if res.Header.Fields.From.Covered || !strings.Contains(res.Header.From, "o@test.example") {
			t.Fatalf("%s from %+v", name, res.Header)
		}
		res.Clear()
	}
	check("inner.eml", wrap(""), "日本語", true, HeaderOriginMessage)
	check("outer.eml", wrap("outer-subject"), "outer-subject", false, HeaderOriginMessage)
	check("outer.msg", msgSigned(wrap(""), "outer-subject"), "outer-subject", false, HeaderOriginOutlook)
	check("inner.msg", msgSigned(wrap(""), ""), "日本語", true, HeaderOriginMessage)
}
