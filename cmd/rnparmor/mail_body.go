package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/r404r/RnpArmor/internal/mailpgp"
	"golang.org/x/net/html"
)

const mailPageBytes = 8 << 10

type mailBody struct {
	plain     [][]byte
	formatted [][]mailTextSpan
	htmlError bool
}

func (b *mailBody) clear() {
	for _, page := range b.plain {
		clear(page)
	}
	for _, page := range b.formatted {
		for _, span := range page {
			clear(span.text)
		}
	}
	*b = mailBody{}
}

type mailTextStyle struct {
	bold, italic, heading bool
}

type mailTextSpan struct {
	text []byte
	mailTextStyle
}

func prepareMailBody(ctx context.Context, result *mailpgp.Result) mailBody {
	var body mailBody
	if ctx.Err() != nil {
		return body
	}
	plain := result.PlainText
	result.PlainText = nil
	for len(plain) > 0 {
		i := mailPageEnd(plain, mailPageBytes)
		if i < len(plain) {
			if line := bytes.LastIndexByte(plain[:i], '\n'); line >= i/2 {
				i = line + 1
			}
		}
		body.plain = append(body.plain, plain[:i:i])
		plain = plain[i:]
	}
	if len(result.HTML) > 0 {
		formatted, err := formatMailHTML(ctx, result.HTML)
		body.formatted, body.htmlError = formatted, err != nil
	}
	return body
}

func mailPageEnd(text []byte, limit int) int {
	i := min(limit, len(text))
	for i > 0 && i < len(text) && !utf8.RuneStart(text[i]) {
		i--
	}
	if i == 0 {
		return min(limit, len(text))
	}
	return i
}

type mailFormattedPages struct {
	pages [][]mailTextSpan
	page  []mailTextSpan
	size  int
}

func (p *mailFormattedPages) add(text []byte, style mailTextStyle) {
	for len(text) > 0 {
		if mailPageBytes-p.size < utf8.UTFMax {
			p.finishPage()
		}
		n := mailPageEnd(text, mailPageBytes-p.size)
		if last := len(p.page) - 1; last >= 0 && p.page[last].mailTextStyle == style {
			p.page[last].text = append(p.page[last].text, text[:n]...)
		} else {
			p.page = append(p.page, mailTextSpan{bytes.Clone(text[:n]), style})
		}
		p.size += n
		text = text[n:]
	}
}

func (p *mailFormattedPages) finishPage() {
	if len(p.page) > 0 {
		p.pages = append(p.pages, p.page)
		p.page, p.size = nil, 0
	}
}

// Only text and predefined presentation styles reach the native renderer.
// No URLs, attributes, images, browser controls, or style rules are emitted.
func formatMailHTML(ctx context.Context, source []byte) ([][]mailTextSpan, error) {
	z := html.NewTokenizer(bytes.NewReader(source))
	var pages mailFormattedPages
	var blocked string
	bold, italic, heading := 0, 0, 0
	inPre, pendingSpace, atLineStart := false, false, true
	lineBreak := func() {
		if !atLineStart {
			pages.add([]byte{'\n'}, mailTextStyle{})
		}
		atLineStart, pendingSpace = true, false
	}
	for {
		if err := ctx.Err(); err != nil {
			pages.finishPage()
			return pages.pages, err
		}
		t := z.Next()
		switch t {
		case html.ErrorToken:
			pages.finishPage()
			if errors.Is(z.Err(), io.EOF) {
				return pages.pages, nil
			}
			return pages.pages, z.Err()
		case html.TextToken:
			if blocked != "" {
				continue
			}
			text := z.Text()
			style := mailTextStyle{bold: bold > 0, italic: italic > 0, heading: heading > 0}
			if inPre {
				pages.add(text, style)
				atLineStart = len(text) > 0 && text[len(text)-1] == '\n'
				continue
			}
			for len(text) > 0 {
				n := bytes.IndexAny(text, " \t\r\n\f")
				if n < 0 {
					n = len(text)
				}
				if n > 0 {
					if pendingSpace && !atLineStart {
						pages.add([]byte{' '}, style)
					}
					pages.add(text[:n], style)
					pendingSpace, atLineStart = false, false
					text = text[n:]
					continue
				}
				pendingSpace = true
				text = bytes.TrimLeft(text, " \t\r\n\f")
			}
		case html.StartTagToken, html.EndTagToken, html.SelfClosingTagToken:
			raw, _ := z.TagName()
			name := string(raw)
			if blocked != "" {
				if t == html.EndTagToken && name == blocked {
					blocked = ""
				}
				continue
			}
			delta := 1
			if t != html.StartTagToken {
				delta = -1
			}
			switch name {
			case "head", "script", "style", "template", "iframe", "object", "svg", "math", "title", "textarea", "noscript":
				if t == html.StartTagToken {
					blocked = name
				}
			case "b", "strong":
				bold = max(0, bold+delta)
			case "i", "em":
				italic = max(0, italic+delta)
			case "h1", "h2", "h3", "h4", "h5", "h6":
				lineBreak()
				heading = max(0, heading+delta)
			case "p", "div", "section", "article", "br", "hr", "ul", "ol", "blockquote", "table", "tr":
				lineBreak()
			case "td", "th":
				pendingSpace = !atLineStart
			case "pre":
				lineBreak()
				inPre = t == html.StartTagToken
			case "li":
				lineBreak()
				if t == html.StartTagToken {
					pages.add([]byte("• "), mailTextStyle{})
					atLineStart = false
				}
			}
		}
	}
}
