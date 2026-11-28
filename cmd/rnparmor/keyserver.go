package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	ksServerOpenPGP = "keys.openpgp.org"
	ksServerUbuntu  = "keyserver.ubuntu.com"

	ksVKSBase = "https://keys.openpgp.org"
	ksHKPBase = "https://keyserver.ubuntu.com"

	// maxKeyserverBody is the limit for one request or one response.
	maxKeyserverBody = 1 << 20

	ksQueryFingerprint = "fingerprint"
	ksQueryKeyID       = "keyid"
	ksQueryEmail       = "email"
)

var (
	errKSNotFound  = errors.New("ks: not found")
	errKSRate      = errors.New("ks: rate")
	errKSMaint     = errors.New("ks: maintenance")
	errKSTooLarge  = errors.New("ks: too large")
	errKSSecret    = errors.New("ks: secret")
	errKSNotPublic = errors.New("ks: not public")
	errKSShortID   = errors.New("ks: short id")
	errKSBadQuery  = errors.New("ks: bad query")
	errKSInsecure  = errors.New("ks: insecure redirect")
	errKSRedirect  = errors.New("ks: redirect")
	errKSNetwork   = errors.New("ks: network")
	errKSStatus    = errors.New("ks: status")
)

type ksEmailStatus struct {
	Email  string
	Status string
}

type ksHit struct {
	Fingerprint string
	Algorithm   string
	UIDs        []string
	KeyText     string
}

type vksPublishResult struct {
	Token       string
	Fingerprint string
	Emails      []ksEmailStatus
}

type ksClient struct {
	HTTP    *http.Client
	VKSBase string
	HKPBase string
}

func defaultKeyserverClient() *http.Client {
	return &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: rejectInsecureRedirect,
	}
}

func rejectInsecureRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errKSRedirect
	}
	if req == nil || req.URL == nil || req.URL.Scheme != "https" {
		return errKSInsecure
	}
	return nil
}

func (c *ksClient) httpClient() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return defaultKeyserverClient()
}

func (c *ksClient) vksBase() string {
	if c != nil && strings.TrimSpace(c.VKSBase) != "" {
		return strings.TrimRight(c.VKSBase, "/")
	}
	return ksVKSBase
}

func (c *ksClient) hkpBase() string {
	if c != nil && strings.TrimSpace(c.HKPBase) != "" {
		return strings.TrimRight(c.HKPBase, "/")
	}
	return ksHKPBase
}

func ksServerByIndex(i int) string {
	if i == 1 {
		return ksServerUbuntu
	}
	return ksServerOpenPGP
}

func ksIndexForServer(host string) int {
	if host == ksServerUbuntu {
		return 1
	}
	return 0
}

// classifyKeyserverQuery accepts an email, a 40-digit fingerprint, or a
// 16-digit key id. Spaces and one leading 0x are ignored for hex. An
// 8-digit short id is refused.
func classifyKeyserverQuery(q string) (kind, value string, err error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return "", "", errKSBadQuery
	}
	if strings.Contains(q, "@") {
		if !looksLikeEmail(q) {
			return "", "", errKSBadQuery
		}
		return ksQueryEmail, q, nil
	}
	hexPart := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, q)
	hexPart = strings.TrimPrefix(strings.TrimPrefix(hexPart, "0x"), "0X")
	if hexPart == "" || !isHex(hexPart) {
		return "", "", errKSBadQuery
	}
	hexPart = strings.ToUpper(hexPart)
	switch len(hexPart) {
	case 40:
		return ksQueryFingerprint, hexPart, nil
	case 16:
		return ksQueryKeyID, hexPart, nil
	case 8:
		return "", "", errKSShortID
	default:
		return "", "", errKSBadQuery
	}
}

func looksLikeEmail(q string) bool {
	if strings.ContainsAny(q, " \t") {
		return false
	}
	at := strings.Index(q, "@")
	if at <= 0 || at != strings.LastIndex(q, "@") || at == len(q)-1 {
		return false
	}
	domain := q[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func vksLookupURL(base, kind, value string) (string, error) {
	base = strings.TrimRight(base, "/")
	switch kind {
	case ksQueryFingerprint:
		return base + "/vks/v1/by-fingerprint/" + value, nil
	case ksQueryKeyID:
		return base + "/vks/v1/by-keyid/" + value, nil
	case ksQueryEmail:
		return base + "/vks/v1/by-email/" + url.PathEscape(value), nil
	default:
		return "", errKSBadQuery
	}
}

func hkpLookupURL(base, op, search string) string {
	u, err := url.Parse(strings.TrimRight(base, "/") + "/pks/lookup")
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("op", op)
	q.Set("options", "mr")
	q.Set("search", search)
	u.RawQuery = q.Encode()
	return u.String()
}

func validatePublicArmor(s string) error {
	u := strings.ToUpper(s)
	if strings.Contains(u, "PRIVATE KEY BLOCK") || strings.Contains(u, "SECRET KEY BLOCK") {
		return errKSSecret
	}
	if !strings.Contains(u, "BEGIN PGP PUBLIC KEY BLOCK") || !strings.Contains(u, "END PGP PUBLIC KEY BLOCK") {
		return errKSNotPublic
	}
	return nil
}

func (c *ksClient) do(ctx context.Context, method, rawURL, contentType string, body []byte) ([]byte, error) {
	if len(body) > maxKeyserverBody {
		return nil, errKSTooLarge
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, errKSNetwork
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		if errors.Is(err, errKSInsecure) || errors.Is(err, errKSRedirect) {
			return nil, err
		}
		return nil, errKSNetwork
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxKeyserverBody {
		return nil, errKSTooLarge
	}
	buf, err := readLimited(resp.Body, maxKeyserverBody)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusNotFound:
		return nil, errKSNotFound
	case http.StatusTooManyRequests:
		return nil, errKSRate
	case http.StatusServiceUnavailable:
		return nil, errKSMaint
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errKSStatus
	}
	return buf, nil
}

func readLimited(r io.Reader, limit int) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, errKSNetwork
	}
	if len(buf) > limit {
		return nil, errKSTooLarge
	}
	return buf, nil
}

func publishToKeyserver(ctx context.Context, c *ksClient, host, keytext, locale string) (vksPublishResult, error) {
	if err := validatePublicArmor(keytext); err != nil {
		return vksPublishResult{}, err
	}
	if c == nil {
		c = &ksClient{}
	}
	if host == ksServerUbuntu {
		return vksPublishResult{}, c.publishHKP(ctx, keytext)
	}
	return c.publishVKS(ctx, keytext, locale)
}

func (c *ksClient) publishVKS(ctx context.Context, keytext, locale string) (vksPublishResult, error) {
	payload, err := json.Marshal(map[string]string{"keytext": keytext})
	if err != nil {
		return vksPublishResult{}, errKSNetwork
	}
	raw, err := c.do(ctx, http.MethodPost, c.vksBase()+"/vks/v1/upload", "application/json", payload)
	if err != nil {
		return vksPublishResult{}, err
	}
	var parsed struct {
		Token  string            `json:"token"`
		KeyFPR string            `json:"key_fpr"`
		Status map[string]string `json:"status"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return vksPublishResult{}, errKSStatus
	}
	res := vksPublishResult{
		Token:       parsed.Token,
		Fingerprint: strings.ToUpper(strings.TrimSpace(parsed.KeyFPR)),
		Emails:      emailStatuses(parsed.Status),
	}
	var unpublished []string
	for _, em := range res.Emails {
		if strings.EqualFold(em.Status, "unpublished") && em.Email != "" {
			unpublished = append(unpublished, em.Email)
		}
	}
	if len(unpublished) == 0 {
		return res, nil
	}
	loc := strings.TrimSpace(locale)
	if loc == "" {
		loc = "en"
	}
	verifyBody, err := json.Marshal(map[string]any{
		"token":     parsed.Token,
		"addresses": unpublished,
		"locale":    []string{loc},
	})
	if err != nil {
		return res, errKSNetwork
	}
	vraw, err := c.do(ctx, http.MethodPost, c.vksBase()+"/vks/v1/request-verify", "application/json", verifyBody)
	if err != nil {
		return res, err
	}
	var verified struct {
		Status map[string]string `json:"status"`
	}
	if err := json.Unmarshal(vraw, &verified); err != nil {
		return res, errKSStatus
	}
	if len(verified.Status) > 0 {
		res.Emails = mergeEmailStatus(res.Emails, verified.Status)
	}
	return res, nil
}

func (c *ksClient) publishHKP(ctx context.Context, keytext string) error {
	form := url.Values{}
	form.Set("keytext", keytext)
	body := form.Encode()
	_, err := c.do(ctx, http.MethodPost, c.hkpBase()+"/pks/add", "application/x-www-form-urlencoded", []byte(body))
	return err
}

func emailStatuses(status map[string]string) []ksEmailStatus {
	out := make([]ksEmailStatus, 0, len(status))
	for email, st := range status {
		out = append(out, ksEmailStatus{Email: email, Status: st})
	}
	sortEmails(out)
	return out
}

func mergeEmailStatus(base []ksEmailStatus, update map[string]string) []ksEmailStatus {
	seen := map[string]bool{}
	for i := range base {
		if st, ok := update[base[i].Email]; ok {
			base[i].Status = st
			seen[base[i].Email] = true
		}
	}
	for email, st := range update {
		if !seen[email] {
			base = append(base, ksEmailStatus{Email: email, Status: st})
		}
	}
	sortEmails(base)
	return base
}

func sortEmails(in []ksEmailStatus) {
	for i := 1; i < len(in); i++ {
		j := i
		for j > 0 && in[j].Email < in[j-1].Email {
			in[j], in[j-1] = in[j-1], in[j]
			j--
		}
	}
}

func searchKeyserver(ctx context.Context, c *ksClient, host, query string) ([]ksHit, error) {
	kind, value, err := classifyKeyserverQuery(query)
	if err != nil {
		return nil, err
	}
	if c == nil {
		c = &ksClient{}
	}
	if host == ksServerUbuntu {
		return c.hkpIndex(ctx, value)
	}
	return c.vksLookup(ctx, kind, value)
}

func (c *ksClient) vksLookup(ctx context.Context, kind, value string) ([]ksHit, error) {
	rawURL, err := vksLookupURL(c.vksBase(), kind, value)
	if err != nil {
		return nil, err
	}
	body, err := c.do(ctx, http.MethodGet, rawURL, "", nil)
	if err != nil {
		return nil, err
	}
	hit, err := describePublicArmor(string(body))
	if err != nil {
		return nil, err
	}
	if hit.Fingerprint == "" && kind == ksQueryFingerprint {
		hit.Fingerprint = value
	}
	if len(hit.UIDs) == 0 && kind == ksQueryEmail {
		hit.UIDs = []string{value}
	}
	return []ksHit{hit}, nil
}

func (c *ksClient) hkpIndex(ctx context.Context, search string) ([]ksHit, error) {
	rawURL := hkpLookupURL(c.hkpBase(), "index", search)
	body, err := c.do(ctx, http.MethodGet, rawURL, "", nil)
	if err != nil {
		return nil, err
	}
	hits := parseHKPIndex(string(body))
	if len(hits) == 0 {
		return nil, errKSNotFound
	}
	return hits, nil
}

func (c *ksClient) downloadHKP(ctx context.Context, fingerprint string) (string, error) {
	fp := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(fingerprint), "0x"), "0X"))
	rawURL := hkpLookupURL(c.hkpBase(), "get", "0x"+fp)
	body, err := c.do(ctx, http.MethodGet, rawURL, "", nil)
	if err != nil {
		return "", err
	}
	text := string(body)
	if err := validatePublicArmor(text); err != nil {
		return "", err
	}
	return text, nil
}

func parseHKPIndex(text string) []ksHit {
	var hits []ksHit
	var cur *ksHit
	flush := func() {
		if cur == nil {
			return
		}
		hits = append(hits, *cur)
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "info:") {
			continue
		}
		if strings.HasPrefix(line, "pub:") {
			flush()
			parts := strings.Split(line, ":")
			h := ksHit{}
			if len(parts) > 1 {
				h.Fingerprint = strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(parts[1], "0x"), "0X"))
			}
			algo, bits := "", ""
			if len(parts) > 2 {
				algo = parts[2]
			}
			if len(parts) > 3 {
				bits = parts[3]
			}
			h.Algorithm = formatHKPAlgo(algo, bits)
			cur = &h
			continue
		}
		if cur != nil && strings.HasPrefix(line, "uid:") {
			parts := strings.Split(line, ":")
			if len(parts) > 1 && parts[1] != "" {
				uid, err := url.PathUnescape(parts[1])
				if err != nil {
					uid = parts[1]
				}
				cur.UIDs = append(cur.UIDs, uid)
			}
		}
	}
	flush()
	return hits
}

func formatHKPAlgo(id, bits string) string {
	name := openPGPAlgoName(id)
	if name == "" {
		return ""
	}
	if bits != "" && bits != "0" && (id == "1" || id == "16" || id == "17") {
		return name + " " + bits
	}
	return name
}

func openPGPAlgoName(id string) string {
	switch id {
	case "1":
		return "RSA"
	case "16":
		return "ElGamal"
	case "17":
		return "DSA"
	case "18":
		return "ECDH"
	case "19":
		return "ECDSA"
	case "22":
		return "EdDSA"
	case "":
		return ""
	default:
		return "alg " + id
	}
}

func describePublicArmor(armor string) (ksHit, error) {
	if err := validatePublicArmor(armor); err != nil {
		return ksHit{}, err
	}
	hit := ksHit{KeyText: armor}
	raw, err := decodePublicArmor(armor)
	if err != nil {
		return hit, nil
	}
	fp, algo, uids := parsePublicKeyPackets(raw)
	hit.Fingerprint = fp
	hit.Algorithm = algo
	hit.UIDs = uids
	return hit, nil
}

func decodePublicArmor(s string) ([]byte, error) {
	const begin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	const end = "-----END PGP PUBLIC KEY BLOCK-----"
	i := strings.Index(s, begin)
	if i < 0 {
		return nil, errKSNotPublic
	}
	rest := s[i+len(begin):]
	j := strings.Index(rest, end)
	if j < 0 {
		return nil, errKSNotPublic
	}
	var b64 strings.Builder
	for _, line := range strings.Split(rest[:j], "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.Contains(line, ":") || strings.HasPrefix(line, "=") {
			continue
		}
		b64.WriteString(line)
	}
	if b64.Len() == 0 {
		return nil, errKSNotPublic
	}
	return base64.StdEncoding.DecodeString(b64.String())
}

func parsePublicKeyPackets(data []byte) (fp, algo string, uids []string) {
	for len(data) > 0 {
		tag, body, rest, err := readOpenPGPPacket(data)
		if err != nil {
			break
		}
		data = rest
		switch tag {
		case 6: // public key
			if fp == "" {
				fp, algo = publicKeyMeta(body)
			}
		case 13: // user id
			if len(body) > 0 {
				uids = append(uids, string(body))
			}
		}
	}
	return fp, algo, uids
}

func publicKeyMeta(body []byte) (fp, algo string) {
	if len(body) < 6 || body[0] != 4 {
		return "", ""
	}
	sum := sha1.Sum(append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...))
	fp = strings.ToUpper(hex.EncodeToString(sum[:]))
	id := body[5]
	name := openPGPAlgoName(itoa(int(id)))
	bits := 0
	if id == 1 || id == 16 || id == 17 {
		bits = mpiBitLen(body[6:])
	}
	if bits > 0 && (id == 1 || id == 16 || id == 17) {
		return fp, name + " " + itoa(bits)
	}
	return fp, name
}

func mpiBitLen(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d [12]byte
	i := len(d)
	for n > 0 {
		i--
		d[i] = byte('0' + n%10)
		n /= 10
	}
	return string(d[i:])
}

func readOpenPGPPacket(data []byte) (tag int, body, rest []byte, err error) {
	if len(data) < 2 || data[0]&0x80 == 0 {
		return 0, nil, nil, errKSNotPublic
	}
	if data[0]&0x40 != 0 {
		tag = int(data[0] & 0x3f)
		ln, n, partial, perr := newPacketLength(data[1:])
		if perr != nil {
			return 0, nil, nil, perr
		}
		if partial {
			return 0, nil, nil, errKSNotPublic
		}
		start := 1 + n
		if ln < 0 || start+ln > len(data) {
			return 0, nil, nil, errKSNotPublic
		}
		return tag, data[start : start+ln], data[start+ln:], nil
	}
	tag = int((data[0] & 0x3c) >> 2)
	switch data[0] & 0x03 {
	case 0:
		if len(data) < 2 {
			return 0, nil, nil, errKSNotPublic
		}
		ln := int(data[1])
		if 2+ln > len(data) {
			return 0, nil, nil, errKSNotPublic
		}
		return tag, data[2 : 2+ln], data[2+ln:], nil
	case 1:
		if len(data) < 3 {
			return 0, nil, nil, errKSNotPublic
		}
		ln := int(data[1])<<8 | int(data[2])
		if 3+ln > len(data) {
			return 0, nil, nil, errKSNotPublic
		}
		return tag, data[3 : 3+ln], data[3+ln:], nil
	case 2:
		if len(data) < 5 {
			return 0, nil, nil, errKSNotPublic
		}
		ln := int(data[1])<<24 | int(data[2])<<16 | int(data[3])<<8 | int(data[4])
		if ln < 0 || 5+ln > len(data) {
			return 0, nil, nil, errKSNotPublic
		}
		return tag, data[5 : 5+ln], data[5+ln:], nil
	default:
		return tag, data[1:], nil, nil
	}
}

func newPacketLength(data []byte) (length, used int, partial bool, err error) {
	if len(data) < 1 {
		return 0, 0, false, errKSNotPublic
	}
	b := data[0]
	switch {
	case b < 192:
		return int(b), 1, false, nil
	case b < 224:
		if len(data) < 2 {
			return 0, 0, false, errKSNotPublic
		}
		return int(b-192)<<8 + int(data[1]) + 192, 2, false, nil
	case b == 255:
		if len(data) < 5 {
			return 0, 0, false, errKSNotPublic
		}
		ln := int(data[1])<<24 | int(data[2])<<16 | int(data[3])<<8 | int(data[4])
		return ln, 5, false, nil
	default:
		return 0, 1, true, nil
	}
}
