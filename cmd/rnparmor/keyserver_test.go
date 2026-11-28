package main

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKSClient(t *testing.T, srv *httptest.Server) *ksClient {
	t.Helper()
	return &ksClient{
		HTTP: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: rejectInsecureRedirect,
		},
		VKSBase: srv.URL,
		HKPBase: srv.URL,
	}
}

func TestClassifyKeyserverQuery(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	kind, value, err := classifyKeyserverQuery("0x " + fp[:4] + " " + fp[4:])
	if err != nil || kind != ksQueryFingerprint || value != strings.ToUpper(fp) {
		t.Fatalf("fingerprint kind=%s value=%s err=%v", kind, value, err)
	}
	kind, value, err = classifyKeyserverQuery("0123 4567 89ab cdef")
	if err != nil || kind != ksQueryKeyID || value != "0123456789ABCDEF" {
		t.Fatalf("key id kind=%s value=%s err=%v", kind, value, err)
	}
	kind, value, err = classifyKeyserverQuery("alice@example.org")
	if err != nil || kind != ksQueryEmail || value != "alice@example.org" {
		t.Fatalf("email kind=%s value=%s err=%v", kind, value, err)
	}
	if _, _, err = classifyKeyserverQuery("0xAABBCCDD"); !errors.Is(err, errKSShortID) {
		t.Fatalf("short id err=%v", err)
	}
	if _, _, err = classifyKeyserverQuery("aabb ccdd"); !errors.Is(err, errKSShortID) {
		t.Fatalf("spaced short id err=%v", err)
	}
	if _, _, err = classifyKeyserverQuery("not a key"); !errors.Is(err, errKSBadQuery) {
		t.Fatalf("bad query err=%v", err)
	}
}

func TestKeyserverDefaultsAreHTTPSHosts(t *testing.T) {
	if ksVKSBase != "https://keys.openpgp.org" || ksHKPBase != "https://keyserver.ubuntu.com" {
		t.Fatalf("bases %s %s", ksVKSBase, ksHKPBase)
	}
	if ksServerByIndex(0) != ksServerOpenPGP || ksServerByIndex(1) != ksServerUbuntu {
		t.Fatal("server index")
	}
}

func TestVKSUploadVerifiesOnlyUnpublished(t *testing.T) {
	var verifyBody []byte
	var uploads, verifies int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vks/v1/upload" {
			uploads++
			if ct := r.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("upload content-type %q", ct)
			}
			var body struct {
				Keytext string `json:"keytext"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if !strings.Contains(body.Keytext, "BEGIN PGP PUBLIC KEY BLOCK") {
				t.Errorf("keytext missing public block")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"tok-1","key_fpr":"ABCD","status":{"b@ex.com":"published","a@ex.com":"unpublished","c@ex.com":"revoked","d@ex.com":"pending"}}`)
			return
		}
		if r.URL.Path == "/vks/v1/request-verify" {
			verifies++
			verifyBody, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":{"a@ex.com":"pending"}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, err := publishToKeyserver(context.Background(), testKSClient(t, srv), ksServerOpenPGP, publicArmorSample(), "zh")
	if err != nil {
		t.Fatal(err)
	}
	if uploads != 1 || verifies != 1 {
		t.Fatalf("uploads=%d verifies=%d", uploads, verifies)
	}
	var got struct {
		Token     string   `json:"token"`
		Addresses []string `json:"addresses"`
		Locale    []string `json:"locale"`
	}
	if err := json.Unmarshal(verifyBody, &got); err != nil {
		t.Fatal(err)
	}
	if got.Token != "tok-1" || len(got.Addresses) != 1 || got.Addresses[0] != "a@ex.com" {
		t.Fatalf("verify body %+v", got)
	}
	if len(got.Locale) != 1 || got.Locale[0] != "zh" {
		t.Fatalf("locale %+v", got.Locale)
	}
	if res.Token != "tok-1" {
		t.Fatalf("token %q", res.Token)
	}
	want := map[string]string{"a@ex.com": "pending", "b@ex.com": "published", "c@ex.com": "revoked", "d@ex.com": "pending"}
	if len(res.Emails) != len(want) {
		t.Fatalf("emails %+v", res.Emails)
	}
	for _, em := range res.Emails {
		if want[em.Email] != em.Status {
			t.Fatalf("status %+v", res.Emails)
		}
	}
}

func TestVKSSkipsVerifyWhenNothingUnpublished(t *testing.T) {
	verifies := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vks/v1/request-verify" {
			verifies++
		}
		_, _ = io.WriteString(w, `{"token":"tok-2","key_fpr":"ABCD","status":{"b@ex.com":"published","c@ex.com":"revoked"}}`)
	}))
	defer srv.Close()
	if _, err := publishToKeyserver(context.Background(), testKSClient(t, srv), ksServerOpenPGP, publicArmorSample(), "en"); err != nil {
		t.Fatal(err)
	}
	if verifies != 0 {
		t.Fatalf("verify calls %d", verifies)
	}
}

func TestHKPUploadForm(t *testing.T) {
	const armor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nYWJj\n-----END PGP PUBLIC KEY BLOCK-----\n"
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pks/add" {
			t.Errorf("path %s", r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
			t.Errorf("content-type %q", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		got = r.PostForm.Get("keytext")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if _, err := publishToKeyserver(context.Background(), testKSClient(t, srv), ksServerUbuntu, armor, "en"); err != nil {
		t.Fatal(err)
	}
	if got != armor {
		t.Fatalf("keytext %q", got)
	}
}

func TestKeyserverLookupURLsAndShortID(t *testing.T) {
	fp := strings.ToUpper(strings.Repeat("ab", 20))
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		http.Error(w, "missing", http.StatusNotFound)
	}))
	defer srv.Close()
	c := testKSClient(t, srv)
	ctx := context.Background()

	_, err := searchKeyserver(ctx, c, ksServerOpenPGP, "0x"+fp[:8]+" "+fp[8:])
	if !errors.Is(err, errKSNotFound) {
		t.Fatalf("fingerprint lookup err=%v", err)
	}
	_, err = searchKeyserver(ctx, c, ksServerOpenPGP, "0123 4567 89ab cdef")
	if !errors.Is(err, errKSNotFound) {
		t.Fatalf("key id lookup err=%v", err)
	}
	_, err = searchKeyserver(ctx, c, ksServerOpenPGP, "a+b@example.com")
	if !errors.Is(err, errKSNotFound) {
		t.Fatalf("email lookup err=%v", err)
	}
	before := len(paths)
	_, err = searchKeyserver(ctx, c, ksServerOpenPGP, "AABBCCDD")
	if !errors.Is(err, errKSShortID) {
		t.Fatalf("short id err=%v", err)
	}
	if len(paths) != before {
		t.Fatal("short id contacted the server")
	}
	want := []string{
		"/vks/v1/by-fingerprint/" + fp,
		"/vks/v1/by-keyid/0123456789ABCDEF",
		"/vks/v1/by-email/" + url.PathEscape("a+b@example.com"),
	}
	if strings.Join(paths, "\n") != strings.Join(want, "\n") {
		t.Fatalf("paths\n%s\nwant\n%s", strings.Join(paths, "\n"), strings.Join(want, "\n"))
	}
}

func TestKeyserverNotFoundIsNotAnInternalError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	_, err := searchKeyserver(context.Background(), testKSClient(t, srv), ksServerOpenPGP, "alice@example.org")
	if !errors.Is(err, errKSNotFound) {
		t.Fatal(err)
	}
	if errors.Is(err, errKSStatus) || errors.Is(err, errKSNetwork) {
		t.Fatal("404 treated as an internal failure")
	}
}

func TestKeyserverRejectsOversizeAndSecrets(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/huge":
			_, _ = w.Write(bytesRepeat(maxKeyserverBody + 1))
		case "/rate":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "BEGIN PGP PUBLIC KEY BLOCK")
		case "/down":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "BEGIN PGP PRIVATE KEY BLOCK")
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	c := testKSClient(t, srv)
	ctx := context.Background()

	secret := publicArmorSample() + "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAA==\n-----END PGP PRIVATE KEY BLOCK-----\n"
	if _, err := publishToKeyserver(ctx, c, ksServerOpenPGP, secret, "en"); !errors.Is(err, errKSSecret) {
		t.Fatalf("secret err=%v", err)
	}
	secret2 := strings.Replace(secret, "PRIVATE KEY BLOCK", "SECRET KEY BLOCK", -1)
	if _, err := publishToKeyserver(ctx, c, ksServerUbuntu, secret2, "en"); !errors.Is(err, errKSSecret) {
		t.Fatalf("secret block err=%v", err)
	}
	if calls != 0 {
		t.Fatalf("secret upload contacted the server %d times", calls)
	}

	huge := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + strings.Repeat("A", maxKeyserverBody) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
	if _, err := publishToKeyserver(ctx, c, ksServerUbuntu, huge, "en"); !errors.Is(err, errKSTooLarge) {
		t.Fatalf("huge request err=%v", err)
	}
	if calls != 0 {
		t.Fatal("oversize request was sent")
	}

	if _, err := c.do(ctx, http.MethodGet, srv.URL+"/huge", "", nil); !errors.Is(err, errKSTooLarge) {
		t.Fatalf("huge response err=%v", err)
	}
	if _, err := c.do(ctx, http.MethodGet, srv.URL+"/rate", "", nil); !errors.Is(err, errKSRate) || strings.Contains(err.Error(), "BEGIN") {
		t.Fatalf("rate err=%v", err)
	}
	if _, err := c.do(ctx, http.MethodGet, srv.URL+"/down", "", nil); !errors.Is(err, errKSMaint) || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("maint err=%v", err)
	}
}

func TestKeyserverRejectsInsecureRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer srv.Close()
	_, err := testKSClient(t, srv).do(context.Background(), http.MethodGet, srv.URL+"/vks/v1/by-email/a@b.co", "", nil)
	if !errors.Is(err, errKSInsecure) {
		t.Fatal(err)
	}
}

func TestParseHKPIndex(t *testing.T) {
	const index = "info:1:2\r\n" +
		"pub:0123456789ABCDEF0123456789ABCDEF01234567:1:2048:1600000000::\r\n" +
		"uid:Alice%20Example%20%3Calice%40example.org%3E:1600000000::\r\n" +
		"pub:ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD:22:256:1600000000::\r\n" +
		"uid:Bob%20%3Cbob%40example.org%3E:1600000000::\r\n"
	hits := parseHKPIndex(index)
	if len(hits) != 2 {
		t.Fatalf("hits %+v", hits)
	}
	if hits[0].Fingerprint != "0123456789ABCDEF0123456789ABCDEF01234567" || hits[0].Algorithm != "RSA 2048" {
		t.Fatalf("first %+v", hits[0])
	}
	if len(hits[0].UIDs) != 1 || hits[0].UIDs[0] != "Alice Example <alice@example.org>" {
		t.Fatalf("uid %+v", hits[0].UIDs)
	}
	if hits[1].Fingerprint != "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD" || hits[1].Algorithm != "EdDSA" || hits[1].UIDs[0] != "Bob <bob@example.org>" {
		t.Fatalf("second %+v", hits[1])
	}
	if len(parseHKPIndex("info:1:0\n")) != 0 {
		t.Fatal("empty index")
	}
}

func TestDescribePublicArmor(t *testing.T) {
	body := []byte{4, 0, 0, 0, 1, 1, 0, 8, 0xFF, 0, 2, 0x03}
	pkt := append([]byte{0xC6, byte(len(body))}, body...)
	uid := []byte("Alice <alice@example.org>")
	raw := append(pkt, append([]byte{0xCD, byte(len(uid))}, uid...)...)
	armor := "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END PGP PUBLIC KEY BLOCK-----\n"
	sum := sha1.Sum(append([]byte{0x99, 0, byte(len(body))}, body...))
	wantFP := strings.ToUpper(hex.EncodeToString(sum[:]))
	hit, err := describePublicArmor(armor)
	if err != nil {
		t.Fatal(err)
	}
	if hit.Fingerprint != wantFP || hit.Algorithm != "RSA 8" || len(hit.UIDs) != 1 || hit.UIDs[0] != "Alice <alice@example.org>" {
		t.Fatalf("hit fp=%s algo=%s uids=%v", hit.Fingerprint, hit.Algorithm, hit.UIDs)
	}
}

func TestExportRejectsPrivateArmor(t *testing.T) {
	secret := publicArmorSample() + "-----BEGIN PGP SECRET KEY BLOCK-----\n\nAA==\n-----END PGP SECRET KEY BLOCK-----\n"
	_, err := (&uiState{}).exportForPublishSession(context.Background(), actionInput{selected: "ABC"}, func(context.Context, string, bool) (string, error) {
		return secret, nil
	})
	if !errors.Is(err, errKSSecret) {
		t.Fatal(err)
	}
}

func TestKeyserverTokenStaysOutOfConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	s := &uiState{
		persistConfig: true,
		configPath:    path,
		ksToken:       "verify-token-secret",
		langIdx:       LangIndex(LangEN),
		keySplitPct:   58,
		textSplitPct:  studioSplitDefault,
		fileSplitPct:  studioSplitDefault,
		encCipher:     "AES256",
		encCompress:   "zlib",
		packetAsJSON:  true,
	}
	s.savePreferences()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "verify-token-secret") || strings.Contains(string(b), "token") {
		t.Fatalf("config stored the verify token:\n%s", b)
	}
}

func TestHKPDownloadUsesFingerprint(t *testing.T) {
	const fp = "0123456789ABCDEF0123456789ABCDEF01234567"
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.RequestURI()
		_, _ = io.WriteString(w, publicArmorSample())
	}))
	defer srv.Close()
	text, err := testKSClient(t, srv).downloadHKP(context.Background(), fp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("download %q", text)
	}
	want := "/pks/lookup?op=get&options=mr&search=0x" + fp
	if got != want && got != "/pks/lookup?op=get&options=mr&search=0x"+url.QueryEscape(fp) {
		t.Fatalf("get url %s", got)
	}
}

func publicArmorSample() string {
	return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nYWJj\n-----END PGP PUBLIC KEY BLOCK-----\n"
}

func bytesRepeat(n int) []byte {
	return []byte(strings.Repeat("A", n))
}
