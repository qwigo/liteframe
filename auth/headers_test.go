package auth

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const (
	wantCSP        = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
	wantNoSniff    = "nosniff"
	wantSameOrigin = "same-origin"
)

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	got := rec.Header()
	if got.Get("Content-Security-Policy") != wantCSP {
		t.Fatalf("Content-Security-Policy = %q, want %q", got.Get("Content-Security-Policy"), wantCSP)
	}
	if got.Get("X-Content-Type-Options") != wantNoSniff {
		t.Fatalf("X-Content-Type-Options = %q, want %q", got.Get("X-Content-Type-Options"), wantNoSniff)
	}
	if got.Get("Referrer-Policy") != wantSameOrigin {
		t.Fatalf("Referrer-Policy = %q, want %q", got.Get("Referrer-Policy"), wantSameOrigin)
	}
	if got.Get("Cross-Origin-Opener-Policy") != wantSameOrigin {
		t.Fatalf("Cross-Origin-Opener-Policy = %q, want %q", got.Get("Cross-Origin-Opener-Policy"), wantSameOrigin)
	}
	if got.Get("Cross-Origin-Resource-Policy") != wantSameOrigin {
		t.Fatalf("Cross-Origin-Resource-Policy = %q, want %q", got.Get("Cross-Origin-Resource-Policy"), wantSameOrigin)
	}
}

func TestSecurityHeadersExactValues(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	rec := httptest.NewRecorder()
	SecurityHeaders(inner).ServeHTTP(rec, req)
	assertSecurityHeaders(t, rec)
}

func TestSecurityHeadersPinsAgainstHandlerOverwrite(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.Header().Del("X-Content-Type-Options")
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	rec := httptest.NewRecorder()
	SecurityHeaders(inner).ServeHTTP(rec, req)
	assertSecurityHeaders(t, rec)
}

func TestSecurityHeadersForwardsHijacker(t *testing.T) {
	base := &hijackRecorder{ResponseWriter: httptest.NewRecorder()}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("SecurityHeaders hid http.Hijacker")
		}
		_, _, err := h.Hijack()
		if err == nil || err.Error() != "test hijack" {
			t.Fatalf("Hijack err = %v, want test hijack", err)
		}
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	SecurityHeaders(inner).ServeHTTP(base, req)
	if !base.hijacked {
		t.Fatal("Hijack was not forwarded to the underlying writer")
	}
}

func TestSecurityHeadersHidesHijackerWhenInnerLacksIt(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Hijacker); ok {
			t.Fatal("SecurityHeaders claimed Hijacker for a non-hijacking writer")
		}
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	SecurityHeaders(inner).ServeHTTP(httptest.NewRecorder(), req)
}

type hijackRecorder struct {
	http.ResponseWriter
	hijacked bool
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return nil, nil, errors.New("test hijack")
}

func TestLoginErrorResponseHasCSP(t *testing.T) {
	a, _ := testAuth(t, nil)
	a.Verifier = &stubVerifier{err: ErrInvalidCredentials}
	req := loginRequest("/", "user@example.test", "wrong")
	rec := httptest.NewRecorder()
	SecurityHeaders(a.LoginHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	assertSecurityHeaders(t, rec)
}

func TestLogoutResponseHasCSP(t *testing.T) {
	a, _ := testAuth(t, nil)
	req := httptest.NewRequest(http.MethodPost, "https://example.test/logout", nil)
	rec := httptest.NewRecorder()
	SecurityHeaders(a.LogoutHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	assertSecurityHeaders(t, rec)
}

func TestLoginSuccessResponseHasCSP(t *testing.T) {
	a, _ := testAuth(t, nil)
	a.Verifier = &stubVerifier{accountID: "acct_1", userID: "user_1"}
	req := loginRequest("/", "user@example.test", "pw")
	rec := httptest.NewRecorder()
	SecurityHeaders(a.LoginHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	assertSecurityHeaders(t, rec)
}

func TestProtectForbiddenHasSecurityHeaders(t *testing.T) {
	h := mustProtect(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), OriginConfig{})
	req := originRequest(http.MethodPost, "https://example.test/login")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	assertSecurityHeaders(t, rec)
}

func TestHTMXConfigMetaJSON(t *testing.T) {
	html := HTMXConfigMeta()
	if !strings.Contains(html, `name="htmx-config"`) {
		t.Fatalf("HTMXConfigMeta() missing name=htmx-config: %s", html)
	}
	start := strings.Index(html, `content='`)
	if start < 0 {
		t.Fatalf("HTMXConfigMeta() missing content attribute: %s", html)
	}
	raw := html[start+len(`content='`):]
	end := strings.Index(raw, `'`)
	if end < 0 {
		t.Fatalf("HTMXConfigMeta() unclosed content attribute: %s", html)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw[:end]), &cfg); err != nil {
		t.Fatalf("HTMXConfigMeta() JSON: %v (%s)", err, raw[:end])
	}
	want := map[string]any{
		"selfRequestsOnly":       true,
		"allowEval":              false,
		"allowScriptTags":        false,
		"includeIndicatorStyles": false,
		"historyCacheSize":       float64(0),
		"refreshOnHistoryMiss":   true,
	}
	for k, v := range want {
		got, ok := cfg[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if got != v {
			t.Errorf("%s = %#v, want %#v", k, got, v)
		}
	}
	if len(cfg) != len(want) {
		t.Errorf("JSON keys = %v, want %d keys", cfg, len(want))
	}
}

func TestHTMLTemplateEscapesUserScript(t *testing.T) {
	tpl := template.Must(template.New("p").Parse(`<p>{{.User}}</p>`))
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, map[string]string{
		"User": `"><script>alert(1)</script>`,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>") {
		t.Fatalf("unescaped script in output: %s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Fatalf("expected escaped script, got %s", out)
	}
}

func TestHTMLTemplateEscapesHXOnInText(t *testing.T) {
	tpl := template.Must(template.New("p").Parse(`<p>{{.User}}</p>`))
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, map[string]string{
		"User": `hx-on:click=alert(1)`,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>") {
		t.Fatalf("unescaped script in output: %s", out)
	}
	if out != `<p>hx-on:click=alert(1)</p>` {
		t.Fatalf("text context output = %q", out)
	}

	attr := template.Must(template.New("a").Parse(`<div class="{{.User}}"></div>`))
	buf.Reset()
	if err := attr.Execute(&buf, map[string]string{
		"User": `" hx-on:click=alert(1)`,
	}); err != nil {
		t.Fatal(err)
	}
	attrOut := buf.String()
	wantAttr := `<div class="&#34; hx-on:click=alert(1)"></div>`
	if attrOut != wantAttr {
		t.Fatalf("attribute context output = %q, want %q", attrOut, wantAttr)
	}
}

func TestHeadersSourceHasNoUnsafeInlineOrEval(t *testing.T) {
	data, err := os.ReadFile("headers.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, banned := range []string{"unsafe-inline", "unsafe-eval", "nonce-"} {
		if strings.Contains(src, banned) {
			t.Fatalf("headers.go contains %q", banned)
		}
	}
}
