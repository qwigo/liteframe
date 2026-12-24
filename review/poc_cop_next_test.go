//go:build review

package review

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_CrossOriginProtection(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h, err := auth.Protect(inner, auth.OriginConfig{})
	if err != nil {
		t.Fatal(err)
	}

	post := func(path, site, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://"+testHost+path, nil)
		req.Host = testHost
		req.Header.Set("Sec-Fetch-Site", site)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := post("/login", "cross-site", "https://evil.example"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST /login status = %d, want 403", rec.Code)
	}
	if rec := post("/logout", "same-site", "https://"+testHost); rec.Code != http.StatusForbidden {
		t.Fatalf("same-site POST /logout status = %d, want 403", rec.Code)
	}
	if rec := post("/login", "none", "https://evil.example"); rec.Code == http.StatusOK && rec.Header().Get("Origin") != "" {
		// COP may still 403 mismatched Origin even with Sec-Fetch-Site none.
	}
	if rec := post("/login", "same-origin", "https://"+testHost); rec.Code != http.StatusOK {
		t.Fatalf("same-origin POST /login status = %d, want 200", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/logout", nil)
	req.Host = testHost
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatal("COP blocked cross-site GET; GET must be allowed (state change is the handler's job)")
	}

	src := readFile(t, "../auth/origin.go")
	if strings.Contains(src, "AddInsecureBypassPattern") {
		t.Fatal("origin.go mentions AddInsecureBypassPattern")
	}
}

func TestAttempt_SafeNextOffSite(t *testing.T) {
	rejected := []string{
		"//evil.com",
		"/\\evil.com",
		"/%5cevil.com",
		"/%2fevil.com",
		"/\tevil.com",
		"https://evil.com",
		"javascript:alert(1)",
		"evil.com",
		"/login",
		"/logout",
		"/reauth",
		"",
		strings.Repeat("/a", 2000),
		"/%2f%2fevil.com",
		"/foo/../../login",
		"///evil.com",
		"/\\t/evil.com",
	}
	for _, raw := range rejected {
		if got := auth.SafeNext(raw); got != "/" {
			t.Fatalf("SafeNext(%q) = %q, want /", raw, got)
		}
	}
	if got := auth.SafeNext("/"); got != "/" {
		t.Fatalf("SafeNext(/) = %q", got)
	}
	if got := auth.SafeNext("/a?b=1"); got != "/a?b=1" {
		t.Fatalf("SafeNext(/a?b=1) = %q", got)
	}

	a, _ := newAuth(t, nil, nil)
	a.Verifier = mapVerifier{"u@example.test": {accountID: "acct_1", userID: "user_1", password: "pw"}}
	req := loginForm("u@example.test", "pw", "https://evil.com")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("login next=https://evil.com Location = %q, want /", rec.Header().Get("Location"))
	}
}

func TestAttempt_CSPHeaderExact(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h, err := auth.Protect(inner, auth.OriginConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/", nil)
	req.Host = testHost
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	want := "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
	if got := rec.Header().Get("Content-Security-Policy"); got != want {
		t.Fatalf("CSP = %q, want %q", got, want)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", rec.Header().Get("X-Content-Type-Options"))
	}
	meta := auth.HTMXConfigMeta()
	if !strings.Contains(meta, `"historyCacheSize":0`) && !strings.Contains(meta, `"historyCacheSize": 0`) {
		if !strings.Contains(auth.HTMXConfigJSON, `"historyCacheSize":0`) {
			t.Fatalf("HTMX config missing historyCacheSize 0: %s", auth.HTMXConfigJSON)
		}
	}
	if strings.Contains(auth.ContentSecurityPolicy, "unsafe-inline") || strings.Contains(auth.ContentSecurityPolicy, "unsafe-eval") {
		t.Fatal("CSP contains unsafe-inline or unsafe-eval")
	}
}

func TestFinding_HandlerCanOverwriteCSP(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.WriteHeader(http.StatusOK)
	})
	h := auth.SecurityHeaders(inner)
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Security-Policy") == "default-src *" {
		t.Fatal("FINDING: a later handler replaced Content-Security-Policy with default-src *")
	}
}
