package auth

import (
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

func TestHeadersSourceHasNoUnsafeInlineOrEval(t *testing.T) {
	data, err := os.ReadFile("headers.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, banned := range []string{"unsafe-inline", "unsafe-eval"} {
		if strings.Contains(src, banned) {
			t.Fatalf("headers.go contains %q", banned)
		}
	}
}
