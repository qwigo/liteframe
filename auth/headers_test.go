package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	wantCSP        = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
	wantNoSniff    = "nosniff"
	wantSameOrigin = "same-origin"
)

func TestSecurityHeadersExactValues(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	rec := httptest.NewRecorder()
	SecurityHeaders(inner).ServeHTTP(rec, req)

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
