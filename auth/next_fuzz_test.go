package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzSafeNext(f *testing.F) {
	for _, seed := range []string{
		"/",
		"/a?b=1",
		"//evil.com",
		`/\evil.com`,
		"/%5cevil.com",
		"/%2fevil.com",
		"/\t/evil.com",
		"//\tevil.com",
		"/\r\n/",
		"/foo\r\nLocation: https://evil.com",
		"https://evil.com",
		"javascript:alert(1)",
		"evil.com",
		"/login",
		"/logout",
		"/" + strings.Repeat("a", 2999),
		"",
		"/foo\\bar",
		"/foo\x00bar",
		"/foo\nbar",
		strings.Repeat("x", 2049),
		"missing-leading-slash",
		"/login/../login",
		"/foo/../logout",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		next := SafeNext(raw)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.test/from", nil)
		http.Redirect(rec, req, next, http.StatusFound)
		loc := rec.Header().Get("Location")
		if loc == "" {
			return
		}
		if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") {
			t.Fatalf("Location = %q from SafeNext(%q) = %q; want empty or a single-slash relative path", loc, raw, next)
		}
	})
}
