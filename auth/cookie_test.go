package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSetSessionCookieStrictAttributes(t *testing.T) {
	const token = "session.jwt.token"
	rec := httptest.NewRecorder()
	SetSessionCookie(rec, token, http.SameSiteStrictMode)

	if SessionCookieName != "__Host-session" {
		t.Fatalf("SessionCookieName = %q, want __Host-session", SessionCookieName)
	}
	assertHostSessionCookie(t, rec, token, http.SameSiteStrictMode, true)
}

func TestSetOAuthTxCookieAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	SetOAuthTxCookie(rec, "flow-id-value")
	if OAuthTxCookieName != "__Host-oauth-tx" {
		t.Fatalf("OAuthTxCookieName = %q, want __Host-oauth-tx", OAuthTxCookieName)
	}
	c := parseSingleSetCookie(t, rec)
	if c.Name != OAuthTxCookieName {
		t.Fatalf("Name = %q, want %q", c.Name, OAuthTxCookieName)
	}
	if c.Value != "flow-id-value" {
		t.Fatalf("Value = %q", c.Value)
	}
	if c.Path != "/" {
		t.Fatalf("Path = %q, want /", c.Path)
	}
	if c.Domain != "" {
		t.Fatalf("Domain = %q, want empty", c.Domain)
	}
	if !c.HttpOnly {
		t.Fatal("HttpOnly = false, want true")
	}
	if !c.Secure {
		t.Fatal("Secure = false, want true")
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("SameSite = %v, want Lax", c.SameSite)
	}
	if c.MaxAge != oauthTxMaxAge {
		t.Fatalf("MaxAge = %d, want %d", c.MaxAge, oauthTxMaxAge)
	}
	raw := rawSetCookie(t, rec)
	if strings.Contains(strings.ToLower(raw), "domain=") {
		t.Fatalf("raw Set-Cookie has Domain=: %s", raw)
	}
}

func TestSetSessionCookieLaxAttributes(t *testing.T) {
	const token = "oauth.jwt.token"
	rec := httptest.NewRecorder()
	SetSessionCookie(rec, token, http.SameSiteLaxMode)
	assertHostSessionCookie(t, rec, token, http.SameSiteLaxMode, true)
}

func assertHostSessionCookie(t *testing.T, rec *httptest.ResponseRecorder, wantValue string, wantSameSite http.SameSite, sessionLifetime bool) {
	t.Helper()
	c := parseSingleSetCookie(t, rec)
	if c.Name != SessionCookieName {
		t.Fatalf("Name = %q, want %q", c.Name, SessionCookieName)
	}
	if c.Value != wantValue {
		t.Fatalf("Value = %q, want %q", c.Value, wantValue)
	}
	if c.Path != "/" {
		t.Fatalf("Path = %q, want /", c.Path)
	}
	if c.Domain != "" {
		t.Fatalf("Domain = %q, want empty", c.Domain)
	}
	if !c.HttpOnly {
		t.Fatal("HttpOnly = false, want true")
	}
	if !c.Secure {
		t.Fatal("Secure = false, want true")
	}
	if c.SameSite != wantSameSite {
		t.Fatalf("SameSite = %v, want %v", c.SameSite, wantSameSite)
	}

	raw := rawSetCookie(t, rec)
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "domain=") {
		t.Fatalf("raw Set-Cookie has Domain=: %s", raw)
	}
	if sessionLifetime {
		if c.MaxAge != 0 {
			t.Fatalf("MaxAge = %d, want 0 (session cookie, no Max-Age)", c.MaxAge)
		}
		if !c.Expires.IsZero() {
			t.Fatalf("Expires = %v, want unset", c.Expires)
		}
		if strings.Contains(lower, "max-age=") {
			t.Fatalf("raw Set-Cookie has Max-Age=: %s", raw)
		}
		if strings.Contains(lower, "expires=") {
			t.Fatalf("raw Set-Cookie has Expires=: %s", raw)
		}
	}
}

func TestReadSessionCookie(t *testing.T) {
	cases := []struct {
		name    string
		cookies []*http.Cookie
		want    string
		ok      bool
	}{
		{
			name: "no cookie",
		},
		{
			name:    "one session cookie",
			cookies: []*http.Cookie{{Name: SessionCookieName, Value: "abc"}},
			want:    "abc",
			ok:      true,
		},
		{
			name: "two session cookies",
			cookies: []*http.Cookie{
				{Name: SessionCookieName, Value: "abc"},
				{Name: SessionCookieName, Value: "def"},
			},
		},
		{
			name:    "unrelated cookie names ignored",
			cookies: []*http.Cookie{{Name: "session", Value: "abc"}, {Name: "other", Value: "xyz"}},
		},
		{
			name: "two Cookie headers",
			cookies: []*http.Cookie{
				{Name: SessionCookieName, Value: "one"},
				{Name: SessionCookieName, Value: "two"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
			for _, c := range tc.cookies {
				req.AddCookie(c)
			}
			got, ok := ReadSessionCookie(req)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("ReadSessionCookie() = %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}

	t.Run("two Cookie header lines", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
		req.Header.Add("Cookie", SessionCookieName+"=abc")
		req.Header.Add("Cookie", SessionCookieName+"=def")
		got, ok := ReadSessionCookie(req)
		if ok || got != "" {
			t.Fatalf("ReadSessionCookie() = %q, %v; want empty, false", got, ok)
		}
	})
}

func TestClearSessionCookie(t *testing.T) {
	rec := httptest.NewRecorder()
	ClearSessionCookie(rec)

	c := parseSingleSetCookie(t, rec)
	if c.Name != SessionCookieName {
		t.Fatalf("Name = %q, want %q", c.Name, SessionCookieName)
	}
	if c.Value != "" {
		t.Fatalf("Value = %q, want empty", c.Value)
	}
	if c.Path != "/" {
		t.Fatalf("Path = %q, want /", c.Path)
	}
	if c.Domain != "" {
		t.Fatalf("Domain = %q, want empty", c.Domain)
	}
	if !c.HttpOnly {
		t.Fatal("HttpOnly = false, want true")
	}
	if !c.Secure {
		t.Fatal("Secure = false, want true")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("SameSite = %v, want Strict", c.SameSite)
	}
	if c.MaxAge >= 0 {
		t.Fatalf("MaxAge = %d, want < 0", c.MaxAge)
	}
	if !c.Expires.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("Expires = %v, want unix 0", c.Expires)
	}
}

func parseSingleSetCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Set-Cookie count = %d, want 1 (headers=%v)", len(cookies), rec.Result().Header["Set-Cookie"])
	}
	return cookies[0]
}

func rawSetCookie(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	vals := rec.Result().Header.Values("Set-Cookie")
	if len(vals) != 1 {
		t.Fatalf("Set-Cookie headers = %d, want 1", len(vals))
	}
	return vals[0]
}
