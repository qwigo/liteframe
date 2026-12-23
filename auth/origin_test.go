package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// originRequest builds a request the way Go's CrossOriginProtection tests
// do, clearing URL.Scheme/Host so Host is taken from the URL (go.dev/issue/73151).
func originRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.URL.Scheme = ""
	req.URL.Host = ""
	return req
}

type originProbe struct {
	logoutGets  int
	logoutPosts int
}

func (p *originProbe) handler() http.Handler {
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	mux.HandleFunc("GET /{$}", ok)
	mux.HandleFunc("POST /login", ok)
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		p.logoutGets++
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		p.logoutPosts++
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func TestProtectRejectsCrossSitePOST(t *testing.T) {
	const hostURL = "https://example.test"
	cases := []struct {
		name         string
		method       string
		path         string
		secFetchSite string
		origin       string
		wantStatus   int
		wantPost     int
	}{
		{
			name:         "POST /login Sec-Fetch-Site cross-site",
			method:       http.MethodPost,
			path:         "/login",
			secFetchSite: "cross-site",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "POST /logout Sec-Fetch-Site same-site",
			method:       http.MethodPost,
			path:         "/logout",
			secFetchSite: "same-site",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:       "POST /login mismatched Origin",
			method:     http.MethodPost,
			path:       "/login",
			origin:     "https://evil.example",
			wantStatus: http.StatusForbidden,
		},
		{
			name:         "POST /login Sec-Fetch-Site same-origin",
			method:       http.MethodPost,
			path:         "/login",
			secFetchSite: "same-origin",
			wantStatus:   http.StatusOK,
		},
		{
			name:         "GET /logout cross-site allowed",
			method:       http.MethodGet,
			path:         "/logout",
			secFetchSite: "cross-site",
			wantStatus:   http.StatusOK,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &originProbe{}
			h := Protect(p.handler(), OriginConfig{})
			req := originRequest(tc.method, hostURL+tc.path)
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if p.logoutPosts != 0 {
				t.Fatalf("POST /logout handler ran %d times, want 0 for this case", p.logoutPosts)
			}
		})
	}
}

func TestProtectTrustedOrigin(t *testing.T) {
	const trusted = "https://app.example"
	p := &originProbe{}
	h := Protect(p.handler(), OriginConfig{TrustedOrigins: []string{trusted}})
	req := originRequest(http.MethodPost, "https://example.test/login")
	req.Header.Set("Origin", trusted)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted origin status = %d, want 200", rec.Code)
	}

	denied := Protect(p.handler(), OriginConfig{})
	req = originRequest(http.MethodPost, "https://example.test/login")
	req.Header.Set("Origin", trusted)
	rec = httptest.NewRecorder()
	denied.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("default config status = %d, want 403", rec.Code)
	}
}

func TestProtectHSTSHeader(t *testing.T) {
	p := &originProbe{}
	on := Protect(p.handler(), OriginConfig{EnableHSTS: true})
	req := originRequest(http.MethodGet, "https://example.test/")
	rec := httptest.NewRecorder()
	on.ServeHTTP(rec, req)
	got := rec.Result().Header.Get("Strict-Transport-Security")
	if got != hstsHeader {
		t.Fatalf("HSTS = %q, want %q", got, hstsHeader)
	}

	off := Protect(p.handler(), OriginConfig{})
	req = originRequest(http.MethodGet, "https://example.test/")
	rec = httptest.NewRecorder()
	off.ServeHTTP(rec, req)
	if rec.Result().Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("default HSTS = %q, want empty", rec.Result().Header.Get("Strict-Transport-Security"))
	}

	offFalse := Protect(p.handler(), OriginConfig{EnableHSTS: false})
	req = originRequest(http.MethodGet, "https://example.test/")
	rec = httptest.NewRecorder()
	offFalse.ServeHTTP(rec, req)
	if rec.Result().Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("EnableHSTS false HSTS = %q, want empty", rec.Result().Header.Get("Strict-Transport-Security"))
	}

	forbidden := Protect(p.handler(), OriginConfig{EnableHSTS: true})
	req = originRequest(http.MethodPost, "https://example.test/login")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	forbidden.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST status = %d, want 403", rec.Code)
	}
	if rec.Result().Header.Get("Strict-Transport-Security") != hstsHeader {
		t.Fatalf("HSTS on 403 = %q, want %q", rec.Result().Header.Get("Strict-Transport-Security"), hstsHeader)
	}
}

func TestProtectSourceHasNoInsecureBypass(t *testing.T) {
	src, err := os.ReadFile("origin.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "AddInsecureBypassPattern") {
		t.Fatal("origin.go must not call or mention AddInsecureBypassPattern")
	}
}
