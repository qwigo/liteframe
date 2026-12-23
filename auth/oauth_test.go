package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type oauthEnv struct {
	t     *testing.T
	a     *Authenticator
	store *MemoryStore
	ids   *MemoryIdentity
	flows *MemoryFlowStore
	fake  *fakeOIDC
	oauth *OAuth
	clock *FakeClock
	mux   *http.ServeMux
}

func newOAuthEnv(t *testing.T) *oauthEnv {
	t.Helper()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	fake := newFakeOIDC(t, "test-client-id")
	ids := NewMemoryIdentity()
	flows := NewMemoryFlowStore(clock)
	o, err := NewOAuth(context.Background(), a, OAuthConfig{
		PublicBase: "https://example.test",
		Providers: map[string]ProviderConfig{
			"google": {
				Issuer:       fake.Issuer(),
				ClientID:     fake.clientID,
				ClientSecret: fakeClientSecret,
			},
		},
		Identity:   ids,
		Flows:      flows,
		Clock:      clock,
		HTTPClient: fake.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /oauth/{provider}/start", o.StartHandler())
	return &oauthEnv{
		t: t, a: a, store: store, ids: ids, flows: flows,
		fake: fake, oauth: o, clock: clock, mux: mux,
	}
}

func (e *oauthEnv) start(next string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/oauth/google/start?next="+url.QueryEscape(next), nil)
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func TestOAuthStartSetsFlowCookieAndRedirects(t *testing.T) {
	e := newOAuthEnv(t)
	rec := e.start("/a")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc.String(), e.fake.Issuer()) {
		t.Fatalf("Location = %q, want prefix %q", loc.String(), e.fake.Issuer())
	}
	if loc.Query().Get("code_challenge") == "" {
		t.Fatal("Location missing code_challenge")
	}
	if loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("code_challenge_method = %q", loc.Query().Get("code_challenge_method"))
	}
	if loc.Query().Get("nonce") == "" {
		t.Fatal("Location missing nonce")
	}
	if loc.Query().Get("claims") != googleAuthTimeClaims {
		t.Fatalf("claims = %q", loc.Query().Get("claims"))
	}

	c := cookieNamed(t, rec, OAuthTxCookieName)
	if c.MaxAge != oauthTxMaxAge {
		t.Fatalf("MaxAge = %d, want %d", c.MaxAge, oauthTxMaxAge)
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("SameSite = %v, want Lax", c.SameSite)
	}
	if !c.HttpOnly || !c.Secure || c.Path != "/" || c.Domain != "" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	if c.Value == "" {
		t.Fatal("empty oauth-tx cookie")
	}
}

func TestOAuthStartCookieIsNotFlowBlob(t *testing.T) {
	e := newOAuthEnv(t)
	rec := e.start("/a")
	c := cookieNamed(t, rec, OAuthTxCookieName)
	if strings.Contains(c.Value, "{") || strings.Contains(c.Value, "verifier") {
		t.Fatalf("cookie looks like a flow blob: %q", c.Value)
	}
	if json.Valid([]byte(c.Value)) {
		t.Fatalf("cookie is JSON: %q", c.Value)
	}
	flow, ok, err := e.flows.Take(context.Background(), c.Value)
	if err != nil || !ok {
		t.Fatalf("Take cookie value: ok=%v err=%v", ok, err)
	}
	if c.Value == flow.Verifier || c.Value == flow.State || c.Value == flow.Nonce {
		t.Fatal("cookie value is verifier, state, or nonce")
	}
	if flow.Verifier == "" || flow.State == "" || flow.Nonce == "" {
		t.Fatal("stored flow missing PKCE/state/nonce")
	}
	if flow.Next != "/a" {
		t.Fatalf("flow.Next = %q", flow.Next)
	}
}

func TestOAuthStartTooManyFromOneIP(t *testing.T) {
	e := newOAuthEnv(t)
	for i := 0; i < OAuthMaxFlowsPerIP; i++ {
		rec := e.start("/a")
		if rec.Code != http.StatusFound {
			t.Fatalf("start %d status = %d, want 302", i+1, rec.Code)
		}
	}
	rec := e.start("/a")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
}

func cookieNamed(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing cookie %q (have %v)", name, rec.Result().Header["Set-Cookie"])
	return nil
}
