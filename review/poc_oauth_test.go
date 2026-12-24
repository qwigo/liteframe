//go:build review

package review

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_IdentityIsIssuerAndSubjectOnly(t *testing.T) {
	ids := auth.NewMemoryIdentity()
	ctx := context.Background()
	if err := ids.Link(ctx, "acct_1", "user_v", "https://accounts.google.com", "victim-sub"); err != nil {
		t.Fatal(err)
	}
	_, _, err := ids.Find(ctx, "https://accounts.google.com", "attacker-sub")
	if !errors.Is(err, auth.ErrIdentityNotLinked) {
		t.Fatalf("Find(attacker sub) err = %v, want ErrIdentityNotLinked", err)
	}
	acct, user, err := ids.Find(ctx, "https://accounts.google.com", "victim-sub")
	if err != nil || acct != "acct_1" || user != "user_v" {
		t.Fatalf("Find(victim) = %s %s %v", acct, user, err)
	}
}

func TestAttempt_MicrosoftRejectsCommonTenants(t *testing.T) {
	for _, id := range []string{"common", "organizations", "consumers", "COMMON", ""} {
		if _, err := auth.MicrosoftIssuer(id); err == nil {
			t.Fatalf("MicrosoftIssuer(%q) succeeded", id)
		}
	}
	iss, err := auth.MicrosoftIssuer("11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(iss, "11111111-1111-1111-1111-111111111111") || strings.Contains(iss, "common") {
		t.Fatalf("issuer = %q", iss)
	}
}

func TestAttempt_OAuthAnotherBrowserAndState(t *testing.T) {
	e := newReviewOAuth(t)
	start := e.start("/")
	if start.Code != http.StatusFound {
		t.Fatalf("start status = %d", start.Code)
	}
	loc, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	tx, ok := cookieValue(start, auth.OAuthTxCookieName)
	if !ok {
		t.Fatal("missing oauth-tx cookie")
	}

	// Callback without the flow cookie (another browser).
	cb := loc.Query().Get("redirect_uri")
	if cb == "" {
		cb = "https://example.test/oauth/google/callback"
	}
	code := loc.Query().Get("state") // not a code; follow authorize via client
	_ = code
	req := httptest.NewRequest(http.MethodGet, e.callbackURL("google", loc.Query().Get("state"), "deadcode"), nil)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("callback without cookie created a session")
	}
	if locHdr := rec.Header().Get("Location"); !strings.HasPrefix(locHdr, "/login") {
		t.Fatalf("missing-cookie callback Location = %q, want /login", locHdr)
	}

	// Wrong state with the real cookie.
	req = httptest.NewRequest(http.MethodGet, e.callbackURL("google", "wrong-state", "deadcode"), nil)
	req.AddCookie(&http.Cookie{Name: auth.OAuthTxCookieName, Value: tx})
	rec = httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if _, ok := cookieValue(rec, auth.SessionCookieName); ok {
		t.Fatal("wrong state issued a session cookie")
	}
}

func TestAttempt_OAuthEmailLookalikeDoesNotSignIn(t *testing.T) {
	e := newReviewOAuth(t)
	ctx := context.Background()
	if err := e.ids.Link(ctx, "acct_1", "user_v", e.fake.issuer, "victim-sub"); err != nil {
		t.Fatal(err)
	}
	e.fake.nextSub = "attacker-sub"
	e.fake.nextEmail = "victim@example.test"

	start := e.start("/")
	tx, ok := cookieValue(start, auth.OAuthTxCookieName)
	if !ok {
		t.Fatal("missing tx cookie")
	}
	loc, _ := url.Parse(start.Header().Get("Location"))
	cli := *e.fake.client
	cli.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	authz, err := cli.Get(loc.String())
	if err != nil {
		t.Fatal(err)
	}
	defer authz.Body.Close()
	redir, err := url.Parse(authz.Header.Get("Location"))
	if err != nil || redir.String() == "" {
		t.Fatalf("authorize Location: %v %q", err, authz.Header.Get("Location"))
	}
	req := httptest.NewRequest(http.MethodGet, redir.String(), nil)
	req.AddCookie(&http.Cookie{Name: auth.OAuthTxCookieName, Value: tx})
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if _, ok := cookieValue(rec, auth.SessionCookieName); ok {
		t.Fatal("email lookalike (different sub) signed in")
	}
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, url.QueryEscape(auth.OAuthNotLinkedMessage)) && !strings.HasPrefix(loc, "/login") {
		t.Fatalf("lookalike Location = %q", loc)
	}
}

func TestFinding_InvitationNotBoundToOAuthTx(t *testing.T) {
	e := newReviewOAuth(t)
	token := e.inv.Issue("acct_1", "user_1", time.Hour, "")
	_, _, err := e.inv.Consume(context.Background(), token, "some-other-browser-flow")
	if errors.Is(err, auth.ErrInvitationInvalid) {
		t.Fatal("empty FlowID invitations are browser-bound; this finding is gone")
	}
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	t.Fatal("FINDING: MemoryInvitationStore.Issue with empty flow ID is a bearer token; Consume accepts any browserFlowID")
}

type reviewOAuth struct {
	t     *testing.T
	a     *auth.Authenticator
	ids   *auth.MemoryIdentity
	inv   *auth.MemoryInvitationStore
	fake  *fakeOIDC
	oauth *auth.OAuth
	mux   *http.ServeMux
}

func newReviewOAuth(t *testing.T) *reviewOAuth {
	t.Helper()
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	fake := newFakeOIDC(t, "test-client-id")
	fake.clock = clock
	ids := auth.NewMemoryIdentity()
	inv := auth.NewMemoryInvitationStore(clock)
	o, err := auth.NewOAuth(context.Background(), a, auth.OAuthConfig{
		PublicBase: "https://example.test",
		Providers: map[string]auth.ProviderConfig{
			"google": {
				Issuer:       fake.issuer,
				ClientID:     fake.clientID,
				ClientSecret: "test-client-secret",
			},
		},
		Identity:    ids,
		Invitations: inv,
		Clock:       clock,
		HTTPClient:  fake.client,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /oauth/{provider}/start", o.StartHandler())
	mux.Handle("GET /oauth/{provider}/callback", o.CallbackHandler())
	mux.Handle("POST /oauth/link", a.RequireLogin(a.RequireRecentAuth(0, o.LinkHandler())))
	return &reviewOAuth{t: t, a: a, ids: ids, inv: inv, fake: fake, oauth: o, mux: mux}
}

func (e *reviewOAuth) start(next string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/oauth/google/start?next="+url.QueryEscape(next), nil)
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *reviewOAuth) callbackURL(provider, state, code string) string {
	q := url.Values{"state": {state}, "code": {code}}
	return "https://example.test/oauth/" + provider + "/callback?" + q.Encode()
}

type fakeAuthz struct {
	challenge, nonce, redirect, clientID string
}

type fakeOIDC struct {
	t        *testing.T
	server   *httptest.Server
	priv     *rsa.PrivateKey
	kid      string
	clientID string
	issuer   string
	client   *http.Client
	clock    *auth.FakeClock

	mu           sync.Mutex
	codes        map[string]fakeAuthz
	nextSub      string
	nextEmail    string
	nextAud      string
	omitNonce    bool
	nextNonce    *string
	nextAuthTime *int64
}

func newFakeOIDC(t *testing.T, clientID string) *fakeOIDC {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{
		t: t, priv: priv, kid: "test-key-1", clientID: clientID,
		codes: make(map[string]fakeAuthz), nextSub: "user-sub-1",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.serveDiscovery)
	mux.HandleFunc("/authorize", f.serveAuthorize)
	mux.HandleFunc("/token", f.serveToken)
	mux.HandleFunc("/jwks", f.serveJWKS)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	f.issuer = f.server.URL
	f.client = f.server.Client()
	return f
}

func (f *fakeOIDC) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                 f.server.URL,
		"authorization_endpoint": f.server.URL + "/authorize",
		"token_endpoint":         f.server.URL + "/token",
		"jwks_uri":               f.server.URL + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
	})
}

func (f *fakeOIDC) serveJWKS(w http.ResponseWriter, r *http.Request) {
	n := base64.RawURLEncoding.EncodeToString(f.priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.priv.E)).Bytes())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA", "kid": f.kid, "use": "sig", "alg": "RS256", "n": n, "e": e,
		}},
	})
}

func (f *fakeOIDC) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	code := randText()
	f.mu.Lock()
	f.codes[code] = fakeAuthz{
		challenge: q.Get("code_challenge"),
		nonce:     q.Get("nonce"),
		redirect:  q.Get("redirect_uri"),
		clientID:  q.Get("client_id"),
	}
	f.mu.Unlock()
	u, _ := url.Parse(q.Get("redirect_uri"))
	qq := u.Query()
	qq.Set("code", code)
	qq.Set("state", q.Get("state"))
	u.RawQuery = qq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (f *fakeOIDC) serveToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	code := r.FormValue("code")
	verifier := r.FormValue("code_verifier")
	f.mu.Lock()
	az, ok := f.codes[code]
	delete(f.codes, code)
	sub := f.nextSub
	email := f.nextEmail
	aud := f.nextAud
	omit := f.omitNonce
	nonceOverride := f.nextNonce
	authTime := f.nextAuthTime
	f.mu.Unlock()
	if !ok {
		http.Error(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	if az.challenge != "" {
		sum := sha256Sum([]byte(verifier))
		chal := base64.RawURLEncoding.EncodeToString(sum)
		if chal != az.challenge {
			http.Error(w, "pkce", http.StatusBadRequest)
			return
		}
	}
	if aud == "" {
		aud = f.clientID
	}
	now := time.Now()
	if f.clock != nil {
		now = f.clock.Now()
	}
	claims := jwt.MapClaims{
		"iss": f.server.URL,
		"sub": sub,
		"aud": aud,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
	if email != "" {
		claims["email"] = email
	}
	if !omit {
		nonce := az.nonce
		if nonceOverride != nil {
			nonce = *nonceOverride
		}
		if nonce != "" {
			claims["nonce"] = nonce
		}
	}
	if authTime != nil {
		claims["auth_time"] = *authTime
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = f.kid
	raw, err := tok.SignedString(f.priv)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "not-stored",
		"token_type":   "Bearer",
		"id_token":     raw,
	})
}

func randText() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func sha256Sum(p []byte) []byte {
	sum := sha256.Sum256(p)
	return sum[:]
}
