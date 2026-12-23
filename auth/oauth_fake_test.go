package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

const fakeClientSecret = "test-client-secret"

type fakeAuthz struct {
	challenge string
	nonce     string
	redirect  string
	clientID  string
}

type fakeOIDC struct {
	t        *testing.T
	server   *httptest.Server
	priv     *rsa.PrivateKey
	kid      string
	clientID string
	clock    Clock

	mu    sync.Mutex
	codes map[string]fakeAuthz

	nextSub      string
	nextEmail    string
	nextAud      string
	nextNonce    *string
	nextAuthTime *int64
	omitNonce    bool
}

func newFakeOIDC(t *testing.T, clientID string) *fakeOIDC {
	t.Helper()
	if clientID == "" {
		clientID = "test-client-id"
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{
		t:        t,
		priv:     priv,
		kid:      "test-key-1",
		clientID: clientID,
		clock:    RealClock{},
		codes:    make(map[string]fakeAuthz),
		nextSub:  "user-sub-1",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.serveDiscovery)
	mux.HandleFunc("/authorize", f.serveAuthorize)
	mux.HandleFunc("/token", f.serveToken)
	mux.HandleFunc("/jwks", f.serveJWKS)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeOIDC) Issuer() string { return f.server.URL }

func (f *fakeOIDC) Client() *http.Client { return f.server.Client() }

func (f *fakeOIDC) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                            f.server.URL,
		"authorization_endpoint":            f.server.URL + "/authorize",
		"token_endpoint":                    f.server.URL + "/token",
		"jwks_uri":                          f.server.URL + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported":          []string{"code"},
		"subject_types_supported":           []string{"public"},
	})
}

func (f *fakeOIDC) serveJWKS(w http.ResponseWriter, r *http.Request) {
	pub := f.priv.PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"kid": f.kid,
			"use": "sig",
			"alg": "RS256",
			"n":   n,
			"e":   e,
		}},
	})
}

func (f *fakeOIDC) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != f.clientID {
		http.Error(w, "invalid client", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "PKCE S256 required", http.StatusBadRequest)
		return
	}
	redirect := q.Get("redirect_uri")
	if redirect == "" {
		http.Error(w, "redirect_uri required", http.StatusBadRequest)
		return
	}
	code := rand.Text()
	f.mu.Lock()
	f.codes[code] = fakeAuthz{
		challenge: q.Get("code_challenge"),
		nonce:     q.Get("nonce"),
		redirect:  redirect,
		clientID:  q.Get("client_id"),
	}
	f.mu.Unlock()
	u, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, "bad redirect", http.StatusBadRequest)
		return
	}
	vals := u.Query()
	vals.Set("code", code)
	if st := q.Get("state"); st != "" {
		vals.Set("state", st)
	}
	u.RawQuery = vals.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (f *fakeOIDC) serveToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	code := r.FormValue("code")
	verifier := r.FormValue("code_verifier")
	f.mu.Lock()
	authz, ok := f.codes[code]
	if ok {
		delete(f.codes, code)
	}
	f.mu.Unlock()
	if !ok {
		writeOAuthTokenError(w, "invalid_grant")
		return
	}
	if s256Challenge(verifier) != authz.challenge {
		writeOAuthTokenError(w, "invalid_grant")
		return
	}
	raw, err := f.signIDToken(authz)
	if err != nil {
		http.Error(w, "sign", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "fake-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     raw,
	})
}

func (f *fakeOIDC) signIDToken(authz fakeAuthz) (string, error) {
	now := f.clock.Now()
	if now.IsZero() {
		now = time.Now()
	}
	f.mu.Lock()
	sub := f.nextSub
	email := f.nextEmail
	aud := f.nextAud
	nonceOverride := f.nextNonce
	omitNonce := f.omitNonce
	authTime := f.nextAuthTime
	f.mu.Unlock()
	if sub == "" {
		sub = "user-sub-1"
	}
	if aud == "" {
		aud = f.clientID
	}
	claims := jwt.MapClaims{
		"iss": f.server.URL,
		"sub": sub,
		"aud": aud,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	}
	if !omitNonce {
		nonce := authz.nonce
		if nonceOverride != nil {
			nonce = *nonceOverride
		}
		if nonce != "" {
			claims["nonce"] = nonce
		}
	}
	if email != "" {
		claims["email"] = email
	}
	if authTime != nil {
		claims["auth_time"] = *authTime
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = f.kid
	return tok.SignedString(f.priv)
}

func (f *fakeOIDC) setSubject(sub string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextSub = sub
}

func (f *fakeOIDC) setEmail(email string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextEmail = email
}

func (f *fakeOIDC) setAudience(aud string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextAud = aud
}

func (f *fakeOIDC) setNonce(nonce string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextNonce = &nonce
}

func (f *fakeOIDC) omitNonceClaim() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.omitNonce = true
}

func (f *fakeOIDC) setAuthTime(unix int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextAuthTime = &unix
}

func (f *fakeOIDC) clearAuthTime() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextAuthTime = nil
}

func s256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func writeOAuthTokenError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func TestFakeOIDCCorrectVerifierReturnsIDToken(t *testing.T) {
	f := newFakeOIDC(t, "test-client-id")
	verifier := oauth2.GenerateVerifier()
	code := authorizeFake(t, f, verifier, "nonce-1", "https://example.test/oauth/google/callback")
	raw := exchangeFake(t, f, code, verifier, true)
	if raw == "" {
		t.Fatal("expected id_token")
	}

	ctx := oidc.ClientContext(context.Background(), f.Client())
	provider, err := oidc.NewProvider(ctx, f.Issuer())
	if err != nil {
		t.Fatal(err)
	}
	idt, err := provider.Verifier(&oidc.Config{
		ClientID:             "test-client-id",
		SupportedSigningAlgs: []string{oidc.RS256},
	}).Verify(ctx, raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if idt.Subject != "user-sub-1" {
		t.Fatalf("sub = %q", idt.Subject)
	}
	if idt.Nonce != "nonce-1" {
		t.Fatalf("nonce = %q", idt.Nonce)
	}
}

func TestFakeOIDCWrongVerifierFails(t *testing.T) {
	f := newFakeOIDC(t, "test-client-id")
	verifier := oauth2.GenerateVerifier()
	code := authorizeFake(t, f, verifier, "nonce-1", "https://example.test/oauth/google/callback")
	raw := exchangeFake(t, f, code, "wrong-verifier-value-not-matching-challenge", false)
	if raw != "" {
		t.Fatal("wrong verifier must not return an id_token")
	}
}

func authorizeFake(t *testing.T, f *fakeOIDC, verifier, nonce, redirect string) string {
	t.Helper()
	q := url.Values{}
	q.Set("client_id", f.clientID)
	q.Set("redirect_uri", redirect)
	q.Set("response_type", "code")
	q.Set("scope", "openid")
	q.Set("state", "state-1")
	q.Set("nonce", nonce)
	q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(verifier))
	q.Set("code_challenge_method", "S256")
	req, err := http.NewRequest(http.MethodGet, f.server.URL+"/authorize?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *f.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("authorize status = %d body %s", res.StatusCode, body)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatal("authorize redirect missing code")
	}
	return code
}

func exchangeFake(t *testing.T, f *fakeOIDC, code, verifier string, wantOK bool) string {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", "https://example.test/oauth/google/callback")
	form.Set("client_id", f.clientID)
	form.Set("client_secret", fakeClientSecret)
	form.Set("code_verifier", verifier)
	req, err := http.NewRequest(http.MethodPost, f.server.URL+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := f.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if !wantOK {
		if res.StatusCode == http.StatusOK {
			t.Fatalf("wrong verifier succeeded: %s", body)
		}
		return ""
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("token status = %d body %s", res.StatusCode, body)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	if tok.IDToken == "" {
		t.Fatal("missing id_token")
	}
	return tok.IDToken
}
