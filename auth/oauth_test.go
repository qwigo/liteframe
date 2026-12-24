package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type oauthEnv struct {
	t     *testing.T
	a     *Authenticator
	store *MemoryStore
	ids   *MemoryIdentity
	inv   *MemoryInvitationStore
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
	fake.clock = clock
	ids := NewMemoryIdentity()
	inv := NewMemoryInvitationStore(clock)
	flows := NewMemoryFlowStore(clock)
	o, err := NewOAuth(context.Background(), a, OAuthConfig{
		PublicBase: "https://example.test",
		Providers: map[string]ProviderConfig{
			"google": {
				Issuer:       fake.Issuer(),
				ClientID:     fake.clientID,
				ClientSecret: fakeClientSecret,
			},
			"microsoft": {
				Issuer:       fake.Issuer(),
				ClientID:     fake.clientID,
				ClientSecret: fakeClientSecret,
				TenantID:     "11111111-1111-1111-1111-111111111111",
			},
		},
		Identity:    ids,
		Invitations: inv,
		Flows:       flows,
		Clock:       clock,
		HTTPClient:  fake.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /oauth/{provider}/start", o.StartHandler())
	mux.Handle("GET /oauth/{provider}/callback", o.CallbackHandler())
	mux.Handle("POST /oauth/link", a.RequireLogin(a.RequireRecentAuth(0, o.LinkHandler())))
	return &oauthEnv{
		t: t, a: a, store: store, ids: ids, inv: inv, flows: flows,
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

func (e *oauthEnv) captureCode(authorizeURL string) (code, state string) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, authorizeURL, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	client := *e.fake.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize status = %d", res.StatusCode)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	return loc.Query().Get("code"), loc.Query().Get("state")
}

func (e *oauthEnv) callback(provider, code, state, extra string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	raw := "https://example.test/oauth/" + provider + "/callback?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(state)
	if extra != "" {
		raw += "&" + extra
	}
	req := httptest.NewRequest(http.MethodGet, raw, nil)
	req.RemoteAddr = "192.0.2.1:1234"
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *oauthEnv) finishOAuth(provider, extra string, extraCookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	if provider == "" {
		provider = "google"
	}
	startReq := httptest.NewRequest(http.MethodGet, "https://example.test/oauth/"+provider+"/start?next=/dash", nil)
	startReq.RemoteAddr = "192.0.2.1:1234"
	startRec := httptest.NewRecorder()
	e.mux.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusFound {
		e.t.Fatalf("start status = %d", startRec.Code)
	}
	tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
	code, state := e.captureCode(startRec.Header().Get("Location"))
	cookies := append([]*http.Cookie{tx}, extraCookies...)
	return e.callback(provider, code, state, extra, cookies...)
}

func (e *oauthEnv) linkFakeUser() {
	e.t.Helper()
	if err := e.ids.Link(context.Background(), "acct_1", "user_1", e.fake.Issuer(), "user-sub-1"); err != nil {
		e.t.Fatal(err)
	}
}

func TestOAuthCallbackSignsInByIssSub(t *testing.T) {
	e := newOAuthEnv(t)
	e.linkFakeUser()
	rec := e.finishOAuth("google", "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/dash" {
		t.Fatalf("Location = %q, want /dash", rec.Header().Get("Location"))
	}
	sess := cookieNamed(t, rec, SessionCookieName)
	if sess.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session SameSite = %v, want Lax", sess.SameSite)
	}
	claims, err := e.a.Tokens.Validate(sess.Value, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AccountID != "acct_1" || claims.UserID != "user_1" {
		t.Fatalf("claims = %s/%s", claims.AccountID, claims.UserID)
	}
	if _, err := e.store.Check(context.Background(), claims.SessionID, "acct_1", "user_1"); err != nil {
		t.Fatalf("Store.Check: %v", err)
	}
}

func TestOAuthCallbackFailureTable(t *testing.T) {
	type setupFn func(e *oauthEnv) *httptest.ResponseRecorder
	cases := []struct {
		name  string
		setup setupFn
	}{
		{
			name: "replayed callback",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				first := e.callback("google", code, state, "", tx)
				if first.Code != http.StatusSeeOther || first.Header().Get("Location") != "/dash" {
					e.t.Fatalf("first callback status=%d loc=%q", first.Code, first.Header().Get("Location"))
				}
				return e.callback("google", code, state, "", tx)
			},
		},
		{
			name: "different browser missing cookie",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				code, state := e.captureCode(startRec.Header().Get("Location"))
				return e.callback("google", code, state, "")
			},
		},
		{
			name: "wrong state",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, _ := e.captureCode(startRec.Header().Get("Location"))
				return e.callback("google", code, "attacker-state", "", tx)
			},
		},
		{
			name: "google flow to microsoft callback",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				return e.callback("microsoft", code, state, "", tx)
			},
		},
		{
			name: "wrong iss parameter",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				return e.callback("google", code, state, "iss="+url.QueryEscape("https://evil.example"), tx)
			},
		},
		{
			name: "wrong nonce",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				e.fake.setNonce("attacker-nonce")
				return e.callback("google", code, state, "", tx)
			},
		},
		{
			name: "missing nonce",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				e.fake.omitNonceClaim()
				return e.callback("google", code, state, "", tx)
			},
		},
		{
			name: "code for a different PKCE challenge",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startA := e.start("/dash")
				codeA, _ := e.captureCode(startA.Header().Get("Location"))
				startB := e.start("/dash")
				txB := cookieNamed(e.t, startB, OAuthTxCookieName)
				_, stateB := e.captureCode(startB.Header().Get("Location"))
				return e.callback("google", codeA, stateB, "", txB)
			},
		},
		{
			name: "wrong audience",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				e.fake.setAudience("other-client-id")
				return e.callback("google", code, state, "", tx)
			},
		},
		{
			name: "expired flow",
			setup: func(e *oauthEnv) *httptest.ResponseRecorder {
				e.linkFakeUser()
				startRec := e.start("/dash")
				tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
				code, state := e.captureCode(startRec.Header().Get("Location"))
				e.clock.Advance(11 * time.Minute)
				return e.callback("google", code, state, "", tx)
			},
		},
	}

	var messages []string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newOAuthEnv(t)
			rec := tc.setup(e)
			msg := assertOAuthFailure(t, e, rec)
			messages = append(messages, msg)
		})
	}
	for i := 1; i < len(messages); i++ {
		if messages[i] != messages[0] {
			t.Fatalf("failure messages differ: %q vs %q", messages[0], messages[i])
		}
	}
}

func assertOAuthFailure(t *testing.T, e *oauthEnv, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303 (headers=%v)", rec.Code, rec.Header())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Path != "/login" {
		t.Fatalf("Location path = %q, want /login", loc.Path)
	}
	msg := loc.Query().Get("error")
	if msg != OAuthFailedMessage {
		t.Fatalf("error = %q, want %q", msg, OAuthFailedMessage)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name != SessionCookieName || c.Value == "" || c.MaxAge < 0 {
			continue
		}
		if _, err := e.a.Tokens.Validate(c.Value, TokenTypeSession); err == nil {
			t.Fatal("failure created a session cookie")
		}
	}
	return msg
}

func TestOAuthSessionHasNoProviderTokenFields(t *testing.T) {
	var s Session
	st := reflect.TypeOf(s)
	for i := 0; i < st.NumField(); i++ {
		name := strings.ToLower(st.Field(i).Name)
		for _, bad := range []string{"accesstoken", "refreshtoken", "idtoken", "providertoken", "oauth"} {
			if strings.Contains(name, bad) {
				t.Errorf("Session has provider-token-like field %s", st.Field(i).Name)
			}
		}
	}
}

func TestOAuthAnonymousCallbackDoesNotCreateUser(t *testing.T) {
	e := newOAuthEnv(t)
	e.fake.setSubject("brand-new-sub")
	rec := e.finishOAuth("google", "")
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc.Path != "/login" || loc.Query().Get("error") != OAuthNotLinkedMessage {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
	_, _, err := e.ids.Find(context.Background(), e.fake.Issuer(), "brand-new-sub")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatalf("Find after anonymous callback = %v, want not linked", err)
	}
}

func TestOAuthLinkRecentAuth(t *testing.T) {
	e := newOAuthEnv(t)
	_, token := issueSession(t, e.a, e.store, "acct_1", "user_1")
	e.fake.setSubject("link-sub")
	sessCookie := &http.Cookie{Name: SessionCookieName, Value: token}
	cb := e.finishOAuth("google", "", sessCookie)
	if cb.Code != http.StatusSeeOther {
		t.Fatalf("callback status = %d", cb.Code)
	}
	_, _, err := e.ids.Find(context.Background(), e.fake.Issuer(), "link-sub")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatal("callback must not auto-link")
	}

	req := httptest.NewRequest(http.MethodPost, "https://example.test/oauth/link", strings.NewReader("next=/settings"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("link status = %d, want 303", rec.Code)
	}
	accountID, userID, err := e.ids.Find(context.Background(), e.fake.Issuer(), "link-sub")
	if err != nil {
		t.Fatal(err)
	}
	if accountID != "acct_1" || userID != "user_1" {
		t.Fatalf("linked %s/%s", accountID, userID)
	}
}

func TestOAuthLinkRequiresRecentAuth(t *testing.T) {
	e := newOAuthEnv(t)
	_, token := issueSession(t, e.a, e.store, "acct_1", "user_1")
	e.clock.Advance(11 * time.Minute)
	req := httptest.NewRequest(http.MethodPost, "https://example.test/oauth/link", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/reauth" {
		t.Fatalf("Location = %q, want /reauth", rec.Header().Get("Location"))
	}
	_, _, err := e.ids.Find(context.Background(), e.fake.Issuer(), "link-sub")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatal("stale session must not link")
	}
}

func TestOAuthInvitationReuseFails(t *testing.T) {
	e := newOAuthEnv(t)
	invToken := e.inv.Issue("acct_9", "user_9", time.Hour, "")

	run := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://example.test/oauth/google/start?invitation="+url.QueryEscape(invToken), nil)
		req.RemoteAddr = "192.0.2.1:1234"
		startRec := httptest.NewRecorder()
		e.mux.ServeHTTP(startRec, req)
		tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
		code, state := e.captureCode(startRec.Header().Get("Location"))
		return e.callback("google", code, state, "", tx)
	}

	e.fake.setSubject("invited-sub")
	first := run()
	if first.Code != http.StatusSeeOther || first.Header().Get("Location") != "/" {
		t.Fatalf("first invitation callback = %d %q", first.Code, first.Header().Get("Location"))
	}
	accountID, userID, err := e.ids.Find(context.Background(), e.fake.Issuer(), "invited-sub")
	if err != nil || accountID != "acct_9" || userID != "user_9" {
		t.Fatalf("Find after invite = %s/%s err=%v", accountID, userID, err)
	}

	e.fake.setSubject("invited-sub-reuse")
	second := run()
	assertOAuthFailure(t, e, second)
	_, _, err = e.ids.Find(context.Background(), e.fake.Issuer(), "invited-sub-reuse")
	if !errors.Is(err, ErrIdentityNotLinked) {
		t.Fatal("reused invitation must not link a second identity")
	}
}

func TestMemoryFlowStoreTakeIsSingleUse(t *testing.T) {
	ctx := context.Background()
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	s := NewMemoryFlowStore(clock)
	flow := Flow{
		Provider:  "google",
		State:     "state-1",
		Nonce:     "nonce-1",
		Verifier:  "verifier-1",
		ExpiresAt: clock.Now().Add(time.Minute),
	}
	if err := s.Save(ctx, "flow-id", flow); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	got, ok, err := s.Take(ctx, "flow-id")
	if err != nil || !ok {
		t.Fatalf("first Take() ok=%v err=%v, want ok", ok, err)
	}
	if got.State != "state-1" {
		t.Fatalf("Take() state = %q, want state-1", got.State)
	}
	_, ok, err = s.Take(ctx, "flow-id")
	if err != nil {
		t.Fatalf("second Take() error = %v", err)
	}
	if ok {
		t.Fatal("second Take() succeeded; flow must be single-use")
	}
}

func TestMemoryFlowStoreSaveUnderLimitConcurrent(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	s := NewMemoryFlowStore(clock)
	const workers = 40
	const limit = 10
	var accepted atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			ok, err := s.SaveUnderLimit(context.Background(), rand.Text(), Flow{
				ClientIP:  "192.0.2.1",
				ExpiresAt: clock.Now().Add(OAuthFlowTTL),
			}, limit)
			if err != nil {
				t.Errorf("SaveUnderLimit: %v", err)
				return
			}
			if ok {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := accepted.Load(); got != limit {
		t.Fatalf("accepted = %d, want %d", got, limit)
	}
}

func TestProviderKindTreatsNamedTenantsAsMicrosoft(t *testing.T) {
	if got := providerKind("microsoft-contoso", ProviderConfig{}); got != ProviderMicrosoft {
		t.Fatalf("name microsoft-contoso kind = %q", got)
	}
	if got := providerKind("google", ProviderConfig{TenantID: "11111111-1111-1111-1111-111111111111"}); got != ProviderMicrosoft {
		t.Fatalf("TenantID set kind = %q", got)
	}
	if got := providerKind("google", ProviderConfig{}); got != ProviderGoogle {
		t.Fatalf("google kind = %q", got)
	}
}

func TestOAuthSourceHasNoSkipOrInsecureFlags(t *testing.T) {
	data, err := os.ReadFile("oauth.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, bad := range []string{
		"SkipClientIDCheck",
		"SkipExpiryCheck",
		"SkipIssuerCheck",
		"InsecureSkipSignatureCheck",
		"InsecureIssuerURLContext",
	} {
		if strings.Contains(src, bad) {
			t.Errorf("oauth.go contains %s", bad)
		}
	}
}

func TestNewOAuthRejectsMicrosoftCommonTenants(t *testing.T) {
	a, _ := testAuth(t, nil)
	for _, tenant := range []string{"common", "organizations", "consumers", "COMMON"} {
		_, err := NewOAuth(context.Background(), a, OAuthConfig{
			PublicBase: "https://example.test",
			Providers: map[string]ProviderConfig{
				"microsoft": {
					ClientID:     "client",
					ClientSecret: "secret",
					TenantID:     tenant,
				},
			},
		})
		if !errors.Is(err, errMicrosoftTenant) {
			t.Fatalf("tenant %q error = %v, want errMicrosoftTenant", tenant, err)
		}
	}
}

func (e *oauthEnv) finishReauth(sess *http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/oauth/google/start?reauth=1&next=/secret", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	startRec := httptest.NewRecorder()
	e.mux.ServeHTTP(startRec, req)
	if startRec.Code != http.StatusFound {
		e.t.Fatalf("reauth start status = %d", startRec.Code)
	}
	loc, err := url.Parse(startRec.Header().Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	if loc.Query().Get("max_age") != "0" {
		e.t.Fatalf("max_age = %q, want 0", loc.Query().Get("max_age"))
	}
	tx := cookieNamed(e.t, startRec, OAuthTxCookieName)
	code, state := e.captureCode(startRec.Header().Get("Location"))
	return e.callback("google", code, state, "", tx, sess)
}

func TestOAuthReauthFreshAuthTimeUpdatesLastFullSignIn(t *testing.T) {
	e := newOAuthEnv(t)
	e.linkFakeUser()
	plain, token := issueSession(t, e.a, e.store, "acct_1", "user_1")
	old, err := e.store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	original := old.LastFullSignIn
	e.clock.Advance(5 * time.Minute)
	e.fake.setAuthTime(e.clock.Now().Unix())
	rec := e.finishReauth(&http.Cookie{Name: SessionCookieName, Value: token})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Location") != "/secret" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
	sess := cookieNamed(t, rec, SessionCookieName)
	claims, err := e.a.Tokens.Validate(sess.Value, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.store.Check(context.Background(), claims.SessionID, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastFullSignIn.Equal(e.clock.Now()) {
		t.Fatalf("LastFullSignIn = %v, want %v", got.LastFullSignIn, e.clock.Now())
	}
	if got.LastFullSignIn.Equal(original) {
		t.Fatal("LastFullSignIn was not updated")
	}
}

func TestOAuthReauthAttackerAccountDoesNotCount(t *testing.T) {
	e := newOAuthEnv(t)
	if err := e.ids.Link(context.Background(), "acct_1", "user_1", e.fake.Issuer(), "victim-sub"); err != nil {
		t.Fatal(err)
	}
	if err := e.ids.Link(context.Background(), "acct_2", "user_2", e.fake.Issuer(), "attacker-sub"); err != nil {
		t.Fatal(err)
	}
	plain, token := issueSession(t, e.a, e.store, "acct_1", "user_1")
	before, err := e.store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	e.fake.setSubject("attacker-sub")
	e.fake.setAuthTime(e.clock.Now().Unix())
	rec := e.finishReauth(&http.Cookie{Name: SessionCookieName, Value: token})
	assertOAuthFailure(t, e, rec)
	after, err := e.store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if !after.LastFullSignIn.Equal(before.LastFullSignIn) {
		t.Fatal("attacker reauth updated LastFullSignIn")
	}
}

func TestOAuthReauthMissingAuthTime(t *testing.T) {
	e := newOAuthEnv(t)
	e.linkFakeUser()
	plain, token := issueSession(t, e.a, e.store, "acct_1", "user_1")
	before, err := e.store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	e.fake.clearAuthTime()
	rec := e.finishReauth(&http.Cookie{Name: SessionCookieName, Value: token})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Path != "/login" {
		t.Fatalf("path = %q", loc.Path)
	}
	if loc.Query().Get("error") != MissingAuthTimeMessage {
		t.Fatalf("error = %q, want MissingAuthTimeMessage", loc.Query().Get("error"))
	}
	after, err := e.store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if !after.LastFullSignIn.Equal(before.LastFullSignIn) {
		t.Fatal("missing auth_time updated LastFullSignIn")
	}
}

func TestMicrosoftIssuerUsesTenantGUID(t *testing.T) {
	const guid = "11111111-1111-1111-1111-111111111111"
	iss, err := MicrosoftIssuer(guid)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(iss, guid) {
		t.Fatalf("issuer %q does not contain tenant id", iss)
	}
	if iss != "https://login.microsoftonline.com/"+guid+"/v2.0" {
		t.Fatalf("issuer = %q", iss)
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
