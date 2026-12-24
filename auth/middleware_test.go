package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func testAuth(t *testing.T, clock *FakeClock) (*Authenticator, *MemoryStore) {
	t.Helper()
	if clock == nil {
		clock = &FakeClock{}
		clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	}
	store := NewMemoryStore(clock, 0, 0, nil)
	return &Authenticator{
		Tokens:  mustService(t, clock),
		Store:   store,
		Limiter: NewMemoryLimiter(clock, 0),
	}, store
}

func issueSession(t *testing.T, a *Authenticator, store *MemoryStore, accountID, userID string) (plain, token string) {
	t.Helper()
	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: accountID, UserID: userID})
	if err != nil {
		t.Fatal(err)
	}
	token, err = a.Tokens.Sign(TokenTypeSession, Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: rec.Rotation.CurrentID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return plain, token
}

func assertAuthHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	vary := strings.Join(rec.Header().Values("Vary"), ",")
	for _, token := range []string{"Cookie", "HX-Request", "HX-Boosted"} {
		if !varyContains(vary, token) {
			t.Fatalf("Vary %q missing %s", vary, token)
		}
	}
}

func varyContains(vary, token string) bool {
	for _, p := range strings.Split(vary, ",") {
		if strings.TrimSpace(p) == token {
			return true
		}
	}
	return false
}

func TestRequireLoginUnauthenticatedTable(t *testing.T) {
	a, _ := testAuth(t, nil)
	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name           string
		method         string
		target         string
		headers        map[string]string
		wantStatus     int
		wantLocation   string
		wantHXRedirect string
		wantEmptyBody  bool
		locationIsNext bool
	}{
		{
			name:           "GET with path and query",
			method:         http.MethodGet,
			target:         "https://example.test/secret?x=1",
			wantStatus:     http.StatusFound,
			locationIsNext: true,
		},
		{
			name:   "HX-Boosted GET",
			method: http.MethodGet,
			target: "https://example.test/secret?x=1",
			headers: map[string]string{
				"HX-Boosted": "true",
			},
			wantStatus:     http.StatusFound,
			locationIsNext: true,
		},
		{
			name:         "POST without next",
			method:       http.MethodPost,
			target:       "https://example.test/secret",
			wantStatus:   http.StatusSeeOther,
			wantLocation: "/login",
		},
		{
			name:   "HTMX fragment",
			method: http.MethodGet,
			target: "https://example.test/secret?x=1",
			headers: map[string]string{
				"HX-Request":     "true",
				"HX-Current-URL": "https://example.test/secret?x=1",
			},
			wantStatus:     http.StatusUnauthorized,
			wantHXRedirect: "/login?next=" + url.QueryEscape("/secret?x=1"),
			wantEmptyBody:  true,
		},
		{
			name:   "HTMX fragment invalid current URL",
			method: http.MethodGet,
			target: "https://example.test/secret",
			headers: map[string]string{
				"HX-Request":     "true",
				"HX-Current-URL": "https://evil.com/phish",
			},
			wantStatus:     http.StatusUnauthorized,
			wantHXRedirect: "/login",
			wantEmptyBody:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called = false
			req := httptest.NewRequest(tc.method, tc.target, nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if called {
				t.Fatal("next handler was called")
			}
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			assertAuthHeaders(t, rec)
			if tc.locationIsNext {
				loc := rec.Header().Get("Location")
				u, err := url.Parse(loc)
				if err != nil {
					t.Fatalf("Location %q: %v", loc, err)
				}
				if u.Path != "/login" {
					t.Fatalf("Location path = %q, want /login", u.Path)
				}
				next := u.Query().Get("next")
				if next != "/secret?x=1" {
					t.Fatalf("next = %q, want /secret?x=1", next)
				}
			}
			if tc.wantLocation != "" && rec.Header().Get("Location") != tc.wantLocation {
				t.Fatalf("Location = %q, want %q", rec.Header().Get("Location"), tc.wantLocation)
			}
			if tc.wantHXRedirect != "" && rec.Header().Get("HX-Redirect") != tc.wantHXRedirect {
				t.Fatalf("HX-Redirect = %q, want %q", rec.Header().Get("HX-Redirect"), tc.wantHXRedirect)
			}
			if tc.wantEmptyBody {
				body, _ := io.ReadAll(rec.Result().Body)
				if len(body) != 0 {
					t.Fatalf("body = %q, want empty", body)
				}
			}
		})
	}
}

func TestRequireLoginValidSession(t *testing.T) {
	a, store := testAuth(t, nil)
	_, token := issueSession(t, a, store, "acct_1", "user_1")

	var saw *Claims
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ClaimsFromContext(r.Context())
		if !ok {
			t.Error("ClaimsFromContext missing")
		}
		saw = c
		if _, ok := SessionFromContext(r.Context()); !ok {
			t.Error("SessionFromContext missing")
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if saw == nil || saw.AccountID != "acct_1" || saw.UserID != "user_1" {
		t.Fatalf("claims = %+v, want acct_1/user_1", saw)
	}
	assertAuthHeaders(t, rec)
}

func TestRequireLoginBadJWT(t *testing.T) {
	a, _ := testAuth(t, nil)
	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "not-a-jwt"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler called")
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
}

func TestRequireLoginRevokedSession(t *testing.T) {
	a, store := testAuth(t, nil)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	if err := store.Revoke(context.Background(), plain); err != nil {
		t.Fatal(err)
	}
	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler called")
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check after revoke error = %v, want ErrNoSession", err)
	}
}

func TestRequireLoginNilDepsFailClosed(t *testing.T) {
	h := (&Authenticator{}).RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler called")
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie = %q, want absent", rec.Header().Get("Set-Cookie"))
	}
}

func TestRequireLoginStoreErrorFailClosed(t *testing.T) {
	a, store := testAuth(t, nil)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	store.FailNext(errors.New("boom"))
	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler called")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie = %q, want absent", rec.Header().Get("Set-Cookie"))
	}
}

func TestRequireLoginNoCookieDoesNotClear(t *testing.T) {
	a, _ := testAuth(t, nil)
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie = %q, want absent", rec.Header().Get("Set-Cookie"))
	}
}

func TestRequireLoginGarbageCookieClears(t *testing.T) {
	a, _ := testAuth(t, nil)
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "garbage"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") == "" {
		t.Fatal("Set-Cookie missing, want clear")
	}
	var clearedSession, clearedBound bool
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge >= 0 {
			t.Fatalf("unexpected live cookie %+v", c)
		}
		switch c.Name {
		case SessionCookieName:
			clearedSession = true
		case BoundCookieName:
			clearedBound = true
		}
	}
	if !clearedSession || !clearedBound {
		t.Fatalf("clear cookies = %v, want session and bound expired", rec.Result().Header["Set-Cookie"])
	}
}

func sessionCookieValue(t *testing.T, rec *httptest.ResponseRecorder) (string, bool) {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" && c.MaxAge >= 0 {
			return c.Value, true
		}
	}
	return "", false
}

func TestRequireLoginIssuesSamePendingRIDAndOriginalExp(t *testing.T) {
	clock := &FakeClock{}
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock.Set(t0)
	a, store := testAuth(t, clock)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	orig, err := a.Tokens.Validate(token, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if orig.ExpiresAt == nil {
		t.Fatal("original token missing exp")
	}
	origExp := orig.ExpiresAt.Time

	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	clock.Advance(10 * time.Minute)

	req1 := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req1.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("request 1 status = %d, want 200", rec1.Code)
	}
	cookie1, ok := sessionCookieValue(t, rec1)
	if !ok {
		t.Fatal("request 1 missing pending Set-Cookie")
	}
	c1, err := a.Tokens.Validate(cookie1, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if c1.RotationID == orig.RotationID {
		t.Fatal("pending rid must differ from the current rid")
	}
	if c1.ExpiresAt == nil || !c1.ExpiresAt.Time.Equal(origExp) {
		t.Fatalf("request 1 exp = %v, want original %v", c1.ExpiresAt, origExp)
	}
	if rec1.Result().Cookies()[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("SameSite = %v, want Strict", rec1.Result().Cookies()[0].SameSite)
	}

	req2 := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req2.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("request 2 status = %d, want 200", rec2.Code)
	}
	cookie2, ok := sessionCookieValue(t, rec2)
	if !ok {
		t.Fatal("request 2 missing pending Set-Cookie")
	}
	c2, err := a.Tokens.Validate(cookie2, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if c2.RotationID != c1.RotationID {
		t.Fatalf("request 2 rid = %q, want the same pending %q", c2.RotationID, c1.RotationID)
	}
	if c2.ExpiresAt == nil || !c2.ExpiresAt.Time.Equal(origExp) {
		t.Fatalf("request 2 exp = %v, want original %v", c2.ExpiresAt, origExp)
	}
}

func TestRequireLoginReuseClearsCookie(t *testing.T) {
	a, store := testAuth(t, nil)
	plain, rec, err := store.Create(context.Background(), CreateSession{AccountID: "acct_1", UserID: "user_1"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Tokens.Sign(TokenTypeSession, Claims{
		AccountID:  rec.AccountID,
		UserID:     rec.UserID,
		SessionID:  plain,
		RotationID: "stolen-old",
	})
	if err != nil {
		t.Fatal(err)
	}

	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	recw := httptest.NewRecorder()
	h.ServeHTTP(recw, req)
	if called {
		t.Fatal("handler called after reuse")
	}
	if recw.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", recw.Code)
	}
	if recw.Header().Get("Set-Cookie") == "" {
		t.Fatal("reuse must clear the session cookie")
	}
	if _, err := store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Check after reuse = %v, want ErrNoSession", err)
	}
}

type compareFailStore struct {
	Store
	err error
}

func (s compareFailStore) CompareRotation(ctx context.Context, plainSessionID, rid string) (RotationOutcome, error) {
	if s.err != nil {
		return RotationOutcome{}, s.err
	}
	return s.Store.CompareRotation(ctx, plainSessionID, rid)
}

func TestRequireLoginCompareRotationErrorFailClosed(t *testing.T) {
	a, store := testAuth(t, nil)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	a.Store = compareFailStore{Store: store, err: errors.New("boom")}
	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler called")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie = %q, want absent", rec.Header().Get("Set-Cookie"))
	}
}

// checkAlwaysMissStore makes Check fail while CompareRotation succeeds, so a
// skipped session-record check is distinguishable from rotation/reuse handling.
type checkAlwaysMissStore struct {
	Store
}

func (s checkAlwaysMissStore) Check(ctx context.Context, plainSessionID, accountID, userID string) (*Session, error) {
	return nil, ErrNoSession
}

func (s checkAlwaysMissStore) CompareRotation(ctx context.Context, plainSessionID, rid string) (RotationOutcome, error) {
	return RotationOutcome{Status: RotationAccepted}, nil
}

func TestRequireLoginDuplicateCookiesUnauthenticated(t *testing.T) {
	a, store := testAuth(t, nil)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.Header.Add("Cookie", SessionCookieName+"="+token)
	req.Header.Add("Cookie", SessionCookieName+"="+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler called; duplicate session cookies must be unauthenticated")
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
}

func TestRequireLoginRequiresLiveSessionRecord(t *testing.T) {
	a, mem := testAuth(t, nil)
	_, token := issueSession(t, a, mem, "acct_1", "user_1")
	a.Store = checkAlwaysMissStore{Store: mem}

	called := false
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler called; middleware must consult Store.Check")
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
}

func TestAuthenticatorHasNoClaimsField(t *testing.T) {
	rt := reflect.TypeOf(Authenticator{})
	claims := reflect.TypeOf((*Claims)(nil))
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.Type == claims || f.Type == claims.Elem() {
			t.Fatalf("Authenticator field %s holds claims", f.Name)
		}
	}
}

func TestTwoUsersConcurrentClaimsIsolation(t *testing.T) {
	a, store := testAuth(t, nil)
	_, tokenA := issueSession(t, a, store, "acct_a", "user_a")
	_, tokenB := issueSession(t, a, store, "acct_b", "user_b")

	type result struct {
		account string
		ok      bool
	}
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ClaimsFromContext(r.Context())
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Account", c.AccountID)
		w.WriteHeader(http.StatusOK)
	}))

	const n = 50
	var wg sync.WaitGroup
	errCh := make(chan string, n*2)
	run := func(token, want string) {
		defer wg.Done()
		for i := 0; i < n; i++ {
			req := httptest.NewRequest(http.MethodGet, "https://example.test/secret", nil)
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errCh <- "status"
				return
			}
			if rec.Header().Get("X-Account") != want {
				errCh <- rec.Header().Get("X-Account")
				return
			}
		}
	}
	wg.Add(2)
	go run(tokenA, "acct_a")
	go run(tokenB, "acct_b")
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatalf("cross-user claims leak or failure: %q", msg)
	}
}
