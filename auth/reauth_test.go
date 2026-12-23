package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRequireRecentAuthAllowsNineMinutes(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	_, token := issueSession(t, a, store, "acct_1", "user_1")

	h := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	clock.Advance(9 * time.Minute)
	req := httptest.NewRequest(http.MethodGet, "https://example.test/settings", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestRequireRecentAuthRefusesRotatedElevenMinuteSession(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")

	inner := a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	h := a.RequireLogin(inner)

	token = rotateOnce(t, clock, a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})), token)
	clock.Advance(time.Minute) // 11 minutes since full sign-in

	req := httptest.NewRequest(http.MethodGet, "https://example.test/settings", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/reauth" {
		t.Fatalf("Location path = %q, want /reauth", u.Path)
	}
	if u.Query().Get("next") != "/settings" {
		t.Fatalf("next = %q, want /settings", u.Query().Get("next"))
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("RequireRecentAuth must not clear the session cookie")
	}
	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastFullSignIn.Equal(clock.Now().Add(-11 * time.Minute)) {
		t.Fatalf("LastFullSignIn = %v after rotation, want original sign-in", got.LastFullSignIn)
	}
}

func TestRequireRecentAuthPOSTRedirectsWithoutNext(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	h := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler called")
	})))
	clock.Advance(11 * time.Minute)
	req := httptest.NewRequest(http.MethodPost, "https://example.test/settings/email", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/reauth" {
		t.Fatalf("Location = %q, want /reauth", rec.Header().Get("Location"))
	}
}

func TestRequireRecentAuthHTMXFragment(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	_, token := issueSession(t, a, store, "acct_1", "user_1")
	h := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler called")
	})))
	clock.Advance(11 * time.Minute)
	req := httptest.NewRequest(http.MethodGet, "https://example.test/settings", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Current-URL", "https://example.test/settings")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if rec.Header().Get("HX-Redirect") != "/reauth?next="+url.QueryEscape("/settings") {
		t.Fatalf("HX-Redirect = %q", rec.Header().Get("HX-Redirect"))
	}
}

func TestRotationDoesNotRefreshLastFullSignIn(t *testing.T) {
	clock := &FakeClock{}
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock.Set(t0)
	a, store := testAuth(t, clock)
	plain, token := issueSession(t, a, store, "acct_1", "user_1")
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < 8; i++ {
		clock.Advance(9 * time.Minute)
		rec := authGet(h, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("step %d status = %d", i, rec.Code)
		}
		token = cookieOr(t, rec, token)
	}
	got, err := store.Check(context.Background(), plain, "acct_1", "user_1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want %v", got.LastFullSignIn, t0)
	}
	sensitive := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	rec := authGet(sensitive, token)
	if rec.Code != http.StatusFound {
		t.Fatalf("hours of rotation still recent: status = %d, want 302", rec.Code)
	}
}

type tableVerifier map[string]struct {
	accountID, userID, password string
}

func (v tableVerifier) Verify(ctx context.Context, email, password string) (string, string, error) {
	u, ok := v[normalizeEmail(email)]
	if !ok || u.password != password {
		DummyCompare(password)
		return "", "", ErrInvalidCredentials
	}
	return u.accountID, u.userID, nil
}

func reauthRequest(next, email, password, token string) *http.Request {
	form := url.Values{}
	form.Set("email", email)
	form.Set("password", password)
	form.Set("next", next)
	req := httptest.NewRequest(http.MethodPost, "https://example.test/reauth", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.0.2.1:1234"
	if token != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	}
	return req
}

func TestReauthSameUserRefreshesLastFullSignIn(t *testing.T) {
	clock := &FakeClock{}
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock.Set(t0)
	a, store := testAuth(t, clock)
	a.Verifier = tableVerifier{
		"a@example.test": {accountID: "acct_1", userID: "user_a", password: "pw-a"},
		"b@example.test": {accountID: "acct_1", userID: "user_b", password: "pw-b"},
	}
	oldPlain, token := issueSession(t, a, store, "acct_1", "user_a")

	clock.Advance(11 * time.Minute)
	req := reauthRequest("/settings", "a@example.test", "pw-a", token)
	rec := httptest.NewRecorder()
	a.ReauthHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/settings" {
		t.Fatalf("Location = %q, want /settings", rec.Header().Get("Location"))
	}
	if _, err := store.Check(context.Background(), oldPlain, "acct_1", "user_a"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("old session Check = %v, want ErrNoSession", err)
	}
	newToken, ok := sessionCookieValue(t, rec)
	if !ok {
		t.Fatal("missing new session cookie")
	}
	claims, err := a.Tokens.Validate(newToken, TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Check(context.Background(), claims.SessionID, "acct_1", "user_a")
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastFullSignIn.Equal(clock.Now()) {
		t.Fatalf("LastFullSignIn = %v, want %v", got.LastFullSignIn, clock.Now())
	}

	sensitive := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	sreq := httptest.NewRequest(http.MethodGet, "https://example.test/settings", nil)
	sreq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: newToken})
	srec := httptest.NewRecorder()
	sensitive.ServeHTTP(srec, sreq)
	if srec.Code != http.StatusOK {
		t.Fatalf("sensitive route status = %d, want 200", srec.Code)
	}
}

func TestReauthOtherUserPasswordDoesNotSatisfy(t *testing.T) {
	clock := &FakeClock{}
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	clock.Set(t0)
	a, store := testAuth(t, clock)
	a.Verifier = tableVerifier{
		"a@example.test": {accountID: "acct_1", userID: "user_a", password: "pw-a"},
		"b@example.test": {accountID: "acct_1", userID: "user_b", password: "pw-b"},
	}
	plain, token := issueSession(t, a, store, "acct_1", "user_a")

	clock.Advance(11 * time.Minute)
	req := reauthRequest("/settings", "b@example.test", "pw-b", token)
	rec := httptest.NewRecorder()
	a.ReauthHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	got, err := store.Check(context.Background(), plain, "acct_1", "user_a")
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastFullSignIn.Equal(t0) {
		t.Fatalf("LastFullSignIn = %v, want unchanged %v", got.LastFullSignIn, t0)
	}

	sensitive := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	sreq := httptest.NewRequest(http.MethodGet, "https://example.test/settings", nil)
	sreq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	srec := httptest.NewRecorder()
	sensitive.ServeHTTP(srec, sreq)
	if srec.Code != http.StatusFound {
		t.Fatalf("A still needs reauth: status = %d, want 302", srec.Code)
	}
}

func TestReauthRateLimit(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	a.Verifier = tableVerifier{
		"a@example.test": {accountID: "acct_1", userID: "user_a", password: "pw-a"},
	}
	_, token := issueSession(t, a, store, "acct_1", "user_a")

	for i := 0; i < AccountFailureLimit; i++ {
		req := reauthRequest("/", "a@example.test", "wrong", token)
		rec := httptest.NewRecorder()
		a.ReauthHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	req := reauthRequest("/", "a@example.test", "wrong", token)
	rec := httptest.NewRecorder()
	a.ReauthHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
}

func TestReauthOtherUserEmailDoesNotLockTheirLogin(t *testing.T) {
	clock := &FakeClock{}
	clock.Set(time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC))
	a, store := testAuth(t, clock)
	a.Verifier = tableVerifier{
		"a@example.test": {accountID: "acct_1", userID: "user_a", password: "pw-a"},
		"b@example.test": {accountID: "acct_1", userID: "user_b", password: "pw-b"},
	}
	_, token := issueSession(t, a, store, "acct_1", "user_a")
	for i := 0; i < AccountFailureLimit; i++ {
		req := reauthRequest("/", "b@example.test", "pw-b", token)
		rec := httptest.NewRecorder()
		a.ReauthHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	req := loginRequest("/", "b@example.test", "pw-b")
	rec := httptest.NewRecorder()
	a.LoginHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("B login status = %d, want 303 (not locked by A's reauth)", rec.Code)
	}
}
