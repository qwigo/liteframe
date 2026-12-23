package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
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
