//go:build review

package review

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/qwigo/liteframe/auth"
)

func TestAttempt_SessionAfterLogoutTimeoutAndRevokeAll(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	plain, token, _ := issueSession(t, a, "acct_1", "user_1")
	h := protectedOK(a)

	rec := getWithSession(t, h, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("live session GET status = %d, want 200", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "https://"+testHost+"/logout", nil)
	req.Host = testHost
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	out := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(out, req)
	if out.Code != http.StatusSeeOther {
		t.Fatalf("logout status = %d, want 303", out.Code)
	}
	if _, err := a.Store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("after logout Check err = %v, want ErrNoSession", err)
	}
	rec = getWithSession(t, h, token)
	if rec.Code == http.StatusOK {
		t.Fatal("RequireLogin accepted session after logout")
	}

	plain2, token2, _ := issueSession(t, a, "acct_1", "user_1")
	getReq := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/logout", nil)
	getReq.Host = testHost
	getReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token2})
	getOut := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(getOut, getReq)
	if getOut.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /logout status = %d, want 405", getOut.Code)
	}
	if _, err := a.Store.Check(context.Background(), plain2, "acct_1", "user_1"); err != nil {
		t.Fatalf("GET /logout revoked the session: %v", err)
	}

	if err := a.Store.RevokeAllForUser(context.Background(), "acct_1", "user_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.Check(context.Background(), plain2, "acct_1", "user_1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("after RevokeAllForUser Check err = %v, want ErrNoSession", err)
	}

	plain3, token3, _ := issueSession(t, a, "acct_1", "user_1")
	clock.Advance(time.Hour + time.Second)
	if _, err := a.Store.Check(context.Background(), plain3, "acct_1", "user_1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("idle timeout Check err = %v, want ErrNoSession", err)
	}
	rec = getWithSession(t, h, token3)
	if rec.Code == http.StatusOK {
		t.Fatal("RequireLogin accepted idle-timed-out session")
	}
}

func TestAttempt_RotationReuseAndPendingResend(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	plain, token, rec := issueSession(t, a, "acct_1", "user_1")
	h := protectedOK(a)

	clock.Advance(10 * time.Minute)
	rec1 := getWithSession(t, h, token)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first post-interval GET status = %d", rec1.Code)
	}
	pending1, ok := cookieValue(rec1, auth.SessionCookieName)
	if !ok {
		t.Fatal("expected pending session cookie after 10 minutes")
	}
	c1, err := a.Tokens.Validate(pending1, auth.TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	rec2 := getWithSession(t, h, token)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second GET with current rid status = %d", rec2.Code)
	}
	pending2, ok := cookieValue(rec2, auth.SessionCookieName)
	if !ok {
		t.Fatal("expected same pending cookie on second response")
	}
	c2, err := a.Tokens.Validate(pending2, auth.TokenTypeSession)
	if err != nil {
		t.Fatal(err)
	}
	if c1.RotationID != c2.RotationID {
		t.Fatalf("pending rid replaced: %q then %q", c1.RotationID, c2.RotationID)
	}
	if c1.ExpiresAt == nil || rec.CreatedAt.Add(12*time.Hour).Unix() != c1.ExpiresAt.Unix() {
		t.Fatalf("pending exp = %v, want original absolute expiry", c1.ExpiresAt)
	}

	promote := getWithSession(t, h, pending1)
	if promote.Code != http.StatusOK {
		t.Fatalf("promote with pending rid status = %d", promote.Code)
	}
	clock.Advance(61 * time.Second)
	old := getWithSession(t, h, token)
	if old.Code == http.StatusOK {
		t.Fatal("old current rid still accepted more than 60s after promote")
	}
	if _, err := a.Store.Check(context.Background(), plain, "acct_1", "user_1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("reuse did not revoke: %v", err)
	}
}

func TestAttempt_FailClosedDoesNotClearCookie(t *testing.T) {
	clock := newClock(t)
	store := auth.NewMemoryStore(clock, 0, 0, nil)
	a, _ := newAuth(t, clock, store)
	_, token, _ := issueSession(t, a, "acct_1", "user_1")
	store.FailNext(errors.New("disk full"))
	rec := getWithSession(t, protectedOK(a), token)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("store error status = %d, want 503", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			t.Fatalf("503 cleared session cookie: %+v", c)
		}
	}
}

func TestAttempt_DuplicateSessionCookieUnauthenticated(t *testing.T) {
	a, _ := newAuth(t, nil, nil)
	_, token, _ := issueSession(t, a, "acct_1", "user_1")
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/secret", nil)
	req.Host = testHost
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	protectedOK(a).ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("duplicate session cookies authenticated")
	}
}

func TestFinding_LogoutSkipsRevokeOnDuplicateCookies(t *testing.T) {
	a, _ := newAuth(t, nil, nil)
	plain, token, _ := issueSession(t, a, "acct_1", "user_1")
	req := httptest.NewRequest(http.MethodPost, "https://"+testHost+"/logout", nil)
	req.Host = testHost
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	a.LogoutHandler().ServeHTTP(rec, req)
	_, err := a.Store.Check(context.Background(), plain, "acct_1", "user_1")
	if errors.Is(err, auth.ErrNoSession) {
		t.Fatal("duplicate-cookie logout revoked; this finding is gone")
	}
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	t.Fatalf("FINDING: POST /logout with two %s cookies left the session live (Check succeeded)", auth.SessionCookieName)
}

func TestAttempt_RecentAuthAfterRotation(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	_, token, _ := issueSession(t, a, "acct_1", "user_1")
	h := a.RequireLogin(a.RequireRecentAuth(0, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	clock.Advance(9 * time.Minute)
	if rec := getWithSession(t, h, token); rec.Code != http.StatusOK {
		t.Fatalf("9-minute session status = %d, want 200", rec.Code)
	}

	clock.Advance(2 * time.Minute) // 11 minutes from sign-in; also past rotation interval
	rec := getWithSession(t, h, token)
	if rec.Code == http.StatusOK {
		t.Fatal("RequireRecentAuth allowed an 11-minute-old last full sign-in")
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 to /reauth", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc == "" || loc[:7] != "/reauth" {
		t.Fatalf("Location = %q, want /reauth...", rec.Header().Get("Location"))
	}
}

func TestAttempt_ReauthOtherUserPassword(t *testing.T) {
	clock := newClock(t)
	a, _ := newAuth(t, clock, nil)
	a.Verifier = mapVerifier{
		"a@example.test": {accountID: "acct_1", userID: "user_a", password: "pw-a"},
		"b@example.test": {accountID: "acct_1", userID: "user_b", password: "pw-b"},
	}
	_, token, recSess := issueSession(t, a, "acct_1", "user_a")
	form := loginForm("b@example.test", "pw-b", "/")
	form.URL.Path = "/reauth"
	form.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	out := httptest.NewRecorder()
	a.ReauthHandler().ServeHTTP(out, form)
	if out.Code == http.StatusSeeOther {
		t.Fatal("reauth with another user's password succeeded")
	}
	if out.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", out.Code)
	}
	_ = recSess
	infos, err := a.ListSessions(reqWithClaims(t, a, token))
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 1 {
		t.Fatalf("sessions after failed reauth = %d, want 1", len(infos))
	}
}

func reqWithClaims(t *testing.T, a *auth.Authenticator, token string) *http.Request {
	t.Helper()
	var captured *http.Request
	h := a.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r
		w.WriteHeader(http.StatusOK)
	}))
	rec := getWithSession(t, h, token)
	if rec.Code != http.StatusOK || captured == nil {
		t.Fatalf("could not capture authenticated request: %d", rec.Code)
	}
	return captured
}
